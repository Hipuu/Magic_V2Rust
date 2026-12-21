//! Minimal promise/future bridge for the wasm32 DOM glue.
//!
//! The ported modules (`excludeapps`, `geoassets`, `external`, remote shims)
//! are written as `async fn` flows that await the page's existing JS promises
//! (`execShellAsync`, `showConfirm`, `httpDownload`, ...) through this tiny
//! executor. It is only compiled for `wasm32`; the host unit tests cover the
//! pure logic without it.

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;

struct Exec {
    fut: Option<Pin<Box<dyn Future<Output = ()>>>>,
    scheduled: bool,
    running: bool,
    dirty: bool,
}

fn schedule(exec: &Rc<RefCell<Exec>>) {
    let need = {
        let mut e = exec.borrow_mut();
        if e.running {
            e.dirty = true;
            false
        } else if e.scheduled {
            false
        } else {
            e.scheduled = true;
            true
        }
    };
    if !need {
        return;
    }
    let e2 = exec.clone();
    let cb = Closure::once_into_js(move || {
        let fut = {
            let mut e = e2.borrow_mut();
            e.scheduled = false;
            e.running = true;
            e.fut.take()
        };
        let Some(mut f) = fut else {
            e2.borrow_mut().running = false;
            return;
        };
        let waker = exec_waker(e2.clone());
        let mut cx = Context::from_waker(&waker);
        match f.as_mut().poll(&mut cx) {
            Poll::Ready(()) => {
                let mut e = e2.borrow_mut();
                e.running = false;
                e.dirty = false;
            }
            Poll::Pending => {
                let again = {
                    let mut e = e2.borrow_mut();
                    e.fut = Some(f);
                    e.running = false;
                    let again = e.dirty;
                    e.dirty = false;
                    again
                };
                if again {
                    schedule(&e2);
                }
            }
        }
    });
    let g = js_sys::global();
    if let Ok(q) = js_sys::Reflect::get(&g, &JsValue::from_str("queueMicrotask")) {
        if let Ok(f) = q.dyn_into::<js_sys::Function>() {
            if f.call1(&JsValue::UNDEFINED, &cb).is_ok() {
                return;
            }
        }
    }
    let p = js_sys::Promise::resolve(&JsValue::UNDEFINED);
    let _ = then2(&p, cb.clone(), cb);
}

fn exec_waker(exec: Rc<RefCell<Exec>>) -> Waker {
    unsafe fn clone(ptr: *const ()) -> RawWaker {
        let rc = unsafe { Rc::from_raw(ptr as *const RefCell<Exec>) };
        let cloned = Rc::clone(&rc);
        std::mem::forget(rc);
        RawWaker::new(Rc::into_raw(cloned) as *const (), &VTABLE)
    }
    unsafe fn wake(ptr: *const ()) {
        let rc = unsafe { Rc::from_raw(ptr as *const RefCell<Exec>) };
        schedule(&rc);
        drop(rc);
    }
    unsafe fn wake_by_ref(ptr: *const ()) {
        let rc = unsafe { Rc::from_raw(ptr as *const RefCell<Exec>) };
        schedule(&rc);
        std::mem::forget(rc);
    }
    unsafe fn drop_waker(ptr: *const ()) {
        drop(unsafe { Rc::from_raw(ptr as *const RefCell<Exec>) });
    }
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake_by_ref, drop_waker);
    let data = Rc::into_raw(exec) as *const ();
    unsafe { Waker::from_raw(RawWaker::new(data, &VTABLE)) }
}

/// Runs `fut` to completion on the microtask queue (fire and forget).
pub fn spawn<F: Future<Output = ()> + 'static>(fut: F) {
    let exec = Rc::new(RefCell::new(Exec {
        fut: Some(Box::pin(fut)),
        scheduled: false,
        running: false,
        dirty: false,
    }));
    schedule(&exec);
}

/// Runs `fut` and exposes its result as a JS promise.
pub fn spawn_promise<F>(fut: F) -> js_sys::Promise
where
    F: Future<Output = Result<JsValue, JsValue>> + 'static,
{
    let mut fut = Some(fut);
    js_sys::Promise::new(&mut |resolve, reject| {
        if let Some(fut) = fut.take() {
            spawn(async move {
                match fut.await {
                    Ok(v) => {
                        let _ = resolve.call1(&JsValue::UNDEFINED, &v);
                    }
                    Err(e) => {
                        let _ = reject.call1(&JsValue::UNDEFINED, &e);
                    }
                }
            });
        }
    })
}

/// Calls `promise.then(ok, err)` without going through the typed `ScopedClosure`
/// bindings.
pub fn then2(promise: &JsValue, ok: JsValue, err: JsValue) -> bool {
    let then = crate::dom::get_prop(promise, "then");
    let Ok(then) = then.dyn_into::<js_sys::Function>() else {
        return false;
    };
    let args = js_sys::Array::of2(&ok, &err);
    then.apply(promise, &args).is_ok()
}

struct Slot {
    value: Option<Result<JsValue, JsValue>>,
    waker: Option<Waker>,
}

/// Awaits a JS thenable (or wraps a plain value as an already-resolved one).
pub struct JsFuture {
    slot: Rc<RefCell<Slot>>,
    promise: Option<js_sys::Promise>,
}

impl JsFuture {
    pub fn new(promise: js_sys::Promise) -> Self {
        JsFuture {
            slot: Rc::new(RefCell::new(Slot {
                value: None,
                waker: None,
            })),
            promise: Some(promise),
        }
    }

    pub fn from_value(v: JsValue) -> Self {
        if crate::dom::has_method(&v, "then") {
            if let Ok(p) = v.clone().dyn_into::<js_sys::Promise>() {
                return JsFuture::new(p);
            }
        }
        JsFuture {
            slot: Rc::new(RefCell::new(Slot {
                value: Some(Ok(v)),
                waker: None,
            })),
            promise: None,
        }
    }
}

impl Future for JsFuture {
    type Output = Result<JsValue, JsValue>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(v) = self.slot.borrow_mut().value.take() {
            return Poll::Ready(v);
        }
        self.slot.borrow_mut().waker = Some(cx.waker().clone());
        if let Some(p) = self.promise.take() {
            let s_ok = self.slot.clone();
            let ok = Closure::once_into_js(move |v: JsValue| {
                let waker = {
                    let mut s = s_ok.borrow_mut();
                    s.value = Some(Ok(v));
                    s.waker.take()
                };
                if let Some(w) = waker {
                    w.wake();
                }
            });
            let s_err = self.slot.clone();
            let err = Closure::once_into_js(move |e: JsValue| {
                let waker = {
                    let mut s = s_err.borrow_mut();
                    s.value = Some(Err(e));
                    s.waker.take()
                };
                if let Some(w) = waker {
                    w.wake();
                }
            });
            let _ = then2(&p, ok, err);
        }
        Poll::Pending
    }
}

/// Awaits any JS value: thenables resolve/reject, plain values resolve at once.
pub async fn await_value(v: JsValue) -> Result<JsValue, JsValue> {
    JsFuture::from_value(v).await
}

/// `window.setTimeout(resolve, ms)` as a future.
pub async fn sleep(ms: i32) {
    let promise = js_sys::Promise::new(&mut |resolve, _reject| {
        let resolve2 = resolve.clone();
        let cb = Closure::once_into_js(move || {
            let _ = resolve2.call0(&JsValue::UNDEFINED);
        });
        if let Some(win) = web_sys::window() {
            let _ =
                win.set_timeout_with_callback_and_timeout_and_arguments_0(cb.unchecked_ref(), ms);
        } else {
            let _ = resolve.call0(&JsValue::UNDEFINED);
        }
    });
    let _ = JsFuture::new(promise).await;
}

/// Calls a global function and awaits its result (promises resolve, plain
/// values come back as-is). `Err` carries a message string when the function
/// is missing or throws.
pub async fn call_global_async(name: &str, args: Vec<JsValue>) -> Result<JsValue, String> {
    let f = crate::dom::global_prop(name);
    let Ok(f) = f.dyn_into::<js_sys::Function>() else {
        return Err(format!("{name} is not a function"));
    };
    let ret = crate::dom::call_function(&f, &JsValue::UNDEFINED, &args)
        .ok_or_else(|| format!("{name} threw"))?;
    await_value(ret)
        .await
        .map_err(|e| crate::dom::error_message(&e))
}

/// `await execShellAsync(cmd)` -> trimmed output string.
pub async fn exec_shell_async(cmd: &str) -> String {
    match call_global_async("execShellAsync", vec![JsValue::from_str(cmd)]).await {
        Ok(v) if v.is_truthy() => crate::dom::js_to_string(&v),
        _ => String::new(),
    }
}

/// `await showConfirm(message)` -> bool (true only when the promise resolves
/// truthy).
pub async fn show_confirm(message: &str) -> bool {
    match call_global_async("showConfirm", vec![JsValue::from_str(message)]).await {
        Ok(v) => v.is_truthy(),
        Err(_) => false,
    }
}

/// `await writeFileB64(path, content, cb)` -> `!errno`.
pub async fn write_file_b64(path: &str, content: &str) -> bool {
    let promise = js_sys::Promise::new(&mut |resolve, _reject| {
        let resolve2 = resolve.clone();
        let cb = Closure::once_into_js(move |_out: JsValue, _err: JsValue, errno: JsValue| {
            let _ = resolve2.call1(&JsValue::UNDEFINED, &JsValue::from_bool(!errno.is_truthy()));
        });
        let Some(f) = crate::dom::global_prop("writeFileB64")
            .dyn_into::<js_sys::Function>()
            .ok()
        else {
            let _ = resolve.call1(&JsValue::UNDEFINED, &JsValue::FALSE);
            return;
        };
        let _ = f.call3(
            &JsValue::UNDEFINED,
            &JsValue::from_str(path),
            &JsValue::from_str(content),
            &cb,
        );
    });
    match JsFuture::new(promise).await {
        Ok(v) => v.is_truthy(),
        Err(_) => false,
    }
}

/// `execShell(cmd, cb)` -> `(out, err, errno)` with the trimmed strings and
/// numeric errno (`NaN` when the callback did not receive a number, so
/// `errno == 0.0` mirrors the JS strict `errno === 0`).
pub async fn exec_shell_raw(cmd: &str) -> (String, String, f64) {
    let promise = js_sys::Promise::new(&mut |resolve, _reject| {
        let resolve2 = resolve.clone();
        let cb = Closure::once_into_js(move |out: JsValue, err: JsValue, errno: JsValue| {
            let arr = js_sys::Array::of3(&out, &err, &errno);
            let _ = resolve2.call1(&JsValue::UNDEFINED, &arr);
        });
        let Some(f) = crate::dom::global_prop("execShell")
            .dyn_into::<js_sys::Function>()
            .ok()
        else {
            let arr = js_sys::Array::of3(
                &JsValue::from_str("ERROR"),
                &JsValue::from_str(""),
                &JsValue::from_f64(1.0),
            );
            let _ = resolve.call1(&JsValue::UNDEFINED, &arr);
            return;
        };
        let _ = f.call2(&JsValue::UNDEFINED, &JsValue::from_str(cmd), &cb);
    });
    match JsFuture::new(promise).await {
        Ok(v) => {
            if let Some(arr) = v.dyn_ref::<js_sys::Array>() {
                let out = if arr.get(0).is_truthy() {
                    crate::dom::js_to_string(&arr.get(0))
                } else {
                    String::new()
                };
                let err = if arr.get(1).is_truthy() {
                    crate::dom::js_to_string(&arr.get(1))
                } else {
                    String::new()
                };
                let errno = arr.get(2).as_f64().unwrap_or(f64::NAN);
                (out, err, errno)
            } else {
                (String::new(), String::new(), f64::NAN)
            }
        }
        Err(_) => (String::new(), String::new(), f64::NAN),
    }
}

/// Calls a callback-last `window.ksu[method](...args, cbName)` bridge method
/// (external.js `_extCall`) and awaits `(code, out, err)`.
pub async fn ksu_callback_call(method: &str, args: Vec<JsValue>) -> (JsValue, JsValue, JsValue) {
    let mut args = Some(args);
    let promise = js_sys::Promise::new(&mut |resolve, _reject| {
        let Some(k) = crate::dom::ksu() else {
            let _ = resolve.call1(
                &JsValue::UNDEFINED,
                &js_sys::Array::of3(
                    &JsValue::from_f64(1.0),
                    &JsValue::from_str(""),
                    &JsValue::from_str("no bridge"),
                ),
            );
            return;
        };
        if !crate::dom::has_method(&k, method) {
            let _ = resolve.call1(
                &JsValue::UNDEFINED,
                &js_sys::Array::of3(
                    &JsValue::from_f64(1.0),
                    &JsValue::from_str(""),
                    &JsValue::from_str("no bridge"),
                ),
            );
            return;
        }
        let cb_name = format!(
            "cb_ext_{}_{}",
            js_sys::Date::now() as i64,
            (js_sys::Math::random() * 1e9) as u64
        );
        let resolve2 = resolve.clone();
        let cb_name2 = cb_name.clone();
        let cb = Closure::once_into_js(move |code: JsValue, out: JsValue, err: JsValue| {
            let g = js_sys::global();
            let win: JsValue = js_sys::Reflect::get(&g, &JsValue::from_str("window"))
                .ok()
                .filter(|w| w.is_object())
                .unwrap_or(g.into());
            let _ = js_sys::Reflect::delete_property(
                win.unchecked_ref::<js_sys::Object>(),
                &JsValue::from_str(&cb_name2),
            );
            let _ = resolve2.call1(&JsValue::UNDEFINED, &js_sys::Array::of3(&code, &out, &err));
        });
        // window[cb] = cb
        let global = js_sys::global();
        let window = js_sys::Reflect::get(&global, &JsValue::from_str("window"))
            .ok()
            .filter(|w| w.is_object())
            .unwrap_or(global.into());
        let _ = js_sys::Reflect::set(
            window.unchecked_ref::<js_sys::Object>(),
            &JsValue::from_str(&cb_name),
            &cb,
        );
        let args = args.take().unwrap_or_default();
        let mut call_args = Vec::with_capacity(args.len() + 1);
        call_args.extend(args);
        call_args.push(JsValue::from_str(&cb_name));
        let _ = crate::dom::call_method(&k, method, &call_args);
    });
    match JsFuture::new(promise).await {
        Ok(v) => {
            if let Some(arr) = v.dyn_ref::<js_sys::Array>() {
                (arr.get(0), arr.get(1), arr.get(2))
            } else {
                (
                    JsValue::from_f64(1.0),
                    JsValue::from_str(""),
                    JsValue::from_str("no bridge"),
                )
            }
        }
        Err(e) => (JsValue::from_f64(1.0), JsValue::from_str(""), e),
    }
}
