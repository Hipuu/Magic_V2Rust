//! JNI entry points for the Android build (ADR-007), compiled only when
//! `target_os = "android"` (see `lib.rs`).
//!
//! Each `Java_com_huskydg_magicv2ray_NativeBridge_*` function decodes JNI
//! arguments, calls the pure handler in [`crate::android_jni::handlers`] and
//! returns a newly allocated Java string (or `null` when the JVM could not
//! allocate one, or when a `String` argument is null). No business logic
//! lives here. The `NativeBridge` class is part of the generated, logic-free
//! Java shim; the full `window.ksu` / VPN / remote surfaces will grow here
//! unit by unit (see `android_jni` for the module layout and testing story).
//!
//! Host tests cannot execute these functions (no JVM / NDK in this
//! environment); they are compile-checked with
//! `cargo check -p mv2r-android --target aarch64-linux-android` and share
//! all their logic with [`crate::android_jni::handlers`].

use crate::android_jni::handlers;
use jni::objects::{JClass, JObject, JString};
use jni::sys::{jboolean, jint, jlong, jstring};
use jni::JNIEnv;

/// Allocates a Java string, returning `null` if allocation fails.
fn to_jstring(env: &mut JNIEnv<'_>, s: &str) -> jstring {
    match env.new_string(s) {
        Ok(j) => j.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Reads a Java string argument; `None` for `null` or invalid input (the
/// callers map `None` to a `null` result or to the Java `null` line case).
fn from_jstring(env: &mut JNIEnv<'_>, s: &JString<'_>) -> Option<String> {
    if s.as_raw().is_null() {
        return None;
    }
    env.get_string(s).ok().map(Into::into)
}

fn is_null(obj: &JObject<'_>) -> bool {
    obj.as_raw().is_null()
}

/// `NativeBridge.nativeBridgeInfo()`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_nativeBridgeInfo<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    to_jstring(&mut env, &handlers::bridge_info())
}

/// `NativeBridge.nativeMaskLogText(String text)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_nativeMaskLogText<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    text: JString<'local>,
) -> jstring {
    match from_jstring(&mut env, &text) {
        Some(t) => to_jstring(&mut env, &handlers::mask_log_text(&t)),
        None => std::ptr::null_mut(),
    }
}

/// `NativeBridge.nativeRedactConfig(String raw)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_nativeRedactConfig<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    raw: JString<'local>,
) -> jstring {
    match from_jstring(&mut env, &raw) {
        Some(r) => to_jstring(&mut env, &handlers::redact_config(&r)),
        None => std::ptr::null_mut(),
    }
}

/// `NativeBridge.nativeUpdateNoCacheUrl(String address, long nowMs)`.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_nativeUpdateNoCacheUrl<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    address: JString<'local>,
    now_ms: jlong,
) -> jstring {
    match from_jstring(&mut env, &address) {
        Some(a) => to_jstring(&mut env, &handlers::update_no_cache_url(&a, now_ms)),
        None => std::ptr::null_mut(),
    }
}

/// `NativeBridge.nativeUidLookupReply(String line, int sdk, boolean
/// peerIsOwner, long ownerUid)`: a null `line` is the `None` /
/// `"err empty request"` case.
#[no_mangle]
pub extern "system" fn Java_com_huskydg_magicv2ray_NativeBridge_nativeUidLookupReply<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    line: JString<'local>,
    sdk: jint,
    peer_is_owner: jboolean,
    owner_uid: jlong,
) -> jstring {
    let line_opt: Option<String> = if is_null(&line) {
        None
    } else {
        from_jstring(&mut env, &line)
    };
    let reply = handlers::uid_lookup_reply(line_opt.as_deref(), sdk, peer_is_owner != 0, owner_uid);
    to_jstring(&mut env, &reply)
}
