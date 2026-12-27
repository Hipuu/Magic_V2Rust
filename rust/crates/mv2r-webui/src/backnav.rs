//! `backnav.js`: Back navigation for the WebUI built on the History API.
//!
//! Every tab change and every opened modal pushes one history entry so the
//! system Back button first closes the top-most modal, then walks back through
//! the tabs visited, and only when nothing is left does the app go to the
//! background.
//!
//! The history/state machine ([`BackNavState`]) is pure and host-tested; the
//! wasm glue in `web` wires it to `history.pushState/back`, `popstate`, a
//! `MutationObserver` on the overlays and the page's `switchTab` / modal
//! close functions (same dialog maps as the original).

use wasm_bindgen::prelude::*;

/// Overlays closed by calling a global function.
pub const CLOSE_FN: [(&str, &str); 14] = [
    ("edit-node-modal", "closeEditNodeModal"),
    ("proxy-chain-modal", "closeProxyChainModal"),
    ("import-routing-modal", "closeImportRoutingModal"),
    ("routing-rule-modal", "closeRoutingRuleModal"),
    ("hosts-modal", "closeHostModal"),
    ("dns-modal", "closeDnsModal"),
    ("edit-sub-modal", "closeEditSubModal"),
    ("add-provider-modal", "closeAddProviderModal"),
    ("add-category-modal", "closeAddCategoryModal"),
    ("move-node-modal", "closeMoveNodeModal"),
    ("policy-group-modal", "closePolicyGroupModal"),
    ("sio-modal", "closeSettingsIoModal"),
    ("geo-download-modal", "geoCloseDownload"),
    ("action-menu-overlay", "closeActionMenu"),
];

/// Overlays closed by clicking a cancel/close button.
pub const CLOSE_BTN: [(&str, &str); 7] = [
    ("confirm-modal-overlay", "confirm-modal-cancel"),
    ("traffic-limit-overlay", "traffic-limit-cancel"),
    ("update-modal-overlay", "update-modal-x"),
    ("test-log-overlay", "test-log-x"),
    ("ext-modal-overlay", "ext-modal-cancel"),
    ("access-help-overlay", "access-help-close"),
    ("color-picker-modal", "cp-cancel"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Tab,
    Modal,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub kind: EntryKind,
    pub id: String,
    pub dead: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PopAction {
    None,
    DismissModal(String),
    SwitchTab(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PopOutcome {
    pub action: PopAction,
    /// Number of `history.back()` calls the DOM glue must issue (dead entries
    /// skipped after the popped one).
    pub backs: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayOutcome {
    None,
    /// Push a modal entry for this id (caller calls `push`).
    PushModal,
    /// The top entry was closed by the page: caller calls `drop_top`.
    DropTop,
}

/// Mirrors `entries`, `suppress` and `currentTab` from backnav.js.
#[derive(Debug, Default)]
pub struct BackNavState {
    pub entries: Vec<Entry>,
    pub suppress: usize,
    pub current_tab: Option<String>,
}

impl BackNavState {
    pub fn new() -> Self {
        Self::default()
    }

    /// `push(kind, id)`: adds an entry. Returns `true` when the caller must
    /// call `history.pushState({mv: entries.length}, '')`; if that throws, the
    /// caller calls [`BackNavState::push_failed`].
    pub fn push(&mut self, kind: EntryKind, id: &str) -> bool {
        self.entries.push(Entry {
            kind,
            id: id.to_string(),
            dead: false,
        });
        true
    }

    pub fn push_failed(&mut self) {
        self.entries.pop();
    }

    /// `dropTop()`: pops the top entry, increments `suppress` and returns
    /// `true` when `history.back()` should be called (if it throws the caller
    /// calls [`BackNavState::back_failed`]).
    pub fn drop_top(&mut self) -> bool {
        self.entries.pop();
        self.suppress += 1;
        true
    }

    pub fn back_failed(&mut self) {
        self.suppress = self.suppress.saturating_sub(1);
    }

    /// Index of the live modal entry for `id`, searched from the top.
    pub fn live_modal_index(&self, id: &str) -> Option<usize> {
        self.entries
            .iter()
            .rposition(|e| e.kind == EntryKind::Modal && e.id == id && !e.dead)
    }

    /// `onOverlayChange(el)` decision for a modal/shown change.
    pub fn overlay_change(&mut self, id: &str, shown: bool) -> OverlayOutcome {
        let live = self.live_modal_index(id);
        if shown && live.is_none() {
            OverlayOutcome::PushModal
        } else if !shown {
            match live {
                Some(idx) if idx == self.entries.len() - 1 => OverlayOutcome::DropTop,
                Some(idx) => {
                    self.entries[idx].dead = true;
                    OverlayOutcome::None
                }
                None => OverlayOutcome::None,
            }
        } else {
            OverlayOutcome::None
        }
    }

    fn drop_dead(&mut self) -> usize {
        let mut backs = 0;
        while self.entries.last().map(|e| e.dead).unwrap_or(false) {
            self.entries.pop();
            self.suppress += 1;
            backs += 1;
        }
        backs
    }

    /// `popstate` handler: suppresses our own back steps, otherwise pops the
    /// top entry and decides whether a modal is dismissed or a tab restored.
    pub fn on_popstate(&mut self) -> PopOutcome {
        if self.suppress > 0 {
            self.suppress -= 1;
            return PopOutcome {
                action: PopAction::None,
                backs: 0,
            };
        }
        let Some(e) = self.entries.pop() else {
            return PopOutcome {
                action: PopAction::None,
                backs: 0,
            };
        };
        if e.dead {
            let backs = self.drop_dead();
            return PopOutcome {
                action: PopAction::None,
                backs,
            };
        }
        match e.kind {
            EntryKind::Modal => {
                let backs = self.drop_dead();
                PopOutcome {
                    action: PopAction::DismissModal(e.id),
                    backs,
                }
            }
            EntryKind::Tab => {
                let prev = self
                    .entries
                    .iter()
                    .rev()
                    .find(|x| x.kind == EntryKind::Tab)
                    .map(|x| x.id.clone())
                    .unwrap_or_else(|| "tab-dashboard".to_string());
                self.current_tab = Some(prev.clone());
                let backs = self.drop_dead();
                PopOutcome {
                    action: PopAction::SwitchTab(prev),
                    backs,
                }
            }
        }
    }

    /// `init()`: records the initially active tab.
    pub fn init(&mut self, active_tab: Option<String>) {
        self.current_tab = active_tab;
    }
}

#[cfg(target_arch = "wasm32")]
mod web {
    use super::*;
    use crate::dom;
    use std::sync::Mutex;
    use wasm_bindgen::JsCast;

    static STATE: Mutex<BackNavState> = Mutex::new(BackNavState {
        entries: Vec::new(),
        suppress: 0,
        current_tab: None,
    });
    static RAW_SWITCH_TAB: Mutex<Option<js_sys::Function>> = Mutex::new(None);
    static OBSERVER: Mutex<Option<web_sys::MutationObserver>> = Mutex::new(None);

    fn with_state<R>(f: impl FnOnce(&mut BackNavState) -> R) -> R {
        let mut g = STATE.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut g)
    }

    fn close_fn_for(id: &str) -> Option<&'static str> {
        CLOSE_FN.iter().find(|(k, _)| *k == id).map(|(_, v)| *v)
    }

    fn close_btn_for(id: &str) -> Option<&'static str> {
        CLOSE_BTN.iter().find(|(k, _)| *k == id).map(|(_, v)| *v)
    }

    fn overlay_ids() -> Vec<&'static str> {
        CLOSE_FN
            .iter()
            .chain(CLOSE_BTN.iter())
            .map(|(k, _)| *k)
            .collect()
    }

    fn active_tab() -> Option<String> {
        let doc = dom::document()?;
        let el = doc.query_selector(".tab-content.active").ok().flatten()?;
        el.get_attribute("id")
    }

    fn is_shown(el: &web_sys::Element) -> bool {
        dom::computed_display(el) != "none"
    }

    fn history() -> Option<web_sys::History> {
        dom::window().and_then(|w| w.history().ok())
    }

    fn history_state(n: usize) -> JsValue {
        let obj = js_sys::Object::new();
        let _ = js_sys::Reflect::set(&obj, &JsValue::from_str("mv"), &JsValue::from_f64(n as f64));
        obj.into()
    }

    fn push(kind: EntryKind, id: &str) {
        let n = with_state(|s| {
            s.push(kind, id);
            s.entries.len()
        });
        let result = history().map(|h| h.push_state(&history_state(n), ""));
        if !matches!(result, Some(Ok(()))) {
            with_state(|s| s.push_failed());
        }
    }

    fn drop_top() {
        let back = with_state(|s| s.drop_top());
        if back {
            let result = history().map(|h| h.back());
            if !matches!(result, Some(Ok(()))) {
                with_state(|s| s.back_failed());
            }
        }
    }

    fn dismiss(id: &str) {
        let Some(el) = dom::el(id) else {
            return;
        };
        if !is_shown(&el) {
            return;
        }
        if let Some(fn_name) = close_fn_for(id) {
            let f = dom::global_prop(fn_name);
            if let Ok(f) = f.dyn_into::<js_sys::Function>() {
                let _ = dom::call_function(&f, &JsValue::UNDEFINED, &[]);
            }
        } else if let Some(btn_id) = close_btn_for(id) {
            if let Some(b) = dom::el(btn_id) {
                let _ = dom::call_method(&b, "click", &[]);
            }
        }
        if is_shown(&el) {
            dom::set_display(&el, "none");
        }
    }

    fn on_overlay_change(el: &web_sys::Element) {
        let id = el.get_attribute("id").unwrap_or_default();
        let shown = is_shown(el);
        let outcome = with_state(|s| s.overlay_change(&id, shown));
        match outcome {
            OverlayOutcome::None => {}
            OverlayOutcome::PushModal => push(EntryKind::Modal, &id),
            OverlayOutcome::DropTop => drop_top(),
        }
    }

    fn on_popstate() {
        let outcome = with_state(|s| s.on_popstate());
        match outcome.action {
            PopAction::None => {}
            PopAction::DismissModal(id) => dismiss(&id),
            PopAction::SwitchTab(prev) => {
                let raw = RAW_SWITCH_TAB
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(f) = raw {
                    let _ =
                        dom::call_function(&f, &JsValue::UNDEFINED, &[JsValue::from_str(&prev)]);
                }
            }
        }
        for _ in 0..outcome.backs {
            let result = history().map(|h| h.back());
            if !matches!(result, Some(Ok(()))) {
                with_state(|s| s.back_failed());
            }
        }
    }

    fn watch_overlays() {
        let mut seen: Vec<web_sys::Element> = Vec::new();
        let callback = Closure::<dyn FnMut(JsValue)>::new(move |list: JsValue| {
            let Ok(list) = list.dyn_into::<js_sys::Array>() else {
                return;
            };
            for item in list.iter() {
                let target = dom::get_prop(&item, "target");
                let Ok(el) = target.dyn_into::<web_sys::Element>() else {
                    continue;
                };
                if seen.iter().any(|s| s == &el) {
                    continue;
                }
                seen.push(el.clone());
                on_overlay_change(&el);
            }
            seen.clear();
        });
        let Ok(observer) = web_sys::MutationObserver::new(callback.as_ref().unchecked_ref()) else {
            return;
        };
        callback.forget();
        let init = web_sys::MutationObserverInit::new();
        init.set_attributes(true);
        let filter = js_sys::Array::of2(&JsValue::from_str("style"), &JsValue::from_str("class"));
        init.set_attribute_filter(&filter);
        for id in overlay_ids() {
            let Some(el) = dom::el(id) else {
                continue;
            };
            let _ = observer.observe_with_options(&el, &init);
            if is_shown(&el) {
                on_overlay_change(&el);
            }
        }
        *OBSERVER.lock().unwrap_or_else(|e| e.into_inner()) = Some(observer);
    }

    fn wrap_switch_tab() {
        let raw = dom::global_prop("switchTab");
        let Ok(raw) = raw.dyn_into::<js_sys::Function>() else {
            return;
        };
        *RAW_SWITCH_TAB.lock().unwrap_or_else(|e| e.into_inner()) = Some(raw.clone());
        let wrapper = Closure::<dyn FnMut(JsValue, JsValue) -> JsValue>::new(
            move |tab_id: JsValue, evt: JsValue| {
                let result = raw
                    .apply(&JsValue::UNDEFINED, &js_sys::Array::of2(&tab_id, &evt))
                    .unwrap_or(JsValue::UNDEFINED);
                let now = active_tab();
                if let Some(now) = now {
                    let changed = with_state(|s| {
                        if s.current_tab.as_deref() != Some(now.as_str()) {
                            s.current_tab = Some(now.clone());
                            true
                        } else {
                            false
                        }
                    });
                    if changed {
                        push(EntryKind::Tab, &now);
                    }
                }
                result
            },
        );
        let _ = js_sys::Reflect::set(
            &dom::global(),
            &JsValue::from_str("switchTab"),
            wrapper.as_ref(),
        );
        wrapper.forget();
    }

    pub fn init() {
        with_state(|s| s.init(active_tab()));
        if let Some(h) = history() {
            let _ = h.replace_state(&history_state(0), "");
        }
        wrap_switch_tab();
        watch_overlays();
        if let Some(win) = dom::window() {
            let target: &web_sys::EventTarget = win.unchecked_ref();
            dom::add_listener(target, "popstate", |_| on_popstate());
        }
    }
}

/// (Re)initialize back navigation. The original file ran this automatically
/// at script load; the WASM bootstrap calls it once.
#[wasm_bindgen(js_name = initBackNav)]
pub fn init_back_nav() {
    #[cfg(target_arch = "wasm32")]
    web::init();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown_modal(st: &mut BackNavState, id: &str, shown: bool) -> OverlayOutcome {
        let outcome = st.overlay_change(id, shown);
        match outcome {
            OverlayOutcome::PushModal => {
                st.push(EntryKind::Modal, id);
            }
            OverlayOutcome::DropTop => {
                st.drop_top();
            }
            OverlayOutcome::None => {}
        }
        outcome
    }

    #[test]
    fn dialog_maps_have_no_duplicate_ids() {
        let ids = overlay_ids_for_test();
        let mut sorted = ids.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), ids.len());
        assert!(!ids.contains(&"loading-overlay"));
        assert!(ids.contains(&"sio-modal"));
        assert!(ids.contains(&"color-picker-modal"));
        assert_eq!(
            close_fn_for_test("edit-node-modal"),
            Some("closeEditNodeModal")
        );
        assert_eq!(
            close_btn_for_test("update-modal-overlay"),
            Some("update-modal-x")
        );
        assert_eq!(close_btn_for_test("sio-modal"), None);
    }

    fn overlay_ids_for_test() -> Vec<&'static str> {
        CLOSE_FN
            .iter()
            .chain(CLOSE_BTN.iter())
            .map(|(k, _)| *k)
            .collect()
    }
    fn close_fn_for_test(id: &str) -> Option<&'static str> {
        CLOSE_FN.iter().find(|(k, _)| *k == id).map(|(_, v)| *v)
    }
    fn close_btn_for_test(id: &str) -> Option<&'static str> {
        CLOSE_BTN.iter().find(|(k, _)| *k == id).map(|(_, v)| *v)
    }

    #[test]
    fn tabs_and_modals_push_and_back_walks_them() {
        let mut st = BackNavState::new();
        st.init(Some("tab-dashboard".into()));
        assert!(st.push(EntryKind::Tab, "tab-settings"));
        assert!(st.push(EntryKind::Tab, "tab-about"));
        assert_eq!(
            shown_modal(&mut st, "hosts-modal", true),
            OverlayOutcome::PushModal
        );
        assert_eq!(st.entries.len(), 3);
        assert_eq!(st.entries[2].kind, EntryKind::Modal);

        // Back closes the top modal.
        let out = st.on_popstate();
        assert_eq!(
            out,
            PopOutcome {
                action: PopAction::DismissModal("hosts-modal".into()),
                backs: 0
            }
        );
        assert_eq!(st.entries.len(), 2);
        assert_eq!(st.suppress, 0);

        // Back walks to the previous tab.
        let out = st.on_popstate();
        assert_eq!(
            out,
            PopOutcome {
                action: PopAction::SwitchTab("tab-settings".into()),
                backs: 0
            }
        );
        assert_eq!(st.current_tab.as_deref(), Some("tab-settings"));
        let out = st.on_popstate();
        assert_eq!(out.action, PopAction::SwitchTab("tab-dashboard".into()));
        // Nothing left: base page is the dashboard; no more pops.
        let out = st.on_popstate();
        assert_eq!(
            out,
            PopOutcome {
                action: PopAction::None,
                backs: 0
            }
        );
        assert!(st.entries.is_empty());
    }

    #[test]
    fn back_from_first_tab_defaults_to_dashboard() {
        let mut st = BackNavState::new();
        st.init(Some("tab-dashboard".into()));
        st.push(EntryKind::Tab, "tab-settings");
        // Simulate the base entry being popped externally: only one entry -> first pop resolves settings.
        let out = st.on_popstate();
        assert_eq!(out.action, PopAction::SwitchTab("tab-dashboard".into()));
        // A tab entry with no tab below still falls back to the dashboard.
        let mut st2 = BackNavState::new();
        st2.push(EntryKind::Tab, "tab-about");
        assert_eq!(
            st2.on_popstate().action,
            PopAction::SwitchTab("tab-dashboard".into())
        );
    }

    #[test]
    fn page_closed_modal_drops_its_history_entry_and_suppresses_the_popstate() {
        let mut st = BackNavState::new();
        st.push(EntryKind::Modal, "dns-modal");
        let out = shown_modal(&mut st, "dns-modal", false);
        assert_eq!(out, OverlayOutcome::DropTop);
        assert!(st.entries.is_empty());
        assert_eq!(st.suppress, 1);
        // The popstate caused by our own history.back() is a no-op.
        let pop = st.on_popstate();
        assert_eq!(
            pop,
            PopOutcome {
                action: PopAction::None,
                backs: 0
            }
        );
        assert_eq!(st.suppress, 0);
        // If history.back() threw, the caller rolls suppress back.
        st.push(EntryKind::Modal, "dns-modal");
        assert_eq!(
            st.overlay_change("dns-modal", false),
            OverlayOutcome::DropTop
        );
        st.drop_top();
        assert_eq!(st.suppress, 1);
        st.back_failed();
        assert_eq!(st.suppress, 0);
    }

    #[test]
    fn modal_closed_under_another_modal_becomes_dead_and_is_skipped_later() {
        let mut st = BackNavState::new();
        st.push(EntryKind::Modal, "a");
        st.push(EntryKind::Modal, "b");
        // Modal a closes while b is on top: its entry becomes dead.
        let out = shown_modal(&mut st, "a", false);
        assert_eq!(out, OverlayOutcome::None);
        assert!(st.entries[0].dead);
        assert_eq!(st.entries.len(), 2);
        // Back pops b (dismiss b), leaving the dead a on top -> dropDead calls
        // history.back() once more and advances suppress.
        let pop = st.on_popstate();
        assert_eq!(pop.action, PopAction::DismissModal("b".into()));
        assert_eq!(pop.backs, 1);
        assert!(st.entries.is_empty());
        assert_eq!(st.suppress, 1);
        // The skipped dead entry's popstate is swallowed.
        assert_eq!(st.on_popstate().action, PopAction::None);
        assert_eq!(st.suppress, 0);

        // A dead entry popped directly (popstate without the extra back) is skipped.
        let mut st2 = BackNavState::new();
        st2.push(EntryKind::Modal, "a");
        st2.push(EntryKind::Modal, "b");
        st2.overlay_change("a", false);
        st2.entries[1].dead = true; // b died too
        let pop = st2.on_popstate();
        assert_eq!(
            pop,
            PopOutcome {
                action: PopAction::None,
                backs: 1
            }
        );
        assert_eq!(st2.suppress, 1);
    }

    #[test]
    fn overlay_change_deduplicates_live_modal_entries() {
        let mut st = BackNavState::new();
        shown_modal(&mut st, "x", true);
        assert_eq!(st.overlay_change("x", true), OverlayOutcome::None);
        assert_eq!(st.entries.len(), 1);
        shown_modal(&mut st, "x", false);
        assert!(st.entries.is_empty());
        assert_eq!(st.overlay_change("x", false), OverlayOutcome::None);
        // A dead modal closing again is a no-op.
        let mut st2 = BackNavState::new();
        st2.push(EntryKind::Modal, "y");
        st2.push(EntryKind::Modal, "z");
        st2.overlay_change("y", false);
        assert_eq!(st2.overlay_change("y", false), OverlayOutcome::None);
        // push failure rolls the entry back.
        st2.push(EntryKind::Tab, "t");
        assert_eq!(st2.entries.len(), 3);
        st2.push_failed();
        assert_eq!(st2.entries.len(), 2);
    }
}
