//! `excludeapps.js`: Exclude Apps tab (draft/committed list, per-Android-user
//! instances, search/filter, paginated list and persistence of
//! `excludelist.txt` + `advSettings.excludeApps`).
//!
//! The pure state machine ([`ExcludeState`]), parsers and list builders are
//! host-testable and checked against the reference JS by
//! `rust/tools/webui-oracle.mjs` + `tests/oracle_fixtures.rs`. The wasm glue
//! (`mod web`) renders the rows and drives `window.ksu` / `execShell` /
//! `writeFileB64` / `applyActiveConfig` exactly like the original script.
//!
//! Globals exported to the page (same names as the original JS):
//! `onExcludeTabOpened`, `loadExcludePage`, `onExcludeListScroll`,
//! `setExcludeUserFilter`, `setExcludeFilter`, `onExcludeSearchInput`,
//! `excludeSelectVisible`, `onExcludeEnabledChange`,
//! `onExcludeAutoApplyChange`, `applyExcludeChanges`.

use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;
use wasm_bindgen::prelude::*;

pub const EXCLUDE_PAGE_SIZE: usize = 40;
pub const EXCLUDE_AUTO_APPLY_DELAY_MS: i32 = 1000;
pub const PKG_RE: &str = r"^[A-Za-z0-9_.]+$";
pub const ENTRY_RE: &str = r"^[A-Za-z0-9_.]+(@[0-9]+)?$";

/// `_LIST_OTHER_USERS_CMD` (verbatim raw string from the original).
pub const LIST_OTHER_USERS_CMD: &str = r##"pm list users 2>/dev/null | sed -n 's/.*UserInfo{\([0-9]*\):\([^:]*\):.*/\1 \2/p' | while read u name; do [ "$u" = 0 ] && continue; echo "#$u $name"; pm list packages --user "$u" 2>/dev/null | cut -d: -f2; done"##;

/// `_USERS_JAVA_CMD` with the module dir interpolated.
pub fn users_java_cmd(moddir: &str) -> String {
    format!(
        "CLASSPATH={moddir}/app.apk app_process /system/bin com.huskydg.magicv2ray.UsersMain 2>/dev/null"
    )
}

fn pkg_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(PKG_RE).expect("valid pkg regex"))
}

fn entry_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(ENTRY_RE).expect("valid entry regex"))
}

/// JS regex `$` also matches right before a single trailing `\n`; mirror that
/// for the anchored patterns above.
fn anchored_test(re: &Regex, s: &str) -> bool {
    if re.is_match(s) {
        return true;
    }
    if let Some(stripped) = s.strip_suffix('\n') {
        return re.is_match(stripped);
    }
    false
}

pub fn is_valid_pkg(s: &str) -> bool {
    anchored_test(pkg_re(), s)
}

pub fn is_valid_entry(s: &str) -> bool {
    anchored_test(entry_re(), s)
}

/// One installed app (optionally present for other Android users).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct App {
    pub package_name: String,
    pub app_label: String,
    pub is_system: bool,
    /// `owner: false` = installed only in another user's profile (clone).
    /// `None` mirrors the property being absent in JS (`app.owner !== false`).
    pub owner: Option<bool>,
    pub users: Vec<OtherUser>,
}

impl App {
    fn owner_app(package_name: String, app_label: String, is_system: bool) -> Self {
        App {
            package_name,
            app_label,
            is_system,
            owner: None,
            users: Vec::new(),
        }
    }
}

/// Another Android user (Dual apps, work profile, ...) plus the instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherUser {
    pub id: String,
    pub name: String,
}

/// One row of the list: the owner's app or a specific user's instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance {
    pub user: String,
    pub name: String,
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub app_index: usize,
    pub inst: Instance,
}

// ---------------------------------------------------------------------------
// Parsing / list building (pure)
// ---------------------------------------------------------------------------

/// `_parseExcludeList(text)`: one entry per line, `#` comments stripped,
/// trimmed, invalid entries dropped.
pub fn parse_exclude_list(text: &str) -> Vec<String> {
    text.split('\n')
        .map(|raw| {
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            let no_comment = match line.find('#') {
                Some(i) => &line[..i],
                None => line,
            };
            mv2r_core::util::js_trim(no_comment).to_string()
        })
        .filter(|n| is_valid_entry(n))
        .collect()
}

fn json_str(v: Option<&Value>) -> String {
    match v {
        None => "undefined".to_string(),
        Some(v) => mv2r_core::util::js_to_string(v),
    }
}

fn json_truthy(v: Option<&Value>) -> bool {
    mv2r_core::util::truthy(v)
}

fn same_json_key(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Null, Value::Null) => true,
        _ => false,
    }
}

/// `_withOtherUsers`'s UsersMain JSON merge. `apps` is modified in place like
/// `_mergeOtherUsers`; returns the `[key, uid]` pairs for `rememberUserUid`
/// when the output is usable, `None` when the caller must fall back to `pm`.
pub fn merge_other_users_java(out: &str, apps: &mut Vec<App>) -> Option<Vec<(String, i64)>> {
    let line = out
        .split('\n')
        .map(mv2r_core::util::js_trim)
        .find(|l| l.starts_with("{\"users\""))?;
    let j: Value = serde_json::from_str(line).ok()?;
    if !j.is_object() {
        return None;
    }
    let users_val = j.get("users").cloned().unwrap_or(Value::Null);
    let mut names: Vec<(Value, String)> = Vec::new();
    if json_truthy(Some(&users_val)) {
        let arr = users_val.as_array()?;
        for u in arr {
            if !u.is_object() {
                return None;
            }
            let id = u.get("id").cloned().unwrap_or(Value::Null);
            let name = match u.get("name") {
                Some(v) if json_truthy(Some(v)) => mv2r_core::util::js_to_string(v),
                _ => String::new(),
            };
            names.push((id, name));
        }
    }
    let apps_val = j.get("apps").cloned().unwrap_or(Value::Null);
    let mut remembered: Vec<(String, i64)> = Vec::new();
    if json_truthy(Some(&apps_val)) {
        let arr = apps_val.as_array()?;
        for x in arr {
            if !x.is_object() {
                continue;
            }
            let Some(p_val) = x.get("p") else { continue };
            let p = mv2r_core::util::js_to_string(p_val);
            if !is_valid_pkg(&p) {
                continue;
            }
            let u_raw = x.get("u").cloned().unwrap_or(Value::Null);
            let u_id = json_str(Some(&u_raw));
            let u_name = names
                .iter()
                .find(|(id, _)| same_json_key(id, &u_raw))
                .map(|(_, n)| n.clone())
                .unwrap_or_default();
            let uid_int = x.get("uid").and_then(|v| {
                v.as_f64()
                    .filter(|f| f.is_finite() && f.fract() == 0.0)
                    .map(|f| f as i64)
            });
            if let Some(uid) = uid_int {
                remembered.push((format!("{p}@{u_id}"), uid));
            }
            let idx = if let Some(i) = apps.iter().position(|a| a.package_name == p) {
                i
            } else {
                let label = match x.get("l") {
                    Some(v) if json_truthy(Some(v)) => mv2r_core::util::js_to_string(v),
                    _ => p.clone(),
                };
                apps.push(App {
                    package_name: p.clone(),
                    app_label: label,
                    is_system: x.get("s") == Some(&Value::Bool(true)),
                    owner: Some(false),
                    users: Vec::new(),
                });
                apps.len() - 1
            };
            apps[idx].users.push(OtherUser {
                id: u_id,
                name: u_name,
            });
        }
    }
    Some(remembered)
}

/// `_withOtherUsersPm(out, apps)`: parses `#<id> <name>` headers followed by
/// package lines.
pub fn merge_other_users_pm(out: &str, apps: &mut Vec<App>) {
    static PM_HEADER_RE: OnceLock<Regex> = OnceLock::new();
    let header_re = PM_HEADER_RE.get_or_init(|| Regex::new(r"^#(\d+)\s*(.*)$").unwrap());
    let mut cur: Option<OtherUser> = None;
    for raw in out.split('\n') {
        let line = mv2r_core::util::js_trim(raw);
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            if let Some(caps) = header_re.captures(line).map(|c| {
                (
                    c.get(1).map(|m| m.as_str().to_string()).unwrap_or_default(),
                    c.get(2).map(|m| m.as_str().to_string()).unwrap_or_default(),
                )
            }) {
                cur = Some(OtherUser {
                    id: caps.0,
                    name: caps.1,
                });
            } else {
                cur = None;
            }
            continue;
        }
        let Some(user) = cur.as_ref() else { continue };
        if !is_valid_pkg(line) {
            continue;
        }
        let idx = if let Some(i) = apps.iter().position(|a| a.package_name == line) {
            i
        } else {
            apps.push(App {
                package_name: line.to_string(),
                app_label: line.to_string(),
                is_system: false,
                owner: Some(false),
                users: Vec::new(),
            });
            apps.len() - 1
        };
        apps[idx].users.push(user.clone());
    }
}

/// `pm list packages` fallback parsing (`_loadInstalledApps`'s else branch).
pub fn parse_pm_fallback(out: &str) -> Vec<App> {
    let mut parts = out.split("---");
    let user_part = parts.next().unwrap_or("");
    let all_part = parts.next().unwrap_or("");
    let to_list = |s: &str| -> Vec<String> {
        s.split('\n')
            .map(mv2r_core::util::js_trim)
            .filter(|n| is_valid_pkg(n))
            .map(|s| s.to_string())
            .collect()
    };
    let user = to_list(user_part);
    let mut all: Vec<String> = Vec::new();
    for p in to_list(all_part) {
        if !all.contains(&p) {
            all.push(p);
        }
    }
    all.into_iter()
        .map(|pkg| {
            let is_system = !user.contains(&pkg);
            App::owner_app(pkg.clone(), pkg, is_system)
        })
        .collect()
}

/// `localeCompare(a, undefined, { sensitivity: 'base' })` approximation for
/// ASCII labels (case-insensitive, ties left to the stable sort).
pub fn locale_compare_base(a: &str, b: &str) -> std::cmp::Ordering {
    a.to_lowercase().cmp(&b.to_lowercase())
}

pub fn sort_apps(apps: &mut [App]) {
    apps.sort_by(|a, b| locale_compare_base(&a.app_label, &b.app_label));
}

// ---------------------------------------------------------------------------
// Instances / users / filters
// ---------------------------------------------------------------------------

/// `_exKey(pkg, user)`: owner's instance has no suffix.
pub fn ex_key(pkg: &str, user: &str) -> String {
    if user == "0" {
        pkg.to_string()
    } else {
        format!("{pkg}@{user}")
    }
}

/// `_instances(app)`.
pub fn instances(app: &App) -> Vec<Instance> {
    let mut out = Vec::new();
    if app.owner != Some(false) {
        out.push(Instance {
            user: "0".to_string(),
            name: String::new(),
            key: app.package_name.clone(),
        });
    }
    for u in &app.users {
        out.push(Instance {
            user: u.id.clone(),
            name: u.name.clone(),
            key: ex_key(&app.package_name, &u.id),
        });
    }
    out
}

/// `_visibleInstances(app)` under a user filter (`all` or a user id).
pub fn visible_instances(app: &App, user_filter: &str) -> Vec<Instance> {
    let all = instances(app);
    if user_filter == "all" {
        all
    } else {
        all.into_iter().filter(|i| i.user == user_filter).collect()
    }
}

/// `_instSuffix(inst)`.
pub fn inst_suffix(inst: &Instance) -> String {
    if inst.user == "0" {
        return String::new();
    }
    let name_part = if inst.name.is_empty() {
        String::new()
    } else {
        format!("{} ", inst.name)
    };
    format!(" - {name_part}({})", inst.user)
}

/// `_collectExcludeUsers()`: unique users across apps, sorted numerically by id.
pub fn collect_users(apps: &[App]) -> Vec<OtherUser> {
    let mut by_id: Vec<OtherUser> = Vec::new();
    for a in apps {
        for u in &a.users {
            let id = u.id.clone();
            match by_id.iter_mut().find(|x| x.id == id) {
                Some(existing) => {
                    if existing.name.is_empty() && !u.name.is_empty() {
                        existing.name = u.name.clone();
                    }
                }
                None => by_id.push(OtherUser {
                    id,
                    name: u.name.clone(),
                }),
            }
        }
    }
    by_id.sort_by(|a, b| {
        let na = mv2r_core::util::parse_js_number(&a.id).unwrap_or(f64::NAN);
        let nb = mv2r_core::util::parse_js_number(&b.id).unwrap_or(f64::NAN);
        match (na - nb).partial_cmp(&0.0) {
            Some(std::cmp::Ordering::Less) => std::cmp::Ordering::Less,
            Some(std::cmp::Ordering::Greater) => std::cmp::Ordering::Greater,
            _ => std::cmp::Ordering::Equal,
        }
    });
    by_id
}

/// `renderExcludeList`'s filtering step. `set` is the draft package list.
pub fn filter_rows(
    apps: &[App],
    set: &[String],
    filter: &str,
    user_filter: &str,
    query: &str,
) -> Vec<Row> {
    let q = query.to_lowercase();
    let mut rows = Vec::new();
    for (idx, a) in apps.iter().enumerate() {
        if filter == "user" && a.is_system {
            continue;
        }
        if filter == "system" && !a.is_system {
            continue;
        }
        if !q.is_empty()
            && !(a.app_label.to_lowercase().contains(&q)
                || a.package_name.to_lowercase().contains(&q))
        {
            continue;
        }
        for inst in visible_instances(a, user_filter) {
            if filter == "excluded" && !set.iter().any(|p| p == &inst.key) {
                continue;
            }
            rows.push(Row {
                app_index: idx,
                inst,
            });
        }
    }
    rows
}

/// `_syncExcludeChrome` count.
pub fn count_excluded(set: &[String], apps: &[App]) -> usize {
    if apps.is_empty() {
        return set.len();
    }
    let installed: Vec<&str> = apps.iter().map(|a| a.package_name.as_str()).collect();
    set.iter()
        .filter(|p| {
            let base = p.split('@').next().unwrap_or(p.as_str());
            installed.contains(&base)
        })
        .count()
}

/// `onExcludeSearchInput`'s sanitizer: strip HTML-significant characters and
/// cap at 100 UTF-16 code units.
pub fn sanitize_search(raw: &str) -> String {
    let stripped: String = raw
        .chars()
        .filter(|c| !matches!(c, '<' | '>' | '"' | '\'' | '&'))
        .collect();
    truncate_utf16(&stripped, 100)
}

fn truncate_utf16(s: &str, max: usize) -> String {
    let mut units = 0usize;
    let mut out = String::new();
    for c in s.chars() {
        let n = c.len_utf16();
        if units + n > max {
            // A split surrogate pair loses its high half in JS; keep the
            // original cut behavior by skipping the character entirely only
            // when it does not fit at all.
            break;
        }
        units += n;
        out.push(c);
    }
    out
}

/// `Array.from(_exclude.set).filter(valid).sort()` as written to
/// `excludelist.txt` (`lines.join('\n') + '\n'` when non-empty, else `''`).
pub fn exclude_file_content<'a, I: IntoIterator<Item = &'a String>>(set: I) -> String {
    let mut lines: Vec<String> = set
        .into_iter()
        .filter(|p| is_valid_entry(p))
        .cloned()
        .collect();
    lines.sort();
    if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    }
}

// ---------------------------------------------------------------------------
// Draft state machine (mirrors `_exclude`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct ExcludeState {
    pub inited: bool,
    pub enabled: bool,
    /// Draft of the package list; insertion-ordered like a JS `Set`.
    pub set: Vec<String>,
    pub dirty: bool,
    pub apps: Vec<App>,
    pub filtered: Vec<Row>,
    pub loaded_count: usize,
    pub end_reached: bool,
    pub filter: String,
    pub user_filter: String,
    pub users: Vec<OtherUser>,
    pub query: String,
    pub committing: bool,
}

impl Default for ExcludeState {
    fn default() -> Self {
        ExcludeState {
            inited: false,
            enabled: false,
            set: Vec::new(),
            dirty: false,
            apps: Vec::new(),
            filtered: Vec::new(),
            loaded_count: 0,
            end_reached: false,
            filter: "user".to_string(),
            user_filter: "all".to_string(),
            users: Vec::new(),
            query: String::new(),
            committing: false,
        }
    }
}

impl ExcludeState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_has(&self, key: &str) -> bool {
        self.set.iter().any(|p| p == key)
    }

    pub fn set_add(&mut self, key: &str) {
        if !self.set_has(key) {
            self.set.push(key.to_string());
        }
    }

    pub fn set_delete(&mut self, key: &str) {
        self.set.retain(|p| p != key);
    }

    pub fn set_replace<I: IntoIterator<Item = String>>(&mut self, items: I) {
        self.set.clear();
        for p in items {
            self.set_add(&p);
        }
    }

    /// `renderExcludeList` data step: rebuild `filtered`, reset pagination.
    pub fn render_list(&mut self) {
        let q = self.query.to_lowercase();
        let mut rows = Vec::new();
        for (idx, a) in self.apps.iter().enumerate() {
            if self.filter == "user" && a.is_system {
                continue;
            }
            if self.filter == "system" && !a.is_system {
                continue;
            }
            if !q.is_empty()
                && !(a.app_label.to_lowercase().contains(&q)
                    || a.package_name.to_lowercase().contains(&q))
            {
                continue;
            }
            for inst in visible_instances(a, &self.user_filter) {
                if self.filter == "excluded" && !self.set_has(&inst.key) {
                    continue;
                }
                rows.push(Row {
                    app_index: idx,
                    inst,
                });
            }
        }
        self.filtered = rows;
        self.loaded_count = 0;
        self.end_reached = false;
    }

    /// `loadExcludePage()`: returns the next page of rows and advances
    /// `loaded_count` / `end_reached`.
    pub fn next_page(&mut self) -> Vec<Row> {
        if self.end_reached {
            return Vec::new();
        }
        let end = (self.loaded_count + EXCLUDE_PAGE_SIZE).min(self.filtered.len());
        let page = if self.loaded_count < end {
            self.filtered[self.loaded_count..end].to_vec()
        } else {
            Vec::new()
        };
        if page.is_empty() {
            self.end_reached = true;
            return page;
        }
        self.loaded_count += page.len();
        if self.loaded_count >= self.filtered.len() {
            self.end_reached = true;
        }
        page
    }

    /// `excludeSelectVisible(select)`.
    pub fn select_visible(&mut self, select: bool) {
        let keys: Vec<String> = self.filtered.iter().map(|r| r.inst.key.clone()).collect();
        for key in keys {
            if select {
                self.set_add(&key);
            } else {
                self.set_delete(&key);
            }
        }
    }

    /// `_collectExcludeUsers()`.
    pub fn collect_exclude_users(&mut self) {
        let users = collect_users(&self.apps);
        if self.user_filter != "all"
            && self.user_filter != "0"
            && !users.iter().any(|u| u.id == self.user_filter)
        {
            self.user_filter = "all".to_string();
        }
        self.users = users;
    }

    pub fn count(&self) -> usize {
        count_excluded(&self.set, &self.apps)
    }

    pub fn exclude_file_content(&self) -> String {
        exclude_file_content(&self.set)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(pkg: &str, label: &str, system: bool) -> App {
        App::owner_app(pkg.to_string(), label.to_string(), system)
    }

    #[test]
    fn parses_exclude_list_with_comments_and_invalid_lines() {
        let text = "# header\r\ncom.a.b # keep\r\n  com.c.d@10  \r\nbad line\ncom.e\ncom.f@x\ncom.g@12@3\n\n";
        assert_eq!(
            parse_exclude_list(text),
            vec![
                "com.a.b".to_string(),
                "com.c.d@10".to_string(),
                "com.e".to_string()
            ]
        );
        assert!(parse_exclude_list("").is_empty());
        // JS `$` accepts a value ending in a single newline for the regex test.
        assert!(is_valid_entry("com.a\n"));
        assert!(!is_valid_entry("com.a\n\n"));
    }

    #[test]
    fn instances_and_suffixes() {
        let mut a = app("com.x", "X", false);
        a.users.push(OtherUser {
            id: "10".into(),
            name: "Work".into(),
        });
        a.users.push(OtherUser {
            id: "999".into(),
            name: "".into(),
        });
        let inst = instances(&a);
        assert_eq!(inst.len(), 3);
        assert_eq!(inst[0].key, "com.x");
        assert_eq!(inst[1].key, "com.x@10");
        assert_eq!(inst_suffix(&inst[0]), "");
        assert_eq!(inst_suffix(&inst[1]), " - Work (10)");
        assert_eq!(inst_suffix(&inst[2]), " - (999)");
        assert_eq!(ex_key("com.x", "0"), "com.x");
        assert_eq!(ex_key("com.x", "10"), "com.x@10");
    }

    #[test]
    fn clone_only_app_has_no_owner_instance() {
        let mut a = app("com.clone", "Clone", false);
        a.owner = Some(false);
        a.users.push(OtherUser {
            id: "999".into(),
            name: "Dual".into(),
        });
        let inst = instances(&a);
        assert_eq!(inst.len(), 1);
        assert_eq!(inst[0].user, "999");
        assert_eq!(inst[0].key, "com.clone@999");
    }

    #[test]
    fn filters_users_system_excluded_and_query() {
        let mut apps = vec![
            app("com.user.b", "Beta", false),
            app("com.sys.a", "Alpha System", true),
        ];
        apps.push(App {
            package_name: "com.clone".into(),
            app_label: "Clone".into(),
            is_system: false,
            owner: Some(false),
            users: vec![OtherUser {
                id: "999".into(),
                name: "Dual".into(),
            }],
        });
        let mut st = ExcludeState::new();
        st.apps = apps;
        st.filter = "user".into();
        st.render_list();
        // user filter: non-system owner app + clone's 999 instance
        assert_eq!(st.filtered.len(), 2);
        st.user_filter = "999".into();
        st.render_list();
        assert_eq!(st.filtered.len(), 1);
        assert_eq!(st.filtered[0].inst.key, "com.clone@999");
        st.user_filter = "all".into();
        st.filter = "system".into();
        st.render_list();
        assert_eq!(st.filtered.len(), 1);
        assert_eq!(st.filtered[0].inst.key, "com.sys.a");
        st.filter = "excluded".into();
        st.set_add("com.user.b");
        st.render_list();
        assert_eq!(st.filtered.len(), 1);
        st.query = "beta".into();
        st.render_list();
        assert_eq!(st.filtered.len(), 1);
        st.query = "nothing".into();
        st.render_list();
        assert!(st.filtered.is_empty());
    }

    #[test]
    fn pagination_advances_and_sets_end_reached() {
        let mut st = ExcludeState::new();
        st.filter = "all".into();
        st.apps = (0..95)
            .map(|i| app(&format!("p{i}"), &format!("A{i}"), false))
            .collect();
        st.render_list();
        let p1 = st.next_page();
        assert_eq!(p1.len(), 40);
        assert_eq!(st.loaded_count, 40);
        assert!(!st.end_reached);
        let p2 = st.next_page();
        assert_eq!(p2.len(), 40);
        let p3 = st.next_page();
        assert_eq!(p3.len(), 15);
        assert!(st.end_reached);
        assert!(st.next_page().is_empty());
        // Empty list: next_page just marks the end.
        let mut empty = ExcludeState::new();
        empty.render_list();
        assert!(empty.next_page().is_empty());
        assert!(empty.end_reached);
    }

    #[test]
    fn select_visible_and_exclude_file_content() {
        let mut st = ExcludeState::new();
        st.filter = "all".into();
        st.apps = vec![app("com.a", "A", false), app("com.b", "B", false)];
        st.render_list();
        st.select_visible(true);
        assert_eq!(st.set, vec!["com.a".to_string(), "com.b".to_string()]);
        assert_eq!(st.count(), 2);
        st.select_visible(false);
        assert!(st.set.is_empty());
        st.set_add("com.z");
        st.set_add("bad entry");
        st.set_add("com.a@10");
        st.set_add("com.a");
        assert_eq!(st.exclude_file_content(), "com.a\ncom.a@10\ncom.z\n");
        assert_eq!(count_excluded(&st.set, &[]), 4);
        assert_eq!(count_excluded(&st.set, &st.apps), 2); // base com.a + com.a@10
        assert_eq!(sanitize_search(" a<b>c\"d'e&f "), " abcdef ");
        assert_eq!(sanitize_search(&"x".repeat(150)).len(), 100);
    }

    #[test]
    fn users_merge_and_collect() {
        let mut apps = vec![app("com.owner", "Owner", false)];
        let out = "noise\n{\"users\":[{\"id\":10,\"name\":\"Work\"},{\"id\":999,\"name\":\"\"}],\"apps\":[{\"p\":\"com.owner\",\"u\":10,\"uid\":1010,\"l\":\"Owner W\",\"s\":true},{\"p\":\"com.clone\",\"u\":999,\"uid\":10999,\"l\":\"Clone App\"},{\"p\":\"bad pkg\",\"u\":10}]}";
        let rem = merge_other_users_java(out, &mut apps).expect("usable users main output");
        assert_eq!(
            rem,
            vec![
                ("com.owner@10".to_string(), 1010),
                ("com.clone@999".to_string(), 10999)
            ]
        );
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[1].package_name, "com.clone");
        assert_eq!(apps[1].app_label, "Clone App");
        assert!(!apps[1].is_system);
        assert_eq!(apps[1].owner, Some(false));
        let users = collect_users(&apps);
        assert_eq!(users.len(), 2);
        assert_eq!(users[0].id, "10");
        assert_eq!(users[0].name, "Work");
        assert_eq!(users[1].id, "999");
        // Unusable output -> fallback.
        assert!(merge_other_users_java("no json here", &mut apps).is_none());
        assert!(merge_other_users_java("{\"users\":[]}", &mut apps).is_some());
        assert!(merge_other_users_java("{\"users\":\"x\"}", &mut apps).is_none());
    }

    #[test]
    fn other_users_pm_and_fallback_pm() {
        let mut apps = Vec::new();
        merge_other_users_pm(
            "#10 Work\ncom.a\ncom.b\n#999\ncom.a\n#0 Owner\ncom.ignored-because-new-cur?\n#x bad\ncom.c\n",
            &mut apps,
        );
        // "#x bad" does not match -> cur = None -> com.c ignored.
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].package_name, "com.a");
        assert_eq!(apps[0].users.len(), 2);
        assert_eq!(
            apps[0].users[0],
            OtherUser {
                id: "10".into(),
                name: "Work".into()
            }
        );
        assert_eq!(
            apps[0].users[1],
            OtherUser {
                id: "999".into(),
                name: "".into()
            }
        );
        assert_eq!(apps[1].package_name, "com.b");

        let pm = parse_pm_fallback(
            "com.user.a\ncom.user.b\n---\ncom.user.a\ncom.user.b\ncom.sys.c\ncom.sys.c\nbad pkg\n",
        );
        assert_eq!(pm.len(), 3);
        assert_eq!(pm[0].package_name, "com.user.a");
        assert!(!pm[0].is_system);
        assert_eq!(pm[2].package_name, "com.sys.c");
        assert!(pm[2].is_system);
        assert_eq!(pm[2].owner, None);
    }

    #[test]
    fn collect_users_resets_unknown_filter() {
        let mut st = ExcludeState::new();
        st.apps = vec![App {
            package_name: "com.a".into(),
            app_label: "A".into(),
            is_system: false,
            owner: None,
            users: vec![OtherUser {
                id: "10".into(),
                name: "Work".into(),
            }],
        }];
        st.user_filter = "10".into();
        st.collect_exclude_users();
        assert_eq!(st.user_filter, "10");
        st.user_filter = "77".into();
        st.collect_exclude_users();
        assert_eq!(st.user_filter, "all");
        st.user_filter = "0".into();
        st.collect_exclude_users();
        assert_eq!(st.user_filter, "0");
    }
}

// ---------------------------------------------------------------------------
// wasm32 DOM glue
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
pub mod web {
    use super::*;
    use crate::dom;
    use crate::i18n;
    use crate::js_async;
    use crate::paths::{run_paths, sh_quote};
    use std::sync::Mutex;
    use wasm_bindgen::JsCast;

    static STATE: Mutex<Option<ExcludeState>> = Mutex::new(None);
    static SEARCH_TIMER: Mutex<Option<i32>> = Mutex::new(None);
    static APPLY_TIMER: Mutex<Option<i32>> = Mutex::new(None);

    fn with_state<R>(f: impl FnOnce(&mut ExcludeState) -> R) -> R {
        let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
        let st = guard.get_or_insert_with(ExcludeState::new);
        f(st)
    }

    fn clear_timer(slot: &Mutex<Option<i32>>) {
        if let Some(id) = slot.lock().unwrap_or_else(|e| e.into_inner()).take() {
            if let Some(win) = dom::window() {
                win.clear_timeout_with_handle(id);
            }
        }
    }

    fn set_timeout(millis: i32, f: impl FnOnce() + 'static) -> i32 {
        let cb = wasm_bindgen::closure::Closure::once_into_js(f);
        dom::window()
            .map(|w| {
                w.set_timeout_with_callback_and_timeout_and_arguments_0(cb.unchecked_ref(), millis)
                    .unwrap_or(0)
            })
            .unwrap_or(0)
    }

    fn set_text_by_id(id: &str, text: &str) {
        if let Some(el) = dom::el(id) {
            dom::set_text(&el, text);
        }
    }

    fn set_display_by_id(id: &str, value: &str) {
        if let Some(el) = dom::el(id) {
            dom::set_display(&el, value);
        }
    }

    fn set_checked_by_id(id: &str, checked: bool) {
        if let Some(el) = dom::el(id) {
            dom::set_checked(&el, checked);
        }
    }

    fn checked_by_id(id: &str) -> bool {
        dom::el(id).map(|e| dom::get_checked(&e)).unwrap_or(false)
    }

    fn ksu_call(name: &str, args: &[JsValue]) -> Option<Value> {
        let k = dom::ksu()?;
        let ret = dom::call_method(&k, name, args)?;
        if let Some(s) = ret.as_string() {
            return match serde_json::from_str::<Value>(&s) {
                Ok(v) => Some(v),
                Err(_) => Some(Value::String(s)),
            };
        }
        dom::js_to_json(&ret)
    }

    fn remember_user_uid(key: &str, uid: i64) {
        if let Some(f) = dom::global_prop("rememberUserUid")
            .dyn_into::<js_sys::Function>()
            .ok()
        {
            let _ = dom::call_function(
                &f,
                &JsValue::UNDEFINED,
                &[JsValue::from_str(key), JsValue::from_f64(uid as f64)],
            );
        }
    }

    async fn with_other_users_cb(mut apps: Vec<App>) -> Vec<App> {
        let moddir = run_paths().moddir;
        let cmd = users_java_cmd(&moddir);
        let out = match js_async::call_global_async("execShellAsync", vec![JsValue::from_str(&cmd)])
            .await
        {
            Ok(v) if v.is_truthy() => dom::js_to_string(&v),
            _ => String::new(),
        };
        if let Some(remembered) = merge_other_users_java(&out, &mut apps) {
            for (key, uid) in remembered {
                remember_user_uid(&key, uid);
            }
            return apps;
        }
        let pm_out = js_async::exec_shell_async(LIST_OTHER_USERS_CMD).await;
        merge_other_users_pm(&pm_out, &mut apps);
        apps
    }

    pub(crate) async fn load_installed_apps() -> Vec<App> {
        let names = ksu_call("listPackages", &[JsValue::from_str("all")]);
        if let Some(Value::Array(arr)) =
            names.filter(|v| v.as_array().is_some_and(|a| !a.is_empty()))
        {
            let mut unique: Vec<String> = Vec::new();
            for n in arr {
                if let Some(s) = n.as_str() {
                    if is_valid_pkg(s) && !unique.iter().any(|u| u == s) {
                        unique.push(s.to_string());
                    }
                }
            }
            let mut info_by_pkg: serde_json::Map<String, Value> = serde_json::Map::new();
            for chunk in unique.chunks(100) {
                let req: Vec<Value> = chunk.iter().map(|s| Value::String(s.clone())).collect();
                let req_json = serde_json::to_string(&req).unwrap_or_else(|_| "[]".into());
                let infos = ksu_call("getPackagesInfo", &[JsValue::from_str(&req_json)]);
                if let Some(Value::Array(infos)) = infos {
                    for x in infos {
                        if let Some(pkg) = x.get("packageName").and_then(Value::as_str) {
                            if !pkg.is_empty() {
                                info_by_pkg.insert(pkg.to_string(), x.clone());
                            }
                        }
                    }
                }
                js_async::sleep(0).await;
            }
            let apps = unique
                .iter()
                .map(|pkg| {
                    let x = info_by_pkg.get(pkg);
                    let label = x
                        .and_then(|v| v.get("appLabel"))
                        .filter(|v| mv2r_core::util::truthy(Some(v)))
                        .map(mv2r_core::util::js_to_string)
                        .unwrap_or_else(|| pkg.clone());
                    let is_system = x
                        .and_then(|v| v.get("isSystem"))
                        .map(|v| v == &Value::Bool(true))
                        .unwrap_or(false);
                    App {
                        package_name: pkg.clone(),
                        app_label: label,
                        is_system,
                        owner: None,
                        users: Vec::new(),
                    }
                })
                .collect();
            return with_other_users_cb(apps).await;
        }
        let out = js_async::exec_shell_async(
            "pm list packages -3 | cut -d: -f2; echo ---; pm list packages | cut -d: -f2",
        )
        .await;
        let apps = parse_pm_fallback(&out);
        with_other_users_cb(apps).await
    }

    fn set_exclude_loading(on: bool) {
        set_display_by_id("exclude-loading", if on { "flex" } else { "none" });
        if on {
            set_display_by_id("exclude-empty-state", "none");
        }
    }

    pub fn sync_exclude_chrome() {
        let auto_apply = checked_by_id("set-exclude-autoapply");
        let (enabled, dirty, content) = with_state(|st| {
            let count = st.count();
            let content = i18n::tr("exclude_count", &[("count", &count.to_string())]);
            (st.enabled, st.dirty, content)
        });
        set_text_by_id("exclude-count", &content);
        set_display_by_id("exclude-apply-bar", if auto_apply { "none" } else { "" });
        if let Some(btn) = dom::el("btn-exclude-apply") {
            dom::set_bool_prop(&btn, "disabled", !dirty);
            dom::set_style(&btn, "display", if auto_apply { "none" } else { "" });
        }
        if let Some(p) = dom::el("exclude-pending-text") {
            dom::set_style(&p, "visibility", if dirty { "visible" } else { "hidden" });
        }
        if let Some(wrap) = dom::el("exclude-list-wrap") {
            dom::toggle_class(&wrap, "exclude-list-dimmed", !enabled);
        }
    }

    fn build_exclude_row(app: &App, inst: &Instance, checked: bool) -> Option<web_sys::Element> {
        let key = inst.key.clone();
        let row = dom::create("div")?;
        dom::set_class(&row, "setting-item-row toggle-row exclude-row");
        let ds = dom::get_prop(&row, "dataset");
        if !ds.is_undefined() && !ds.is_null() {
            dom::set_prop(&ds, "pkg", JsValue::from_str(&app.package_name));
            dom::set_prop(&ds, "key", JsValue::from_str(&inst.key));
        }
        let label = dom::create("label")?;
        dom::set_class(&label, "exclude-label");
        let icon = dom::create("img")?;
        dom::set_class(&icon, "exclude-icon");
        dom::set_prop(&icon, "loading", JsValue::from_str("lazy"));
        dom::set_attr(&icon, "alt", "");
        dom::set_prop(
            &icon,
            "src",
            JsValue::from_str(&format!("ksu://icon/{}", app.package_name)),
        );
        let icon_err = icon.clone();
        let onerror = wasm_bindgen::closure::Closure::once_into_js(move || {
            dom::set_style(&icon_err, "visibility", "hidden");
            dom::set_prop(&icon_err, "onerror", JsValue::NULL);
        });
        dom::set_prop(&icon, "onerror", onerror);

        let suffix = inst_suffix(inst);
        let text = dom::create("span")?;
        dom::set_class(&text, "exclude-text");
        let name = dom::create("span")?;
        dom::set_class(&name, "exclude-name");
        dom::set_text(&name, &format!("{}{}", app.app_label, suffix));
        let pkg = dom::create("small")?;
        dom::set_text(&pkg, &format!("{}{}", app.package_name, suffix));
        dom::append(&text, &name);
        dom::append(&text, &pkg);
        dom::append(&label, &icon);
        dom::append(&label, &text);

        let group = dom::create("span")?;
        dom::set_class(&group, "exclude-cbs");
        let cb = dom::create("input")?;
        dom::set_prop(&cb, "type", JsValue::from_str("checkbox"));
        let ds = dom::get_prop(&cb, "dataset");
        if !ds.is_undefined() && !ds.is_null() {
            dom::set_prop(&ds, "key", JsValue::from_str(&inst.key));
        }
        dom::set_checked(&cb, checked);
        dom::set_attr(&cb, "aria-label", &format!("{}{}", app.app_label, suffix));
        let cb_el = cb.clone();
        let key_for_change = key.clone();
        dom::on_event(&cb, "change", move |_| {
            let on = dom::get_checked(&cb_el);
            with_state(|st| {
                if on {
                    st.set_add(&key_for_change);
                } else {
                    st.set_delete(&key_for_change);
                }
            });
            on_draft_changed();
        });
        dom::append(&group, &cb);
        let cb_for_click = cb.clone();
        dom::on_event(&label, "click", move |e| {
            e.prevent_default();
            let _ = dom::call_method(&cb_for_click, "click", &[]);
        });
        dom::append(&row, &label);
        dom::append(&row, &group);
        Some(row)
    }

    pub fn render_exclude_list() {
        with_state(|st| st.render_list());
        let rows = with_state(|st| st.filtered.clone());
        if let Some(container) = dom::el("exclude-list-container") {
            dom::set_inner_html(&container, "");
            dom::set_prop(&container, "scrollTop", JsValue::from_f64(0.0));
        }
        set_display_by_id(
            "exclude-empty-state",
            if rows.is_empty() { "block" } else { "none" },
        );
        load_exclude_page();
        sync_exclude_chrome();
    }

    pub fn load_exclude_page() {
        let page = with_state(|st| st.next_page());
        let Some(container) = dom::el("exclude-list-container") else {
            return;
        };
        for r in page {
            let (app, checked) =
                with_state(|st| (st.apps.get(r.app_index).cloned(), st.set_has(&r.inst.key)));
            if let Some(app) = app {
                if let Some(row) = build_exclude_row(&app, &r.inst, checked) {
                    dom::append(&container, &row);
                }
            }
        }
    }

    fn render_exclude_user_bar() {
        let Some(bar) = dom::el("exclude-user-bar") else {
            return;
        };
        dom::set_inner_html(&bar, "");
        let (users, current) = with_state(|st| (st.users.clone(), st.user_filter.clone()));
        if users.is_empty() {
            dom::set_display(&bar, "none");
            return;
        }
        let add = |id: String, text: String, bar: &web_sys::Element| {
            let Some(b) = dom::create("button") else {
                return;
            };
            let active = if current == id { " active" } else { "" };
            dom::set_class(&b, &format!("log-filter-chip{active}"));
            let ds = dom::get_prop(&b, "dataset");
            if !ds.is_undefined() && !ds.is_null() {
                dom::set_prop(&ds, "user", JsValue::from_str(&id));
            }
            dom::set_text(&b, &text);
            let id_click = id.clone();
            dom::on_event(&b, "click", move |_| {
                set_exclude_user_filter_impl(&id_click);
            });
            dom::append(bar, &b);
        };
        add("all".to_string(), i18n::tr("exclude_users_all", &[]), &bar);
        add("0".to_string(), i18n::tr("exclude_users_owner", &[]), &bar);
        for u in users {
            let prefix = if u.name.is_empty() {
                String::new()
            } else {
                format!("{} ", u.name)
            };
            add(u.id.clone(), format!("{prefix}({})", u.id), &bar);
        }
        dom::set_display(&bar, "");
    }

    pub fn set_exclude_user_filter_impl(id: &str) {
        with_state(|st| st.user_filter = id.to_string());
        let current = with_state(|st| st.user_filter.clone());
        for el in dom::doc_query_all("#exclude-user-bar .log-filter-chip") {
            let user = dom::get_prop(&dom::get_prop(&el, "dataset"), "user")
                .as_string()
                .unwrap_or_default();
            dom::toggle_class(&el, "active", user == current);
        }
        render_exclude_list();
    }

    pub fn set_exclude_filter_impl(filter: &str) {
        with_state(|st| st.filter = filter.to_string());
        for el in dom::doc_query_all("#exclude-filter-bar .log-filter-chip") {
            let f = dom::get_prop(&dom::get_prop(&el, "dataset"), "filter")
                .as_string()
                .unwrap_or_default();
            dom::toggle_class(&el, "active", f == filter);
        }
        render_exclude_list();
    }

    pub fn on_exclude_search_input_impl() {
        clear_timer(&SEARCH_TIMER);
        let id = set_timeout(250, || {
            let raw = dom::el("exclude-search-input")
                .map(|e| dom::get_value(&e))
                .unwrap_or_default();
            let raw = mv2r_core::util::js_trim(&raw);
            let sanitized = sanitize_search(raw);
            with_state(|st| st.query = sanitized);
            render_exclude_list();
        });
        *SEARCH_TIMER.lock().unwrap_or_else(|e| e.into_inner()) = Some(id);
    }

    pub fn exclude_select_visible_impl(select: bool) {
        with_state(|st| st.select_visible(select));
        for cb in
            dom::doc_query_all("#exclude-list-container .exclude-row input[type=\"checkbox\"]")
        {
            let key = dom::get_prop(&dom::get_prop(&cb, "dataset"), "key")
                .as_string()
                .unwrap_or_default();
            let checked = with_state(|st| st.set_has(&key));
            dom::set_checked(&cb, checked);
        }
        on_draft_changed();
    }

    pub fn on_exclude_enabled_change_impl(checked: bool) {
        with_state(|st| st.enabled = checked);
        on_draft_changed();
    }

    pub fn on_exclude_auto_apply_change_impl(checked: bool) {
        let _ = js_sys::eval(if checked {
            "typeof advSettings === 'object' && advSettings && (advSettings.excludeAutoApply = true)"
        } else {
            "typeof advSettings === 'object' && advSettings && (advSettings.excludeAutoApply = false)"
        });
        let json = dom::lexical_string("JSON.stringify(advSettings)").unwrap_or_default();
        let b64 = crate::utoa_js(&json);
        let settings = run_paths().settings_file;
        if let Some(f) = dom::global_prop("writeFileB64")
            .dyn_into::<js_sys::Function>()
            .ok()
        {
            let noop = js_sys::Function::new_no_args("");
            let _ = f.call3(
                &JsValue::UNDEFINED,
                &JsValue::from_str(&settings),
                &JsValue::from_str(&b64),
                &noop,
            );
        }
        if checked && with_state(|st| st.dirty) {
            schedule_exclude_apply();
        }
        sync_exclude_chrome();
    }

    pub fn on_draft_changed() {
        with_state(|st| st.dirty = true);
        sync_exclude_chrome();
        if checked_by_id("set-exclude-autoapply") {
            schedule_exclude_apply();
        }
    }

    pub fn schedule_exclude_apply() {
        clear_timer(&APPLY_TIMER);
        let id = set_timeout(EXCLUDE_AUTO_APPLY_DELAY_MS, || {
            js_async::spawn(apply_exclude_changes_async());
        });
        *APPLY_TIMER.lock().unwrap_or_else(|e| e.into_inner()) = Some(id);
    }

    pub async fn apply_exclude_changes_async() {
        clear_timer(&APPLY_TIMER);
        if with_state(|st| st.committing) {
            schedule_exclude_apply();
            return;
        }
        if !with_state(|st| st.dirty) {
            return;
        }
        let (enabled, lines) = with_state(|st| {
            st.committing = true;
            st.dirty = false;
            (st.enabled, st.exclude_file_content())
        });
        sync_exclude_chrome();
        let _ = js_sys::eval(if enabled {
            "typeof advSettings === 'object' && advSettings && (advSettings.excludeApps = true)"
        } else {
            "typeof advSettings === 'object' && advSettings && (advSettings.excludeApps = false)"
        });
        let paths = run_paths();
        let mkdir_cmd = format!(
            "mkdir -p {} && chmod 700 {}",
            sh_quote(&paths.datadir),
            sh_quote(&paths.datadir)
        );
        let _ = js_async::exec_shell_async(&mkdir_cmd).await;
        js_async::write_file_b64(&paths.exclude_list_file, &lines).await;
        let json = dom::lexical_string("JSON.stringify(advSettings)").unwrap_or_default();
        let b64 = crate::utoa_js(&json);
        js_async::write_file_b64(&paths.settings_file, &b64).await;
        if let Ok(f) = dom::global_prop("showToast").dyn_into::<js_sys::Function>() {
            let _ = dom::call_function(
                &f,
                &JsValue::UNDEFINED,
                &[
                    JsValue::from_str(&i18n::tr("toast_settings_saved", &[])),
                    JsValue::from_str("success"),
                ],
            );
        }
        // applyActiveConfig({ force: true, onDone })
        let Ok(apply) = dom::global_prop("applyActiveConfig").dyn_into::<js_sys::Function>() else {
            with_state(|st| st.committing = false);
            return;
        };
        let options = js_sys::Object::new();
        dom::set_prop(&options, "force", JsValue::TRUE);
        let on_done = wasm_bindgen::closure::Closure::once_into_js(move || {
            let auto = checked_by_id("set-exclude-autoapply");
            let again = with_state(|st| {
                st.committing = false;
                st.dirty && auto
            });
            if again {
                schedule_exclude_apply();
            }
        });
        dom::set_prop(&options, "onDone", on_done);
        let _ = dom::call_function(&apply, &JsValue::UNDEFINED, &[options.into()]);
    }

    pub fn on_exclude_tab_opened() {
        let already = with_state(|st| {
            if st.inited {
                true
            } else {
                st.inited = true;
                false
            }
        });
        if already {
            return;
        }
        let (enabled, auto_apply) = {
            let adv = dom::lexical_json("JSON.stringify(advSettings)").unwrap_or(Value::Null);
            (
                adv.get("excludeApps") == Some(&Value::Bool(true)),
                adv.get("excludeAutoApply") == Some(&Value::Bool(true)),
            )
        };
        with_state(|st| st.enabled = enabled);
        set_checked_by_id("set-exclude-enabled", enabled);
        set_checked_by_id("set-exclude-autoapply", auto_apply);
        sync_exclude_chrome();
        set_exclude_loading(true);
        js_async::spawn(async move {
            js_async::sleep(50).await;
            let paths = run_paths();
            let raw = js_async::exec_shell_async(&format!(
                "cat {} 2>/dev/null",
                sh_quote(&paths.exclude_list_file)
            ))
            .await;
            let parsed = parse_exclude_list(&raw);
            with_state(|st| st.set_replace(parsed));
            let mut apps = load_installed_apps().await;
            sort_apps(&mut apps);
            with_state(|st| {
                st.apps = apps;
            });
            set_exclude_loading(false);
            with_state(|st| st.collect_exclude_users());
            render_exclude_user_bar();
            render_exclude_list();
        });
    }

    pub fn on_exclude_list_scroll() {
        let Some(c) = dom::el("exclude-list-container") else {
            return;
        };
        let num = |k: &str| dom::get_prop(&c, k).as_f64().unwrap_or(0.0);
        if num("scrollTop") + num("clientHeight") >= num("scrollHeight") - 160.0 {
            load_exclude_page();
        }
    }
}

// ---------------------------------------------------------------------------
// wasm-bindgen exports (same global names as the original JS)
// ---------------------------------------------------------------------------

#[wasm_bindgen(js_name = onExcludeTabOpened)]
pub fn on_exclude_tab_opened_js() {
    #[cfg(target_arch = "wasm32")]
    web::on_exclude_tab_opened();
}

#[wasm_bindgen(js_name = loadExcludePage)]
pub fn load_exclude_page_js() {
    #[cfg(target_arch = "wasm32")]
    web::load_exclude_page();
}

#[wasm_bindgen(js_name = onExcludeListScroll)]
pub fn on_exclude_list_scroll_js() {
    #[cfg(target_arch = "wasm32")]
    web::on_exclude_list_scroll();
}

#[wasm_bindgen(js_name = setExcludeUserFilter)]
pub fn set_exclude_user_filter_js(id: &str) {
    #[cfg(target_arch = "wasm32")]
    web::set_exclude_user_filter_impl(id);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = id;
}

#[wasm_bindgen(js_name = setExcludeFilter)]
pub fn set_exclude_filter_js(filter: &str) {
    #[cfg(target_arch = "wasm32")]
    web::set_exclude_filter_impl(filter);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = filter;
}

#[wasm_bindgen(js_name = onExcludeSearchInput)]
pub fn on_exclude_search_input_js() {
    #[cfg(target_arch = "wasm32")]
    web::on_exclude_search_input_impl();
}

#[wasm_bindgen(js_name = excludeSelectVisible)]
pub fn exclude_select_visible_js(select: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::exclude_select_visible_impl(select.is_truthy());
    #[cfg(not(target_arch = "wasm32"))]
    let _ = select;
}

#[wasm_bindgen(js_name = onExcludeEnabledChange)]
pub fn on_exclude_enabled_change_js(cb: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::on_exclude_enabled_change_impl(crate::dom::bool_prop(&cb, "checked"));
    #[cfg(not(target_arch = "wasm32"))]
    let _ = cb;
}

#[wasm_bindgen(js_name = onExcludeAutoApplyChange)]
pub fn on_exclude_auto_apply_change_js(cb: JsValue) {
    #[cfg(target_arch = "wasm32")]
    web::on_exclude_auto_apply_change_impl(crate::dom::bool_prop(&cb, "checked"));
    #[cfg(not(target_arch = "wasm32"))]
    let _ = cb;
}

#[wasm_bindgen(js_name = applyExcludeChanges)]
pub fn apply_exclude_changes_js() {
    #[cfg(target_arch = "wasm32")]
    crate::js_async::spawn(web::apply_exclude_changes_async());
}
