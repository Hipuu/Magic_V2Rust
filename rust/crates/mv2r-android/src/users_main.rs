//! Port of the JSON-building logic of `UsersMain.java` (root mode, run
//! through `app_process` as uid 0): prints one JSON line with every Android
//! user other than the owner (Xiaomi "Dual apps" = 999, Samsung Secure Folder
//! = 150, work profiles = 10+) and the apps installed there, with labels:
//!
//! ```json
//! {"users":[{"id":999,"name":"Second space","flags":4096}],
//!  "apps":[{"u":999,"p":"com.example","l":"Example","s":false,"uid":99910234}]}
//! ```
//!
//! Reflecting on `ActivityThread` / `UserManager` / `PackageManager` stays
//! platform glue; [`build_report`] and [`report_from`] take the already
//! fetched user and app records.

use serde_json::{Map, Value};

/// One `UserInfo` (`id`, `name`, `flags`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserInfo {
    pub id: i32,
    pub name: Option<String>,
    pub flags: i32,
}

/// One `ApplicationInfo` of a user (`loadLabel(pm)` may throw -> package name).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserApp {
    pub package_name: String,
    pub label: Option<String>,
    pub is_system: bool,
    pub uid: i32,
}

impl UserApp {
    /// Label used in the JSON: `"<appLabel>"` when loaded, else the package name.
    pub fn effective_label(&self) -> String {
        self.label
            .clone()
            .unwrap_or_else(|| self.package_name.clone())
    }
}

/// `UsersMain.main` JSON: users with `id != 0` in order, each with its apps.
pub fn build_report(users: &[UserInfo], apps_for: &mut dyn FnMut(i32) -> Vec<UserApp>) -> Value {
    let mut users_json: Vec<Value> = Vec::new();
    let mut apps_json: Vec<Value> = Vec::new();
    for ui in users {
        if ui.id == 0 {
            continue;
        }
        let mut u = Map::new();
        u.insert("id".into(), Value::from(ui.id));
        u.insert(
            "name".into(),
            Value::String(ui.name.clone().unwrap_or_default()),
        );
        u.insert("flags".into(), Value::from(ui.flags));
        users_json.push(Value::Object(u));
        for app in apps_for(ui.id) {
            let mut a = Map::new();
            a.insert("u".into(), Value::from(ui.id));
            a.insert("p".into(), Value::String(app.package_name.clone()));
            a.insert("l".into(), Value::String(app.effective_label()));
            a.insert("s".into(), Value::Bool(app.is_system));
            a.insert("uid".into(), Value::from(app.uid));
            apps_json.push(Value::Object(a));
        }
    }
    let mut top = Map::new();
    top.insert("users".into(), Value::Array(users_json));
    top.insert("apps".into(), Value::Array(apps_json));
    Value::Object(top)
}

/// `build_report` rendered as one compact JSON line (`println` adds the newline).
pub fn report_json(users: &[UserInfo], apps_for: &mut dyn FnMut(i32) -> Vec<UserApp>) -> String {
    crate::org_json::to_string(&build_report(users, apps_for))
}

/// Parses the JSON arrays collected by the `UsersMain` shim (`users`:
/// `[{"id","name","flags"}]`, `apps`: `[{"u","p","l","s","uid"}]`) and renders
/// the `UsersMain` report line through [`report_json`]. `None` when either
/// input is not a JSON array of objects.
pub fn report_from_json(users_json: &str, apps_json: &str) -> Option<String> {
    let users = crate::remote_json::parse(users_json).ok()?;
    let apps = crate::remote_json::parse(apps_json).ok()?;
    let users = users.as_array()?;
    let apps = apps.as_array()?;
    let mut infos = Vec::with_capacity(users.len());
    for u in users {
        let id = u.get("id").and_then(Value::as_i64)? as i32;
        let flags = u.get("flags").and_then(Value::as_i64).unwrap_or(0) as i32;
        let name = match u.get("name") {
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Null) | None => None,
            Some(other) => Some(crate::org_json::java_to_string(other)),
        };
        infos.push(UserInfo { id, name, flags });
    }
    let mut by_user: std::collections::HashMap<i32, Vec<UserApp>> =
        std::collections::HashMap::new();
    for a in apps {
        let user = a.get("u").and_then(Value::as_i64)? as i32;
        let package_name = a.get("p").and_then(Value::as_str).unwrap_or("").to_string();
        let label = match a.get("l") {
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Null) | None => None,
            Some(other) => Some(crate::org_json::java_to_string(other)),
        };
        let is_system = a.get("s").and_then(Value::as_bool).unwrap_or(false);
        let uid = a.get("uid").and_then(Value::as_i64).unwrap_or(0) as i32;
        by_user.entry(user).or_default().push(UserApp {
            package_name,
            label,
            is_system,
            uid,
        });
    }
    Some(report_json(&infos, &mut |id| {
        by_user.remove(&id).unwrap_or_default()
    }))
}

/// `UsersMain.main` error output: `"error: " + rootCause` (printed, exit 1).
/// `cause` is the chain of `getMessage()`/`toString()` texts from outermost
/// to innermost; the innermost (root cause) is printed.
pub fn error_line(causes: &[String]) -> String {
    let root = causes.last().map(String::as_str).unwrap_or("null");
    format!("error: {root}")
}

/// Exit code of `UsersMain.main` (`1` on any throwable, else `0`).
pub fn exit_code(ok: bool) -> i32 {
    if ok {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(p: &str, label: Option<&str>, system: bool, uid: i32) -> UserApp {
        UserApp {
            package_name: p.into(),
            label: label.map(str::to_string),
            is_system: system,
            uid,
        }
    }

    #[test]
    fn report_skips_owner_and_formats_rows_in_order() {
        let users = vec![
            UserInfo {
                id: 0,
                name: Some("Owner".into()),
                flags: 0,
            },
            UserInfo {
                id: 999,
                name: Some("Second space".into()),
                flags: 4096,
            },
            UserInfo {
                id: 10,
                name: None,
                flags: 0x10,
            },
            UserInfo {
                id: 150,
                name: Some("Secure Folder".into()),
                flags: 0,
            },
        ];
        let mut fetched_for = Vec::new();
        let json = report_json(&users, &mut |id| {
            fetched_for.push(id);
            match id {
                999 => vec![
                    app("com.example", Some("Example"), false, 99910234),
                    app("com.android.chrome", Some("Chrome"), true, 99910001),
                ],
                10 => vec![app("com.work.app", None, false, 1001234)],
                _ => vec![],
            }
        });
        assert_eq!(fetched_for, vec![999, 10, 150]);
        assert_eq!(
            json,
            r#"{"users":[{"id":999,"name":"Second space","flags":4096},{"id":10,"name":"","flags":16},{"id":150,"name":"Secure Folder","flags":0}],"apps":[{"u":999,"p":"com.example","l":"Example","s":false,"uid":99910234},{"u":999,"p":"com.android.chrome","l":"Chrome","s":true,"uid":99910001},{"u":10,"p":"com.work.app","l":"com.work.app","s":false,"uid":1001234}]}"#
        );
    }

    #[test]
    fn empty_and_all_owner_users() {
        assert_eq!(
            report_json(&[], &mut |_| panic!("no apps for owner")),
            r#"{"users":[],"apps":[]}"#
        );
        let only_owner = vec![UserInfo {
            id: 0,
            name: None,
            flags: 0,
        }];
        assert_eq!(
            report_json(&only_owner, &mut |_| panic!("id 0 is skipped")),
            r#"{"users":[],"apps":[]}"#
        );
    }

    #[test]
    fn report_from_json_matches_the_shim_payload() {
        let users = r#"[{"id":0,"name":"Owner","flags":0},{"id":999,"name":"Second space","flags":4096},{"id":10,"name":"","flags":16}]"#;
        let apps = r#"[{"u":999,"p":"com.example","l":"Example","s":false,"uid":99910234},{"u":10,"p":"com.work.app","l":null,"s":true,"uid":1001234}]"#;
        assert_eq!(
            report_from_json(users, apps).unwrap(),
            r#"{"users":[{"id":999,"name":"Second space","flags":4096},{"id":10,"name":"","flags":16}],"apps":[{"u":999,"p":"com.example","l":"Example","s":false,"uid":99910234},{"u":10,"p":"com.work.app","l":"com.work.app","s":true,"uid":1001234}]}"#
        );
        assert_eq!(
            report_from_json("[]", "[]").unwrap(),
            r#"{"users":[],"apps":[]}"#
        );
        assert!(report_from_json("not json", "[]").is_none());
        assert!(report_from_json("[]", "{}").is_none());
        assert!(report_from_json(r#"[{"name":"x"}]"#, "[]").is_none());
    }

    #[test]
    fn app_label_fallbacks_and_error_helpers() {
        let a = app("com.pkg", Some("Label"), false, 1);
        assert_eq!(a.effective_label(), "Label");
        let b = app("com.pkg", None, true, 2);
        assert_eq!(b.effective_label(), "com.pkg");
        // Some("") stays empty (String.valueOf result was kept).
        let c = app("com.pkg", Some(""), false, 3);
        assert_eq!(c.effective_label(), "");

        let users = vec![UserInfo {
            id: 10,
            name: Some("Work".into()),
            flags: 0,
        }];
        let report = build_report(&users, &mut |_| vec![b.clone(), c.clone()]);
        assert_eq!(report["apps"][0]["l"], "com.pkg");
        assert_eq!(report["apps"][1]["l"], "");

        // Root-cause unwrapping: the innermost cause is printed.
        assert_eq!(
            error_line(&["outer".into(), "inner".into()]),
            "error: inner"
        );
        assert_eq!(error_line(&["only".into()]), "error: only");
        assert_eq!(error_line(&[]), "error: null");
        assert_eq!(exit_code(true), 0);
        assert_eq!(exit_code(false), 1);
    }
}
