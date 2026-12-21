//! Pure logic of `ExternalAppLog.java`: the per-package activity log of the
//! external control API ("App permission" > an app's log).
//!
//! One JSON array per package, newest last, at most [`MAX_ENTRIES`] entries,
//! each `{ts, k, d}` (time, kind code, optional short detail). Details are
//! truncated to [`MAX_DETAIL`] characters and never hold secrets.
//! `SharedPreferences` storage stays in the Android glue; the array
//! operations are pure functions over the stored JSON text.

use crate::org_json;
use serde_json::{json, Map, Value};

/// `ExternalAppLog.MAX_ENTRIES`.
pub const MAX_ENTRIES: usize = 200;
/// `ExternalAppLog.MAX_DETAIL`.
pub const MAX_DETAIL: usize = 300;

// kinds
pub const K_CONNECT_ONCE: &str = "connect_once";
pub const K_CONNECT_ALWAYS: &str = "connect_always";
pub const K_CONNECT_AUTO: &str = "connect_auto";
pub const K_CONNECT_DENIED: &str = "connect_denied";
pub const K_CONNECTED: &str = "connected";
pub const K_CONNECT_FAILED: &str = "connect_failed";
pub const K_DISCONNECT: &str = "disconnect";
pub const K_NODES_ONCE: &str = "nodes_once";
pub const K_NODES_ALWAYS: &str = "nodes_always";
pub const K_NODES_DENIED: &str = "nodes_denied";
pub const K_REVOKED: &str = "revoked";

fn parse_array(text: Option<&str>) -> Vec<Value> {
    let Some(text) = text else {
        return Vec::new();
    };
    match crate::remote_json::parse(text) {
        Ok(Value::Array(a)) => a,
        _ => Vec::new(),
    }
}

/// `ExternalAppLog.add`: the new stored text, or `None` when the entry is
/// ignored (`pkg` empty, `kind` empty or `detail` not a valid JSON string —
/// the last cannot happen with Rust `&str`).
pub fn add(
    pkg: Option<&str>,
    existing_json: Option<&str>,
    now_ms: i64,
    kind: Option<&str>,
    detail: Option<&str>,
) -> Option<String> {
    let pkg = pkg.filter(|p| !p.is_empty())?;
    let kind = kind.filter(|k| !k.is_empty())?;
    let _ = pkg;
    let detail: String = detail.unwrap_or("").chars().take(MAX_DETAIL).collect();
    let mut cur = parse_array(existing_json);
    cur.push(json!({"ts": now_ms, "k": kind, "d": detail}));
    if cur.len() > MAX_ENTRIES {
        cur = cur.split_off(cur.len() - MAX_ENTRIES);
    }
    Some(org_json::to_string(&Value::Array(cur)))
}

/// `ExternalAppLog.list`: the log of one app, newest first.
pub fn list(pkg: Option<&str>, existing_json: Option<&str>) -> Vec<Value> {
    if pkg.is_none_or(str::is_empty) {
        return Vec::new();
    }
    let mut cur = parse_array(existing_json);
    cur.reverse();
    cur
}

/// `ExternalAppLog.clear`: the stored value after clearing (`None` = remove
/// the preference). Clearing an empty/invalid package is a no-op.
pub fn clear(pkg: Option<&str>) -> bool {
    pkg.is_some_and(|p| !p.is_empty())
}

/// `ExternalAppLog.packages`: packages that have a log, with the time of
/// their first entry. `stored` is the preference map (`pkg -> value`); order
/// is the input order (Java's `HashMap` is unordered).
pub fn packages(stored: &[(String, String)]) -> Vec<(String, i64)> {
    let mut out = Vec::new();
    for (pkg, value) in stored {
        let mut first = 0i64;
        // Invalid JSON lists the package with first = 0; a non-object first
        // element throws in Java after `first` stayed 0.
        if let Ok(Value::Array(a)) = crate::remote_json::parse(value) {
            if a.is_empty() {
                continue;
            }
            if let Some(Value::Object(first_obj)) = a.first() {
                first = opt_ts(first_obj);
            }
        }
        out.push((pkg.clone(), first));
    }
    out
}

fn opt_ts(o: &Map<String, Value>) -> i64 {
    org_json::opt_long(&Value::Object(o.clone()), "ts", 0)
}

/// `ExternalAppLog` `SharedPreferences` name.
pub const PREFS: &str = "ext_applog";

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// `ExternalAppLog.list` as JSON text (`"[]"` for an empty package or missing
/// preference), newest first.
pub fn list_json(pkg: Option<&str>, existing_json: Option<&str>) -> String {
    org_json::to_string(&Value::Array(list(pkg, existing_json)))
}

/// `ExternalAppLog.packages` as JSON text: `[{"pkg":...,"first":...}]`
/// (the shape `BridgeHost::app_log_packages` parses).
pub fn packages_json(stored: &[(String, String)]) -> String {
    let rows: Vec<Value> = packages(stored)
        .into_iter()
        .map(|(pkg, first)| json!({"pkg": pkg, "first": first}))
        .collect();
    org_json::to_string(&Value::Array(rows))
}

/// Platform ops `applog.get` / `applog.packages` / `applog.add` /
/// `applog.clear` implemented over the generic `prefs.*` ops, so the storage
/// logic is the Rust [`external_app_log`] module on Android and testable on
/// the host. `call` performs a synchronous platform op (`prefs.get` etc.).
/// Returns `None` when `op` is not an applog op.
pub fn platform_op_with<F>(op: &str, args: &Value, call: &mut F) -> Option<Value>
where
    F: FnMut(&str, &Value) -> Value,
{
    match op {
        "applog.get" => {
            let pkg = org_json::opt_str(args, "pkg");
            if pkg.is_empty() {
                return Some(Value::String("[]".to_string()));
            }
            let existing = match call("prefs.get", &json!({"name": PREFS, "key": pkg})) {
                Value::String(s) => Some(s),
                _ => None,
            };
            Some(Value::String(list_json(Some(&pkg), existing.as_deref())))
        }
        "applog.packages" => {
            let all = call("prefs.all", &json!({"name": PREFS}));
            let mut stored = Vec::new();
            if let Value::String(text) = all {
                if let Ok(Value::Object(map)) = crate::remote_json::parse(&text) {
                    for (k, v) in map {
                        let s = match v {
                            Value::String(s) => s,
                            other => org_json::java_to_string(&other),
                        };
                        stored.push((k, s));
                    }
                }
            } else if let Value::Object(map) = all {
                for (k, v) in map {
                    let s = match v {
                        Value::String(s) => s,
                        other => org_json::java_to_string(&other),
                    };
                    stored.push((k, s));
                }
            }
            Some(Value::String(packages_json(&stored)))
        }
        "applog.add" => {
            let pkg = org_json::opt_str(args, "pkg");
            let kind = org_json::opt_str(args, "kind");
            let detail = org_json::opt_str(args, "detail");
            if pkg.is_empty() || kind.is_empty() {
                return Some(Value::Null);
            }
            let existing = match call("prefs.get", &json!({"name": PREFS, "key": pkg})) {
                Value::String(s) => Some(s),
                _ => None,
            };
            if let Some(text) = add(
                Some(&pkg),
                existing.as_deref(),
                now_ms(),
                Some(&kind),
                Some(&detail),
            ) {
                let _ = call(
                    "prefs.put",
                    &json!({"name": PREFS, "key": pkg, "value": text}),
                );
            }
            Some(Value::Null)
        }
        "applog.clear" => {
            let pkg = org_json::opt_str(args, "pkg");
            if !pkg.is_empty() {
                let _ = call("prefs.remove", &json!({"name": PREFS, "key": pkg}));
            }
            Some(Value::Null)
        }
        _ => None,
    }
}

/// Same as [`platform_op_with`] over a closure that can fail (the JNI bridge
/// returns `null` for a failed platform call).
pub fn json_text_to_value(text: &str) -> Value {
    crate::remote_json::parse(text).unwrap_or(Value::String(text.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_appends_and_parses_broken_storage_as_empty() {
        assert_eq!(add(None, None, 1, Some("k"), None), None);
        assert_eq!(add(Some(""), None, 1, Some("k"), None), None);
        assert_eq!(add(Some("pkg"), None, 1, Some(""), None), None);
        assert_eq!(add(Some("pkg"), None, 1, None, None), None);

        let a = add(Some("com.example"), None, 1000, Some(K_CONNECTED), None).unwrap();
        assert_eq!(a, r#"[{"ts":1000,"k":"connected","d":""}]"#);
        // Garbage existing text starts a new array.
        let b = add(
            Some("com.example"),
            Some("{oops"),
            2000,
            Some(K_DISCONNECT),
            Some("bye"),
        )
        .unwrap();
        assert_eq!(b, r#"[{"ts":2000,"k":"disconnect","d":"bye"}]"#);
        // A JSON object (not array) also starts a new array.
        let c = add(Some("com.example"), Some("{}"), 3000, Some(K_REVOKED), None).unwrap();
        assert_eq!(c, r#"[{"ts":3000,"k":"revoked","d":""}]"#);

        let d = add(
            Some("p"),
            Some(&a),
            4000,
            Some(K_CONNECT_FAILED),
            Some("host down"),
        )
        .unwrap();
        assert_eq!(
            d,
            r#"[{"ts":1000,"k":"connected","d":""},{"ts":4000,"k":"connect_failed","d":"host down"}]"#
        );
    }

    #[test]
    fn detail_is_truncated_to_300_characters() {
        let long = "é".repeat(350);
        let out = add(Some("p"), None, 1, Some("k"), Some(&long)).unwrap();
        let arr = parse_array(Some(&out));
        let d = arr[0].get("d").unwrap().as_str().unwrap();
        assert_eq!(d.chars().count(), MAX_DETAIL);
        assert!(d.chars().all(|c| c == 'é'));
        // Under the limit stays untouched.
        let short = "x".repeat(300);
        let out = add(Some("p"), None, 1, Some("k"), Some(&short)).unwrap();
        assert_eq!(parse_array(Some(&out))[0]["d"].as_str().unwrap().len(), 300);
    }

    #[test]
    fn entries_are_capped_at_200_keeping_the_newest() {
        let mut stored: Option<String> = None;
        for i in 0..205 {
            stored = add(
                Some("p"),
                stored.as_deref(),
                i,
                Some(K_CONNECTED),
                Some(&i.to_string()),
            );
        }
        let arr = parse_array(stored.as_deref());
        assert_eq!(arr.len(), MAX_ENTRIES);
        assert_eq!(arr[0]["ts"], 5);
        assert_eq!(arr[0]["d"], "5");
        assert_eq!(arr[MAX_ENTRIES - 1]["ts"], 204);
    }

    #[test]
    fn list_is_newest_first_and_validates_pkg() {
        let stored = r#"[{"ts":1,"k":"a","d":""},{"ts":2,"k":"b","d":""}]"#;
        let items = list(Some("p"), Some(stored));
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["ts"], 2);
        assert_eq!(items[1]["ts"], 1);
        assert!(list(None, Some(stored)).is_empty());
        assert!(list(Some(""), Some(stored)).is_empty());
        assert!(list(Some("p"), None).is_empty());
        assert!(list(Some("p"), Some("nope")).is_empty());
        assert!(list(Some("p"), Some(r#"{"a":1}"#)).is_empty());

        assert!(clear(Some("p")));
        assert!(!clear(Some("")));
        assert!(!clear(None));
    }

    #[test]
    fn packages_report_first_entry_time() {
        let stored = vec![
            (
                "a".to_string(),
                r#"[{"ts":170,"k":"x"},{"ts":200,"k":"y"}]"#.to_string(),
            ),
            ("empty".to_string(), "[]".to_string()),
            ("broken".to_string(), "not json".to_string()),
            ("nofirst".to_string(), r#"[{"k":"x"}]"#.to_string()),
            ("notobj".to_string(), r#"["x"]"#.to_string()),
            ("strts".to_string(), r#"[{"ts":"55"}]"#.to_string()),
            ("obj".to_string(), r#"{"ts":9}"#.to_string()),
        ];
        assert_eq!(
            packages(&stored),
            vec![
                ("a".to_string(), 170),
                ("broken".to_string(), 0),
                ("nofirst".to_string(), 0),
                ("notobj".to_string(), 0),
                ("strts".to_string(), 55),
                ("obj".to_string(), 0),
            ]
        );
    }

    #[test]
    fn platform_ops_store_lists_and_clear_over_prefs() {
        use std::collections::HashMap;
        let mut prefs: HashMap<String, String> = HashMap::new();
        let mut call = |op: &str, args: &Value| -> Value {
            let name = org_json::opt_str(args, "name");
            let key = org_json::opt_str(args, "key");
            match op {
                "prefs.get" => prefs
                    .get(&format!("{name}:{key}"))
                    .map(|s| Value::String(s.clone()))
                    .unwrap_or(Value::Null),
                "prefs.put" => {
                    prefs.insert(format!("{name}:{key}"), org_json::opt_str(args, "value"));
                    Value::Null
                }
                "prefs.remove" => {
                    prefs.remove(&format!("{name}:{key}"));
                    Value::Null
                }
                "prefs.all" => {
                    let mut m = Map::new();
                    for (k, v) in &prefs {
                        if let Some(rest) = k.strip_prefix(&format!("{name}:")) {
                            m.insert(rest.to_string(), Value::String(v.clone()));
                        }
                    }
                    Value::String(org_json::to_string(&Value::Object(m)))
                }
                _ => Value::Null,
            }
        };
        // Not an applog op -> None.
        assert!(platform_op_with("prefs.get", &json!({}), &mut call).is_none());
        // Empty package -> "[]" without touching prefs.
        assert_eq!(
            platform_op_with("applog.get", &json!({}), &mut call).unwrap(),
            Value::String("[]".into())
        );
        // Add two entries, list newest first.
        platform_op_with(
            "applog.add",
            &json!({"pkg": "com.a", "kind": "connected", "detail": "x"}),
            &mut call,
        );
        platform_op_with(
            "applog.add",
            &json!({"pkg": "com.a", "kind": "disconnect", "detail": ""}),
            &mut call,
        );
        let got = platform_op_with("applog.get", &json!({"pkg": "com.a"}), &mut call).unwrap();
        let Value::String(text) = got else {
            panic!("expected string");
        };
        let arr: Vec<Value> = serde_json::from_str(&text).unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["k"], "disconnect");
        assert_eq!(arr[1]["k"], "connected");
        assert!(arr[0]["ts"].as_i64().unwrap() > 0);

        // packages -> [{pkg, first}]
        let pkgs = platform_op_with("applog.packages", &json!({}), &mut call).unwrap();
        let Value::String(text) = pkgs else {
            panic!("expected string");
        };
        let rows: Vec<Value> = serde_json::from_str(&text).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["pkg"], "com.a");
        assert!(rows[0]["first"].as_i64().unwrap() > 0);

        // Invalid add ignored; clear removes.
        platform_op_with(
            "applog.add",
            &json!({"pkg": "com.a", "kind": "", "detail": ""}),
            &mut call,
        );
        platform_op_with("applog.clear", &json!({"pkg": "com.a"}), &mut call);
        assert_eq!(
            platform_op_with("applog.get", &json!({"pkg": "com.a"}), &mut call).unwrap(),
            Value::String("[]".into())
        );
        // list_json/packages_json shapes.
        assert_eq!(
            packages_json(&[("a".into(), r#"[{"ts":5,"k":"x"}]"#.into())]),
            r#"[{"pkg":"a","first":5}]"#
        );
    }
}
