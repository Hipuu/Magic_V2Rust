//! Small helpers reproducing the Android `org.json` accessors the ported Java
//! classes rely on (`optString`, `optInt`, `optLong`, `optBoolean`,
//! `optJSONObject`, `optJSONArray`, `toString()`, `toString(indent)`).
//!
//! Values are `serde_json::Value` with the workspace's `preserve_order`
//! feature, so object key order is insertion order like Android's
//! `LinkedHashMap`-backed `JSONObject`. Parsing uses the strict
//! [`crate::remote_json`] reader; `org.json`'s lenient extra syntax (single
//! quotes, unquoted names, trailing commas) is not accepted, which is fine for
//! the machine-written files handled here.

use serde_json::{Map, Number, Value};

/// `JSONObject.optString(name, fallback)`: strings are returned as is, other
/// non-null values through `JSON.toString`, `null`/missing -> `fallback`.
pub fn opt_string(v: &Value, key: &str, fallback: &str) -> String {
    match v.get(key) {
        None | Some(Value::Null) => fallback.to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => java_to_string(other),
    }
}

/// `JSONObject.optString(name)` (fallback `""`).
pub fn opt_str(v: &Value, key: &str) -> String {
    opt_string(v, key, "")
}

/// `String.valueOf(value)` for a JSON value (`JSONObject.toString` for
/// containers, raw text for strings).
pub fn java_to_string(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => number_to_string(n),
        Value::String(s) => s.clone(),
        other => to_string(other),
    }
}

fn number_to_string(n: &Number) -> String {
    if let Some(i) = n.as_i64() {
        i.to_string()
    } else if let Some(u) = n.as_u64() {
        u.to_string()
    } else if let Some(f) = n.as_f64() {
        crate::remote_json::java_double_to_string(f)
    } else {
        "null".to_string()
    }
}

fn number_to_long_i64(n: &Number) -> i64 {
    crate::remote_json::number_to_long(n)
}

/// `JSONObject.optInt(name, fallback)`: numbers truncate toward zero, strings
/// are parsed with `Integer.valueOf` (no trimming), anything else -> fallback.
pub fn opt_int(v: &Value, key: &str, fallback: i64) -> i64 {
    match v.get(key) {
        Some(Value::Number(n)) => number_to_long_i64(n),
        Some(Value::String(s)) => s.parse::<i32>().map(i64::from).unwrap_or(fallback),
        _ => fallback,
    }
}

/// `JSONObject.optLong(name, fallback)`: numbers truncate toward zero, strings
/// are parsed with `Long.valueOf` (no trimming), anything else -> fallback.
pub fn opt_long(v: &Value, key: &str, fallback: i64) -> i64 {
    match v.get(key) {
        Some(Value::Number(n)) => number_to_long_i64(n),
        Some(Value::String(s)) => s.parse::<i64>().unwrap_or(fallback),
        _ => fallback,
    }
}

/// `JSONObject.optBoolean(name, fallback)`: `Boolean` as is, strings
/// `"true"`/`"false"` case-insensitively, anything else -> fallback.
pub fn opt_bool(v: &Value, key: &str, fallback: bool) -> bool {
    match v.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) if s.eq_ignore_ascii_case("true") => true,
        Some(Value::String(s)) if s.eq_ignore_ascii_case("false") => false,
        _ => fallback,
    }
}

/// `JSONObject.optJSONObject(name)`.
pub fn opt_object<'a>(v: &'a Value, key: &str) -> Option<&'a Map<String, Value>> {
    match v.get(key) {
        Some(Value::Object(m)) => Some(m),
        _ => None,
    }
}

/// `JSONObject.optJSONArray(name)`.
pub fn opt_array<'a>(v: &'a Value, key: &str) -> Option<&'a Vec<Value>> {
    match v.get(key) {
        Some(Value::Array(a)) => Some(a),
        _ => None,
    }
}

/// `JSONObject.toString()`: compact JSON.
pub fn to_string(v: &Value) -> String {
    serde_json::to_string(v).unwrap_or_default()
}

/// `JSONObject.toString(indent)`: two-space pretty JSON.
pub fn to_string_pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn opt_accessors_follow_org_json_rules() {
        let v = json!({
            "s": "x", "n": 12, "d": 150.9, "b": true,
            "sn": "42", "sb": "true", "bad": " 42", "nil": null,
            "arr": [1, 2], "obj": {"k": 1}
        });
        assert_eq!(opt_string(&v, "s", "f"), "x");
        assert_eq!(opt_string(&v, "n", "f"), "12");
        assert_eq!(opt_string(&v, "b", "f"), "true");
        assert_eq!(opt_string(&v, "arr", "f"), "[1,2]");
        assert_eq!(opt_string(&v, "nil", "f"), "f");
        assert_eq!(opt_string(&v, "missing", "f"), "f");
        assert_eq!(opt_int(&v, "n", 5), 12);
        assert_eq!(opt_int(&v, "d", 5), 150);
        assert_eq!(opt_int(&v, "sn", 5), 42);
        assert_eq!(opt_int(&v, "bad", 5), 5);
        assert_eq!(opt_int(&v, "b", 5), 5);
        assert_eq!(opt_long(&v, "sn", 5), 42);
        assert_eq!(opt_long(&v, "bad", 5), 5);
        assert!(opt_bool(&v, "sb", false));
        assert!(opt_bool(&v, "missing", true));
        // Numbers are not booleans in org.json: the fallback is returned.
        assert!(opt_bool(&v, "n", true));
        assert!(!opt_bool(&v, "n", false));
        assert!(opt_object(&v, "obj").is_some());
        assert!(opt_object(&v, "arr").is_none());
        assert_eq!(opt_array(&v, "arr").map(Vec::len), Some(2));
        assert_eq!(to_string(&json!({"a": 1, "b": [2]})), r#"{"a":1,"b":[2]}"#);
        assert!(to_string_pretty(&json!({"a": 1})).contains("\n  \"a\": 1\n"));
    }
}
