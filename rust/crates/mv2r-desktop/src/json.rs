//! JSON encoding compatible with Go's `encoding/json` (sorted object keys,
//! compact and two-space indented forms, HTML-safe escaping) and a small
//! Go-style string quoting helper for the few places where the original
//! formats an error with `%q` or `json.Marshal`.

use serde_json::Value;

/// Serialize `value` the way Go marshals a `map[string]any`: object keys are
/// sorted bytewise (same as Go string ordering), strings escape `<`, `>`, `&`
/// and U+2028/U+2029, and numbers use their shortest representation.
pub fn go_marshal(value: &Value, pretty: bool) -> String {
    let mut out = String::new();
    write_value(value, pretty, 0, &mut out);
    out
}

pub fn go_marshal_compact(value: &Value) -> String {
    go_marshal(value, false)
}

pub fn go_marshal_pretty(value: &Value) -> String {
    go_marshal(value, true)
}

fn write_value(value: &Value, pretty: bool, depth: usize, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => write_go_string(s, out),
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if pretty {
                    out.push('\n');
                    push_indent(depth + 1, out);
                }
                write_value(item, pretty, depth + 1, out);
            }
            if pretty {
                out.push('\n');
                push_indent(depth, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if pretty {
                    out.push('\n');
                    push_indent(depth + 1, out);
                }
                write_go_string(key, out);
                out.push(':');
                if pretty {
                    out.push(' ');
                }
                write_value(&map[*key], pretty, depth + 1, out);
            }
            if pretty {
                out.push('\n');
                push_indent(depth, out);
            }
            out.push('}');
        }
    }
}

fn push_indent(depth: usize, out: &mut String) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

/// A single JSON string literal encoded like Go's `encoding/json` (HTML-safe
/// escaping, same control-character escapes).
pub fn go_marshal_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    write_go_string(s, &mut out);
    out
}

fn write_go_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Go's `strconv.Quote` (used by `%q` in `fmt.Sprintf`). Error messages and
/// names are normally printable ASCII; non-ASCII printable characters are
/// kept and controls are escaped.
pub fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{07}' => out.push_str("\\a"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0b}' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn compact_sorts_keys_recursively() {
        let v = json!({"ok": true, "code": 0, "nested": {"b": 1, "a": [true, "x"]}});
        assert_eq!(
            go_marshal_compact(&v),
            r#"{"code":0,"nested":{"a":[true,"x"],"b":1},"ok":true}"#
        );
    }

    #[test]
    fn pretty_matches_go_marshal_indent() {
        let v =
            json!({"inbounds": [{"tag": "tun-in", "protocol": "tun"}], "empty": {}, "list": []});
        let text = go_marshal_pretty(&v);
        assert_eq!(
            text,
            "{\n  \"empty\": {},\n  \"inbounds\": [\n    {\n      \"protocol\": \"tun\",\n      \"tag\": \"tun-in\"\n    }\n  ],\n  \"list\": []\n}"
        );
        assert!(!text.ends_with('\n'));
    }

    #[test]
    fn string_escapes_like_go_html_safe_json() {
        let v = json!("a<b>&\"\\\n\u{2028}é");
        assert_eq!(
            go_marshal_compact(&v),
            r#""a\u003cb\u003e\u0026\"\\\n\u2028é""#
        );
    }

    #[test]
    fn control_chars_are_u00xx() {
        let v = json!("\u{01}\u{1f}");
        assert_eq!(go_marshal_compact(&v), r#""\u0001\u001f""#);
    }

    #[test]
    fn go_quote_escapes_like_strconv() {
        assert_eq!(go_quote("plain"), "\"plain\"");
        assert_eq!(go_quote("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(go_quote("a\nb\tc"), "\"a\\nb\\tc\"");
        assert_eq!(go_quote("\u{01}"), "\"\\x01\"");
    }
}
