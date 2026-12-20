//! Port of `MiniJson.java`: the tiny strict JSON reader/writer shared by the
//! Android app and the remote WebUI server.
//!
//! * Objects preserve insertion order (the workspace `serde_json` has
//!   `preserve_order` enabled, so `Map` is insertion-ordered).
//! * The reader is strict and reports the same messages/positions as the Java
//!   code: nesting is limited to 32 levels, strings reject raw control
//!   characters, integers that do not fit in an `i64` are rejected, and
//!   trailing data is an error.
//! * The writer emits compact JSON like `MiniJson.write`: `<` is escaped as
//!   `\u003c` (never close a `<script>` by accident), control characters and
//!   U+2028/U+2029 are `\uXXXX`, and doubles use Java's `Double.toString`
//!   presentation (`1.0`, `1.0E7`).

use serde_json::{Map, Number, Value};

/// `MiniJson.ParseException`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

/// `MiniJson.parse`: never accepts null input (callers have `&str`).
pub fn parse(text: &str) -> Result<Value, ParseError> {
    let units: Vec<u16> = text.encode_utf16().collect();
    let mut j = Parser { s: &units, p: 0 };
    j.ws();
    let v = j.value(0)?;
    j.ws();
    if j.p != j.s.len() {
        return Err(ParseError(format!("trailing data at {}", j.p)));
    }
    Ok(v)
}

/// `MiniJson.parseObject`: parses a value and requires a JSON object.
pub fn parse_object(text: &str) -> Result<Map<String, Value>, ParseError> {
    match parse(text)? {
        Value::Object(m) => Ok(m),
        _ => Err(ParseError("JSON object expected".to_string())),
    }
}

const MAX_DEPTH: usize = 32;

struct Parser<'a> {
    s: &'a [u16],
    p: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.p < self.s.len() {
            let c = self.s[self.p];
            if c == 0x20 || c == 0x09 || c == 0x0a || c == 0x0d {
                self.p += 1;
            } else {
                break;
            }
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, ParseError> {
        if depth > MAX_DEPTH {
            return Err(ParseError("too deep".to_string()));
        }
        if self.p >= self.s.len() {
            return Err(ParseError("unexpected end".to_string()));
        }
        let c = self.s[self.p];
        if c == b'{' as u16 {
            self.object(depth)
        } else if c == b'[' as u16 {
            self.array(depth)
        } else if c == b'"' as u16 {
            self.string().map(Value::String)
        } else if c == b't' as u16 {
            self.lit("true")?;
            Ok(Value::Bool(true))
        } else if c == b'f' as u16 {
            self.lit("false")?;
            Ok(Value::Bool(false))
        } else if c == b'n' as u16 {
            self.lit("null")?;
            Ok(Value::Null)
        } else {
            self.number()
        }
    }

    fn lit(&mut self, w: &str) -> Result<(), ParseError> {
        let bytes = w.as_bytes();
        let ok = self.p + bytes.len() <= self.s.len()
            && self.s[self.p..self.p + bytes.len()]
                .iter()
                .zip(bytes)
                .all(|(a, b)| *a == *b as u16);
        if !ok {
            return Err(ParseError(format!("bad literal at {}", self.p)));
        }
        self.p += bytes.len();
        Ok(())
    }

    fn object(&mut self, depth: usize) -> Result<Value, ParseError> {
        let mut m = Map::new();
        self.p += 1;
        self.ws();
        if self.p < self.s.len() && self.s[self.p] == b'}' as u16 {
            self.p += 1;
            return Ok(Value::Object(m));
        }
        loop {
            self.ws();
            if self.p >= self.s.len() || self.s[self.p] != b'"' as u16 {
                return Err(ParseError(format!("key expected at {}", self.p)));
            }
            let k = self.string()?;
            self.ws();
            if self.p >= self.s.len() || self.s[self.p] != b':' as u16 {
                return Err(ParseError(format!("':' expected at {}", self.p)));
            }
            self.p += 1;
            self.ws();
            let v = self.value(depth + 1)?;
            m.insert(k, v);
            self.ws();
            if self.p >= self.s.len() {
                return Err(ParseError("unexpected end".to_string()));
            }
            let c = self.s[self.p];
            self.p += 1;
            if c == b'}' as u16 {
                return Ok(Value::Object(m));
            }
            if c != b',' as u16 {
                return Err(ParseError(format!("',' expected at {}", self.p - 1)));
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, ParseError> {
        let mut l = Vec::new();
        self.p += 1;
        self.ws();
        if self.p < self.s.len() && self.s[self.p] == b']' as u16 {
            self.p += 1;
            return Ok(Value::Array(l));
        }
        loop {
            self.ws();
            l.push(self.value(depth + 1)?);
            self.ws();
            if self.p >= self.s.len() {
                return Err(ParseError("unexpected end".to_string()));
            }
            let c = self.s[self.p];
            self.p += 1;
            if c == b']' as u16 {
                return Ok(Value::Array(l));
            }
            if c != b',' as u16 {
                return Err(ParseError(format!("',' expected at {}", self.p - 1)));
            }
        }
    }

    fn string(&mut self) -> Result<String, ParseError> {
        let mut b: Vec<u16> = Vec::new();
        self.p += 1;
        while self.p < self.s.len() {
            let c = self.s[self.p];
            self.p += 1;
            if c == b'"' as u16 {
                return Ok(String::from_utf16_lossy(&b));
            }
            if c < 0x20 {
                return Err(ParseError("control character in string".to_string()));
            }
            if c != b'\\' as u16 {
                b.push(c);
                continue;
            }
            if self.p >= self.s.len() {
                break;
            }
            let e = self.s[self.p];
            self.p += 1;
            match e {
                0x22 => b.push(0x22), // "
                0x5c => b.push(0x5c), // \
                0x2f => b.push(0x2f), // /
                0x62 => b.push(0x08), // b
                0x66 => b.push(0x0c), // f
                0x6e => b.push(0x0a), // n
                0x72 => b.push(0x0d), // r
                0x74 => b.push(0x09), // t
                0x75 => {
                    // u: Java Integer.parseInt(substring(p, p+4), 16), cast to char
                    if self.p + 4 > self.s.len() {
                        return Err(ParseError("bad \\u escape".to_string()));
                    }
                    let hex: String = String::from_utf16_lossy(&self.s[self.p..self.p + 4]);
                    let v = i32::from_str_radix(&hex, 16)
                        .map_err(|_| ParseError("bad \\u escape".to_string()))?;
                    b.push(v as u16);
                    self.p += 4;
                }
                _ => return Err(ParseError("bad escape".to_string())),
            }
        }
        Err(ParseError("unterminated string".to_string()))
    }

    fn number(&mut self) -> Result<Value, ParseError> {
        let st = self.p;
        if self.p < self.s.len() && self.s[self.p] == b'-' as u16 {
            self.p += 1;
        }
        while self.p < self.s.len() {
            let c = self.s[self.p];
            let is_num = matches!(c, 0x30..=0x39 | 0x2e | 0x65 | 0x45 | 0x2b | 0x2d);
            if !is_num {
                break;
            }
            self.p += 1;
        }
        let t = String::from_utf16_lossy(&self.s[st..self.p]);
        if t.is_empty() || t == "-" {
            return Err(ParseError(format!("unexpected character at {st}")));
        }
        if !t.contains('.') && !t.contains('e') && !t.contains('E') {
            return match t.parse::<i64>() {
                Ok(v) => Ok(Value::Number(Number::from(v))),
                Err(_) => Err(ParseError(format!("bad number at {st}"))),
            };
        }
        match t.parse::<f64>() {
            Ok(d) if d.is_finite() => Ok(Number::from_f64(d)
                .map(Value::Number)
                .unwrap_or(Value::Null)),
            // Java Double.parseDouble("1e999") is Infinity; MiniJson.write
            // turns non-finite numbers into null.
            Ok(_) => Ok(Value::Null),
            Err(_) => Err(ParseError(format!("bad number at {st}"))),
        }
    }
}

// ------------------------------------------------------------------ writer

/// `MiniJson.write`.
pub fn write(v: &Value) -> String {
    let mut b = String::new();
    write_into(&mut b, v);
    b
}

fn write_into(b: &mut String, v: &Value) {
    match v {
        Value::Null => b.push_str("null"),
        Value::Bool(true) => b.push_str("true"),
        Value::Bool(false) => b.push_str("false"),
        Value::String(s) => quote(s, b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                b.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                b.push_str(&u.to_string());
            } else if let Some(d) = n.as_f64() {
                b.push_str(&java_double_to_string(d));
            } else {
                b.push_str("null");
            }
        }
        Value::Array(items) => {
            b.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    b.push(',');
                }
                write_into(b, item);
            }
            b.push(']');
        }
        Value::Object(m) => {
            b.push('{');
            let mut first = true;
            for (k, val) in m {
                if !first {
                    b.push(',');
                }
                first = false;
                quote(k, b);
                b.push(':');
                write_into(b, val);
            }
            b.push('}');
        }
    }
}

/// `MiniJson.quote`.
pub fn quote(s: &str, b: &mut String) {
    b.push('"');
    for c in s.chars() {
        match c {
            '"' => b.push_str("\\\""),
            '\\' => b.push_str("\\\\"),
            '\n' => b.push_str("\\n"),
            '\r' => b.push_str("\\r"),
            '\t' => b.push_str("\\t"),
            '\u{08}' => b.push_str("\\b"),
            '\u{0c}' => b.push_str("\\f"),
            '<' => b.push_str("\\u003c"),
            c if (c as u32) < 0x20 || c == '\u{2028}' || c == '\u{2029}' => {
                use std::fmt::Write as _;
                let _ = write!(b, "\\u{:04x}", c as u32);
            }
            c => b.push(c),
        }
    }
    b.push('"');
}

/// Java `Double.toString` presentation of a double; non-finite numbers are
/// written as `null` by `MiniJson.write`.
pub fn java_double_to_string(d: f64) -> String {
    if d.is_nan() || d.is_infinite() {
        return "null".to_string();
    }
    if d == 0.0 {
        return if d.is_sign_negative() {
            "-0.0".to_string()
        } else {
            "0.0".to_string()
        };
    }
    let abs = d.abs();
    if (1e-3..1e7).contains(&abs) {
        let mut s = format!("{d}");
        if !s.contains('.') {
            s.push_str(".0");
        }
        s
    } else {
        let s = format!("{d:E}");
        let (mant, exp) = s.split_once('E').unwrap_or((&s, "0"));
        let mant = if mant.contains('.') {
            mant.to_string()
        } else {
            format!("{mant}.0")
        };
        format!("{mant}E{exp}")
    }
}

/// Java `Number.longValue()` for a JSON number (`Double` truncates toward zero
/// with saturating casts, `Long` is used as is).
pub fn number_to_long(n: &Number) -> i64 {
    if let Some(i) = n.as_i64() {
        i
    } else if let Some(u) = n.as_u64() {
        u as i64
    } else {
        n.as_f64().unwrap_or(0.0) as i64
    }
}

/// Builds an insertion-ordered JSON object from alternating key/value pairs,
/// like `MiniJson.obj`.
#[macro_export]
macro_rules! mv_obj {
    ( $( $k:expr => $v:expr ),* $(,)? ) => {{
        let mut m = serde_json::Map::new();
        $( m.insert(($k).to_string(), serde_json::Value::from($v)); )*
        serde_json::Value::Object(m)
    }};
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_scalars_objects_and_preserves_order() {
        let v = parse(r#"{"b":1,"a":[true,false,null,"x\n\u0041"],"c":-2.5}"#).unwrap();
        assert_eq!(
            write(&v),
            r#"{"b":1,"a":[true,false,null,"x\nA"],"c":-2.5}"#
        );
        let o = parse_object(r#"{"ok":true}"#).unwrap();
        assert_eq!(o.get("ok"), Some(&Value::Bool(true)));
        // duplicate key replaces in place like LinkedHashMap.put
        let dup = parse(r#"{"a":1,"b":2,"a":3}"#).unwrap();
        assert_eq!(write(&dup), r#"{"a":3,"b":2}"#);
    }

    #[test]
    fn parse_errors_match_minijson_messages() {
        assert_eq!(parse("").unwrap_err().0, "unexpected end");
        assert_eq!(parse("{").unwrap_err().0, "key expected at 1");
        assert_eq!(parse("[1,").unwrap_err().0, "unexpected end");
        assert_eq!(parse("[]").unwrap(), json!([]));
        assert_eq!(parse_object("[]").unwrap_err().0, "JSON object expected");
        assert_eq!(parse("1 2").unwrap_err().0, "trailing data at 2");
        assert_eq!(parse("tru").unwrap_err().0, "bad literal at 0");
        assert_eq!(parse("x").unwrap_err().0, "unexpected character at 0");
        assert_eq!(parse("-").unwrap_err().0, "unexpected character at 0");
        assert_eq!(parse("1e").unwrap_err().0, "bad number at 0");
        assert_eq!(parse("{a:1}").unwrap_err().0, "key expected at 1");
        assert_eq!(parse(r#"{"a" 1}"#).unwrap_err().0, "':' expected at 5");
        assert_eq!(parse(r#"{"a":1 x}"#).unwrap_err().0, "',' expected at 7");
        assert_eq!(parse("[1 2]").unwrap_err().0, "',' expected at 3");
        assert_eq!(
            parse("\"a\u{1}\"").unwrap_err().0,
            "control character in string"
        );
        assert_eq!(parse("\"abc").unwrap_err().0, "unterminated string");
        assert_eq!(parse(r#""\q""#).unwrap_err().0, "bad escape");
        assert_eq!(parse(r#""\u12""#).unwrap_err().0, "bad \\u escape");
        assert_eq!(parse(r#""\u12zz""#).unwrap_err().0, "bad \\u escape");
        assert_eq!(parse(&"[".repeat(34)).unwrap_err().0, "too deep");
    }

    #[test]
    fn writer_escapes_like_minijson() {
        assert_eq!(
            write(&json!(
                "a<b>c&d\"e\\f\n\r\t\u{08}\u{0c}\u{1}\u{2028}\u{2029}"
            )),
            "\"a\\u003cb>c&d\\\"e\\\\f\\n\\r\\t\\b\\f\\u0001\\u2028\\u2029\""
        );
        assert_eq!(write(&json!({"k": [1, 2.5, 1.0]})), r#"{"k":[1,2.5,1.0]}"#);
        assert_eq!(java_double_to_string(1.0), "1.0");
        assert_eq!(java_double_to_string(-0.0), "-0.0");
        assert_eq!(java_double_to_string(12.5), "12.5");
        assert_eq!(java_double_to_string(0.001), "0.001");
        assert_eq!(java_double_to_string(1e7), "1.0E7");
        assert_eq!(java_double_to_string(1.25e20), "1.25E20");
        assert_eq!(java_double_to_string(1e-7), "1.0E-7");
        assert_eq!(java_double_to_string(f64::NAN), "null");
    }

    #[test]
    fn unicode_escapes_and_surrogate_pairs() {
        let v = parse(r#""\ud83d\ude00""#).unwrap();
        assert_eq!(v, Value::String("😀".to_string()));
        assert_eq!(write(&v), "\"😀\"");
        // non-BMP characters count as two UTF-16 units for error positions
        assert_eq!(parse("\"😀\" x").unwrap_err().0, "trailing data at 5");
    }

    #[test]
    fn number_long_from_double() {
        assert_eq!(number_to_long(&Number::from(42)), 42);
        assert_eq!(number_to_long(&Number::from_f64(42.9).unwrap()), 42);
        assert_eq!(number_to_long(&Number::from_f64(-42.9).unwrap()), -42);
        assert_eq!(number_to_long(&Number::from_f64(1e30).unwrap()), i64::MAX);
        assert_eq!(number_to_long(&Number::from_f64(-1e30).unwrap()), i64::MIN);
    }
}
