//! Execution-planning glue of `HttpBridge.java` on top of
//! [`crate::remote_net`] (the URL/SSRF/SOCKS validation ported earlier):
//!
//! * [`plan_request`] — turns the `ksu.httpRequest` / `ksu.httpDownload`
//!   options JSON into the clamped [`HttpRequestPlan`], the POST payload, the
//!   request headers (`Connection: close`, `User-Agent: curl/8.5.0`, then the
//!   validated custom headers) and the `encoding`/size limits. Downloads use
//!   the larger 256 MB body cap.
//! * [`redirect_step`] — the redirect loop rule of `HttpBridge.run`: status
//!   301/302/303/307/308 with a `Location` header and a non-POST method and
//!   `maxRedirects > 0`; the hop limit counts followed redirects and fails
//!   with `"too many redirects"`; the target is re-checked with
//!   `checkedUrl` (`remote_net::check_http_url`) against the current URL.
//! * [`finish_response`] / [`fail_reply`] — the exact result meta JSON field
//!   order (`status`, `finalUrl`, `ttfbMs`, `userinfo` (<= 512 chars),
//!   `size`, `totalMs`, `ok`, `error`) and body encoding (text UTF-8 or
//!   base64, or the download path).
//!
//! The socket/HTTP I/O itself (TLS, SOCKS proxy, timeouts) stays behind the
//! platform HTTP engine; every decision the Java code makes around it is
//! here and host-tested.

use crate::org_json;
use crate::remote_json;
use crate::remote_net::{self, HttpRequestPlan};
use base64::Engine as _;
use serde_json::{Map, Value};
use std::net::IpAddr;
use url::Url;

pub const DEFAULT_UA: &str = "curl/8.5.0";
pub const DEF_TIMEOUT_MS: i64 = 15_000;
pub const MAX_TIMEOUT_MS: i64 = 600_000;
pub const DEF_CONNECT_TIMEOUT_MS: i64 = 15_000;
pub const DEF_MAX_REDIRECTS: i64 = 3;
pub const DEF_MAX_BYTES: i64 = 4 << 20;
pub const MAX_MEM_BYTES: i64 = 16 << 20;
pub const MAX_DL_BYTES: i64 = 256 << 20;
/// `HttpBridge` userinfo header length cap.
pub const MAX_USERINFO: usize = 512;

pub const ERR_BAD_OPTIONS: &str = "bad options";
pub const ERR_UNSUPPORTED_METHOD: &str = "unsupported method";
pub const ERR_NO_SCHEME: &str = "no scheme allowed";
pub const ERR_TOO_MANY_REDIRECTS: &str = "too many redirects";

/// `HttpBridge.Reply`: `code` 0 = ok, 1 = failed; `body` is the response body
/// (or the download path); `meta` is the JSON meta text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpReply {
    pub code: i32,
    pub body: String,
    pub meta: String,
}

/// Everything `HttpBridge.run` decides before / while opening the connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedRequest {
    pub plan: HttpRequestPlan,
    /// POST body as UTF-8 bytes (`None` for GET/HEAD).
    pub payload: Option<Vec<u8>>,
    /// Headers to set on the connection in order: `Connection: close`,
    /// `User-Agent: curl/8.5.0`, then custom headers.
    pub headers: Vec<(String, String)>,
    /// `encoding == "base64"`.
    pub b64: bool,
    /// Effective response size cap (in-memory or download).
    pub max_bytes: i64,
    /// Whether the body goes to a file (download mode).
    pub download: bool,
}

/// `HttpBridge.run` options validation for a request (`download == false`) or
/// a download (`download == true`, 256 MB default cap).
pub fn plan_request(
    options_json: Option<&str>,
    download: bool,
    resolver: &dyn Fn(&str) -> Vec<IpAddr>,
) -> Result<PlannedRequest, String> {
    let text = match options_json {
        Some(s) if !s.is_empty() => s,
        _ => "{}",
    };
    let parsed: Value = remote_json::parse(text).map_err(|_| ERR_BAD_OPTIONS.to_string())?;
    if !parsed.is_object() {
        return Err(ERR_BAD_OPTIONS.to_string());
    }
    let mut plan = remote_net::validate_http_options(text, resolver)?;
    // HttpBridge uses `o.optLong("maxBytes", default)` clamped per mode; the
    // remote_net plan uses the in-memory cap, so recompute for downloads.
    let max_bytes = if download {
        let v = org_json::opt_long(&parsed, "maxBytes", MAX_DL_BYTES);
        v.clamp(1, MAX_DL_BYTES)
    } else {
        plan.max_bytes
    };
    plan.max_bytes = max_bytes;
    let payload = if plan.method == "POST" {
        Some(plan.body.clone().unwrap_or_default().into_bytes())
    } else {
        None
    };
    let mut headers = Vec::with_capacity(plan.headers.len() + 2);
    headers.push(("Connection".to_string(), "close".to_string()));
    headers.push(("User-Agent".to_string(), DEFAULT_UA.to_string()));
    headers.extend(plan.headers.iter().cloned());
    let b64 = plan.encoding == "base64";
    Ok(PlannedRequest {
        plan,
        payload,
        headers,
        b64,
        max_bytes,
        download,
    })
}

/// `HttpBridge.run` redirect handling for one response (`hop` starts at 0).
#[allow(clippy::too_many_arguments)]
pub fn redirect_step(
    current: &Url,
    hop: i64,
    status: i32,
    location: Option<&str>,
    method: &str,
    max_redirects: i64,
    schemes: &[String],
    block_local: bool,
    via_proxy: bool,
    resolver: &dyn Fn(&str) -> Vec<IpAddr>,
) -> Result<Option<Url>, String> {
    let redirect = matches!(status, 301 | 302 | 303 | 307 | 308);
    let Some(loc) = location else {
        return Ok(None);
    };
    if !(redirect && method != "POST" && max_redirects > 0) {
        return Ok(None);
    }
    if hop >= max_redirects {
        return Err(ERR_TOO_MANY_REDIRECTS.to_string());
    }
    let loc = loc.trim_matches(|c: char| c <= ' ');
    let next = remote_net::check_http_url(
        Some(current),
        loc,
        schemes,
        block_local,
        via_proxy,
        resolver,
    )?;
    Ok(Some(next))
}

/// `HttpBridge.fail`: appends `ok:false`, `totalMs`, `error` to whatever the
/// meta already holds (in that order) and returns a failed reply.
pub fn fail_reply(meta: &mut Map<String, Value>, total_ms: i64, error: &str) -> HttpReply {
    meta.insert("ok".into(), Value::Bool(false));
    meta.insert("totalMs".into(), Value::from(total_ms));
    meta.insert("error".into(), Value::String(error.to_string()));
    HttpReply {
        code: 1,
        body: String::new(),
        meta: org_json::to_string(&Value::Object(meta.clone())),
    }
}

/// A failed reply with an empty meta carrying only the error.
pub fn fail_simple(total_ms: i64, error: &str) -> HttpReply {
    fail_reply(&mut Map::new(), total_ms, error)
}

/// The facts collected when response headers (and then the body) arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseFacts {
    pub status: i32,
    pub final_url: String,
    pub ttfb_ms: i64,
    pub userinfo: Option<String>,
    pub size: i64,
    pub total_ms: i64,
}

/// `HttpBridge.run` success/failure decision after the response was read:
/// fills the meta object (`status`, `finalUrl`, `ttfbMs`, optional
/// `userinfo` when not longer than 512 chars, then on error `ok/totalMs/error`
/// with `"HTTP <status>"`, or on success `size`, `totalMs`, `ok:true`), and
/// encodes the body (`dest_path` for downloads, base64 or UTF-8 text).
pub fn finish_response(
    facts: &ResponseFacts,
    fail_on_error: bool,
    b64: bool,
    body_bytes: &[u8],
    dest_path: Option<&str>,
) -> HttpReply {
    let mut meta = Map::new();
    meta.insert("status".into(), Value::from(facts.status));
    meta.insert("finalUrl".into(), Value::String(facts.final_url.clone()));
    meta.insert("ttfbMs".into(), Value::from(facts.ttfb_ms));
    if let Some(userinfo) = &facts.userinfo {
        if userinfo.chars().count() <= MAX_USERINFO {
            meta.insert(
                "userinfo".into(),
                Value::String(userinfo.trim_matches(|c: char| c <= ' ').to_string()),
            );
        }
    }
    if fail_on_error && facts.status >= 400 {
        return fail_reply(&mut meta, facts.total_ms, &format!("HTTP {}", facts.status));
    }
    meta.insert("size".into(), Value::from(facts.size));
    meta.insert("totalMs".into(), Value::from(facts.total_ms));
    meta.insert("ok".into(), Value::Bool(true));
    let body = if let Some(path) = dest_path {
        path.to_string()
    } else if b64 {
        base64::engine::general_purpose::STANDARD.encode(body_bytes)
    } else {
        String::from_utf8_lossy(body_bytes).into_owned()
    };
    HttpReply {
        code: 0,
        body,
        meta: org_json::to_string(&Value::Object(meta)),
    }
}

/// `HttpBridge` meta on a failure while a response was already being handled:
/// the meta object of [`finish_response`]'s first fields is kept by the glue
/// and passed to [`fail_reply`].
pub fn meta_with_headers(facts: &ResponseFacts) -> Map<String, Value> {
    let mut meta = Map::new();
    meta.insert("status".into(), Value::from(facts.status));
    meta.insert("finalUrl".into(), Value::String(facts.final_url.clone()));
    meta.insert("ttfbMs".into(), Value::from(facts.ttfb_ms));
    if let Some(userinfo) = &facts.userinfo {
        if userinfo.chars().count() <= MAX_USERINFO {
            meta.insert(
                "userinfo".into(),
                Value::String(userinfo.trim_matches(|c: char| c <= ' ').to_string()),
            );
        }
    }
    meta
}

/// `HttpBridge.download` file name: `dl_<Long.toHexString(random.nextLong)> + ".part"`
/// (unsigned 16-digit lower-case hex of the 64 random bits).
pub fn download_file_name(random_bits: u64) -> String {
    format!("dl_{random_bits:016x}.part")
}

/// Body text for an in-memory reply (`dest == null`).
pub fn encode_body(body_bytes: &[u8], b64: bool) -> String {
    if b64 {
        base64::engine::general_purpose::STANDARD.encode(body_bytes)
    } else {
        String::from_utf8_lossy(body_bytes).into_owned()
    }
}

/// Timeout clamping used by `HttpBridge.run`: `timeoutMs` 1s..10min,
/// `connectTimeoutMs` 1s..10min and never above the whole-request timeout.
pub fn clamp_timeouts(timeout_ms: i64, connect_timeout_ms: i64) -> (i64, i64) {
    let timeout = timeout_ms.clamp(1000, MAX_TIMEOUT_MS);
    let connect = connect_timeout_ms.clamp(1000, MAX_TIMEOUT_MS).min(timeout);
    (timeout, connect)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_dns(_h: &str) -> Vec<IpAddr> {
        Vec::new()
    }

    #[test]
    fn plan_request_defaults_and_headers() {
        let p = plan_request(Some(r#"{"url":"https://example.com/a b"}"#), false, &no_dns).unwrap();
        assert_eq!(p.plan.method, "GET");
        assert_eq!(p.plan.schemes, vec!["https"]);
        assert_eq!(p.plan.timeout_ms, 15_000);
        assert_eq!(p.plan.connect_timeout_ms, 15_000);
        assert_eq!(p.plan.max_redirects, 3);
        assert!(p.plan.fail_on_error);
        assert!(!p.plan.allow_insecure_tls);
        assert!(!p.b64);
        assert_eq!(p.plan.max_bytes, DEF_MAX_BYTES);
        assert_eq!(p.max_bytes, DEF_MAX_BYTES);
        assert!(!p.download);
        assert!(p.payload.is_none());
        assert_eq!(
            p.headers,
            vec![
                ("Connection".to_string(), "close".to_string()),
                ("User-Agent".to_string(), "curl/8.5.0".to_string()),
            ]
        );
        assert_eq!(p.plan.url.as_str(), "https://example.com/a%20b");
    }

    #[test]
    fn plan_request_post_payload_headers_encoding_and_clamps() {
        let opts = r#"{
            "url":"https://example.com/post","method":"post","body":"héllo",
            "headers":{"X-Test":"1","Bad Header":"x","X-CRLF":"a\r\nb","X-Num":7},
            "schemes":"http,https,ftp","timeoutMs":500,"connectTimeoutMs":900000,
            "maxRedirects":99,"failOnError":false,"allowInsecureTls":true,
            "encoding":"base64","maxBytes":99999999999
        }"#;
        let p = plan_request(Some(opts), false, &no_dns).unwrap();
        assert_eq!(p.plan.method, "POST");
        assert_eq!(p.plan.schemes, vec!["http", "https"]);
        assert_eq!(p.plan.timeout_ms, 1000);
        assert_eq!(p.plan.connect_timeout_ms, 1000);
        assert_eq!(p.plan.max_redirects, 10);
        assert!(!p.plan.fail_on_error);
        assert!(p.plan.allow_insecure_tls);
        assert!(p.b64);
        assert_eq!(p.max_bytes, MAX_MEM_BYTES);
        assert_eq!(p.payload.as_deref(), Some("héllo".as_bytes()));
        assert_eq!(
            p.headers,
            vec![
                ("Connection".to_string(), "close".to_string()),
                ("User-Agent".to_string(), "curl/8.5.0".to_string()),
                ("X-Test".to_string(), "1".to_string()),
            ]
        );

        // Download variant: default and max cap 256 MB.
        let d = plan_request(
            Some(r#"{"url":"https://example.com/file","maxBytes":"500000000"}"#),
            true,
            &no_dns,
        )
        .unwrap();
        assert!(d.download);
        assert_eq!(d.max_bytes, MAX_DL_BYTES);
        let d = plan_request(Some(r#"{"url":"https://example.com/file"}"#), true, &no_dns).unwrap();
        assert_eq!(d.max_bytes, MAX_DL_BYTES);
        let d = plan_request(
            Some(r#"{"url":"https://example.com/file","maxBytes":0}"#),
            true,
            &no_dns,
        )
        .unwrap();
        assert_eq!(d.max_bytes, 1);
        // In-memory cap clamps to 16 MB.
        let m = plan_request(
            Some(r#"{"url":"https://example.com/x","maxBytes":-5}"#),
            false,
            &no_dns,
        )
        .unwrap();
        assert_eq!(m.max_bytes, 1);
    }

    #[test]
    fn plan_request_error_strings() {
        assert_eq!(
            plan_request(Some("{oops"), false, &no_dns),
            Err("bad options".into())
        );
        assert_eq!(
            plan_request(Some("[1]"), false, &no_dns),
            Err("bad options".into())
        );
        assert_eq!(
            plan_request(
                Some(r#"{"url":"https://example.com","method":"DELETE"}"#),
                false,
                &no_dns
            ),
            Err("unsupported method".into())
        );
        assert_eq!(
            plan_request(
                Some(r#"{"url":"https://example.com","schemes":"ftp"}"#),
                false,
                &no_dns
            ),
            Err("no scheme allowed".into())
        );
        assert_eq!(
            plan_request(Some(r#"{"url":"http://example.com"}"#), false, &no_dns),
            Err("scheme not allowed: http".into())
        );
        assert_eq!(
            plan_request(Some(r#"{"url":"https://u:p@example.com"}"#), false, &no_dns),
            Err("credentials in the URL are not allowed".into())
        );
        assert_eq!(
            plan_request(
                Some(r#"{"url":"https://example.com","socks":"10.0.0.1:1080"}"#),
                false,
                &no_dns
            ),
            Err("invalid SOCKS address".into())
        );
        // Empty options: missing url -> "invalid URL" with empty-ish spec.
        assert_eq!(
            plan_request(None, false, &no_dns),
            Err("invalid URL".into())
        );
        assert_eq!(
            plan_request(Some(""), false, &no_dns),
            Err("invalid URL".into())
        );
    }

    #[test]
    fn redirect_step_rules() {
        let current = Url::parse("https://example.com/a/b?x=1").unwrap();
        let schemes = vec!["https".to_string()];
        // 301 with relative location, hop 0, max 3 -> follow resolved.
        let next = redirect_step(
            &current,
            0,
            301,
            Some(" /next "),
            "GET",
            3,
            &schemes,
            false,
            false,
            &no_dns,
        )
        .unwrap()
        .unwrap();
        assert_eq!(next.as_str(), "https://example.com/next");
        // 302/303/307/308 all redirect; other statuses do not.
        for st in [301, 302, 303, 307, 308] {
            assert!(redirect_step(
                &current,
                0,
                st,
                Some("https://example.com/x"),
                "HEAD",
                3,
                &schemes,
                false,
                false,
                &no_dns
            )
            .unwrap()
            .is_some());
        }
        assert!(redirect_step(
            &current,
            0,
            300,
            Some("https://example.com/x"),
            "GET",
            3,
            &schemes,
            false,
            false,
            &no_dns
        )
        .unwrap()
        .is_none());
        assert!(redirect_step(
            &current,
            0,
            200,
            Some("https://example.com/x"),
            "GET",
            3,
            &schemes,
            false,
            false,
            &no_dns
        )
        .unwrap()
        .is_none());
        // POST never follows; maxRedirects 0 or no location returns the 3xx as is.
        assert!(redirect_step(
            &current,
            0,
            302,
            Some("https://example.com/x"),
            "POST",
            3,
            &schemes,
            false,
            false,
            &no_dns
        )
        .unwrap()
        .is_none());
        assert!(redirect_step(
            &current,
            0,
            302,
            Some("https://example.com/x"),
            "GET",
            0,
            &schemes,
            false,
            false,
            &no_dns
        )
        .unwrap()
        .is_none());
        assert!(
            redirect_step(&current, 0, 302, None, "GET", 3, &schemes, false, false, &no_dns)
                .unwrap()
                .is_none()
        );
        // Hop limit: hop == maxRedirects -> "too many redirects" (only when it would follow).
        assert_eq!(
            redirect_step(
                &current,
                3,
                302,
                Some("https://example.com/x"),
                "GET",
                3,
                &schemes,
                false,
                false,
                &no_dns
            ),
            Err("too many redirects".into())
        );
        assert!(redirect_step(
            &current,
            2,
            302,
            Some("https://example.com/x"),
            "GET",
            3,
            &schemes,
            false,
            false,
            &no_dns
        )
        .unwrap()
        .is_some());
        assert!(
            redirect_step(&current, 5, 302, None, "GET", 3, &schemes, false, false, &no_dns)
                .unwrap()
                .is_none()
        );
        // Re-checked: scheme not allowed, credentials, local address.
        assert_eq!(
            redirect_step(
                &current,
                0,
                302,
                Some("http://example.com/"),
                "GET",
                3,
                &schemes,
                false,
                false,
                &no_dns
            ),
            Err("scheme not allowed: http".into())
        );
        assert_eq!(
            redirect_step(
                &current,
                0,
                302,
                Some("https://u@example.com/"),
                "GET",
                3,
                &schemes,
                false,
                false,
                &no_dns
            ),
            Err("credentials in the URL are not allowed".into())
        );
        assert_eq!(
            redirect_step(
                &current,
                0,
                302,
                Some("https://127.0.0.1/"),
                "GET",
                3,
                &schemes,
                true,
                false,
                &no_dns
            ),
            Err("local address not allowed".into())
        );
        // A relative location without spaces in the scheme is resolved against
        // the current URL (a path segment, not an error).
        let rel = redirect_step(
            &current,
            0,
            302,
            Some("next page"),
            "GET",
            3,
            &schemes,
            false,
            false,
            &no_dns,
        )
        .unwrap()
        .unwrap();
        assert_eq!(rel.as_str(), "https://example.com/a/next%20page");
        assert_eq!(
            redirect_step(
                &current,
                0,
                302,
                Some("https://[bad/"),
                "GET",
                3,
                &schemes,
                false,
                false,
                &no_dns
            ),
            Err("invalid URL".into())
        );
    }

    #[test]
    fn finish_response_meta_order_and_body_encoding() {
        let facts = ResponseFacts {
            status: 200,
            final_url: "https://example.com/final".into(),
            ttfb_ms: 123,
            userinfo: Some(" upload=1; download=2; total=3; expire=4 ".into()),
            size: 5,
            total_ms: 456,
        };
        let r = finish_response(&facts, true, false, b"h\xffi", None);
        assert_eq!(r.code, 0);
        assert_eq!(r.body, "h\u{fffd}i");
        assert_eq!(
            r.meta,
            r#"{"status":200,"finalUrl":"https://example.com/final","ttfbMs":123,"userinfo":"upload=1; download=2; total=3; expire=4","size":5,"totalMs":456,"ok":true}"#
        );
        // base64 body, no userinfo (too long), download path.
        let mut f2 = facts.clone();
        f2.userinfo = Some("x".repeat(513));
        let r = finish_response(&f2, true, true, b"hi\x00", None);
        assert_eq!(r.body, "aGkA");
        assert_eq!(
            r.meta,
            r#"{"status":200,"finalUrl":"https://example.com/final","ttfbMs":123,"size":5,"totalMs":456,"ok":true}"#
        );
        let r = finish_response(&facts, true, true, b"hi", Some("/cache/dl_x.part"));
        assert_eq!(r.body, "/cache/dl_x.part");
        // Exact 512-char userinfo is kept.
        let mut f3 = facts.clone();
        f3.userinfo = Some("y".repeat(512));
        assert!(finish_response(&f3, true, false, b"", None)
            .meta
            .contains("\"userinfo\":\"yyy"));

        // failOnError and status >= 400: headers in meta, then ok/totalMs/error.
        let f = ResponseFacts {
            status: 404,
            final_url: "https://example.com/missing".into(),
            ttfb_ms: 10,
            userinfo: None,
            size: 0,
            total_ms: 20,
        };
        let r = finish_response(&f, true, false, b"not found", None);
        assert_eq!(r.code, 1);
        assert_eq!(r.body, "");
        assert_eq!(
            r.meta,
            r#"{"status":404,"finalUrl":"https://example.com/missing","ttfbMs":10,"ok":false,"totalMs":20,"error":"HTTP 404"}"#
        );
        // failOnError false: 404 is a successful reply with the body.
        let r = finish_response(&f, false, false, b"not found", None);
        assert_eq!(r.code, 0);
        assert_eq!(r.body, "not found");
        assert!(r.meta.ends_with("\"ok\":true}"));
    }

    #[test]
    fn fail_reply_keeps_existing_meta_fields_first() {
        let facts = ResponseFacts {
            status: 200,
            final_url: "https://example.com/".into(),
            ttfb_ms: 5,
            userinfo: None,
            size: 0,
            total_ms: 9,
        };
        let mut meta = meta_with_headers(&facts);
        // Simulate a read error after the headers (response too large / timed out).
        let r = fail_reply(&mut meta, 50, "response too large");
        assert_eq!(r.code, 1);
        assert_eq!(r.body, "");
        assert_eq!(
            r.meta,
            r#"{"status":200,"finalUrl":"https://example.com/","ttfbMs":5,"ok":false,"totalMs":50,"error":"response too large"}"#
        );
        let r = fail_simple(7, "bad options");
        assert_eq!(r.meta, r#"{"ok":false,"totalMs":7,"error":"bad options"}"#);
    }

    #[test]
    fn small_helpers() {
        assert_eq!(download_file_name(0), "dl_0000000000000000.part");
        assert_eq!(download_file_name(0xdead_beef), "dl_00000000deadbeef.part");
        assert_eq!(download_file_name(u64::MAX), "dl_ffffffffffffffff.part");
        assert_eq!(encode_body(b"aGk=", false), "aGk=");
        assert_eq!(encode_body(b"hi", true), "aGk=");
        assert_eq!(clamp_timeouts(500, 500), (1000, 1000));
        assert_eq!(clamp_timeouts(900_000, 900_000), (600_000, 600_000));
        assert_eq!(clamp_timeouts(5000, 9000), (5000, 5000));
        assert_eq!(clamp_timeouts(9000, 5000), (9000, 5000));
    }
}
