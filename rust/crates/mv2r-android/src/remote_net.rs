//! Pure URL/host validation rules of the remote WebUI's HTTP client
//! (`HttpBridge.java`: `checkedUrl`, `checkNotLocal`, `socksProxy`).
//!
//! The actual network I/O lives behind `RemoteEngine::http` / `download`;
//! these helpers are the security checks the client applies to the URL and
//! every redirect hop, kept host-testable with an injectable resolver.

use regex::Regex;
use std::net::IpAddr;
use std::sync::OnceLock;
use url::{Host, Url};

fn socks_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(127(?:\.[0-9]{1,3}){3}):([0-9]{1,5})$").unwrap())
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

pub fn is_loopback(ip: IpAddr) -> bool {
    unmap(ip).is_loopback()
}

pub fn is_unspecified(ip: IpAddr) -> bool {
    unmap(ip).is_unspecified()
}

pub fn is_link_local(ip: IpAddr) -> bool {
    match unmap(ip) {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

pub fn is_multicast(ip: IpAddr) -> bool {
    unmap(ip).is_multicast()
}

/// `InetAddress.isLoopbackAddress() || isAnyLocalAddress() ||
/// isLinkLocalAddress() || isMulticastAddress()`.
pub fn is_blocked_local(ip: IpAddr) -> bool {
    is_loopback(ip) || is_unspecified(ip) || is_link_local(ip) || is_multicast(ip)
}

/// `HttpBridge.checkNotLocal`. `via_proxy` skips resolution for domain names
/// because the SOCKS proxy resolves them; literal addresses and `localhost`
/// are always refused.
pub fn check_not_local(
    host: &str,
    via_proxy: bool,
    resolve: &dyn Fn(&str) -> Vec<IpAddr>,
) -> Result<(), String> {
    let mut h = host.to_lowercase();
    if let Some(stripped) = h.strip_suffix('.') {
        h = stripped.to_string();
    }
    if h == "localhost" || h.ends_with(".localhost") {
        return Err("local address not allowed".to_string());
    }
    let literal =
        h.contains(':') || (!h.is_empty() && h.chars().all(|c| c.is_ascii_digit() || c == '.'));
    if via_proxy && !literal {
        return Ok(());
    }
    let ips: Vec<IpAddr> = if let Ok(ip) = h.parse::<IpAddr>() {
        vec![ip]
    } else {
        resolve(&h)
    };
    for ip in ips {
        if is_blocked_local(ip) {
            return Err("local address not allowed".to_string());
        }
    }
    Ok(())
}

fn has_userinfo(u: &Url) -> bool {
    let s = u.as_str();
    let after = match s.find("://") {
        Some(i) => &s[i + 3..],
        None => s,
    };
    let authority = after.split(['/', '?', '#']).next().unwrap_or("");
    authority.contains('@')
}

/// The `url` crate drops an empty userinfo (`https://@host/`), so also look
/// at the authority the caller supplied.
fn spec_has_raw_userinfo(spec: &str) -> bool {
    let after = if let Some(i) = spec.find("://") {
        &spec[i + 3..]
    } else if let Some(rest) = spec.strip_prefix("//") {
        rest
    } else {
        return false;
    };
    let authority = after.split(['/', '?', '#']).next().unwrap_or("");
    authority.contains('@')
}

fn host_string(u: &Url) -> Option<String> {
    match u.host()? {
        Host::Domain(d) => {
            if d.is_empty() {
                None
            } else {
                Some(d.to_string())
            }
        }
        Host::Ipv4(ip) => Some(ip.to_string()),
        Host::Ipv6(ip) => Some(ip.to_string()),
    }
}

/// `HttpBridge.checkedUrl`: resolves `spec` against `base`, accepts it only
/// with an allowed scheme and a host, refuses credentials in the URL and,
/// when `block_local` is set, refuses loopback / link-local / unspecified /
/// multicast targets.
pub fn check_http_url(
    base: Option<&Url>,
    spec: &str,
    schemes: &[String],
    block_local: bool,
    via_proxy: bool,
    resolve: &dyn Fn(&str) -> Vec<IpAddr>,
) -> Result<Url, String> {
    let u = match base {
        None => Url::parse(spec).map_err(|_| "invalid URL".to_string())?,
        Some(b) => b.join(spec).map_err(|_| "invalid URL".to_string())?,
    };
    let p = u.scheme().to_lowercase();
    if !schemes.iter().any(|s| s == &p) {
        return Err(format!("scheme not allowed: {p}"));
    }
    let host = host_string(&u).ok_or_else(|| "invalid URL".to_string())?;
    if spec_has_raw_userinfo(spec)
        || has_userinfo(&u)
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return Err("credentials in the URL are not allowed".to_string());
    }
    if block_local {
        check_not_local(&host, via_proxy, resolve)?;
    }
    Ok(u)
}

/// Parses the allowed schemes string (`"http,https"`): unknown entries are
/// dropped like `HttpBridge.run`.
pub fn parse_schemes(spec: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in spec.split(',') {
        let s = s.trim().to_lowercase();
        if (s == "http" || s == "https") && !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

/// `HttpBridge.socksProxy`: only a loopback IPv4 `host:port` is accepted;
/// `None` means no proxy (empty spec).
pub fn parse_socks_spec(spec: &str) -> Result<Option<(String, u16)>, String> {
    if spec.is_empty() {
        return Ok(None);
    }
    let caps = socks_re()
        .captures(spec)
        .ok_or_else(|| "invalid SOCKS address".to_string())?;
    let host = caps.get(1).map(|m| m.as_str()).unwrap_or("").to_string();
    let port_s = caps.get(2).map(|m| m.as_str()).unwrap_or("");
    let port: i32 = port_s
        .parse()
        .map_err(|_| "invalid SOCKS port".to_string())?;
    if !(1..=65535).contains(&port) {
        return Err("invalid SOCKS port".to_string());
    }
    Ok(Some((host, port as u16)))
}

/// The validated, clamped request plan of an `/api/http` options JSON (the
/// checks `HttpBridge.run` performs before opening the connection). The
/// socket I/O itself belongs to the Android HTTP client behind
/// `RemoteEngine::http` / `download`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestPlan {
    pub url: Url,
    pub method: String,
    pub schemes: Vec<String>,
    pub block_local: bool,
    pub via_proxy: bool,
    pub socks: Option<String>,
    pub timeout_ms: i64,
    pub connect_timeout_ms: i64,
    pub max_redirects: i64,
    pub max_bytes: i64,
    pub fail_on_error: bool,
    pub allow_insecure_tls: bool,
    pub encoding: String,
    pub body: Option<String>,
    pub headers: Vec<(String, String)>,
}

fn opt_bool(v: &serde_json::Value, key: &str, def: bool) -> bool {
    v.get(key).and_then(|x| x.as_bool()).unwrap_or(def)
}

fn opt_i64(v: &serde_json::Value, key: &str, def: i64) -> i64 {
    v.get(key).and_then(|x| x.as_i64()).unwrap_or(def)
}

fn clamp(v: i64, lo: i64, hi: i64) -> i64 {
    v.max(lo).min(hi)
}

/// Validates the reduced options JSON produced by `/api/http` / geo download
/// with an injectable resolver for the `blockLocal` check.
pub fn validate_http_options(
    options_json: &str,
    resolver: &dyn Fn(&str) -> Vec<IpAddr>,
) -> Result<HttpRequestPlan, String> {
    let v: serde_json::Value =
        serde_json::from_str(options_json).map_err(|_| "bad options".to_string())?;
    let method = v
        .get("method")
        .and_then(|x| x.as_str())
        .unwrap_or("GET")
        .to_uppercase();
    if method != "GET" && method != "POST" && method != "HEAD" {
        return Err("unsupported method".to_string());
    }
    let schemes = parse_schemes(v.get("schemes").and_then(|x| x.as_str()).unwrap_or("https"));
    if schemes.is_empty() {
        return Err("no scheme allowed".to_string());
    }
    let block_local = opt_bool(&v, "blockLocal", false);
    let socks_spec = v.get("socks").and_then(|x| x.as_str()).unwrap_or("");
    let socks = parse_socks_spec(socks_spec)?;
    let via_proxy = socks.is_some();
    let url_spec = v.get("url").and_then(|x| x.as_str()).unwrap_or("");
    let url = check_http_url(None, url_spec, &schemes, block_local, via_proxy, resolver)?;

    let timeout_ms = clamp(opt_i64(&v, "timeoutMs", 15_000), 1000, 600_000);
    let connect_timeout_ms =
        clamp(opt_i64(&v, "connectTimeoutMs", 15_000), 1000, 600_000).min(timeout_ms);
    let max_redirects = clamp(opt_i64(&v, "maxRedirects", 3), 0, 10);
    let fail_on_error = opt_bool(&v, "failOnError", true);
    let allow_insecure_tls = opt_bool(&v, "allowInsecureTls", false);
    let encoding = v
        .get("encoding")
        .and_then(|x| x.as_str())
        .unwrap_or("text")
        .to_string();
    let max_bytes = clamp(opt_i64(&v, "maxBytes", 4 << 20), 1, 16 << 20);
    let body = if method == "POST" {
        Some(
            v.get("body")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
        )
    } else {
        None
    };
    let mut headers: Vec<(String, String)> = Vec::new();
    if let Some(serde_json::Value::Object(hs)) = v.get("headers") {
        for (k, val) in hs {
            let Some(s) = val.as_str() else { continue };
            if !header_name_ok(k) || s.contains('\r') || s.contains('\n') {
                continue;
            }
            headers.push((k.clone(), s.to_string()));
        }
    }
    let socks_string = socks.map(|(h, p)| format!("{h}:{p}"));
    Ok(HttpRequestPlan {
        url,
        method,
        schemes,
        block_local,
        via_proxy,
        socks: socks_string,
        timeout_ms,
        connect_timeout_ms,
        max_redirects,
        max_bytes,
        fail_on_error,
        allow_insecure_tls,
        encoding,
        body,
        headers,
    })
}

fn header_name_ok(k: &str) -> bool {
    !k.is_empty() && k.len() <= 64 && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Resolves a host name to its addresses with the system resolver, for the
/// default `blockLocal` check. Returns an empty list on failure (the request
/// itself reports the resolution error, like `HttpBridge.checkNotLocal`).
pub fn system_resolve(host: &str) -> Vec<IpAddr> {
    use std::net::ToSocketAddrs;
    match (host, 0u16).to_socket_addrs() {
        Ok(addrs) => {
            let mut out = Vec::new();
            for a in addrs {
                let ip = a.ip();
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
            out
        }
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_dns(_h: &str) -> Vec<IpAddr> {
        Vec::new()
    }

    fn fake_dns(h: &str) -> Vec<IpAddr> {
        match h {
            "local.test" => vec!["127.0.0.1".parse().unwrap()],
            "link.test" => vec!["169.254.1.2".parse().unwrap()],
            "v6local.test" => vec!["fe80::1".parse().unwrap()],
            "any.test" => vec!["0.0.0.0".parse().unwrap()],
            "mcast.test" => vec!["224.0.0.1".parse().unwrap()],
            "public.test" => vec!["93.184.216.34".parse().unwrap()],
            "private.test" => vec!["10.0.0.5".parse().unwrap()],
            _ => Vec::new(),
        }
    }

    #[test]
    fn local_address_classes_follow_inetaddress() {
        assert!(is_blocked_local("127.0.0.1".parse().unwrap()));
        assert!(is_blocked_local("127.5.6.7".parse().unwrap()));
        assert!(is_blocked_local("::1".parse().unwrap()));
        assert!(is_blocked_local("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_blocked_local("0.0.0.0".parse().unwrap()));
        assert!(is_blocked_local("::".parse().unwrap()));
        assert!(is_blocked_local("169.254.10.20".parse().unwrap()));
        assert!(is_blocked_local("fe80::1".parse().unwrap()));
        assert!(is_blocked_local("febf::1".parse().unwrap()));
        assert!(is_blocked_local("224.0.0.1".parse().unwrap()));
        assert!(is_blocked_local("ff02::1".parse().unwrap()));
        assert!(!is_blocked_local("93.184.216.34".parse().unwrap()));
        assert!(!is_blocked_local("10.0.0.5".parse().unwrap()));
        assert!(!is_blocked_local("192.168.1.1".parse().unwrap()));
        assert!(!is_blocked_local("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn check_not_local_rules() {
        assert_eq!(
            check_not_local("localhost", false, &fake_dns),
            Err("local address not allowed".into())
        );
        assert_eq!(
            check_not_local("foo.localhost", false, &fake_dns),
            Err("local address not allowed".into())
        );
        assert_eq!(
            check_not_local("LOCALHOST.", false, &fake_dns),
            Err("local address not allowed".into())
        );
        assert_eq!(
            check_not_local("127.0.0.1", false, &fake_dns),
            Err("local address not allowed".into())
        );
        assert_eq!(
            check_not_local("127.0.0.1", true, &fake_dns),
            Err("local address not allowed".into())
        );
        assert_eq!(
            check_not_local("::1", true, &fake_dns),
            Err("local address not allowed".into())
        );
        assert_eq!(
            check_not_local("169.254.1.1", false, &fake_dns),
            Err("local address not allowed".into())
        );
        assert_eq!(check_not_local("public.test", false, &fake_dns), Ok(()));
        assert_eq!(
            check_not_local("local.test", false, &fake_dns),
            Err("local address not allowed".into())
        );
        // through a SOCKS proxy, domain names are resolved by the proxy
        assert_eq!(check_not_local("local.test", true, &fake_dns), Ok(()));
        assert_eq!(check_not_local("unknown.test", false, &no_dns), Ok(()));
        // only loopback/link-local/unspecified/multicast are blocked, not RFC1918
        assert_eq!(check_not_local("private.test", false, &fake_dns), Ok(()));
        for h in ["link.test", "v6local.test", "any.test", "mcast.test"] {
            assert_eq!(
                check_not_local(h, false, &fake_dns),
                Err("local address not allowed".into()),
                "{h}"
            );
        }
    }

    #[test]
    fn checked_url_schemes_credentials_and_hosts() {
        let schemes = parse_schemes("http,https");
        assert_eq!(parse_schemes(" file , https ,http"), vec!["https", "http"]);
        assert!(parse_schemes("file,ftp").is_empty());
        assert!(check_http_url(
            None,
            "https://public.test/x",
            &schemes,
            true,
            false,
            &fake_dns
        )
        .is_ok());
        // scheme not allowed
        assert_eq!(
            check_http_url(None, "file:///etc/passwd", &schemes, true, false, &fake_dns)
                .unwrap_err(),
            "scheme not allowed: file"
        );
        assert_eq!(
            check_http_url(None, "ftp://public.test/", &schemes, true, false, &fake_dns)
                .unwrap_err(),
            "scheme not allowed: ftp"
        );
        assert!(check_http_url(
            None,
            "https://a.b/",
            &["https".to_string()],
            true,
            false,
            &fake_dns
        )
        .is_ok());
        assert_eq!(
            check_http_url(
                None,
                "http://a.b/",
                &["https".to_string()],
                true,
                false,
                &fake_dns
            )
            .unwrap_err(),
            "scheme not allowed: http"
        );
        // credentials
        assert_eq!(
            check_http_url(
                None,
                "https://user:pw@public.test/",
                &schemes,
                true,
                false,
                &fake_dns
            )
            .unwrap_err(),
            "credentials in the URL are not allowed"
        );
        assert_eq!(
            check_http_url(
                None,
                "https://@public.test/",
                &schemes,
                true,
                false,
                &fake_dns
            )
            .unwrap_err(),
            "credentials in the URL are not allowed"
        );
        // bad URLs
        for bad in ["not a url", "", "https://", "http://[bad"] {
            assert_eq!(
                check_http_url(None, bad, &schemes, true, false, &fake_dns).unwrap_err(),
                "invalid URL",
                "{bad:?}"
            );
        }
        // blockLocal for literal and domain targets
        for bad in [
            "http://127.0.0.1:8080/",
            "http://localhost/",
            "http://[::1]/",
            "http://169.254.169.254/latest/meta-data/",
            "http://0.0.0.0/",
            "http://local.test/",
        ] {
            assert_eq!(
                check_http_url(None, bad, &schemes, true, false, &fake_dns).unwrap_err(),
                "local address not allowed",
                "{bad}"
            );
        }
        // blockLocal off lets local targets through (direct /api/http always sets it on)
        assert!(
            check_http_url(None, "http://127.0.0.1/", &schemes, false, false, &fake_dns).is_ok()
        );
        // via proxy: domains pass, literals still refused
        assert!(
            check_http_url(None, "http://local.test/", &schemes, true, true, &fake_dns).is_ok()
        );
        assert_eq!(
            check_http_url(None, "http://127.0.0.1/", &schemes, true, true, &fake_dns).unwrap_err(),
            "local address not allowed"
        );
        // redirect: relative Location resolves against the base URL
        let base = Url::parse("https://public.test/a/b").unwrap();
        let u = check_http_url(Some(&base), "/c", &schemes, true, false, &fake_dns).unwrap();
        assert_eq!(u.as_str(), "https://public.test/c");
        let redirect = check_http_url(
            Some(&base),
            "http://127.0.0.1/x",
            &schemes,
            true,
            false,
            &fake_dns,
        );
        assert_eq!(redirect.unwrap_err(), "local address not allowed");
        let redirect = check_http_url(
            Some(&base),
            "file:///etc/passwd",
            &schemes,
            true,
            false,
            &fake_dns,
        );
        assert_eq!(redirect.unwrap_err(), "scheme not allowed: file");
    }

    #[test]
    fn validates_http_options_plan_and_blocks_local_targets() {
        let plan = validate_http_options(
            r#"{"url":"https://public.test/x","method":"GET","schemes":"http,https","blockLocal":true,"encoding":"text","maxRedirects":99,"timeoutMs":5,"connectTimeoutMs":999999,"maxBytes":0,"failOnError":false,"allowInsecureTls":true}"#,
            &fake_dns,
        )
        .unwrap();
        assert_eq!(plan.url.as_str(), "https://public.test/x");
        assert_eq!(plan.schemes, vec!["http", "https"]);
        assert!(plan.block_local && !plan.via_proxy && plan.socks.is_none());
        assert_eq!(plan.max_redirects, 10);
        assert_eq!(plan.timeout_ms, 1000);
        assert_eq!(plan.connect_timeout_ms, 1000);
        assert_eq!(plan.max_bytes, 1);
        assert!(!plan.fail_on_error && plan.allow_insecure_tls);
        assert!(plan.body.is_none());

        let plan = validate_http_options(
            r#"{"url":"https://public.test/x","method":"post","schemes":"http,https","blockLocal":true,"socks":"127.17.1.3:808","body":"hi","headers":{"User-Agent":"x","Bad Name":"y","X-Bad":"a\nb"}}"#,
            &fake_dns,
        )
        .unwrap();
        assert_eq!(plan.method, "POST");
        assert!(plan.via_proxy);
        assert_eq!(plan.socks.as_deref(), Some("127.17.1.3:808"));
        assert_eq!(
            plan.headers,
            vec![("User-Agent".to_string(), "x".to_string())]
        );
        assert_eq!(plan.body.as_deref(), Some("hi"));

        for (json, err) in [
            (
                r#"{"url":"http://local.test/","schemes":"http,https","blockLocal":true}"#,
                "local address not allowed",
            ),
            (
                r#"{"url":"http://127.0.0.1/","schemes":"http,https","blockLocal":true}"#,
                "local address not allowed",
            ),
            (
                r#"{"url":"file:///etc/passwd","schemes":"http,https","blockLocal":true}"#,
                "scheme not allowed: file",
            ),
            (
                r#"{"url":"https://public.test/","schemes":"file,ftp"}"#,
                "no scheme allowed",
            ),
            (
                r#"{"url":"https://public.test/","schemes":"http,https","socks":"10.0.0.1:1080"}"#,
                "invalid SOCKS address",
            ),
            (
                r#"{"url":"https://public.test/","method":"DELETE"}"#,
                "unsupported method",
            ),
            ("not json", "bad options"),
            (r#"{"url":"ftp://public.test/"}"#, "scheme not allowed: ftp"),
        ] {
            assert_eq!(
                validate_http_options(json, &fake_dns).unwrap_err(),
                err,
                "{json}"
            );
        }
        // default schemes string is https only
        assert!(validate_http_options(r#"{"url":"https://public.test/"}"#, &fake_dns).is_ok());
        assert_eq!(
            validate_http_options(r#"{"url":"http://public.test/"}"#, &fake_dns).unwrap_err(),
            "scheme not allowed: http"
        );
        // via SOCKS proxy a local domain passes (the proxy resolves it), a literal does not
        assert!(validate_http_options(
            r#"{"url":"http://local.test/","schemes":"http,https","blockLocal":true,"socks":"127.17.1.3:808"}"#,
            &fake_dns
        )
        .is_ok());
        assert_eq!(
            validate_http_options(
                r#"{"url":"http://127.0.0.1/","schemes":"http,https","blockLocal":true,"socks":"127.17.1.3:808"}"#,
                &fake_dns
            )
            .unwrap_err(),
            "local address not allowed"
        );
    }

    #[test]
    fn socks_spec_validation() {
        assert_eq!(parse_socks_spec(""), Ok(None));
        assert_eq!(
            parse_socks_spec("127.17.1.3:808"),
            Ok(Some(("127.17.1.3".into(), 808)))
        );
        assert_eq!(
            parse_socks_spec("127.0.0.1:65535"),
            Ok(Some(("127.0.0.1".into(), 65535)))
        );
        for bad in [
            "127.0.0.1",
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "127.0.0.1:99999",
            "10.0.0.1:1080",
            "localhost:1080",
            "127.0.0.1:abc",
            "127.0.0.1:80 ",
        ] {
            assert!(parse_socks_spec(bad).is_err(), "{bad}");
        }
        assert_eq!(
            parse_socks_spec("127.0.0.1:0"),
            Err("invalid SOCKS port".into())
        );
        assert_eq!(
            parse_socks_spec("10.0.0.1:1080"),
            Err("invalid SOCKS address".into())
        );
    }
}
