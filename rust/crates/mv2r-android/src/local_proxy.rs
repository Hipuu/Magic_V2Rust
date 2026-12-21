//! Pure logic of `LocalProxy.java`: parsing the engine's loopback SOCKS5
//! endpoint and deciding the proxy order for the app's own downloads (update
//! check, APK download).
//!
//! The Java code probes the endpoint with a 500 ms TCP connect and returns
//! `java.net.Proxy`; here the probe is a callback so the decision logic is
//! host-testable. `detect` is only called with a loopback endpoint string
//! already produced by `RunMode`/`NonRootEnv`/the root constant.

use regex::Regex;
use std::sync::OnceLock;

/// Root mode: fixed endpoint behind iptables.
pub const ROOT_ENDPOINT: &str = "127.17.1.3:808";
/// `LocalProxy.ENDPOINT`: `127.a.b.c:port` with 1-3 digit octets, 1-5 digit port.
pub const ENDPOINT_RE: &str = r"^(127\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d{1,5})$";
/// `LocalProxy.PROBE_TIMEOUT_MS`.
pub const PROBE_TIMEOUT_MS: u64 = 500;

fn endpoint_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(ENDPOINT_RE).expect("valid ENDPOINT_RE"))
}

/// The SOCKS5 endpoint `LocalProxy` accepts: trimmed, regex-shaped, port
/// 1..=65535. Returns `(host, port)`.
pub fn parse_endpoint(spec: Option<&str>) -> Option<(String, u16)> {
    let spec = spec?.trim();
    let caps = endpoint_re().captures(spec)?;
    let host = caps.get(1)?.as_str().to_string();
    let port: u32 = caps.get(2)?.as_str().parse().ok()?;
    if !(1..=65535).contains(&port) {
        return None;
    }
    Some((host, port as u16))
}

/// Addresses to try, in order: through the proxy when it is up, and always
/// directly as the last resort (`None` stands for `Proxy.NO_PROXY`).
pub type ProxyOrder = Vec<Option<(String, u16)>>;

/// `LocalProxy.detect` + `LocalProxy.order` with an injectable TCP probe.
/// `endpoint_spec` is `ROOT_ENDPOINT` or `NonRootEnv.socksLoopback()`.
pub fn order_with(
    endpoint_spec: Option<&str>,
    mut probe: impl FnMut(&str, u16) -> bool,
) -> ProxyOrder {
    match parse_endpoint(endpoint_spec) {
        Some((host, port)) if probe(&host, port) => vec![Some((host, port)), None],
        _ => vec![None],
    }
}

/// The endpoint spec for the current run mode: non-root uses the stored
/// random loopback (or `None` when unavailable), root the fixed constant.
pub fn endpoint_for(non_root: bool, nonroot_socks_loopback: Option<&str>) -> String {
    if non_root {
        nonroot_socks_loopback.unwrap_or("").to_string()
    } else {
        ROOT_ENDPOINT.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_parsing_follows_local_proxy_regex() {
        assert_eq!(
            parse_endpoint(Some(" 127.17.1.3:808 ")),
            Some(("127.17.1.3".into(), 808))
        );
        assert_eq!(
            parse_endpoint(Some("127.9.200.4:50808")),
            Some(("127.9.200.4".into(), 50808))
        );
        // 1-3 digit octets are not range-checked by the regex (Java resolves later).
        assert_eq!(
            parse_endpoint(Some("127.999.1.1:808")),
            Some(("127.999.1.1".into(), 808))
        );
        assert_eq!(parse_endpoint(Some("127.17.1.3:0")), None);
        assert_eq!(parse_endpoint(Some("127.17.1.3:65536")), None);
        assert_eq!(parse_endpoint(Some("127.17.1.3:123456")), None);
        assert_eq!(parse_endpoint(Some("10.0.0.1:808")), None);
        assert_eq!(parse_endpoint(Some("127.17.1:808")), None);
        assert_eq!(parse_endpoint(Some("localhost:808")), None);
        assert_eq!(parse_endpoint(Some("")), None);
        assert_eq!(parse_endpoint(None), None);
    }

    #[test]
    fn order_tries_proxy_first_only_when_probe_succeeds() {
        let mut probed = Vec::new();
        let order = order_with(Some("127.17.1.3:808"), |h, p| {
            probed.push((h.to_string(), p));
            true
        });
        assert_eq!(order, vec![Some(("127.17.1.3".into(), 808)), None]);
        assert_eq!(probed, vec![("127.17.1.3".to_string(), 808)]);

        let order = order_with(Some("127.4.5.6:40000"), |_, _| false);
        assert_eq!(order, vec![None]);

        // Invalid spec is never probed.
        let mut hit = false;
        let order = order_with(Some("bad"), |_, _| {
            hit = true;
            true
        });
        assert_eq!(order, vec![None]);
        assert!(!hit);
    }

    #[test]
    fn endpoint_for_run_mode() {
        assert_eq!(endpoint_for(false, Some("127.1.2.3:9999")), ROOT_ENDPOINT);
        assert_eq!(endpoint_for(true, Some("127.1.2.3:9999")), "127.1.2.3:9999");
        assert_eq!(endpoint_for(true, None), "");
    }
}
