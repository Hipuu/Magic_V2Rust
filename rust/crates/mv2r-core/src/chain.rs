//! `chain://` URI helpers and plaintext-node detection (helper.js).

use crate::urlq::QueryParams;
use crate::util::{encode_uri_component, js_trim, sv};
use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;
use url::Url;

pub const CHAIN_MIN_HOPS: usize = 2;
pub const CHAIN_MAX_HOPS: usize = 16;

fn chain_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^chain://").unwrap())
}

fn vless_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^vless://").unwrap())
}

fn trojan_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^trojan://").unwrap())
}

/// `parseChainHops(uri)`: hop URIs of a `chain://` URI (`hopList` or the
/// legacy `hop1`/`hop2` form); empty when not a chain or unparsable.
pub fn parse_chain_hops(uri: &str) -> Vec<String> {
    let uri = js_trim(uri);
    if !chain_prefix_re().is_match(uri) {
        return Vec::new();
    }
    let Some(m) = chain_prefix_re().find(uri) else {
        return Vec::new();
    };
    let https_uri = format!("https://{}", &uri[m.end()..]);
    let Ok(u) = Url::parse(&https_uri) else {
        return Vec::new();
    };
    let q = QueryParams::from_url(&u);
    if let Some(raw) = q.get("hopList") {
        let Ok(parsed) = serde_json::from_str::<Value>(raw) else {
            return Vec::new();
        };
        return match parsed {
            Value::Array(items) => items
                .iter()
                .map(|x| {
                    if x.is_null() {
                        String::new()
                    } else {
                        js_trim(&crate::util::js_to_string(x)).to_string()
                    }
                })
                .collect(),
            _ => Vec::new(),
        };
    }
    vec![
        js_trim(q.get("hop1").unwrap_or("")).to_string(),
        js_trim(q.get("hop2").unwrap_or("")).to_string(),
    ]
}

/// `buildChainUri(hops)`.
pub fn build_chain_uri(hops: &[String]) -> String {
    let json = serde_json::to_string(&hops.iter().map(|h| sv(h.clone())).collect::<Vec<_>>())
        .unwrap_or_else(|_| "[]".to_string());
    format!("chain://localhost/?hopList={}", encode_uri_component(&json))
}

fn is_plain_vless_inner(uri: &str) -> Option<bool> {
    if chain_prefix_re().is_match(uri) {
        return Some(parse_chain_hops(uri).iter().any(|h| is_plain_vless_uri(h)));
    }
    if !vless_prefix_re().is_match(uri) {
        return Some(false);
    }
    let normalized = crate::util::normalize_uri_ipv6_host(uri);
    let m = vless_prefix_re().find(&normalized)?;
    let https_uri = format!("https://{}", &normalized[m.end()..]);
    let u = Url::parse(&https_uri).ok()?;
    let q = QueryParams::from_url(&u);
    let sec = q
        .get("security")
        .filter(|s| !s.is_empty())
        .unwrap_or("none");
    let enc = q
        .get("encryption")
        .filter(|s| !s.is_empty())
        .unwrap_or("none");
    Some(sec == "none" && enc == "none")
}

/// `isPlainVlessUri(uri)`: VLESS (or a chain with a VLESS hop) without
/// TLS/REALITY and without VLESS Encryption.
pub fn is_plain_vless_uri(uri: &str) -> bool {
    let uri = js_trim(uri);
    is_plain_vless_inner(uri).unwrap_or(false)
}

fn is_plain_trojan_inner(uri: &str) -> Option<bool> {
    if chain_prefix_re().is_match(uri) {
        return Some(parse_chain_hops(uri).iter().any(|h| is_plain_trojan_uri(h)));
    }
    if !trojan_prefix_re().is_match(uri) {
        return Some(false);
    }
    let normalized = crate::util::normalize_uri_ipv6_host(uri);
    let m = trojan_prefix_re().find(&normalized)?;
    let https_uri = format!("https://{}", &normalized[m.end()..]);
    let u = Url::parse(&https_uri).ok()?;
    let q = QueryParams::from_url(&u);
    let sec = q
        .get("security")
        .filter(|s| !s.is_empty())
        .unwrap_or("none");
    Some(sec == "none")
}

/// `isPlainTrojanUri(uri)`: Trojan (or a chain with a Trojan hop) without
/// transport security.
pub fn is_plain_trojan_uri(uri: &str) -> bool {
    let uri = js_trim(uri);
    is_plain_trojan_inner(uri).unwrap_or(false)
}
