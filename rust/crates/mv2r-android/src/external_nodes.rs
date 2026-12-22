//! Pure logic of `ExternalNodes.java` (external API level 2+): node URI
//! predicates, `policygroup://` and `chain://` parsing/building, `nodeid://`
//! reference expansion, entry-host detection, anonymisation, the node list /
//! active node JSON shapes and the access-grant rules (anonymous vs full,
//! once grants with TTL, permanent grants tied to the signing certificate).
//!
//! `android.net.Uri` is replaced by small helpers with the same observable
//! behaviour for the URIs handled here: `Uri.parse(...).getQueryParameter`
//! (`+`/percent decoding, first match, parameters without `=` ignored) and
//! `Uri.encode` (unreserved `A-Za-z0-9-_.!~*'()` kept, everything else
//! `%XX`), which is the same set as JavaScript's `encodeURIComponent`.
//! `SharedPreferences`, `Context`, `PackageManager` signatures, `Base64` and
//! root/file reads stay platform glue: callers pass signature strings,
//! stored preference values and file texts. Length limits use Java `String`
//! length (UTF-16 code units) via [`java_len`].

use crate::org_json;
use regex::Regex;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::OnceLock;

pub const ACTION_REQUEST_ACCESS: &str = "com.huskydg.magicv2ray.action.REQUEST_NODE_ACCESS";
pub const EXTRA_LEVEL: &str = "level";
pub const RESULT_GRANTED: &str = "granted";
pub const RESULT_LEVEL: &str = "level";
pub const RESULT_PERSISTENT: &str = "persistent";
pub const RESULT_ERROR: &str = "error";

pub const LEVEL_NONE: &str = "";
pub const LEVEL_ANONYMOUS: &str = "anonymous";
pub const LEVEL_FULL: &str = "full";

pub const NODEID_PREFIX: &str = "nodeid://";
pub const FREEDOM_URI: &str = "freedom://localhost";
pub const CHAIN_PREFIX: &str = "chain://localhost/?hopList=";
/// `policygroup://localhost/?type=<strategy>&members=<urlencode(JSON array)>` (API level 3).
pub const POLICY_PREFIX: &str = "policygroup://localhost/?type=";
pub const POLICY_MIN_MEMBERS: usize = 2;
pub const POLICY_MAX_MEMBERS: usize = 256;
pub const MAX_POLICY_URI: usize = 1024 * 1024;
/// Xray balancer strategies, the same four as a saved policy group.
pub const POLICY_TYPES: [&str; 5] = ["random", "roundRobin", "leastPing", "leastLoad", "failover"];
pub const CHAIN_MIN_HOPS: usize = 2;
pub const CHAIN_MAX_HOPS: usize = 16;
pub const MAX_URI: usize = 8192;
/// A chain carries up to [`CHAIN_MAX_HOPS`] node uris, url-encoded inside one uri.
pub const MAX_CHAIN_URI: usize = 128 * 1024;
/// "Allow once" lasts this long, or until the Magic V2Ray process ends.
pub const ONCE_TTL_MS: i64 = 10 * 60_000;
/// `ExternalNodes.PREFS` (SharedPreferences file name).
pub const PREFS: &str = "ext_nodes";
/// `ExternalNodes.ID_RE`.
pub const ID_RE: &str = r"^[A-Za-z0-9_-]{1,64}$";
/// `ExternalNodes.HOP_RE` (`\S` is ASCII non-whitespace in Java regex).
pub const HOP_RE: &str = r"^[A-Za-z][A-Za-z0-9+.-]*://[^ \t\n\x0c\r]+$";
/// `ExternalNodes.MAX_FILE`: largest `profiles.base64` / `active_config.txt` read.
pub const MAX_FILE: u64 = 32 * 1024 * 1024;

fn id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(ID_RE).expect("valid ID_RE"))
}

fn hop_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(HOP_RE).expect("valid HOP_RE"))
}

/// Java `String.length()`: UTF-16 code units.
pub fn java_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Java `String.trim()`: removes leading/trailing chars `<= ' '`.
pub fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| c <= ' ')
}

fn starts_ci(uri: &str, prefix: &str) -> bool {
    uri.len() >= prefix.len()
        && uri.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

// ------------------------------------------------------------------ uri helpers

/// Android `Uri.encode`: keeps `A-Za-z0-9` and `-_.!~*'()`, percent-encodes
/// every other UTF-8 byte with upper-case hex digits.
pub fn uri_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            );
        if keep {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Android `Uri.decode` with `convertPlus = true`: `+` becomes space,
/// `%HH` becomes the byte, malformed escapes are kept literally, invalid
/// UTF-8 becomes U+FFFD.
pub fn uri_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let (h1, h2) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]));
                if let (Some(a), Some(b)) = (h1, h2) {
                    out.push((a << 4) | b);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Android `Uri.getQueryParameter` on the trimmed URI: first `key=value`
/// pair of the query whose decoded name equals `key`; `None` when the query
/// or the key is absent (parameters without `=` are skipped).
pub fn query_param(uri: &str, key: &str) -> Option<String> {
    let u = java_trim(uri);
    let q_start = u.find('?')? + 1;
    let rest = &u[q_start..];
    let q_end = rest.find('#').unwrap_or(rest.len());
    let query = &rest[..q_end];
    for part in query.split('&') {
        let Some((name, value)) = part.split_once('=') else {
            continue;
        };
        if uri_decode(name) == key {
            return Some(uri_decode(value));
        }
    }
    None
}

fn authority(uri: &str) -> Option<&str> {
    let idx = uri.find("://")?;
    let rest = &uri[idx + 3..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    Some(&rest[..end])
}

fn host_port_part(auth: &str) -> &str {
    match auth.rfind('@') {
        Some(i) => &auth[i + 1..],
        None => auth,
    }
}

/// `Uri.parse(uri).getHost()`: authority host without userinfo or port
/// (IPv6 brackets removed); `None` when there is no host.
pub fn uri_host(uri: &str) -> Option<String> {
    let auth = host_port_part(authority(uri)?);
    if let Some(rest) = auth.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        if host.is_empty() {
            None
        } else {
            Some(host.to_string())
        }
    } else {
        let host = auth.split(':').next().unwrap_or("");
        if host.is_empty() {
            None
        } else {
            Some(host.to_string())
        }
    }
}

/// `Uri.parse(uri).getPort()`: parsed port, or `None` (`-1` in Java) when
/// absent or not a number.
pub fn uri_port(uri: &str) -> Option<i32> {
    let auth = host_port_part(authority(uri)?);
    let port_str = if let Some(rest) = auth.strip_prefix('[') {
        let end = rest.find(']')?;
        rest[end + 1..].strip_prefix(':')?
    } else {
        auth.split_once(':')?.1
    };
    port_str.parse::<i32>().ok()
}

fn json_array_strings(items: &[String]) -> String {
    serde_json::to_string(items).unwrap_or_else(|_| "[]".to_string())
}

// ------------------------------------------------------------------ predicates

/// `ExternalNodes.isNodeId`.
pub fn is_node_id(uri: &str) -> bool {
    starts_ci(uri, NODEID_PREFIX)
}

/// `ExternalNodes.isChain`.
pub fn is_chain(uri: &str) -> bool {
    starts_ci(uri, "chain://")
}

/// `ExternalNodes.isFreedom`.
pub fn is_freedom(uri: &str) -> bool {
    starts_ci(uri, "freedom://")
}

/// `ExternalNodes.isPolicyGroup`.
pub fn is_policy_group(uri: &str) -> bool {
    starts_ci(uri, "policygroup://")
}

fn is_pgroup(uri: &str) -> bool {
    starts_ci(uri, "pgroup://")
}

/// `ExternalNodes.policyGroupType`: the strategy of a `policygroup://` uri
/// (`"random"` when absent), or `None` when not one of [`POLICY_TYPES`].
pub fn policy_group_type(uri: &str) -> Option<&'static str> {
    if !is_policy_group(uri) {
        return None;
    }
    let t = query_param(uri, "type");
    let t = match t {
        None => return Some("random"),
        Some(s) if s.is_empty() => return Some("random"),
        Some(s) => s,
    };
    POLICY_TYPES.iter().copied().find(|k| *k == t)
}

/// `ExternalNodes.policyGroupMembers`: valid member URIs (trimmed), or
/// `None` when the group is invalid: unknown `type`, not 2..=256 members,
/// non-string / oversized / malformed members, or chain/freedom/group
/// members.
pub fn policy_group_members(uri: &str) -> Option<Vec<String>> {
    if !is_policy_group(uri) || java_len(uri) > MAX_POLICY_URI || policy_group_type(uri).is_none() {
        return None;
    }
    let list = query_param(uri, "members")?;
    let Ok(Value::Array(arr)) = crate::remote_json::parse(&list) else {
        return None;
    };
    if arr.len() < POLICY_MIN_MEMBERS || arr.len() > POLICY_MAX_MEMBERS {
        return None;
    }
    let mut out = Vec::with_capacity(arr.len());
    for v in &arr {
        let Value::String(s) = v else {
            return None;
        };
        let m = java_trim(s).to_string();
        if java_len(&m) > MAX_URI || !hop_re().is_match(&m) {
            return None;
        }
        if is_chain(&m) || is_freedom(&m) || is_policy_group(&m) || is_pgroup(&m) {
            return None;
        }
        if is_node_id(&m) && !valid_node_id_uri(&m) {
            return None;
        }
        out.push(m);
    }
    Some(out)
}

/// `ExternalNodes.buildPolicyGroup`.
pub fn build_policy_group(group_type: &str, members: &[String]) -> String {
    format!(
        "{POLICY_PREFIX}{}&members={}",
        uri_encode(group_type),
        uri_encode(&json_array_strings(members))
    )
}

/// `ExternalNodes.idOf`: the id part of a `nodeid://` uri, trimmed.
pub fn id_of(node_id_uri: &str) -> String {
    java_trim(&node_id_uri[NODEID_PREFIX.len()..]).to_string()
}

/// `ExternalNodes.validNodeIdUri`: `nodeid://<id>` with a well-formed id.
pub fn valid_node_id_uri(uri: &str) -> bool {
    is_node_id(uri) && id_re().is_match(&id_of(uri))
}

/// `ExternalNodes.chainHops`: the hops of a `chain://localhost/?hopList=...`
/// uri (the old `hop1`/`hop2` form is still read), or `None` when invalid
/// (not 2..=16 hops, each a node uri or valid `nodeid://`, never another
/// chain or a freedom node).
pub fn chain_hops(uri: &str) -> Option<Vec<String>> {
    if !is_chain(uri) {
        return None;
    }
    let mut hops: Vec<String> = Vec::new();
    if let Some(list) = query_param(uri, "hopList") {
        let Ok(Value::Array(arr)) = crate::remote_json::parse(&list) else {
            return None;
        };
        if arr.len() > CHAIN_MAX_HOPS {
            return None;
        }
        for v in &arr {
            let Value::String(s) = v else {
                return None;
            };
            hops.push(java_trim(s).to_string());
        }
    } else {
        let a = query_param(uri, "hop1")?;
        let b = query_param(uri, "hop2")?;
        hops.push(java_trim(&a).to_string());
        hops.push(java_trim(&b).to_string());
    }
    if hops.len() < CHAIN_MIN_HOPS || hops.len() > CHAIN_MAX_HOPS {
        return None;
    }
    for h in &hops {
        if java_len(h) > MAX_URI || !hop_re().is_match(h) {
            return None;
        }
        if is_chain(h) || is_freedom(h) {
            return None;
        }
        if is_node_id(h) && !valid_node_id_uri(h) {
            return None;
        }
    }
    Some(hops)
}

/// `ExternalNodes.buildChain`.
pub fn build_chain(hops: &[String]) -> String {
    format!("{CHAIN_PREFIX}{}", uri_encode(&json_array_strings(hops)))
}

/// `ExternalNodes.hasNodeRefs`: whether `uri` itself or one of its hops /
/// policy-group members is a `nodeid://` reference.
pub fn has_node_refs(uri: &str) -> bool {
    if is_node_id(uri) {
        return true;
    }
    if is_policy_group(uri) {
        if let Some(ms) = policy_group_members(uri) {
            return ms.iter().any(|m| is_node_id(m));
        }
        return false;
    }
    match chain_hops(uri) {
        Some(hops) => hops.iter().any(|h| is_node_id(h)),
        None => false,
    }
}

fn matches_scheme_uri(uri: &str) -> bool {
    hop_re().is_match(uri)
}

/// `ExternalNodes.validCustomOutboundUri` (API level 4
/// `overrides.routing.outbounds`): a node uri, `freedom://localhost`, or a
/// `chain://` of node uris. Never a `nodeid://` reference (also as a hop),
/// never a policy group.
pub fn valid_custom_outbound_uri(uri: Option<&str>) -> bool {
    let Some(uri) = uri else {
        return false;
    };
    let uri = java_trim(uri);
    if is_node_id(uri) || is_policy_group(uri) || is_pgroup(uri) {
        return false;
    }
    if is_freedom(uri) {
        return java_len(uri) <= MAX_URI
            && starts_ci(uri, "freedom://")
            && uri.len() > "freedom://".len()
            && !uri
                .chars()
                .any(|c| matches!(c, ' ' | '\t' | '\n' | '\u{0b}' | '\u{0c}' | '\r'));
    }
    if is_chain(uri) {
        if java_len(uri) > MAX_CHAIN_URI {
            return false;
        }
        let Some(hops) = chain_hops(uri) else {
            return false;
        };
        return !hops.iter().any(|h| is_node_id(h));
    }
    java_len(uri) <= MAX_URI && matches_scheme_uri(uri)
}

/// `ExternalNodes.validConnectUri`: whether a connect request's uri is one
/// this build understands.
pub fn valid_connect_uri(uri: Option<&str>) -> bool {
    let Some(uri) = uri else {
        return false;
    };
    if is_chain(uri) {
        return java_len(uri) <= MAX_CHAIN_URI && chain_hops(uri).is_some();
    }
    if is_policy_group(uri) {
        return policy_group_members(uri).is_some();
    }
    if is_node_id(uri) {
        return valid_node_id_uri(uri);
    }
    java_len(uri) <= MAX_URI && matches_scheme_uri(uri)
}

/// `ExternalNodes.expandRefs`: replaces every `nodeid://` with the user's
/// real node URI (for the confirmation dialog only). `nodes_by_id` maps node
/// id -> `rawUri`; `None` stands for unreadable node files. `None` when the
/// caller may not use nodes or a referenced node does not exist or resolves
/// to a kind not allowed there. Text without references is returned as is.
pub fn expand_refs(
    uri: &str,
    access_level: &str,
    nodes_by_id: Option<&HashMap<String, String>>,
) -> Option<String> {
    if !has_node_refs(uri) {
        return Some(uri.to_string());
    }
    if access_level == LEVEL_NONE {
        return None;
    }
    let by_id = nodes_by_id?;
    if is_node_id(uri) {
        return by_id.get(&id_of(uri)).cloned();
    }
    if is_policy_group(uri) {
        let ms = policy_group_members(uri)?;
        let mut res: Vec<String> = Vec::with_capacity(ms.len());
        for m in ms {
            if !is_node_id(&m) {
                res.push(m);
                continue;
            }
            let raw = by_id.get(&id_of(&m))?;
            if is_chain(raw) || is_freedom(raw) || is_pgroup(raw) {
                return None;
            }
            res.push(raw.clone());
        }
        return Some(build_policy_group(policy_group_type(uri)?, &res));
    }
    let hops = chain_hops(uri)?;
    let mut out: Vec<String> = Vec::with_capacity(hops.len());
    for h in hops {
        if is_node_id(&h) {
            let raw = by_id.get(&id_of(&h))?;
            // A chain can not be a hop. (Like the Java code, pgroup:// is not
            // checked for chain hops.)
            if is_chain(raw) || is_freedom(raw) {
                return None;
            }
            out.push(raw.clone());
        } else {
            out.push(h);
        }
    }
    Some(build_chain(&out))
}

/// `ExternalNodes.entryHost`: the host the device dials first (the node's,
/// the first hop's of a chain, the first member's of a policy group, nothing
/// for `freedom://` or an invalid uri).
pub fn entry_host(uri: Option<&str>) -> String {
    let Some(uri) = uri else {
        return String::new();
    };
    if is_freedom(uri) {
        return String::new();
    }
    let mut target: Option<String> = None;
    if is_policy_group(uri) {
        let ms = policy_group_members(uri).unwrap_or_default();
        if ms.is_empty() {
            return String::new();
        }
        target = Some(ms[0].clone());
    } else if is_chain(uri) {
        let hops = chain_hops(uri).unwrap_or_default();
        if hops.is_empty() {
            return String::new();
        }
        target = Some(hops[0].clone());
    }
    uri_host(target.as_deref().unwrap_or(uri)).unwrap_or_default()
}

/// `ExternalNodes.schemeOf`: lower-cased scheme with the aliases
/// `shadowsocks -> ss`, `socks5 -> socks`, `hy2 -> hysteria2`.
pub fn scheme_of(raw: &str) -> String {
    let s = match raw.find("://") {
        Some(i) if i > 0 => raw[..i].to_ascii_lowercase(),
        _ => String::new(),
    };
    match s.as_str() {
        "shadowsocks" => "ss".to_string(),
        "socks5" => "socks".to_string(),
        "hy2" => "hysteria2".to_string(),
        _ => s,
    }
}

/// `ExternalNodes.normalized`: a valid chain is re-encoded in `hopList` form.
pub fn normalized(raw: &str) -> String {
    if is_chain(raw) {
        if let Some(hops) = chain_hops(raw) {
            return build_chain(&hops);
        }
    }
    raw.to_string()
}

// ------------------------------------------------------------------ permission

/// `ExternalNodes.rank`.
pub fn rank(level: &str) -> i32 {
    if level == LEVEL_FULL {
        2
    } else if level == LEVEL_ANONYMOUS {
        1
    } else {
        0
    }
}

/// `ExternalNodes.cleanLevel`: `"full"` stays, anything else is `"anonymous"`.
pub fn clean_level(level: &str) -> &'static str {
    if level == LEVEL_FULL {
        LEVEL_FULL
    } else {
        LEVEL_ANONYMOUS
    }
}

/// In-memory "Allow once" grants (`ExternalNodes.ONCE`): per package, valid
/// for [`ONCE_TTL_MS`] and only while the signing certificate matches.
#[derive(Debug, Default, Clone)]
pub struct OnceGrants {
    grants: HashMap<String, Grant>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub level: &'static str,
    pub sig: String,
    pub expires: i64,
}

impl OnceGrants {
    pub fn new() -> Self {
        Self::default()
    }

    /// Current once-level for `pkg`: an expired grant is removed, a grant
    /// for a different signature is ignored (and left to expire).
    pub fn lookup(&mut self, pkg: &str, sig: &str, now_ms: i64) -> &'static str {
        let Some(g) = self.grants.get(pkg) else {
            return LEVEL_NONE;
        };
        if g.expires < now_ms {
            self.grants.remove(pkg);
            return LEVEL_NONE;
        }
        if g.sig == sig {
            g.level
        } else {
            LEVEL_NONE
        }
    }

    /// Record a one-time grant expiring at `now_ms + ONCE_TTL_MS`.
    pub fn grant(&mut self, pkg: &str, level: &str, sig: &str, now_ms: i64) {
        self.grants.insert(
            pkg.to_string(),
            Grant {
                level: clean_level(level),
                sig: sig.to_string(),
                expires: now_ms + ONCE_TTL_MS,
            },
        );
    }

    pub fn remove(&mut self, pkg: &str) {
        self.grants.remove(pkg);
    }

    pub fn len(&self) -> usize {
        self.grants.len()
    }

    pub fn is_empty(&self) -> bool {
        self.grants.is_empty()
    }
}

/// `ExternalNodes.permanentLevel`: reads one stored preference value
/// (`{"sig":..,"level":..,"since":..}`). A record for another signature
/// ("reinstalled by someone else") or invalid JSON grants nothing. Missing
/// `level` yields `"anonymous"` (Java `cleanLevel("")`).
pub fn permanent_level(stored_value: Option<&str>, sig: &str) -> &'static str {
    let Some(v) = stored_value else {
        return LEVEL_NONE;
    };
    let Ok(Value::Object(o)) = crate::remote_json::parse(v) else {
        return LEVEL_NONE;
    };
    let obj = Value::Object(o);
    if org_json::opt_str(&obj, "sig") != sig {
        return LEVEL_NONE;
    }
    clean_level(&org_json::opt_str(&obj, "level"))
}

/// `ExternalNodes.accessLevel`: what `pkg` may read now, given its signature
/// and the stored permanent preferences map (`pkg -> value`).
pub fn access_level(
    pkg: Option<&str>,
    sig: &str,
    now_ms: i64,
    once: &mut OnceGrants,
    permanent: &HashMap<String, String>,
) -> &'static str {
    let Some(pkg) = pkg.filter(|p| !p.is_empty()) else {
        return LEVEL_NONE;
    };
    if sig.is_empty() {
        return LEVEL_NONE;
    }
    let once_level = once.lookup(pkg, sig, now_ms);
    let perm = permanent_level(permanent.get(pkg).map(String::as_str), sig);
    if rank(once_level) >= rank(perm) {
        once_level
    } else {
        perm
    }
}

/// `ExternalNodes.isPermanent`.
pub fn is_permanent(pkg: &str, sig: &str, permanent: &HashMap<String, String>) -> bool {
    !sig.is_empty() && permanent_level(permanent.get(pkg).map(String::as_str), sig) != LEVEL_NONE
}

/// `ExternalNodes.grant(..., always = true)`: the stored value
/// `{"sig":sig,"level":level,"since":since}` where `since` is kept from a
/// valid existing record, else `now_ms`. `None` when the old record is
/// corrupt JSON (`grant` returns false in Java).
pub fn grant_permanent(
    old_value: Option<&str>,
    sig: &str,
    level: &str,
    now_ms: i64,
) -> Option<String> {
    let mut since = now_ms;
    if let Some(old) = old_value {
        let Ok(Value::Object(o)) = crate::remote_json::parse(old) else {
            return None;
        };
        since = org_json::opt_long(&Value::Object(o), "since", now_ms);
    }
    let mut m = Map::new();
    m.insert("sig".into(), Value::String(sig.to_string()));
    m.insert(
        "level".into(),
        Value::String(clean_level(level).to_string()),
    );
    m.insert("since".into(), Value::from(since));
    Some(org_json::to_string(&Value::Object(m)))
}

/// `ExternalNodes.permanentGrants`: `pkg -> {level, since}` for every valid
/// stored record (input order kept; invalid JSON entries are skipped).
pub fn permanent_grants(stored: &[(String, String)]) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    for (pkg, value) in stored {
        let Ok(Value::Object(o)) = crate::remote_json::parse(value) else {
            continue;
        };
        let obj = Value::Object(o);
        let mut item = Map::new();
        item.insert(
            "level".into(),
            Value::String(clean_level(&org_json::opt_str(&obj, "level")).to_string()),
        );
        item.insert(
            "since".into(),
            Value::from(org_json::opt_long(&obj, "since", 0)),
        );
        out.push((pkg.clone(), Value::Object(item)));
    }
    out
}

// ------------------------------------------------------------------ user files

/// `ExternalNodes.nodes`: every node of every category of the decoded
/// `profiles.base64` JSON (`{category: [...]}` or `{category: {nodes: [...]}}`),
/// policy groups and malformed entries left out, each with `"category"`
/// added. Null/absent `profiles` yields an empty list.
pub fn nodes_from_profiles(profiles: &Value) -> Vec<Value> {
    let Some(obj) = profiles.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (cat, v) in obj {
        let arr = match v {
            Value::Array(a) => Some(a),
            Value::Object(o) => o.get("nodes").and_then(Value::as_array),
            _ => None,
        };
        let Some(arr) = arr else {
            continue;
        };
        for item in arr {
            let Some(n) = item.as_object() else {
                continue;
            };
            let id = org_json::opt_str(item, "id");
            let raw = org_json::opt_str(item, "rawUri");
            if !id_re().is_match(&id) || raw.is_empty() || raw.starts_with("pgroup://") {
                continue;
            }
            let mut cloned = n.clone();
            cloned.insert("category".to_string(), Value::String(cat.clone()));
            out.push(Value::Object(cloned));
        }
    }
    out
}

/// `ExternalNodes.nodesById` reduced to `id -> rawUri` (first node with an
/// id wins; a node without `rawUri` maps to `""`).
pub fn nodes_by_id(nodes: &[Value]) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for n in nodes {
        let id = org_json::opt_str(n, "id");
        m.entry(id)
            .or_insert_with(|| org_json::opt_str(n, "rawUri"));
    }
    m
}

/// `ExternalNodes.selectedId`: the id in `"category:id"` from
/// `active_config.txt`; `""` when there is no file, no colon or no id part.
pub fn selected_id(active_config_text: Option<&str>) -> String {
    let Some(text) = active_config_text else {
        return String::new();
    };
    let s = java_trim(text);
    match s.find(':') {
        Some(i) => s[i + 1..].to_string(),
        None => String::new(),
    }
}

/// `ExternalNodes.anonymize`: what is shown instead of a URI an anonymous
/// reader may not see: the node id when it is one of the user's nodes, else
/// a chain/policy group of anonymised parts, else `<scheme>://hidden`.
pub fn anonymize(raw: &str, all: &[Value]) -> String {
    if is_freedom(raw) {
        return FREEDOM_URI.to_string();
    }
    for n in all {
        if raw == org_json::opt_str(n, "rawUri") {
            return format!("{NODEID_PREFIX}{}", org_json::opt_str(n, "id"));
        }
    }
    if is_policy_group(raw) {
        let Some(ms) = policy_group_members(raw) else {
            return "policygroup://hidden".to_string();
        };
        let out: Vec<String> = ms.iter().map(|m| anonymize(m, all)).collect();
        return build_policy_group(policy_group_type(raw).unwrap_or("random"), &out);
    }
    if is_chain(raw) {
        let Some(hops) = chain_hops(raw) else {
            return "chain://hidden".to_string();
        };
        let out: Vec<String> = hops.iter().map(|h| anonymize(h, all)).collect();
        return build_chain(&out);
    }
    let scheme = match raw.find("://") {
        Some(i) if i > 0 => raw[..i].to_ascii_lowercase(),
        _ => "node".to_string(),
    };
    format!("{scheme}://hidden")
}

/// `ExternalNodes.nodeJson`: `{id, name, protocol, uri}` plus, for full
/// access, `{category, address, port}`.
pub fn node_json(n: &Value, level: &str, all: &[Value]) -> Value {
    let raw = org_json::opt_str(n, "rawUri");
    let mut j = Map::new();
    j.insert("id".into(), Value::String(org_json::opt_str(n, "id")));
    j.insert(
        "name".into(),
        Value::String(org_json::opt_string(n, "name", "")),
    );
    j.insert(
        "protocol".into(),
        Value::String(org_json::opt_string(n, "protocol", &scheme_of(&raw))),
    );
    if level == LEVEL_FULL {
        j.insert("uri".into(), Value::String(normalized(&raw)));
        j.insert(
            "category".into(),
            Value::String(org_json::opt_str(n, "category")),
        );
        j.insert(
            "address".into(),
            Value::String(org_json::opt_str(n, "address")),
        );
        j.insert("port".into(), Value::String(org_json::opt_str(n, "port")));
    } else {
        j.insert("uri".into(), Value::String(anonymize(&raw, all)));
    }
    Value::Object(j)
}

/// `ExternalNodes.nodesJson`: `{level, activeId, nodes: [...]}`.
pub fn nodes_json(all: &[Value], active_id: &str, level: &str) -> Value {
    let mut j = Map::new();
    j.insert("level".into(), Value::String(level.to_string()));
    j.insert("activeId".into(), Value::String(active_id.to_string()));
    j.insert(
        "nodes".into(),
        Value::Array(all.iter().map(|n| node_json(n, level, all)).collect()),
    );
    Value::Object(j)
}

/// Session facts for [`active_node_info`] (from `ExternalApi.state` and
/// `<overrideDir>/session.json`).
#[derive(Debug, Clone, Default)]
pub struct ActiveState<'a> {
    pub connected: bool,
    pub known: bool,
    pub in_session: bool,
    pub session_name: &'a str,
    pub session_caller: &'a str,
    /// Raw text of `<overrideDir>/session.json`, if it could be read.
    pub session_json: Option<&'a str>,
}

/// `ExternalNodes.activeJson`: `{connected, known, source, node}` plus
/// `session: {name, caller}` during a session. `source` is `"session"`,
/// `"selected"` or `"direct"`. A node an app set that is not one of the
/// user's is hidden from a non-full reader (`<scheme>://hidden`).
pub fn active_node_info(
    all: &[Value],
    selected: &str,
    state: &ActiveState<'_>,
    level: &str,
) -> Value {
    let mut raw = String::new();
    let mut name = String::new();
    let source: &str;
    if state.in_session {
        source = "session";
        name = state.session_name.to_string();
        if let Some(s) = state.session_json {
            if !java_trim(s).is_empty() {
                if let Ok(Value::Object(o)) = crate::remote_json::parse(s) {
                    raw = org_json::opt_str(&Value::Object(o), "rawUri");
                }
            }
        }
    } else {
        for n in all {
            if selected == org_json::opt_str(n, "id") {
                raw = org_json::opt_str(n, "rawUri");
                break;
            }
        }
        source = if raw.is_empty() { "direct" } else { "selected" };
    }
    if raw.is_empty() {
        raw = FREEDOM_URI.to_string();
    }

    let matched = all.iter().find(|n| raw == org_json::opt_str(n, "rawUri"));
    let node = if let Some(m) = matched {
        node_json(m, level, all)
    } else {
        let free = is_freedom(&raw);
        let mut node = Map::new();
        node.insert("id".into(), Value::String(String::new()));
        node.insert("name".into(), Value::String(name));
        node.insert(
            "protocol".into(),
            Value::String(if free {
                "freedom".into()
            } else {
                scheme_of(&raw)
            }),
        );
        let uri = if level == LEVEL_FULL {
            if free {
                FREEDOM_URI.to_string()
            } else {
                normalized(&raw)
            }
        } else {
            anonymize(&raw, all)
        };
        node.insert("uri".into(), Value::String(uri));
        if level == LEVEL_FULL && !free && !is_chain(&raw) {
            let host = entry_host(Some(&raw));
            let port = uri_port(&raw).unwrap_or(-1);
            node.insert("category".into(), Value::String(String::new()));
            node.insert("address".into(), Value::String(host));
            node.insert(
                "port".into(),
                Value::String(if port > 0 {
                    port.to_string()
                } else {
                    String::new()
                }),
            );
        }
        Value::Object(node)
    };

    let mut out = Map::new();
    out.insert("connected".into(), Value::Bool(state.connected));
    out.insert("known".into(), Value::Bool(state.known));
    out.insert("source".into(), Value::String(source.to_string()));
    out.insert("node".into(), node);
    if state.in_session {
        let mut sess = Map::new();
        sess.insert("name".into(), Value::String(state.session_name.to_string()));
        sess.insert(
            "caller".into(),
            Value::String(state.session_caller.to_string()),
        );
        out.insert("session".into(), Value::Object(sess));
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn s(v: &str) -> String {
        v.to_string()
    }

    #[test]
    fn uri_encode_decode_match_android_uri() {
        assert_eq!(uri_encode("random"), "random");
        // encodeURIComponent-compatible unreserved set: - _ . ! ~ * ' ( )
        assert_eq!(uri_encode("-_.!~*'()"), "-_.!~*'()");
        assert_eq!(
            uri_encode(r#"["vless://a@b:443?x=1"]"#),
            "%5B%22vless%3A%2F%2Fa%40b%3A443%3Fx%3D1%22%5D"
        );
        assert_eq!(uri_encode("a b/é"), "a%20b%2F%C3%A9");
        assert_eq!(uri_decode("a+b%20c%2Fd"), "a b c/d");
        assert_eq!(uri_decode("%E4%B8%AD%E6%96%87"), "中文");
        assert_eq!(uri_decode("100%"), "100%");
        assert_eq!(uri_decode("%zz%2"), "%zz%2");
        assert_eq!(uri_decode("%FF"), "\u{fffd}");
        assert_eq!(uri_decode("plain"), "plain");
        // Round-trip through encode/decode.
        let sample = r#"["vless://u@h:443?type=ws&path=/a b#frag","nodeid://n1"]"#;
        assert_eq!(uri_decode(&uri_encode(sample)), sample);
    }

    #[test]
    fn query_parameter_parsing() {
        let u = "policygroup://localhost/?type=leastPing&members=%5B%22a%3A%2F%2Fb%22%5D&x=1";
        assert_eq!(query_param(u, "type").as_deref(), Some("leastPing"));
        assert_eq!(query_param(u, "members").as_deref(), Some(r#"["a://b"]"#));
        assert_eq!(query_param(u, "x").as_deref(), Some("1"));
        assert_eq!(query_param(u, "missing"), None);
        // First match wins; '+' is a space; no '=' -> parameter ignored.
        let u = "chain://x/?a=1&a=2&flag&b=a+b%2Bc#a=3";
        assert_eq!(query_param(u, "a").as_deref(), Some("1"));
        assert_eq!(query_param(u, "flag"), None);
        assert_eq!(query_param(u, "b").as_deref(), Some("a b+c"));
        assert_eq!(query_param("no query", "a"), None);
    }

    #[test]
    fn predicates_and_scheme_aliases() {
        assert!(is_node_id("NODEID://abc"));
        assert!(is_node_id("nodeid://"));
        assert!(!is_node_id("nodeid:/abc"));
        assert!(is_chain("Chain://localhost/?hopList=x"));
        assert!(is_freedom("FREEDOM://localhost"));
        assert!(is_policy_group("PolicyGroup://localhost/?type=random"));
        assert!(!is_policy_group("pgroup://localhost/?type=random"));
        assert_eq!(scheme_of("vless://a"), "vless");
        assert_eq!(scheme_of("VLESS://a"), "vless");
        assert_eq!(scheme_of("shadowsocks://a"), "ss");
        assert_eq!(scheme_of("socks5://a"), "socks");
        assert_eq!(scheme_of("hy2://a"), "hysteria2");
        assert_eq!(scheme_of("://a"), "");
        assert_eq!(scheme_of("noscheme"), "");
        assert_eq!(java_trim("  x \t\n"), "x");
        assert_eq!(java_len("a中"), 2);
        assert_eq!(java_len("😀"), 2);
    }

    #[test]
    fn node_id_validation() {
        assert!(valid_node_id_uri("nodeid://abc_DEF-123"));
        assert!(valid_node_id_uri("nodeid://  spaced  "));
        assert!(!valid_node_id_uri("nodeid://"));
        assert!(!valid_node_id_uri("nodeid://   "));
        assert!(!valid_node_id_uri("nodeid://bad/id"));
        assert!(!valid_node_id_uri("nodeid://bad.id"));
        assert!(!valid_node_id_uri(&format!("nodeid://{}", "a".repeat(65))));
        assert!(valid_node_id_uri(&format!("nodeid://{}", "a".repeat(64))));
        assert_eq!(id_of("nodeid:// abc "), "abc");
    }

    #[test]
    fn policy_groups_build_parse_and_validate() {
        let members = vec![s("vless://a@b:443?type=ws"), s("nodeid://node_1")];
        let uri = build_policy_group("leastPing", &members);
        assert!(uri.starts_with("policygroup://localhost/?type=leastPing&members=%5B%22vless"));
        assert_eq!(policy_group_type(&uri), Some("leastPing"));
        assert_eq!(policy_group_members(&uri), Some(members.clone()));
        // Default strategy when type absent/empty.
        for u in [
            "policygroup://localhost/?members=just-a-string",
            "policygroup://localhost/?type=&members=x",
        ] {
            assert_eq!(policy_group_type(u), Some("random"));
        }
        assert_eq!(
            policy_group_members(&format!(
                "{POLICY_PREFIX}random&members={}",
                uri_encode(r#"["vless://a","vmess://b"]"#)
            )),
            Some(vec![s("vless://a"), s("vmess://b")])
        );
        // Round trip encode/decode with query chars in members.
        let tricky = vec![s("vless://u:p@h:443?path=%2Fws&x=1"), s("trojan://h:443")];
        let u = build_policy_group("roundRobin", &tricky);
        assert_eq!(policy_group_members(&u), Some(tricky));

        // Invalid types / shapes.
        assert_eq!(
            policy_group_type("policygroup://localhost/?type=fastest"),
            None
        );
        assert_eq!(policy_group_type("chain://localhost/?type=random"), None);
        assert_eq!(
            policy_group_members("policygroup://localhost/?type=fastest&members=[]"),
            None
        );
        assert_eq!(
            policy_group_members("policygroup://localhost/?type=random"),
            None
        );
        let bad_cases: Vec<String> = vec![
            // too few members
            format!(
                "{POLICY_PREFIX}random&members={}",
                uri_encode(r#"["vless://a"]"#)
            ),
            // non-string member
            format!(
                "{POLICY_PREFIX}random&members={}",
                uri_encode(r#"["vless://a",5]"#)
            ),
            // chain / freedom / group members forbidden
            format!(
                "{POLICY_PREFIX}random&members={}",
                uri_encode(r#"["vless://a","chain://localhost/?hopList=x"]"#)
            ),
            format!(
                "{POLICY_PREFIX}random&members={}",
                uri_encode(r#"["vless://a","freedom://localhost"]"#)
            ),
            format!(
                "{POLICY_PREFIX}random&members={}",
                uri_encode(r#"["vless://a","policygroup://x"]"#)
            ),
            format!(
                "{POLICY_PREFIX}random&members={}",
                uri_encode(r#"["vless://a","pgroup://x"]"#)
            ),
            // invalid nodeid
            format!(
                "{POLICY_PREFIX}random&members={}",
                uri_encode(r#"["vless://a","nodeid://bad/id"]"#)
            ),
            // malformed member
            format!(
                "{POLICY_PREFIX}random&members={}",
                uri_encode(r#"["vless://a","no-scheme"]"#)
            ),
        ];
        for u in &bad_cases {
            assert_eq!(policy_group_members(u), None, "{u}");
        }
        // 256 members allowed, 257 rejected.
        let ok256: Vec<String> = (0..256).map(|i| format!("vless://h{i}:443")).collect();
        assert_eq!(
            policy_group_members(&build_policy_group("random", &ok256)).map(|v| v.len()),
            Some(256)
        );
        let too257: Vec<String> = (0..257).map(|i| format!("vless://h{i}:443")).collect();
        assert_eq!(
            policy_group_members(&build_policy_group("random", &too257)),
            None
        );
        // Member over MAX_URI is rejected.
        let long_member = vec![s("vless://a"), format!("vless://{}", "x".repeat(MAX_URI))];
        assert_eq!(
            policy_group_members(&build_policy_group("random", &long_member)),
            None
        );
    }

    #[test]
    fn chain_hops_hoplist_and_legacy_hop1_hop2() {
        let hops = vec![
            s("vless://a@h1:443"),
            s("nodeid://hop_2"),
            s("trojan://h3:443"),
        ];
        let uri = build_chain(&hops);
        assert!(uri.starts_with(CHAIN_PREFIX));
        assert_eq!(chain_hops(&uri), Some(hops.clone()));
        // normalized: chain always re-encoded as hopList.
        assert_eq!(normalized(&uri), uri);
        let legacy = format!(
            "chain://localhost/?hop1={}&hop2={}",
            uri_encode("vless://a@h1:443?x=1"),
            uri_encode("vless://b@h2:443")
        );
        assert_eq!(
            chain_hops(&legacy),
            Some(vec![s("vless://a@h1:443?x=1"), s("vless://b@h2:443")])
        );
        assert_eq!(
            normalized(&legacy),
            build_chain(&[s("vless://a@h1:443?x=1"), s("vless://b@h2:443")])
        );
        assert_eq!(normalized("vless://a"), "vless://a");

        // Invalid chains.
        assert_eq!(chain_hops("vless://a"), None);
        assert_eq!(chain_hops("chain://localhost/?hopList=not-json"), None);
        assert_eq!(chain_hops("chain://localhost/?hop1=vless://a"), None);
        assert_eq!(
            chain_hops(&format!(
                "chain://localhost/?hopList={}",
                uri_encode(r#"["vless://a"]"#)
            )),
            None
        );
        assert_eq!(
            chain_hops(&format!(
                "chain://localhost/?hopList={}",
                uri_encode(r#"["vless://a",3]"#)
            )),
            None
        );
        let many: Vec<String> = (0..17).map(|i| format!("vless://h{i}:443")).collect();
        assert_eq!(
            chain_hops(&format!(
                "chain://localhost/?hopList={}",
                uri_encode(&serde_json::to_string(&many).unwrap())
            )),
            None
        );
        let sixteen: Vec<String> = (0..16).map(|i| format!("vless://h{i}:443")).collect();
        assert!(chain_hops(&build_chain(&sixteen)).is_some());
        // Forbidden hop kinds.
        for bad in [
            r#"["vless://a","chain://localhost/?hopList=x"]"#,
            r#"["vless://a","freedom://localhost"]"#,
            r#"["vless://a","nodeid://bad/id"]"#,
            r#"["vless://a","no-scheme"]"#,
        ] {
            let u = format!("chain://localhost/?hopList={}", uri_encode(bad));
            assert_eq!(chain_hops(&u), None, "{bad}");
        }
        // Members are trimmed.
        let trimmed = format!(
            "chain://localhost/?hopList={}",
            uri_encode(r#"[" vless://a "," vless://b "]"#)
        );
        assert_eq!(
            chain_hops(&trimmed),
            Some(vec![s("vless://a"), s("vless://b")])
        );
        // hopList with 3 hops and a literal nodeid hop is fine.
        assert!(chain_hops(
            "chain://localhost/?hopList=%5B%22vless%3A%2F%2Fa%22%2C%22nodeid%3A%2F%2Fx%22%5D"
        )
        .is_some());
    }

    #[test]
    fn valid_connect_and_custom_outbound_tables() {
        let vless = "vless://uuid@host:443?security=reality";
        let chain_ok = build_chain(&[s(vless), s("trojan://h:443")]);
        let chain_ref = build_chain(&[s(vless), s("nodeid://n1")]);
        let group_ok = build_policy_group("random", &[s(vless), s("trojan://h:443")]);
        let group_ref = build_policy_group("random", &[s(vless), s("nodeid://n1")]);

        assert!(valid_connect_uri(Some(vless)));
        assert!(valid_connect_uri(Some(FREEDOM_URI)));
        assert!(valid_connect_uri(Some("nodeid://n1")));
        assert!(valid_connect_uri(Some(&chain_ok)));
        assert!(valid_connect_uri(Some(&chain_ref)));
        assert!(valid_connect_uri(Some(&group_ok)));
        assert!(valid_connect_uri(Some(&group_ref)));
        assert!(valid_connect_uri(Some("vless://h")));
        for bad in [
            None,
            Some(""),
            Some("no-scheme"),
            Some("vless://"),
            Some("vless://a b"),
            Some("1abc://x"),
            Some("nodeid://"),
            Some("nodeid://bad/id"),
            Some(&format!("vless://{}", "x".repeat(MAX_URI))),
            Some("chain://localhost/?hopList=bad"),
            Some("policygroup://localhost/?type=bogus&members=x"),
        ] {
            assert!(!valid_connect_uri(bad), "{bad:?}");
        }

        // Custom outbounds: no nodeid refs, no groups, freedom and chains allowed.
        assert!(valid_custom_outbound_uri(Some(vless)));
        assert!(valid_custom_outbound_uri(Some("  vless://h  ")));
        assert!(valid_custom_outbound_uri(Some(FREEDOM_URI)));
        assert!(valid_custom_outbound_uri(Some("FrEeDoM://anything")));
        assert!(valid_custom_outbound_uri(Some(&chain_ok)));
        assert!(valid_custom_outbound_uri(Some("core://x")));
        let long_freedom = format!("freedom://{}", "x".repeat(9000));
        for bad in [
            None,
            Some("nodeid://n1"),
            Some(chain_ref.as_str()),
            Some(group_ok.as_str()),
            Some(group_ref.as_str()),
            Some("pgroup://localhost/?type=random"),
            Some("freedom://"),
            Some("freedom://a b"),
            Some(long_freedom.as_str()),
        ] {
            assert!(!valid_custom_outbound_uri(bad), "{bad:?}");
        }
        assert!(!valid_custom_outbound_uri(Some(&format!(
            "vless://{}",
            "x".repeat(MAX_URI)
        ))));
        assert!(valid_custom_outbound_uri(Some(&format!(
            "vless://{}",
            "x".repeat(MAX_URI - 8)
        ))));

        // hasNodeRefs
        assert!(has_node_refs("nodeid://n1"));
        assert!(has_node_refs(&chain_ref));
        assert!(!has_node_refs(&chain_ok));
        assert!(has_node_refs(&group_ref));
        assert!(!has_node_refs(&group_ok));
        assert!(!has_node_refs("chain://localhost/?hopList=bad"));
        assert!(!has_node_refs(
            "policygroup://localhost/?type=bogus&members=x"
        ));
        assert!(!has_node_refs(vless));
    }

    #[test]
    fn expand_refs_replaces_node_ids_and_rejects_bad_targets() {
        let mut by_id = HashMap::new();
        by_id.insert(s("n1"), s("vless://real1@h1:443"));
        by_id.insert(s("n2"), s("trojan://real2@h2:443"));
        by_id.insert(
            s("chainnode"),
            s("chain://localhost/?hopList=%5B%22vless%3A%2F%2Fa%22%2C%22vless%3A%2F%2Fb%22%5D"),
        );
        by_id.insert(s("freenode"), s(FREEDOM_URI));
        by_id.insert(s("groupnode"), s("pgroup://localhost/?type=random"));
        by_id.insert(s("emptyraw"), s(""));

        // No refs: returned as is, even without a level or readable files.
        assert_eq!(
            expand_refs("vless://a", LEVEL_NONE, None).as_deref(),
            Some("vless://a")
        );
        assert_eq!(expand_refs("nodeid://n1", LEVEL_NONE, Some(&by_id)), None);
        assert_eq!(expand_refs("nodeid://n1", LEVEL_ANONYMOUS, None), None);
        assert_eq!(
            expand_refs("nodeid://n1", LEVEL_FULL, Some(&by_id)).as_deref(),
            Some("vless://real1@h1:443")
        );
        assert_eq!(
            expand_refs("nodeid://missing", LEVEL_FULL, Some(&by_id)),
            None
        );
        assert_eq!(
            expand_refs("nodeid://emptyraw", LEVEL_FULL, Some(&by_id)).as_deref(),
            Some("")
        );
        // Case-insensitive prefix still strips the right number of chars.
        assert_eq!(
            expand_refs("NODEID://n1", LEVEL_FULL, Some(&by_id)).as_deref(),
            Some("vless://real1@h1:443")
        );

        // Chain with a node ref + literal hop.
        let chain = build_chain(&[s("nodeid://n1"), s("vless://lit:443")]);
        assert_eq!(
            expand_refs(&chain, LEVEL_ANONYMOUS, Some(&by_id)).as_deref(),
            Some(build_chain(&[s("vless://real1@h1:443"), s("vless://lit:443")]).as_str())
        );
        // Chain hop resolving to freedom/chain is rejected; missing node too.
        let chain_f = build_chain(&[s("nodeid://freenode"), s("vless://lit:443")]);
        assert_eq!(expand_refs(&chain_f, LEVEL_FULL, Some(&by_id)), None);
        let chain_c = build_chain(&[s("nodeid://chainnode"), s("vless://lit:443")]);
        assert_eq!(expand_refs(&chain_c, LEVEL_FULL, Some(&by_id)), None);
        let chain_m = build_chain(&[s("nodeid://missing"), s("vless://lit:443")]);
        assert_eq!(expand_refs(&chain_m, LEVEL_FULL, Some(&by_id)), None);
        // Java quirk kept: chain hops do not reject pgroup:// targets.
        let chain_g = build_chain(&[s("nodeid://groupnode"), s("vless://lit:443")]);
        assert_eq!(
            expand_refs(&chain_g, LEVEL_FULL, Some(&by_id)).as_deref(),
            Some(
                build_chain(&[s("pgroup://localhost/?type=random"), s("vless://lit:443")]).as_str()
            )
        );

        // Policy group: refs expanded, literals kept, type preserved.
        let group = build_policy_group("leastLoad", &[s("vless://lit:443"), s("nodeid://n2")]);
        let expanded = expand_refs(&group, LEVEL_FULL, Some(&by_id)).unwrap();
        assert_eq!(
            policy_group_members(&expanded),
            Some(vec![s("vless://lit:443"), s("trojan://real2@h2:443")])
        );
        assert_eq!(policy_group_type(&expanded), Some("leastLoad"));
        for bad_target in ["chainnode", "freenode", "groupnode", "missing"] {
            let g = build_policy_group(
                "random",
                &[s("vless://lit:443"), s(&format!("nodeid://{bad_target}"))],
            );
            assert_eq!(
                expand_refs(&g, LEVEL_FULL, Some(&by_id)),
                None,
                "{bad_target}"
            );
        }
        // Invalid group/chain has no node refs (hasNodeRefs is false), so it
        // is returned unchanged like the Java early return.
        assert_eq!(
            expand_refs("chain://localhost/?hopList=bad", LEVEL_FULL, Some(&by_id)).as_deref(),
            Some("chain://localhost/?hopList=bad")
        );
        assert_eq!(
            expand_refs(
                "policygroup://localhost/?type=bogus&members=x",
                LEVEL_FULL,
                Some(&by_id)
            )
            .as_deref(),
            Some("policygroup://localhost/?type=bogus&members=x")
        );
    }

    #[test]
    fn entry_host_and_uri_host_port() {
        assert_eq!(entry_host(None), "");
        assert_eq!(entry_host(Some(FREEDOM_URI)), "");
        assert_eq!(
            entry_host(Some("vless://user@example.com:8443?x=1")),
            "example.com"
        );
        assert_eq!(
            entry_host(Some("trojan://pass@[2001:db8::1]:443")),
            "2001:db8::1"
        );
        assert_eq!(entry_host(Some("vless://no-port-host")), "no-port-host");
        assert_eq!(entry_host(Some("vmess://")), "");
        assert_eq!(entry_host(Some("garbage")), "");
        let chain = build_chain(&[
            s("vless://u@first.example:443"),
            s("vless://second.example:443"),
        ]);
        assert_eq!(entry_host(Some(&chain)), "first.example");
        let group = build_policy_group(
            "random",
            &[
                s("trojan://u@group-first.example:443"),
                s("vless://other.example:443"),
            ],
        );
        assert_eq!(entry_host(Some(&group)), "group-first.example");
        assert_eq!(entry_host(Some("chain://localhost/?hopList=bad")), "");
        assert_eq!(entry_host(Some("policygroup://localhost/?type=bogus")), "");

        assert_eq!(
            uri_host("vless://user:pass@host.example:443/path"),
            Some(s("host.example"))
        );
        assert_eq!(uri_host("vless://host.example"), Some(s("host.example")));
        assert_eq!(
            uri_host("vless://[2001:db8::1]:443"),
            Some(s("2001:db8::1"))
        );
        assert_eq!(uri_host("vless://[2001:db8::1]"), Some(s("2001:db8::1")));
        assert_eq!(uri_host("vless://:443"), None);
        assert_eq!(uri_host("vless://user@:443"), None);
        assert_eq!(uri_host("no-scheme"), None);
        assert_eq!(uri_port("vless://host:443"), Some(443));
        assert_eq!(uri_port("vless://host:0"), Some(0));
        assert_eq!(uri_port("vless://host"), None);
        assert_eq!(uri_port("vless://host:abc"), None);
        assert_eq!(uri_port("vless://host:443/"), Some(443));
        assert_eq!(uri_port("vless://[::1]:8443?x"), Some(8443));
    }

    #[test]
    fn anonymize_for_chains_groups_and_unknown_nodes() {
        let all = vec![
            json!({"id": "n1", "rawUri": "vless://u@known.example:443", "name": "Known", "protocol": "vless"}),
            json!({"id": "n2", "rawUri": "trojan://pass@other.example:443"}),
        ];
        // Unknown node: scheme://hidden (lower-cased, alias-aware? no alias mapping here).
        assert_eq!(
            anonymize("vless://secret@hidden.example:443", &all),
            "vless://hidden"
        );
        assert_eq!(anonymize("VLESS://x", &all), "vless://hidden");
        assert_eq!(anonymize("no-scheme", &all), "node://hidden");
        assert_eq!(anonymize("://x", &all), "node://hidden");
        // Freedom is always the literal freedom URI.
        assert_eq!(anonymize("Freedom://whatever", &all), FREEDOM_URI);
        // Known rawUri -> nodeid://id (first match wins).
        assert_eq!(
            anonymize("vless://u@known.example:443", &all),
            "nodeid://n1"
        );
        let dup = vec![
            json!({"id": "first", "rawUri": "vless://same"}),
            json!({"id": "second", "rawUri": "vless://same"}),
        ];
        assert_eq!(anonymize("vless://same", &dup), "nodeid://first");
        // Unknown chain: hops replaced (known -> nodeid, unknown -> scheme://hidden).
        let chain = build_chain(&[
            s("vless://u@known.example:443"),
            s("trojan://hidden-host:443"),
        ]);
        let anon = anonymize(&chain, &all);
        assert_eq!(
            chain_hops(&anon),
            Some(vec![s("nodeid://n1"), s("trojan://hidden")])
        );
        // Unknown policy group: members anonymised, type kept.
        let group = build_policy_group(
            "roundRobin",
            &[s("vless://u@known.example:443"), s("hy2://secret@h:443")],
        );
        let anon = anonymize(&group, &all);
        assert_eq!(policy_group_type(&anon), Some("roundRobin"));
        assert_eq!(
            policy_group_members(&anon),
            Some(vec![s("nodeid://n1"), s("hy2://hidden")])
        );
        assert_eq!(
            anonymize("chain://localhost/?hopList=bad", &all),
            "chain://hidden"
        );
        assert_eq!(
            anonymize("policygroup://localhost/?type=bogus&members=x", &all),
            "policygroup://hidden"
        );
    }

    #[test]
    fn profiles_nodes_selected_id_and_node_json() {
        let profiles = json!({
            "main": {
                "url": "https://sub.example",
                "nodes": [
                    {"id": "n1", "name": "Node 1", "rawUri": "vless://u@h1:443", "protocol": "vless", "address": "h1", "port": "443"},
                    {"id": "bad id", "rawUri": "vless://x"},
                    {"id": "n2", "rawUri": ""},
                    {"id": "n3", "rawUri": "pgroup://saved/group"},
                    {"id": "n4", "rawUri": "trojan://p@h4:443", "address": "h4", "port": "443"},
                    "not-an-object"
                ]
            },
            "other": [
                {"id": "n5", "name": "Hy", "rawUri": "hy2://x@h5:443"},
                {"id": "n1", "rawUri": "vless://duplicate-id"}
            ],
            "empty": [],
            "scalar": 5
        });
        let all = nodes_from_profiles(&profiles);
        assert_eq!(all.len(), 4);
        assert_eq!(all[0]["id"], "n1");
        assert_eq!(all[0]["category"], "main");
        assert_eq!(all[0]["port"], "443");
        assert_eq!(all[1]["id"], "n4");
        assert_eq!(all[1]["category"], "main");
        assert_eq!(all[2]["id"], "n5");
        assert_eq!(all[2]["category"], "other");
        assert_eq!(all[3]["id"], "n1");
        assert_eq!(all[3]["category"], "other");
        assert!(nodes_from_profiles(&json!([1, 2])).is_empty());
        assert!(nodes_from_profiles(&json!("x")).is_empty());

        let by_id = nodes_by_id(&all);
        assert_eq!(
            by_id.get("n1").map(String::as_str),
            Some("vless://u@h1:443"),
            "first wins"
        );
        assert_eq!(by_id.get("n5").map(String::as_str), Some("hy2://x@h5:443"));
        // Duplicate id "n1" collapses to its first occurrence.
        assert_eq!(by_id.len(), 3);

        assert_eq!(selected_id(None), "");
        assert_eq!(selected_id(Some("")), "");
        assert_eq!(selected_id(Some("  main:n1  \n")), "n1");
        assert_eq!(selected_id(Some("nocolon")), "");
        assert_eq!(selected_id(Some("main:")), "");
        assert_eq!(selected_id(Some("a:b:c")), "b:c");

        // Full vs anonymous node JSON.
        let full = node_json(&all[0], LEVEL_FULL, &all);
        assert_eq!(
            full,
            json!({"id": "n1", "name": "Node 1", "protocol": "vless", "uri": "vless://u@h1:443", "category": "main", "address": "h1", "port": "443"})
        );
        let anon = node_json(&all[0], LEVEL_ANONYMOUS, &all);
        assert_eq!(
            anon,
            json!({"id": "n1", "name": "Node 1", "protocol": "vless", "uri": "nodeid://n1"})
        );
        // Protocol defaults to schemeOf(rawUri); name defaults to "".
        let n5 = node_json(&all[2], LEVEL_FULL, &all);
        assert_eq!(n5["protocol"], "hysteria2");
        assert_eq!(n5["name"], "Hy");
        assert_eq!(n5["category"], "other");
        assert_eq!(n5["address"], "");
        assert_eq!(n5["port"], "");

        let listed = nodes_json(&all, "n1", LEVEL_ANONYMOUS);
        let keys: Vec<&str> = listed
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, vec!["level", "activeId", "nodes"]);
        assert_eq!(listed["level"], "anonymous");
        assert_eq!(listed["activeId"], "n1");
        assert_eq!(listed["nodes"].as_array().unwrap().len(), 4);
        assert_eq!(listed["nodes"][0]["uri"], "nodeid://n1");
        let listed = nodes_json(&all, "n1", LEVEL_FULL);
        assert_eq!(listed["nodes"][1]["address"], "h4");
        assert_eq!(listed["nodes"][1]["port"], "443");
    }

    #[test]
    fn active_node_info_selected_direct_and_session_sources() {
        let all = vec![
            json!({"id": "n1", "name": "Node 1", "rawUri": "vless://u@h1:443", "protocol": "vless", "category": "main", "address": "h1", "port": "443"}),
            json!({"id": "n2", "name": "Node 2", "rawUri": "chain://localhost/?hopList=%5B%22vless%3A%2F%2Fa%22%2C%22vless%3A%2F%2Fb%22%5D"}),
        ];
        let plain = ActiveState {
            connected: true,
            known: true,
            ..Default::default()
        };
        // Selected known node.
        let v = active_node_info(&all, "n1", &plain, LEVEL_FULL);
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["connected", "known", "source", "node"]);
        assert_eq!(v["connected"], true);
        assert_eq!(v["known"], true);
        assert_eq!(v["source"], "selected");
        assert_eq!(v["node"]["id"], "n1");
        assert_eq!(v["node"]["address"], "h1");
        let v = active_node_info(&all, "n1", &plain, LEVEL_ANONYMOUS);
        assert_eq!(v["node"]["uri"], "nodeid://n1");

        // Selection id with no matching node -> direct (freedom).
        let v = active_node_info(&all, "missing", &plain, LEVEL_FULL);
        assert_eq!(v["source"], "direct");
        assert_eq!(
            v["node"],
            json!({"id": "", "name": "", "protocol": "freedom", "uri": "freedom://localhost"})
        );
        let v = active_node_info(&all, "", &plain, LEVEL_ANONYMOUS);
        assert_eq!(v["source"], "direct");
        assert_eq!(v["node"]["uri"], "freedom://localhost");

        // Selected chain node.
        let v = active_node_info(&all, "n2", &plain, LEVEL_FULL);
        assert_eq!(v["source"], "selected");
        assert_eq!(v["node"]["id"], "n2");

        // Session active with a node not in the user's list.
        let session = ActiveState {
            connected: true,
            known: false,
            in_session: true,
            session_name: "Borrowed",
            session_caller: "com.other",
            session_json: Some(r#"{"rawUri":"vless://u@session-host.example:8443"}"#),
        };
        let v = active_node_info(&all, "n1", &session, LEVEL_FULL);
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            vec!["connected", "known", "source", "node", "session"]
        );
        assert_eq!(v["source"], "session");
        assert_eq!(v["known"], false);
        assert_eq!(
            v["session"],
            json!({"name": "Borrowed", "caller": "com.other"})
        );
        assert_eq!(
            v["node"],
            json!({"id": "", "name": "Borrowed", "protocol": "vless", "uri": "vless://u@session-host.example:8443", "category": "", "address": "session-host.example", "port": "8443"})
        );
        // Anonymous reader sees only <scheme>://hidden.
        let v = active_node_info(&all, "n1", &session, LEVEL_ANONYMOUS);
        assert_eq!(
            v["node"],
            json!({"id": "", "name": "Borrowed", "protocol": "vless", "uri": "vless://hidden"})
        );
        assert_eq!(
            v["session"],
            json!({"name": "Borrowed", "caller": "com.other"})
        );

        // Session whose rawUri is one of the user's nodes -> matched node JSON.
        let session_known = ActiveState {
            in_session: true,
            session_name: "Mine",
            session_caller: "com.other",
            session_json: Some(r#"{"rawUri":"vless://u@h1:443"}"#),
            ..Default::default()
        };
        let v = active_node_info(&all, "n2", &session_known, LEVEL_FULL);
        assert_eq!(v["source"], "session");
        assert_eq!(v["node"]["id"], "n1");
        assert_eq!(v["node"]["category"], "main");
        // Anonymous reader of a known node gets nodeid://n1.
        let v = active_node_info(&all, "n2", &session_known, LEVEL_ANONYMOUS);
        assert_eq!(v["node"]["uri"], "nodeid://n1");

        // Session with unreadable / empty / broken session.json -> direct-like custom node (rawUri ""),
        // source stays "session" and the name is the session name.
        for sj in [None, Some("   "), Some("{oops"), Some("[1]")] {
            let st = ActiveState {
                in_session: true,
                session_name: "NoCfg",
                session_caller: "com.x",
                session_json: sj,
                ..Default::default()
            };
            let v = active_node_info(&all, "n1", &st, LEVEL_FULL);
            assert_eq!(v["source"], "session");
            assert_eq!(v["node"]["protocol"], "freedom");
            assert_eq!(v["node"]["uri"], FREEDOM_URI);
            assert_eq!(v["node"]["name"], "NoCfg");
            let v = active_node_info(&all, "n1", &st, LEVEL_ANONYMOUS);
            assert_eq!(v["node"]["uri"], FREEDOM_URI);
        }

        // Session node with a URI that has no port: port is empty, address still set.
        let no_port = ActiveState {
            in_session: true,
            session_name: "NoPort",
            session_caller: "com.x",
            session_json: Some(r#"{"rawUri":"trojan://pw@custom.example"}"#),
            ..Default::default()
        };
        let v = active_node_info(&all, "n1", &no_port, LEVEL_FULL);
        assert_eq!(v["node"]["protocol"], "trojan");
        assert_eq!(v["node"]["address"], "custom.example");
        assert_eq!(v["node"]["port"], "");
        assert_eq!(v["node"]["category"], "");
        // A session chain node in full mode gets no address/port fields.
        let chain_raw = build_chain(&[s("vless://a@first.example:443"), s("vless://b:443")]);
        let sj = format!(r#"{{"rawUri":"{chain_raw}"}}"#);
        let chain_session = ActiveState {
            in_session: true,
            session_name: "Chain",
            session_caller: "com.x",
            session_json: Some(&sj),
            ..Default::default()
        };
        let v = active_node_info(&all, "n1", &chain_session, LEVEL_FULL);
        assert_eq!(v["node"]["uri"], chain_raw);
        assert!(v["node"].get("address").is_none());
        assert!(v["node"].get("port").is_none());
    }

    #[test]
    fn once_grants_ttl_signature_and_access_level() {
        let mut once = OnceGrants::new();
        let perm: HashMap<String, String> = HashMap::new();
        assert_eq!(access_level(None, "sig", 0, &mut once, &perm), LEVEL_NONE);
        assert_eq!(
            access_level(Some(""), "sig", 0, &mut once, &perm),
            LEVEL_NONE
        );
        assert_eq!(
            access_level(Some("pkg"), "", 0, &mut once, &perm),
            LEVEL_NONE
        );
        assert_eq!(
            access_level(Some("pkg"), "sig", 0, &mut once, &perm),
            LEVEL_NONE
        );

        once.grant("pkg", "full", "sig", 1_000);
        assert_eq!(once.len(), 1);
        assert_eq!(
            access_level(Some("pkg"), "sig", 1_000, &mut once, &perm),
            LEVEL_FULL
        );
        assert_eq!(
            access_level(Some("pkg"), "sig", 1_000 + ONCE_TTL_MS, &mut once, &perm),
            LEVEL_FULL,
            "expires < now, so the exact expiry instant is still valid"
        );
        assert_eq!(
            access_level(
                Some("pkg"),
                "sig",
                1_000 + ONCE_TTL_MS + 1,
                &mut once,
                &perm
            ),
            LEVEL_NONE
        );
        assert!(once.is_empty(), "expired grant is removed on lookup");

        // Signature mismatch is ignored; any other level cleans to anonymous.
        once.grant("pkg", "weird", "sigA", 0);
        assert_eq!(
            access_level(Some("pkg"), "sigB", 10, &mut once, &perm),
            LEVEL_NONE
        );
        assert_eq!(once.len(), 1);
        assert_eq!(
            access_level(Some("pkg"), "sigA", 10, &mut once, &perm),
            LEVEL_ANONYMOUS
        );
        once.remove("pkg");
        assert!(once.is_empty());
    }

    #[test]
    fn permanent_grants_and_combined_access_level() {
        let mut perm: HashMap<String, String> = HashMap::new();
        let stored = grant_permanent(None, "sigA", "full", 5_000).unwrap();
        assert_eq!(stored, r#"{"sig":"sigA","level":"full","since":5000}"#);
        perm.insert(s("com.a"), stored.clone());

        // Missing level -> anonymous when signature matches; signature mismatch -> none.
        assert_eq!(
            permanent_level(Some(r#"{"sig":"s"}"#), "s"),
            LEVEL_ANONYMOUS
        );
        assert_eq!(
            permanent_level(Some(r#"{"sig":"s","level":"full"}"#), "other"),
            LEVEL_NONE
        );
        assert_eq!(permanent_level(Some("bad"), "s"), LEVEL_NONE);
        assert_eq!(permanent_level(Some("[1]"), "s"), LEVEL_NONE);
        assert_eq!(permanent_level(None, "s"), LEVEL_NONE);
        assert_eq!(
            permanent_level(Some(r#"{"sig":"s","level":"weird"}"#), "s"),
            LEVEL_ANONYMOUS
        );

        assert!(is_permanent("com.a", "sigA", &perm));
        assert!(!is_permanent("com.a", "sigB", &perm));
        assert!(!is_permanent("com.a", "", &perm));
        assert!(!is_permanent("com.b", "sigA", &perm));

        // Existing record keeps its "since"; corrupt existing record fails (Java returns false).
        let again = grant_permanent(Some(&stored), "sigA", "anonymous", 9_000).unwrap();
        assert_eq!(again, r#"{"sig":"sigA","level":"anonymous","since":5000}"#);
        assert_eq!(
            grant_permanent(Some("corrupt"), "sigA", "full", 9_000),
            None
        );
        assert_eq!(grant_permanent(Some("[1]"), "sigA", "full", 9_000), None);
        // Old record without since -> now.
        let fresh = grant_permanent(Some(r#"{"sig":"x"}"#), "sigA", "weird", 9_000).unwrap();
        assert_eq!(fresh, r#"{"sig":"sigA","level":"anonymous","since":9000}"#);

        // Combined access: higher rank of once and permanent wins.
        let mut once = OnceGrants::new();
        assert_eq!(
            access_level(Some("com.a"), "sigA", 1, &mut once, &perm),
            LEVEL_FULL
        );
        once.grant("com.b", "full", "sigB", 0);
        let stored_b = grant_permanent(None, "sigB", "anonymous", 0).unwrap();
        perm.insert(s("com.b"), stored_b);
        assert_eq!(
            access_level(Some("com.b"), "sigB", 1, &mut once, &perm),
            LEVEL_FULL
        );
        let mut once2 = OnceGrants::new();
        once2.grant("com.b", "anonymous", "sigB", 0);
        assert_eq!(
            access_level(Some("com.b"), "sigB", 1, &mut once2, &perm),
            LEVEL_ANONYMOUS
        );
        // Wrong signature for the stored grant -> no access even if once expired.
        assert_eq!(
            access_level(Some("com.a"), "sigZ", 1, &mut once, &perm),
            LEVEL_NONE
        );

        // permanentGrants view: valid entries only, {level, since}, cleaned level.
        let listed = permanent_grants(&[
            (s("com.a"), stored.clone()),
            (s("broken"), s("nope")),
            (s("weird"), s(r#"{"sig":"x","level":"full"}"#)),
            (s("empty"), s(r#"{"sig":"x"}"#)),
        ]);
        assert_eq!(
            listed,
            vec![
                (s("com.a"), json!({"level": "full", "since": 5000})),
                (s("weird"), json!({"level": "full", "since": 0})),
                (s("empty"), json!({"level": "anonymous", "since": 0})),
            ]
        );
        assert_eq!(PREFS, "ext_nodes");
        assert_eq!(
            ACTION_REQUEST_ACCESS,
            "com.huskydg.magicv2ray.action.REQUEST_NODE_ACCESS"
        );
    }
}
