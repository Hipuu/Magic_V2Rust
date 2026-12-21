//! Port of `DnsRefresh.java`: recomputes the network-dependent parts of a
//! generated config (`dns.hosts` pins for `localdns` / `dns-gateway.local`,
//! `gateway.local` and outbound server domains) without the WebUI.
//!
//! The WebUI stores under [`KEY`] which names it pinned and how it resolved
//! them (`{"v":1,"localdns":[...],"gateway":[...],"resolve":{"domains":[...],
//! "servers":[...]}}`). Replaying that against the current network rewrites
//! the config only when `dns.hosts` actually differs. A config without the
//! key (Professional mode, old config) is never touched.
//!
//! Android access (`NetInfo.systemDnsServers` / `gatewayAddresses`) and the
//! helper binary (`canExecute`, `dnsjson`) are behind the [`DnsEnv`] trait.
//! Java resolves the domains in parallel with a total 8 s budget; this port
//! resolves them in order and leaves timeouts to the `DnsEnv` implementation
//! (the helper applet already has its own timeout). File replacement keeps
//! the original file mode on Unix; `chown` is left to the platform caller.

use crate::org_json;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::OnceLock;

/// `DnsRefresh.KEY`: dynamic DNS metadata object inside `config.v3.json`.
pub const KEY: &str = "_mv2r_dyn";
/// Xray's "fail this name at once" host entry (rcode 3), same as
/// `LOCAL_DNS_NO_RESOLVER_HOSTS` in vars.js.
pub const NO_RESOLVER: &str = "#3";
/// `DnsRefresh.MAX_SERVERS`: servers tried per domain.
pub const MAX_SERVERS: usize = 3;
/// `DnsRefresh.TOTAL_TIMEOUT_MS` (Java parallel resolution budget).
pub const TOTAL_TIMEOUT_MS: u64 = 8000;
/// `DnsRefresh.ONE_QUERY_TIMEOUT_MS` (one `dnsjson` helper call).
pub const ONE_QUERY_TIMEOUT_MS: u64 = 4000;
/// Last resort when system DNS servers cannot be read (tcping resolution).
pub const FALLBACK_DNS: &str = "8.8.8.8";

/// Device/helper services `DnsRefresh` depends on.
pub trait DnsEnv {
    /// `NetInfo.systemDnsServers(ctx)`: DNS servers of the underlying
    /// physical network, usable entries only, in Android's order.
    fn system_dns_servers(&self) -> Vec<String>;
    /// `NetInfo.gatewayAddresses(ctx)`: the device's own non-tunnel addresses.
    fn gateway_addresses(&self) -> Vec<String>;
    /// `helper.canExecute()`: the root helper binary is present and executable.
    fn helper_available(&self) -> bool;
    /// `xhuskydg_helper dnsjson <domain> <server>` reduced with
    /// [`parse_dnsjson`]; empty on failure or timeout.
    fn lookup(&self, domain: &str, server: &str) -> Vec<String>;
}

/// Outcome of replaying the metadata against an environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshResult {
    /// `dns.hosts` changed; contains the new config text.
    Changed(String),
    /// Nothing to rewrite.
    Unchanged,
    /// The full `skipped: ...` status line.
    Skipped(String),
}

impl RefreshResult {
    /// The status line printed by `DnsRefreshMain`: `changed`,
    /// `unchanged` or `skipped: reason`.
    pub fn status_line(&self) -> &str {
        match self {
            RefreshResult::Changed(_) => "changed",
            RefreshResult::Unchanged => "unchanged",
            RefreshResult::Skipped(s) => s,
        }
    }
}

fn ipv4_like_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\d{1,3}(?:\.\d{1,3}){3}$").expect("valid ipv4 regex"))
}

/// `DnsRefresh.dnsjson` output handling: `{"error":false,"ipv4":[...],
/// "ipv6":[...]}` -> unique addresses, `ipv4` first then `ipv6`, skipping
/// empty entries. `error` defaults to `true` (key always printed by the
/// helper); anything unparsable yields an empty list.
pub fn parse_dnsjson(text: &str) -> Vec<String> {
    let Ok(v) = crate::remote_json::parse(text) else {
        return Vec::new();
    };
    if !v.is_object() || org_json::opt_bool(&v, "error", true) {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    for key in ["ipv4", "ipv6"] {
        let Some(arr) = org_json::opt_array(&v, key) else {
            continue;
        };
        for item in arr {
            let probe = match item {
                Value::String(s) => s.clone(),
                other => org_json::java_to_string(other),
            };
            if probe.is_empty() {
                continue;
            }
            // Java: optString(i) non-empty -> getString(i); a non-string
            // element throws and the outer catch keeps what was collected.
            let Value::String(s) = item else {
                return out;
            };
            if !out.contains(s) {
                out.push(s.clone());
            }
        }
    }
    out
}

fn get_string_array(meta: &Value, key: &str) -> Result<Option<Vec<String>>, String> {
    let Some(arr) = org_json::opt_array(meta, key) else {
        return Ok(None);
    };
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        match item {
            Value::String(s) => out.push(s.clone()),
            _ => return Err(format!("JSONArray[{i}] not a string")),
        }
    }
    Ok(Some(out))
}

fn bad_meta(e: &str) -> RefreshResult {
    RefreshResult::Skipped(format!("skipped: bad meta ({e})"))
}

/// `DnsRefresh.resolveInto`: outbound server domains -> IPs through the
/// system DNS, updating `hosts` in place. The first server (of at most
/// [`MAX_SERVERS`]) that answers wins.
fn resolve_into(
    rs: &Value,
    sys: &[String],
    env: &dyn DnsEnv,
    hosts: &mut Map<String, Value>,
) -> Result<(), String> {
    let Some(doms) = get_string_array(rs, "domains")? else {
        return Ok(());
    };
    if doms.is_empty() {
        return Ok(());
    }
    let Some(srv) = get_string_array(rs, "servers")? else {
        return Ok(());
    };
    let mut servers: Vec<String> = Vec::new();
    for s in &srv {
        if s.eq_ignore_ascii_case("localdns") {
            for ip in sys {
                if !servers.contains(ip) {
                    servers.push(ip.clone());
                }
            }
        } else if !servers.contains(s) {
            servers.push(s.clone());
        }
    }
    if servers.is_empty() || !env.helper_available() {
        return Ok(());
    }
    for d in &doms {
        let ips = lookup_first(d, &servers, env);
        if !ips.is_empty() {
            hosts.insert(d.clone(), json!(ips));
        }
    }
    Ok(())
}

/// `DnsRefresh.lookup`: first server (up to [`MAX_SERVERS`]) that answers wins.
pub fn lookup_first(domain: &str, servers: &[String], env: &dyn DnsEnv) -> Vec<String> {
    for s in servers.iter().take(MAX_SERVERS) {
        let ips = env.lookup(domain, s);
        if !ips.is_empty() {
            return ips;
        }
    }
    Vec::new()
}

/// `DnsRefresh.refresh` without file I/O: decide/apply the pin changes to
/// the config text.
pub fn refresh_config_text(text: &str, env: &dyn DnsEnv) -> RefreshResult {
    let Ok(Value::Object(mut cfg)) = crate::remote_json::parse(text) else {
        return RefreshResult::Skipped("skipped: config is not JSON".to_string());
    };
    let Some(meta) = cfg.get(KEY).filter(|m| m.is_object()).cloned() else {
        return RefreshResult::Skipped("skipped: no dynamic DNS meta".to_string());
    };
    let Some(mut dns) = cfg.get("dns").filter(|d| d.is_object()).cloned() else {
        return RefreshResult::Skipped("skipped: no dns section".to_string());
    };
    let mut hosts: Map<String, Value> = match cfg
        .get("dns")
        .and_then(|d| d.get("hosts"))
        .and_then(Value::as_object)
    {
        Some(h) => h.clone(),
        None => Map::new(),
    };
    let before = org_json::to_string(&Value::Object(hosts.clone()));

    let sys = env.system_dns_servers();
    // localdns, dns-gateway.local -> DNS servers of the current network
    match get_string_array(&meta, "localdns") {
        Err(e) => return bad_meta(&e),
        Ok(Some(ld)) => {
            for name in ld {
                if !sys.is_empty() {
                    hosts.insert(name, json!(sys));
                } else if !hosts.contains_key(&name) {
                    // No usable DNS yet: only a config without any pin gets
                    // the "no resolver" placeholder.
                    hosts.insert(name, json!([NO_RESOLVER]));
                }
            }
        }
        Ok(None) => {}
    }
    // gateway.local -> own addresses (kept as is when the device reports none)
    match get_string_array(&meta, "gateway") {
        Err(e) => return bad_meta(&e),
        Ok(Some(gw)) => {
            let addrs = env.gateway_addresses();
            if !addrs.is_empty() {
                for name in gw {
                    hosts.insert(name, json!(addrs));
                }
            }
        }
        Ok(None) => {}
    }
    // outbound server domains -> IPs through the current system DNS
    if let Some(rs) = meta.get("resolve").filter(|r| r.is_object()) {
        if let Err(e) = resolve_into(rs, &sys, env, &mut hosts) {
            return bad_meta(&e);
        }
    }

    let after = org_json::to_string(&Value::Object(hosts.clone()));
    if after == before {
        return RefreshResult::Unchanged;
    }
    if let Some(d) = dns.as_object_mut() {
        d.insert("hosts".to_string(), Value::Object(hosts));
    }
    cfg.insert("dns".to_string(), dns);
    RefreshResult::Changed(org_json::to_string(&Value::Object(cfg)))
}

/// `DnsRefresh.write`: temp file in the same directory, fsync, keep the
/// target's mode on Unix, atomic rename. Errors read
/// `cannot replace <path>: <reason>` like the Java `IOException`.
pub fn write_preserving(target: &Path, text: &str) -> io::Result<()> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = parent.join(format!("{name}.dnsrefresh.tmp"));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(target) {
            let mode = meta.permissions().mode() & 0o7777;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
        }
        // chown(tmp, st_uid, st_gid) needs root and is skipped here; when
        // running as root the temp file already belongs to root.
    }
    if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(io::Error::new(
            e.kind(),
            format!("cannot replace {}: {}", target.display(), e),
        ));
    }
    Ok(())
}

/// `DnsRefresh.refresh`: the full file-level operation. Returns `"changed"`,
/// `"unchanged"` or `"skipped: ..."`; `Err` only when the config exists and
/// could not be read or written.
pub fn refresh_file(cfg_file: &Path, env: &dyn DnsEnv) -> io::Result<String> {
    if !cfg_file.is_file() {
        return Ok("skipped: no config".to_string());
    }
    let bytes = fs::read(cfg_file)?;
    let text = String::from_utf8_lossy(&bytes);
    match refresh_config_text(&text, env) {
        RefreshResult::Skipped(s) => Ok(s),
        RefreshResult::Unchanged => Ok("unchanged".to_string()),
        RefreshResult::Changed(new_text) => {
            write_preserving(cfg_file, &new_text)?;
            Ok("changed".to_string())
        }
    }
}

/// `DnsRefresh.resolveForTcping`: `"a,b"` (names / IP literals) -> resolved
/// IPs in order, IP literals kept as given (deduplicated). Names are
/// resolved through the current physical network's DNS servers (falling back
/// to [`FALLBACK_DNS`]) with the helper.
pub fn resolve_for_tcping(hosts: &str, env: &dyn DnsEnv) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut servers: Option<Vec<String>> = None;
    for raw in hosts.split(',') {
        let h = raw.trim();
        if h.is_empty() {
            continue;
        }
        let bare = if h.starts_with('[') && h.ends_with(']') && h.len() >= 2 {
            &h[1..h.len() - 1]
        } else {
            h
        };
        if bare.contains(':') || ipv4_like_re().is_match(bare) {
            if !out.iter().any(|x| x == h) {
                out.push(h.to_string());
            }
            continue;
        }
        let servers = servers.get_or_insert_with(|| {
            let mut s: Vec<String> = Vec::new();
            for ip in env.system_dns_servers() {
                if !ip.is_empty() && !s.contains(&ip) {
                    s.push(ip);
                }
            }
            if s.is_empty() {
                s.push(FALLBACK_DNS.to_string());
            }
            s
        });
        if env.helper_available() {
            for ip in lookup_first(h, servers, env) {
                if !out.iter().any(|x| x == &ip) {
                    out.push(ip);
                }
            }
        }
    }
    out.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    struct FakeEnv {
        sys: Vec<String>,
        gw: Vec<String>,
        helper: bool,
        answers: HashMap<(String, String), Vec<String>>,
        lookups: RefCell<Vec<(String, String)>>,
    }

    impl FakeEnv {
        fn new() -> Self {
            Self {
                sys: Vec::new(),
                gw: Vec::new(),
                helper: true,
                answers: HashMap::new(),
                lookups: RefCell::new(Vec::new()),
            }
        }
        fn answer(&mut self, domain: &str, server: &str, ips: &[&str]) {
            self.answers.insert(
                (domain.to_string(), server.to_string()),
                ips.iter().map(|s| s.to_string()).collect(),
            );
        }
    }

    impl DnsEnv for FakeEnv {
        fn system_dns_servers(&self) -> Vec<String> {
            self.sys.clone()
        }
        fn gateway_addresses(&self) -> Vec<String> {
            self.gw.clone()
        }
        fn helper_available(&self) -> bool {
            self.helper
        }
        fn lookup(&self, domain: &str, server: &str) -> Vec<String> {
            self.lookups
                .borrow_mut()
                .push((domain.to_string(), server.to_string()));
            self.answers
                .get(&(domain.to_string(), server.to_string()))
                .cloned()
                .unwrap_or_default()
        }
    }

    fn cfg_with_meta(meta: &str) -> String {
        format!(
            r#"{{"dns":{{"hosts":{{"existing.local":["1.2.3.4"]}}}},"_mv2r_dyn":{meta},"log":{{"loglevel":"warning"}}}}"#
        )
    }

    #[test]
    fn skip_reasons_match_dns_refresh() {
        let env = FakeEnv::new();
        assert_eq!(
            refresh_config_text("not json", &env),
            RefreshResult::Skipped("skipped: config is not JSON".into())
        );
        assert_eq!(
            refresh_config_text("[]", &env),
            RefreshResult::Skipped("skipped: config is not JSON".into())
        );
        assert_eq!(
            refresh_config_text(r#"{"dns":{}}"#, &env),
            RefreshResult::Skipped("skipped: no dynamic DNS meta".into())
        );
        assert_eq!(
            refresh_config_text(r#"{"_mv2r_dyn":{}}"#, &env),
            RefreshResult::Skipped("skipped: no dns section".into())
        );
        assert_eq!(
            refresh_config_text(r#"{"_mv2r_dyn":{},"dns":{}}"#, &env),
            RefreshResult::Unchanged
        );
        // A non-object meta is no meta (optJSONObject).
        assert_eq!(
            refresh_config_text(r#"{"_mv2r_dyn":[],"dns":{}}"#, &env).status_line(),
            "skipped: no dynamic DNS meta"
        );
        // Missing hosts object is created internally; no pins -> unchanged.
        assert_eq!(
            refresh_config_text(r#"{"_mv2r_dyn":{"v":1},"dns":{"hosts":[]}}"#, &env),
            RefreshResult::Unchanged
        );
    }

    #[test]
    fn localdns_and_gateway_pins_are_replayed() {
        let mut env = FakeEnv::new();
        env.sys = vec!["192.168.1.1".into(), "8.8.8.8".into()];
        env.gw = vec!["192.168.1.5".into()];
        let cfg = cfg_with_meta(
            r#"{"v":1,"localdns":["localdns","dns-gateway.local"],"gateway":["gateway.local"]}"#,
        );
        let RefreshResult::Changed(new_cfg) = refresh_config_text(&cfg, &env) else {
            panic!("expected change");
        };
        let v = crate::remote_json::parse(&new_cfg).unwrap();
        let hosts = &v["dns"]["hosts"];
        assert_eq!(hosts["existing.local"], json!(["1.2.3.4"]));
        assert_eq!(hosts["localdns"], json!(["192.168.1.1", "8.8.8.8"]));
        assert_eq!(
            hosts["dns-gateway.local"],
            json!(["192.168.1.1", "8.8.8.8"])
        );
        assert_eq!(hosts["gateway.local"], json!(["192.168.1.5"]));
        // Key order preserved, `_mv2r_dyn` still in place.
        assert!(new_cfg.starts_with(r#"{"dns":{"hosts":{"existing.local":["1.2.3.4"],"localdns":"#));
        assert!(new_cfg.contains(r#""_mv2r_dyn":{"v":1"#));

        // Second run: identical hosts -> unchanged (no rewrite).
        assert_eq!(
            refresh_config_text(&new_cfg, &env),
            RefreshResult::Unchanged
        );
    }

    #[test]
    fn empty_dns_keeps_old_pins_and_only_placeholders_missing_names() {
        let mut env = FakeEnv::new();
        env.sys = vec![];
        env.gw = vec![];
        // No previous pin -> "#3" placeholder, gateway untouched.
        let cfg = cfg_with_meta(r#"{"localdns":["localdns"],"gateway":["gateway.local"]}"#);
        let RefreshResult::Changed(new_cfg) = refresh_config_text(&cfg, &env) else {
            panic!("expected placeholder");
        };
        let v = crate::remote_json::parse(&new_cfg).unwrap();
        assert_eq!(v["dns"]["hosts"]["localdns"], json!(["#3"]));
        assert!(v["dns"]["hosts"].get("gateway.local").is_none());

        // Existing "#3" pin: nothing to write.
        assert_eq!(
            refresh_config_text(&new_cfg, &env),
            RefreshResult::Unchanged
        );

        // Existing real pin is kept while no DNS is known.
        let pinned = cfg_with_meta(r#"{"localdns":["localdns"]}"#)
            .replace(r#""hosts":{}"#, r#""hosts":{"localdns":["9.9.9.9"]}"#);
        let pinned = pinned.replace(
            r#"{"hosts":{"existing.local":["1.2.3.4"]}}"#,
            r#"{"hosts":{"existing.local":["1.2.3.4"],"localdns":["9.9.9.9"]}}"#,
        );
        assert_eq!(refresh_config_text(&pinned, &env), RefreshResult::Unchanged);
        // Gateway with addresses stays as is when the device reports none.
        let gw_pinned = cfg_with_meta(r#"{"gateway":["gateway.local"]}"#).replace(
            r#"{"existing.local":["1.2.3.4"]}"#,
            r#"{"existing.local":["1.2.3.4"],"gateway.local":["10.1.2.3"]}"#,
        );
        assert_eq!(
            refresh_config_text(&gw_pinned, &env),
            RefreshResult::Unchanged
        );
    }

    #[test]
    fn resolve_domains_uses_localdns_expansion_dedupe_and_first_server() {
        let mut env = FakeEnv::new();
        env.sys = vec!["10.0.0.1".into(), "10.0.0.2".into(), "10.0.0.3".into()];
        env.answer("a.example", "10.0.0.1", &[]);
        env.answer("a.example", "10.0.0.2", &["1.1.1.1", "::1"]);
        env.answer("a.example", "10.0.0.3", &["9.9.9.9"]); // 4th server, never asked
        env.answer("b.example", "10.0.0.1", &["2.2.2.2"]);
        env.answer("c.example", "1.1.1.1", &[]);
        let cfg = cfg_with_meta(
            r#"{"resolve":{"domains":["a.example","b.example","c.example"],"servers":["localdns","1.1.1.1","10.0.0.1"]}}"#,
        );
        let RefreshResult::Changed(new_cfg) = refresh_config_text(&cfg, &env) else {
            panic!("expected change");
        };
        let v = crate::remote_json::parse(&new_cfg).unwrap();
        let hosts = &v["dns"]["hosts"];
        assert_eq!(hosts["a.example"], json!(["1.1.1.1", "::1"]));
        assert_eq!(hosts["b.example"], json!(["2.2.2.2"]));
        assert!(
            hosts.get("c.example").is_none(),
            "unresolved domain keeps old pin / none"
        );
        // Server list: localdns(3 sys) + 1.1.1.1 + 10.0.0.1, deduped; only the first 3 are queried.
        let looked = env.lookups.borrow();
        assert_eq!(
            looked
                .iter()
                .filter(|(d, _)| d == "a.example")
                .map(|(_, s)| s.as_str())
                .collect::<Vec<_>>(),
            vec!["10.0.0.1", "10.0.0.2"]
        );
        // The first answering server wins: 10.0.0.2 answered for a.example, so
        // the third server is never asked for it.
        assert!(!looked
            .iter()
            .any(|(d, s)| d == "a.example" && s == "10.0.0.3"));
        assert_eq!(
            looked
                .iter()
                .filter(|(d, _)| d == "b.example")
                .map(|(_, s)| s.as_str())
                .collect::<Vec<_>>(),
            vec!["10.0.0.1"]
        );
        // c.example is not answered by the first 3 servers (10.0.0.1, 10.0.0.2,
        // 10.0.0.3); 1.1.1.1 is the 4th server and is beyond MAX_SERVERS.
        assert_eq!(looked.iter().filter(|(d, _)| d == "c.example").count(), 3);
        assert!(!looked
            .iter()
            .any(|(d, s)| d == "c.example" && s == "1.1.1.1"));
    }

    #[test]
    fn resolve_requires_servers_and_helper() {
        let mut env = FakeEnv::new();
        env.helper = false;
        env.answer("a.example", "1.1.1.1", &["1.1.1.1"]);
        let cfg = cfg_with_meta(r#"{"resolve":{"domains":["a.example"],"servers":["1.1.1.1"]}}"#);
        assert_eq!(refresh_config_text(&cfg, &env), RefreshResult::Unchanged);
        assert!(env.lookups.borrow().is_empty());

        env.helper = true;
        // Only "localdns" with no system servers -> empty server list -> skip.
        let cfg = cfg_with_meta(r#"{"resolve":{"domains":["a.example"],"servers":["localdns"]}}"#);
        assert_eq!(refresh_config_text(&cfg, &env), RefreshResult::Unchanged);
        assert!(env.lookups.borrow().is_empty());

        // Empty domains / missing servers -> skip.
        let cfg = cfg_with_meta(r#"{"resolve":{"domains":[],"servers":["1.1.1.1"]}}"#);
        assert_eq!(refresh_config_text(&cfg, &env), RefreshResult::Unchanged);
        let cfg = cfg_with_meta(r#"{"resolve":{"domains":["a.example"]}}"#);
        assert_eq!(refresh_config_text(&cfg, &env), RefreshResult::Unchanged);
    }

    #[test]
    fn bad_meta_types_are_reported() {
        let env = FakeEnv::new();
        let r = refresh_config_text(&cfg_with_meta(r#"{"localdns":["ok",5]}"#), &env);
        assert!(
            matches!(&r, RefreshResult::Skipped(s) if s.starts_with("skipped: bad meta (")),
            "{r:?}"
        );
        let r = refresh_config_text(&cfg_with_meta(r#"{"gateway":[null]}"#), &env);
        assert!(matches!(&r, RefreshResult::Skipped(s) if s.starts_with("skipped: bad meta (")));
        let r = refresh_config_text(
            &cfg_with_meta(r#"{"resolve":{"domains":[true],"servers":["1.1.1.1"]}}"#),
            &env,
        );
        assert!(matches!(&r, RefreshResult::Skipped(s) if s.starts_with("skipped: bad meta (")));
        // Non-array localdns is ignored (optJSONArray -> null).
        assert_eq!(
            refresh_config_text(&cfg_with_meta(r#"{"localdns":"x"}"#), &env),
            RefreshResult::Unchanged
        );
    }

    #[test]
    fn parse_dnsjson_handles_error_flag_and_dedupe() {
        assert_eq!(parse_dnsjson("not json"), Vec::<String>::new());
        assert_eq!(
            parse_dnsjson(r#"{"ipv4":["1.1.1.1"]}"#),
            Vec::<String>::new()
        );
        assert_eq!(
            parse_dnsjson(r#"{"error":true,"ipv4":["1.1.1.1"]}"#),
            Vec::<String>::new()
        );
        // org.json optBoolean accepts the strings "true"/"false".
        assert_eq!(
            parse_dnsjson(r#"{"error":"false","ipv4":["1.1.1.1"]}"#).len(),
            1
        );
        assert_eq!(
            parse_dnsjson(
                r#"{"error":false,"ipv4":["1.1.1.1","","2.2.2.2"],"ipv6":["1.1.1.1","::1",""]}"#
            ),
            vec!["1.1.1.1", "2.2.2.2", "::1"]
        );
        assert_eq!(
            parse_dnsjson(r#"{"error":false,"ipv6":["::1"],"ipv4":["1.1.1.1"]}"#),
            vec!["1.1.1.1", "::1"]
        );
        assert_eq!(parse_dnsjson(r#"{"error":false}"#), Vec::<String>::new());
        // A non-string element stops collection at that point.
        assert_eq!(
            parse_dnsjson(r#"{"error":false,"ipv4":["1.1.1.1",5,"2.2.2.2"]}"#),
            vec!["1.1.1.1"]
        );
        assert_eq!(
            parse_dnsjson(r#"{"error":false,"ipv4":[5]}"#),
            Vec::<String>::new()
        );
    }

    #[test]
    fn resolve_for_tcping_keeps_literals_and_resolves_names() {
        let mut env = FakeEnv::new();
        env.sys = vec!["192.168.1.1".into(), "8.8.8.8".into(), "1.1.1.1".into()];
        env.answer("example.com", "192.168.1.1", &[]);
        env.answer("example.com", "8.8.8.8", &["93.184.216.34"]);
        env.answer("b.example", "192.168.1.1", &["10.0.0.5"]);
        let out = resolve_for_tcping(
            " 1.1.1.1 , [2001:db8::1], example.com,, 1.1.1.1, b.example, 93.184.216.34, 2001:db8::2 ",
            &env,
        );
        // IPv6 literals with brackets stay bracketed; names resolve through helper;
        // dedupe keeps first occurrence order.
        assert_eq!(
            out,
            "1.1.1.1,[2001:db8::1],93.184.216.34,10.0.0.5,2001:db8::2"
        );

        // Helper unavailable: names are dropped, literals kept.
        env.helper = false;
        assert_eq!(resolve_for_tcping("1.2.3.4,example.com", &env), "1.2.3.4");
    }

    #[test]
    fn resolve_for_tcping_falls_back_to_8_8_8_8_without_system_dns() {
        let mut env = FakeEnv::new();
        env.answer("example.com", FALLBACK_DNS, &["1.2.3.4"]);
        assert_eq!(resolve_for_tcping("example.com", &env), "1.2.3.4");
        assert_eq!(
            env.lookups.borrow().as_slice(),
            &[("example.com".to_string(), "8.8.8.8".to_string())]
        );
        // 4+ system servers: only the first 3 are tried.
        let mut env = FakeEnv::new();
        env.sys = vec![
            "10.0.0.1".into(),
            "10.0.0.2".into(),
            "10.0.0.3".into(),
            "10.0.0.4".into(),
        ];
        env.answer("x.example", "10.0.0.3", &["5.6.7.8"]);
        assert_eq!(resolve_for_tcping("x.example", &env), "5.6.7.8");
        assert_eq!(env.lookups.borrow().len(), 3);
        assert_eq!(resolve_for_tcping("", &env), "");
        assert_eq!(resolve_for_tcping(" , ", &env), "");
    }

    #[test]
    fn refresh_file_writes_only_on_change_and_preserves_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.v3.json");
        let mut env = FakeEnv::new();
        env.sys = vec!["192.168.1.1".into()];
        let missing = refresh_file(&path, &env).unwrap();
        assert_eq!(missing, "skipped: no config");

        fs::write(&path, "garbage").unwrap();
        assert_eq!(
            refresh_file(&path, &env).unwrap(),
            "skipped: config is not JSON"
        );

        let cfg = cfg_with_meta(r#"{"localdns":["localdns"]}"#);
        fs::write(&path, &cfg).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(refresh_file(&path, &env).unwrap(), "changed");
        let written = fs::read_to_string(&path).unwrap();
        let v = crate::remote_json::parse(&written).unwrap();
        assert_eq!(v["dns"]["hosts"]["localdns"], json!(["192.168.1.1"]));
        assert!(!dir.path().join("config.v3.json.dnsrefresh.tmp").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Second run unchanged; file content identical.
        assert_eq!(refresh_file(&path, &env).unwrap(), "unchanged");
        assert_eq!(fs::read_to_string(&path).unwrap(), written);

        // Env change -> changed again.
        env.sys = vec!["8.8.8.8".into()];
        assert_eq!(refresh_file(&path, &env).unwrap(), "changed");
        let v: Value = crate::remote_json::parse(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(v["dns"]["hosts"]["localdns"], json!(["8.8.8.8"]));
    }
}
