//! DNS helpers ported from `helper.js`: query strategy, engine options,
//! upstream/per-upstream routing rules, outbound-resolve servers and the
//! exposed SOCKS inbound.

use crate::util::{
    arr, as_str, get, is_false, is_true, js_to_string, js_trim, number_value, obj, or_str,
    parse_int_radix, sv, truthy, unwrap_ipv6,
};
use regex::Regex;
use serde_json::{Map, Value};
use std::sync::OnceLock;
use url::Url;

pub const LEGACY_DNS: [&str; 2] = [
    "https://one.one.one.one/dns-query",
    "https://dns.google/dns-query",
];

/// `DEFAULT_FOREIGN_DNS` = `LEGACY_DNS.join(", ")`.
pub const DEFAULT_FOREIGN_DNS: &str =
    "https://one.one.one.one/dns-query, https://dns.google/dns-query";
pub const DEFAULT_DIRECT_DNS_DOMAINS: &str = "geosite:cn, geosite:private";

pub const DNS_MODULE_TAG: &str = "dns_out";
pub const DNS_DIRECT_LOCALDNS_TAG: &str = "dns_direct_localdns";
pub const DNS_PROXY_LOCALDNS_TAG: &str = "dns_proxy_localdns";
pub const EXPOSE_SOCKS_TAG: &str = "socks-in";
pub const FAKEDNS_POOL_V4: &str = "198.19.0.0/16";
pub const FAKEDNS_POOL_V6: &str = "2001:2::/48";

pub const DNS_QUERY_STRATEGIES: [&str; 4] = ["UseIP", "UseIPv4", "UseIPv6", "UseSystem"];

/// `DNS_PRESETS`: built-in DNS server sets keyed by `settings.dnsPreset`.
/// Each set replaces `directDns`, `directDnsDomains`, `foreignDns` and
/// `dnsOutboundDomain` only while the config is generated.
pub fn dns_preset(name: &str) -> Option<Vec<(&'static str, Value)>> {
    match name {
        "global" => Some(vec![
            ("directDns", sv("")),
            ("directDnsDomains", sv("")),
            ("foreignDns", sv(DEFAULT_FOREIGN_DNS)),
            ("dnsOutboundDomain", sv("localdns")),
        ]),
        "chinese" => Some(vec![
            ("directDns", sv("quic+local://223.5.5.5")),
            ("directDnsDomains", sv(DEFAULT_DIRECT_DNS_DOMAINS)),
            ("foreignDns", sv(DEFAULT_FOREIGN_DNS)),
            ("dnsOutboundDomain", sv("localdns")),
        ]),
        "russian" => Some(vec![
            (
                "directDns",
                sv("https://common.dot.dns.yandex.net/dns-query"),
            ),
            (
                "directDnsDomains",
                sv("geosite:category-ru, geosite:private"),
            ),
            ("foreignDns", sv(DEFAULT_FOREIGN_DNS)),
            ("dnsOutboundDomain", sv("localdns")),
        ]),
        "iranian" => Some(vec![
            // The network's own resolver: answers Iranian names without depending on a third-party server.
            ("directDns", sv("localdns")),
            (
                "directDnsDomains",
                sv("geosite:category-ir, geosite:private"),
            ),
            ("foreignDns", sv(DEFAULT_FOREIGN_DNS)),
            ("dnsOutboundDomain", sv("localdns")),
        ]),
        _ => None,
    }
}

/// Whether `name` is an own key of `DNS_PRESETS` (`global`/`chinese`/`russian`/`iranian`).
pub fn has_dns_preset(name: &str) -> bool {
    matches!(name, "global" | "chinese" | "russian" | "iranian")
}

/// `COUNTRY_TIME_ZONES`: "auto" follows the device time zone.
pub fn country_time_zones() -> &'static Vec<(&'static str, Regex)> {
    static TZ: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    TZ.get_or_init(|| {
        vec![
            (
                "cn",
                Regex::new(r"^Asia/(Shanghai|Urumqi|Chongqing|Chungking|Harbin|Kashgar)$").unwrap(),
            ),
            (
                "ru",
                Regex::new(r"^(Europe/(Moscow|Kaliningrad|Samara|Volgograd|Astrakhan|Kirov|Saratov|Ulyanovsk)|Asia/(Yekaterinburg|Omsk|Novosibirsk|Barnaul|Tomsk|Novokuznetsk|Krasnoyarsk|Irkutsk|Chita|Yakutsk|Khandyga|Vladivostok|Ust-Nera|Magadan|Sakhalin|Srednekolymsk|Kamchatka|Anadyr))$").unwrap(),
            ),
            ("ir", Regex::new(r"^(Asia/Tehran|Iran)$").unwrap()),
        ]
    })
}

/// The device's IANA time zone (`Intl.DateTimeFormat().resolvedOptions().timeZone`).
/// On wasm32 this asks the JS engine; natively `TZ` is used when set.
pub fn device_time_zone() -> String {
    #[cfg(target_arch = "wasm32")]
    {
        if let Ok(v) = js_sys::eval(
            "(function(){try{return Intl.DateTimeFormat().resolvedOptions().timeZone||''}catch(e){return ''}})()",
        ) {
            if let Some(s) = v.as_string() {
                return s;
            }
        }
        String::new()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::env::var("TZ").unwrap_or_default()
    }
}

/// `detectCountry(timeZone)`: "cn" | "ru" | "ir" | "" (anywhere else).
/// When `time_zone` is `None` the JS `Intl.DateTimeFormat().resolvedOptions().timeZone`
/// is read from the device (see [`device_time_zone`]).
pub fn detect_country(time_zone: Option<&str>) -> &'static str {
    let tz_owned;
    let tz = match time_zone {
        Some(z) => z,
        None => {
            tz_owned = device_time_zone();
            tz_owned.as_str()
        }
    };
    for (code, re) in country_time_zones() {
        if re.is_match(tz) {
            return code;
        }
    }
    ""
}

/// `resolveDnsPresetName(name, timeZone)`: the built-in DNS set "auto" stands for.
pub fn resolve_dns_preset_name(name: &str, time_zone: Option<&str>) -> String {
    if name != "auto" {
        return name.to_string();
    }
    match detect_country(time_zone) {
        "cn" => "chinese",
        "ru" => "russian",
        "ir" => "iranian",
        _ => "global",
    }
    .to_string()
}

/// `applyDnsPreset(settings)`: copy of `settings` with the selected built-in
/// set's lists filled in, or `settings` unchanged when `dnsPreset` is not a
/// known set (`custom`, unknown values, or a missing property).
pub fn apply_dns_preset(settings: &Value) -> Value {
    apply_dns_preset_at(settings, None)
}

/// `applyDnsPreset(settings)` with an explicit device time zone (for "auto").
pub fn apply_dns_preset_at(settings: &Value, time_zone: Option<&str>) -> Value {
    if !truthy(Some(settings)) {
        return settings.clone();
    }
    let key = match get(settings, "dnsPreset") {
        Some(v) => {
            let raw = js_to_string(v);
            resolve_dns_preset_name(&raw, time_zone)
        }
        None => return settings.clone(),
    };
    let Some(preset) = dns_preset(&key) else {
        return settings.clone();
    };
    let mut out = obj(vec![]);
    crate::util::js_object_assign(&mut out, settings);
    for (k, v) in preset {
        crate::util::set(&mut out, k, v);
    }
    out
}

/// `DNS_DOMAIN_EXPECT_IPS`: matching `geoip:*` for a direct-DNS domain list
/// entry. Reproduces the plain-object property lookup of the original,
/// including inherited `Object.prototype` members.
pub fn dns_domain_expect_ip(domain: &str) -> Option<Value> {
    match domain {
        "geosite:cn" => return Some(sv("geoip:cn")),
        "geosite:category-ru" => return Some(sv("geoip:ru")),
        "geosite:category-ir" => return Some(sv("geoip:ir")),
        "geosite:private" => return Some(sv("geoip:private")),
        _ => {}
    }
    match domain {
        // Object.prototype is truthy and JSON-stringifies to `{}`.
        "__proto__" => Some(obj(vec![])),
        // Prototype functions are truthy but JSON.stringify turns them into
        // `null` inside an array.
        "constructor"
        | "toString"
        | "toLocaleString"
        | "valueOf"
        | "hasOwnProperty"
        | "isPrototypeOf"
        | "propertyIsEnumerable"
        | "__defineGetter__"
        | "__defineSetter__"
        | "__lookupGetter__"
        | "__lookupSetter__" => Some(Value::Null),
        _ => None,
    }
}

/// `splitDnsList(str)`: comma-separated list, trimmed, empties dropped.
pub fn split_dns_list(value: Option<&Value>) -> Vec<String> {
    if !truthy(value) {
        return Vec::new();
    }
    js_to_string(value.unwrap_or(&Value::Null))
        .split(',')
        .map(|s| js_trim(s).to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// `resolveDnsQueryStrategy(settings)`.
pub fn resolve_dns_query_strategy(settings: Option<&Value>) -> String {
    if let Some(qs) = settings
        .and_then(|s| get(s, "queryStrategy"))
        .and_then(as_str)
    {
        if DNS_QUERY_STRATEGIES.contains(&qs) {
            return qs.to_string();
        }
    }
    if settings
        .map(|s| truthy(get(s, "preferIpv6")))
        .unwrap_or(false)
    {
        "UseIPv6".to_string()
    } else {
        "UseIPv4".to_string()
    }
}

/// `buildDnsEngineOptions(settings)`: emits only options that differ from
/// Xray's defaults (except `enableParallelQuery`, on by default here).
pub fn build_dns_engine_options(settings: Option<&Value>) -> Value {
    let s = settings.unwrap_or(&Value::Null);
    let mut o = serde_json::Map::new();
    let disable_cache = is_true(get(s, "dnsDisableCache"));
    let disable_fallback = is_true(get(s, "dnsDisableFallback"));
    if disable_cache {
        o.insert("disableCache".into(), Value::Bool(true));
    }
    if !disable_cache && is_true(get(s, "dnsServeStale")) {
        o.insert("serveStale".into(), Value::Bool(true));
        if let Some(ttl) = parse_int_radix(get(s, "dnsServeExpiredTTL"), 10) {
            if ttl > 0.0 {
                o.insert("serveExpiredTTL".into(), number_value(ttl));
            }
        }
    }
    if disable_fallback {
        o.insert("disableFallback".into(), Value::Bool(true));
    }
    if !disable_fallback && is_true(get(s, "dnsDisableFallbackIfMatch")) {
        o.insert("disableFallbackIfMatch".into(), Value::Bool(true));
    }
    if !is_false(get(s, "dnsParallelQuery")) {
        o.insert("enableParallelQuery".into(), Value::Bool(true));
    }
    if is_true(get(s, "dnsUseSystemHosts")) {
        o.insert("useSystemHosts".into(), Value::Bool(true));
    }
    Value::Object(o)
}

/// Routable target extracted from a DNS server entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsRouteTarget {
    Ip(String),
    Domain(String),
}

fn scheme_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://").unwrap())
}

/// `_dnsServerRouteTarget(addr)`: `{ip}` or `{domain}` for a configured DNS
/// server entry; `None` for values that cannot be matched (`+local` schemes,
/// empty or malformed URLs).
pub fn dns_server_route_target(addr: &str) -> Option<DnsRouteTarget> {
    let mut host: String = js_trim(addr).to_string();
    if host.is_empty() {
        return None;
    }
    if let Some(caps) = scheme_re().captures(&host) {
        let scheme = caps
            .get(1)
            .map(|m| m.as_str().to_lowercase())
            .unwrap_or_default();
        if scheme.contains("+local") {
            return None;
        }
        let url = Url::parse(&host).ok()?;
        host = url.host_str()?.to_string();
    }
    let host = unwrap_ipv6(&host);
    if host.is_empty() {
        return None;
    }
    if crate::util::is_ip_addr(host) {
        Some(DnsRouteTarget::Ip(host.to_string()))
    } else {
        Some(DnsRouteTarget::Domain(host.to_string()))
    }
}

/// `_isLocalDnsEntry(addr)`.
pub fn is_local_dns_entry(addr: &str) -> bool {
    let s = js_trim(addr).to_lowercase();
    s == "localdns" || s == "dns-gateway.local"
}

/// `APP_DNS_PURPOSE` from helper.js: Direct and Proxy DNS servers answer apps'
/// queries (hijack) and routing lookups; resolving what an outbound dials is left
/// to the "outbound" servers.
pub const APP_DNS_PURPOSE: [&str; 2] = ["hijack", "routing"];

/// `_proxyDnsServer(address, extra)`: a proxy/legacy DNS server entry carrying a
/// match-all domain rule and the app-purposes list so it keeps its place ahead of
/// every domain rule (FakeDNS and Direct DNS included).
pub fn proxy_dns_server(address: &str, tag: Option<&str>) -> Value {
    let mut entry = Map::new();
    entry.insert("address".into(), sv(address));
    if let Some(tag) = tag {
        entry.insert("tag".into(), sv(tag));
    }
    entry.insert("domains".into(), arr(vec![sv("regexp:.+")]));
    entry.insert(
        "purpose".into(),
        arr(APP_DNS_PURPOSE.iter().map(|p| sv(*p)).collect()),
    );
    Value::Object(entry)
}

/// `_buildOutboundDnsServers(settings)`.
pub fn build_outbound_dns_servers(settings: Option<&Value>) -> Vec<Value> {
    let mut list = split_dns_list(settings.and_then(|s| get(s, "dnsOutboundDomain")));
    let system_resolve_off = settings
        .map(|s| is_false(get(s, "dnsSystemResolveOutbound")))
        .unwrap_or(false);
    if list.is_empty() || settings.is_none() || !system_resolve_off {
        list = vec!["localdns".to_string()];
    }
    let mut seen: Vec<String> = Vec::new();
    let mut servers: Vec<Value> = Vec::new();
    for entry in list {
        if entry.to_lowercase() == "fakedns" || seen.iter().any(|s| s == &entry) {
            continue;
        }
        seen.push(entry.clone());
        let id = format!("outbound-dns-{}", servers.len() + 1);
        servers.push(obj(vec![
            ("id", sv(id.clone())),
            ("tag", sv(id)),
            ("address", sv(entry)),
            ("purpose", arr(vec![sv("outbound")])),
            ("timeoutMs", number_value(3000.0)),
            ("skipFallback", Value::Bool(true)),
        ]));
    }
    servers
}

/// `_buildOutboundDnsRoutingRules(settings)`: `outbound-dns-N` -> `direct`.
pub fn build_outbound_dns_routing_rules(settings: Option<&Value>) -> Vec<Value> {
    build_outbound_dns_servers(settings)
        .into_iter()
        .filter_map(|s| {
            let tag = get(&s, "tag")?.clone();
            Some(obj(vec![
                ("type", sv("field")),
                ("inboundTag", arr(vec![tag])),
                ("outboundTag", sv("direct")),
            ]))
        })
        .collect()
}

/// `_buildDnsUpstreamRoutingRules(settings)`.
pub fn build_dns_upstream_routing_rules(settings: Option<&Value>) -> Vec<Value> {
    let mut rules: Vec<Value> = Vec::new();
    let mut has_direct_local = false;
    let mut has_proxy_local = false;

    let mut push_rule = |addr: &str, outbound_tag: &str, is_direct: bool| {
        if is_local_dns_entry(addr) {
            if is_direct {
                if !has_direct_local {
                    has_direct_local = true;
                    rules.push(obj(vec![
                        ("type", sv("field")),
                        ("inboundTag", arr(vec![sv(DNS_DIRECT_LOCALDNS_TAG)])),
                        ("outboundTag", sv(outbound_tag)),
                    ]));
                }
            } else if !has_proxy_local {
                has_proxy_local = true;
                rules.push(obj(vec![
                    ("type", sv("field")),
                    ("inboundTag", arr(vec![sv(DNS_PROXY_LOCALDNS_TAG)])),
                    ("outboundTag", sv(outbound_tag)),
                ]));
            }
            return;
        }
        let Some(target) = dns_server_route_target(addr) else {
            return;
        };
        let mut entries = vec![
            ("type", sv("field")),
            ("inboundTag", arr(vec![sv(DNS_MODULE_TAG)])),
            ("outboundTag", sv(outbound_tag)),
        ];
        match &target {
            DnsRouteTarget::Ip(ip) => entries.push(("ip", arr(vec![sv(ip.clone())]))),
            DnsRouteTarget::Domain(d) => entries.push(("domain", arr(vec![sv(d.clone())]))),
        }
        rules.push(obj(entries));
    };

    let Some(s) = settings else {
        return rules;
    };
    if !truthy(get(s, "localDns")) {
        return rules;
    }

    for addr in split_dns_list(get(s, "directDns")) {
        push_rule(&addr, "direct", true);
    }
    let foreign_tag = if truthy(get(s, "dnsViaProxy")) {
        "proxy"
    } else {
        "direct"
    };
    for addr in split_dns_list(get(s, "foreignDns")) {
        push_rule(&addr, foreign_tag, false);
    }
    rules
}

/// `buildExposedSocksInbounds(settings, sniffing)`.
pub fn build_exposed_socks_inbounds(settings: Option<&Value>, sniffing: Value) -> Vec<Value> {
    let Some(s) = settings else {
        return Vec::new();
    };
    if !is_true(get(s, "exposeSocks")) {
        return Vec::new();
    }
    let Some(port) = parse_int_radix(get(s, "exposeSocksPort"), 10) else {
        return Vec::new();
    };
    if !(1024.0..=65535.0).contains(&port) {
        return Vec::new();
    }
    let user = or_str(get(s, "exposeSocksUser"), "");
    let pass = or_str(get(s, "exposeSocksPass"), "");
    let use_auth = is_true(get(s, "exposeSocksAuth"));
    if use_auth && (user.is_empty() || pass.is_empty()) {
        return Vec::new();
    }
    let listen = if is_true(get(s, "enableIPv6")) {
        "::"
    } else {
        "0.0.0.0"
    };
    let settings_obj = if use_auth {
        obj(vec![
            ("auth", sv("password")),
            (
                "accounts",
                arr(vec![obj(vec![("user", sv(user)), ("pass", sv(pass))])]),
            ),
            ("udp", Value::Bool(true)),
        ])
    } else {
        obj(vec![("auth", sv("noauth")), ("udp", Value::Bool(true))])
    };
    vec![obj(vec![
        ("tag", sv(EXPOSE_SOCKS_TAG)),
        ("port", number_value(port)),
        ("listen", sv(listen)),
        ("protocol", sv("socks")),
        ("settings", settings_obj),
        ("sniffing", sniffing),
    ])]
}

/// The `fakedns` list for `dns.fakedns` (both pools, fixed size).
pub fn build_fake_dns_pools() -> Vec<Value> {
    vec![
        obj(vec![
            ("ipPool", sv(FAKEDNS_POOL_V4)),
            ("poolSize", number_value(65535.0)),
        ]),
        obj(vec![
            ("ipPool", sv(FAKEDNS_POOL_V6)),
            ("poolSize", number_value(65535.0)),
        ]),
    ]
}
