//! `remote-shim.js`: remote WebUI host shim. When the page is served by the
//! app's own HTTP server (`RemoteWebServer` injects the shim) there is no
//! Android `window.ksu`; this module installs a compatible `window.ksu` and
//! `window.MV_REMOTE` that map the WebUI's shell commands onto the typed
//! `/api/*` REST endpoints (same whitelists as `RemoteApi`).
//!
//! The pure command router ([`route_command`]) and response transforms
//! ([`apply_response`]) are host-testable and checked against the reference
//! JS by `rust/tools/webui-oracle.mjs`. The wasm glue (`mod web`) performs
//! the XMLHttpRequests, installs the shim object, the `ksu://icon/` image
//! scheme patch, the clipboard fallback and the logout link.

use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;
use wasm_bindgen::prelude::*;

pub const REMOTE_FILES: [(&str, &str); 10] = [
    ("profiles.base64", "profiles"),
    ("active_config.txt", "active"),
    ("settings.base64", "settings"),
    ("config.v3.json", "config"),
    ("hosts", "hosts"),
    ("excludelist.txt", "excludelist"),
    ("bypassIface.txt", "bypassiface"),
    ("autocheck_sublist.txt", "autocheck"),
    ("pending_sublist.txt", "pending"),
    ("ip_hunt.list", "iphunt"),
];

pub const NOPE: i64 = 126;
pub const CHUNK_SIZE: usize = 3 * 1024 * 1024;
pub const GEO_NAME_RE: &str = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.dat$";

/// One shell word as the WebUI writes it: `'single quoted'` (with `'\''`
/// for an embedded quote) or a bare word.
pub const WORD: &str = r#"(?:'(?:[^']|'\\'')*'|[^\s'"]+)"#;

fn cached_re(cache: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cache.get_or_init(|| Regex::new(pattern).expect("valid remote-shim route regex"))
}

fn regex_word() -> &'static str {
    WORD
}

/// `timeoutFor(path)`.
pub fn timeout_for(path: &str) -> u32 {
    if path == "/api/geo/download" {
        return 660000;
    }
    static PROXY: OnceLock<Regex> = OnceLock::new();
    if cached_re(&PROXY, r"^/api/(proxy/(start|stop|restart|reload)|http)$").is_match(path) {
        return 90000;
    }
    static PROBE_GEO: OnceLock<Regex> = OnceLock::new();
    if cached_re(&PROBE_GEO, r"^/api/(probe|geo)/").is_match(path) {
        return 60000;
    }
    20000
}

/// `unq(w)`: strips one layer of shell single quotes and unescapes `'\''`.
pub fn unq(w: &str) -> String {
    if !w.starts_with('\'') {
        return w.to_string();
    }
    let inner = if w.len() >= 2 { &w[1..w.len() - 1] } else { "" };
    inner.replace("'\\''", "'")
}

/// `fileKey(path)`: relative data file name -> API key, only under `<DATA>/`.
pub fn file_key(path: &str, data: &str) -> Option<&'static str> {
    let prefix = format!("{data}/");
    let rel = path.strip_prefix(&prefix)?;
    REMOTE_FILES
        .iter()
        .find(|(name, _)| *name == rel)
        .map(|(_, key)| *key)
}

/// i18n-free version of `validate geo file name` (remote-shim's inline regex).
pub fn valid_geo_name(name: &str) -> bool {
    static NAME: OnceLock<Regex> = OnceLock::new();
    let r = cached_re(&NAME, GEO_NAME_RE);
    r.is_match(name)
        || name
            .strip_suffix('\n')
            .map(|s| r.is_match(s))
            .unwrap_or(false)
}

fn sh_word() -> String {
    regex_word().to_string()
}

fn build_routes() -> Vec<(Regex, RouteKindTag)> {
    let word = sh_word();
    let raw = |s: String| Regex::new(&s).expect("valid route");
    vec![
        // 1. log_read
        (
            raw(format!(
                "^({word})\\s+proxy_control\\s+log_read\\s+([0-9]{{1,4}})$"
            )),
            RouteKindTag::LogRead,
        ),
        // 2. log_flush
        (
            raw(format!("^({word})\\s+proxy_control\\s+log_flush$")),
            RouteKindTag::LogFlush,
        ),
        // 3. tail -n N file
        (
            raw(format!("^tail -n ([0-9]{{1,4}}) {word} 2>/dev/null$")),
            RouteKindTag::TailLog,
        ),
        // 4. : > file
        (raw(format!("^: > ({word})$")), RouteKindTag::TruncateLog),
        // 5. latency combined
        (
            raw(format!(
                "^\\[ -f {word} \\] && date \\+%s > {word}; cat {word} 2>/dev/null; echo '___ADDR_INFO_SPLIT___'; "
            )),
            RouteKindTag::LatencyCombined,
        ),
        // 6. latency running probe
        (
            raw(r"^\[ -f '[^']*/run/time_res' \] && echo 1 \|\| echo 0$".to_string()),
            RouteKindTag::LatencyRunning,
        ),
        // 7. proxy_control verb
        (
            raw(format!(
                "^({word})\\s+proxy_control\\s+([a-z_]+)((?:\\s+[0-9a-fA-F:]+){{0,2}})\\s*(>/dev/null 2>&1\\s*(?:;\\s*echo \\$\\?|&&\\s*cat\\s+{word}))?\\s*$"
            )),
            RouteKindTag::ProxyVerb,
        ),
        // 8. cat file 2>/dev/null || echo fallback
        (
            raw(format!(
                "^cat\\s+({word})\\s+2>/dev/null\\s*\\|\\|\\s*echo\\s*({word}?)\\s*$"
            )),
            RouteKindTag::Cat,
        ),
        // 9. rm -f file
        (raw(format!("^rm\\s+-f\\s+({word})\\s*$")), RouteKindTag::Rm),
        // 10. pending subscription list move+cat
        (
            raw(format!(
                "^\\[ -f ({word}) \\] && mv -f {word} {word} && cat {word}$"
            )),
            RouteKindTag::Pending,
        ),
        // 11. rm -rf two words
        (
            raw(format!("^rm\\s+-rf\\s+{word}\\s+{word}\\s*$")),
            RouteKindTag::Noop,
        ),
        // 12. mkdir + chmod
        (
            raw(format!("^mkdir -p {word} && chmod 700 {word}$")),
            RouteKindTag::Noop,
        ),
        // 13. grep version
        (
            raw(format!(
                "^grep -m1 '\\^version=' {word} \\| cut -d= -f2-$"
            )),
            RouteKindTag::GrepVersion,
        ),
        // 14. geo list
        (
            raw(format!(
                "^cd ({word}) 2>/dev/null \\|\\| exit 0\nfor f in \\*\\.dat; do[\\s\\S]*$"
            )),
            RouteKindTag::GeoList,
        ),
        // 15. geo delete
        (
            raw(format!(
                "^rm -f ({word})/({word})\n[\\s\\S]*echo ok$"
            )),
            RouteKindTag::GeoDelete,
        ),
        // 16. geo rename
        (
            raw(format!(
                "^cd ({word}) 2>/dev/null \\|\\| \\{{ echo FAIL; exit 0; \\}}\n\\[ -e ({word}) \\] \\|\\| \\[ -L {word} \\] && \\{{ echo EXISTS; exit 0; \\}}\nmv ({word}) ({word}) && echo OK \\|\\| echo FAIL[\\s\\S]*$"
            )),
            RouteKindTag::GeoRename,
        ),
        // 17. geo install (move downloaded file into place)
        (
            raw(format!(
                "^umask 022\nmkdir -p ({word}) && chmod 755 {word}\ncp -f ({word}) ({word}) \\|\\| \\{{[\\s\\S]*$"
            )),
            RouteKindTag::GeoInstall,
        ),
        // 18. tcping
        (
            raw(format!(
                "^timeout\\s+[0-9]+\\s+({word})\\s+tcping\\s+({word})\\s+([0-9]{{1,5}})\\s+([0-9]{{1,5}})(?:\\s+2>/dev/null)?\\s*$"
            )),
            RouteKindTag::Tcping,
        ),
        // 19. ip -o addr show
        (
            raw(r"^ip -o addr show( 2>/dev/null)?$".to_string()),
            RouteKindTag::NetAddr,
        ),
        // PC backend network interface list (remote-shim.js `/api/net/ifaces`)
        (
            raw(r"^for i in /sys/class/net/\*; do ".to_string()),
            RouteKindTag::NetIfaces,
        ),
        // 20. file exists probe
        (
            raw(format!("^\\[ -f {word} \\] && echo 1 \\|\\| echo 0$")),
            RouteKindTag::FileZero,
        ),
    ]
}

use std::sync::Mutex;

static ROUTES: OnceLock<Mutex<Vec<(Regex, RouteKindTag)>>> = OnceLock::new();

fn routes() -> std::sync::MutexGuard<'static, Vec<(Regex, RouteKindTag)>> {
    let cell = ROUTES.get_or_init(|| Mutex::new(build_routes()));
    cell.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteKindTag {
    LogRead,
    LogFlush,
    TailLog,
    TruncateLog,
    LatencyCombined,
    LatencyRunning,
    ProxyVerb,
    Cat,
    Rm,
    Pending,
    Noop,
    GrepVersion,
    GeoList,
    GeoDelete,
    GeoRename,
    GeoInstall,
    Tcping,
    NetAddr,
    NetIfaces,
    FileZero,
}

/// How an XHR response is turned into the `(code, out, err)` callback.
#[derive(Debug, Clone, PartialEq)]
pub enum RespKind {
    Log,
    ClearLog,
    TrafficGet,
    TrafficPost { quiet: bool },
    ProxyGo,
    ProxyRestart,
    LatencyCombined,
    LatencyRunning,
    CatFile { fallback: String },
    RmFile,
    TakePending,
    GeoList,
    GeoDelete,
    GeoRename,
    GeoInstall,
    Tcping,
    NetAddr,
    NetIfaces,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finish {
    pub code: i64,
    pub out: String,
    pub err: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HttpPlan {
    pub method: &'static str,
    pub path: String,
    pub body: Option<Value>,
    pub kind: RespKind,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ShimCommand {
    Finish(Finish),
    Http(HttpPlan),
}

fn finish(code: i64, out: &str, err: &str) -> ShimCommand {
    ShimCommand::Finish(Finish {
        code,
        out: out.to_string(),
        err: err.to_string(),
    })
}

fn http(method: &'static str, path: String, body: Option<Value>, kind: RespKind) -> ShimCommand {
    ShimCommand::Http(HttpPlan {
        method,
        path,
        body,
        kind,
    })
}

fn cap<'a>(m: &'a regex::Captures, i: usize) -> &'a str {
    m.get(i).map(|x| x.as_str()).unwrap_or("")
}

/// `String(value == null ? '' : value)`.
pub fn finish_str(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(v) => mv2r_core::util::js_to_string(v),
    }
}

fn first_truthy<'a>(a: Option<&'a Value>, b: Option<&'a Value>) -> Option<&'a Value> {
    match a {
        Some(v) if mv2r_core::util::truthy(Some(v)) => Some(v),
        _ => b,
    }
}

/// Routes one WebUI shell command exactly like the JS `exec` route table.
/// `data` and `moddir` are `info.datadir` / `info.moddir`; `version` is
/// `info.version`. Android WebUI (`info.platform` not `pc`).
pub fn route_command(cmd: &str, data: &str, moddir: &str, version: &str) -> ShimCommand {
    route_command_in(cmd, data, moddir, version, "android")
}

/// [`route_command`] with the `/api/info` platform value (the PC backend
/// answers the upstream-interface list `/api/net/ifaces`).
pub fn route_command_in(
    cmd: &str,
    data: &str,
    moddir: &str,
    version: &str,
    platform: &str,
) -> ShimCommand {
    let cmd = mv2r_core::util::js_trim(cmd);
    let helper = format!("{moddir}/bin/xhuskydg_helper");
    let geo_dir = format!("{data}/location_assets");
    let not_allowed = || finish(NOPE, "", "not allowed");
    let guard = routes();
    for (re, tag) in guard.iter() {
        let Some(m) = re.captures(cmd) else {
            continue;
        };
        return match tag {
            RouteKindTag::LogRead => {
                if unq(cap(&m, 1)) != helper {
                    not_allowed()
                } else {
                    http(
                        "GET",
                        format!("/api/log?src=xray&lines={}", cap(&m, 2)),
                        None,
                        RespKind::Log,
                    )
                }
            }
            RouteKindTag::LogFlush => {
                if unq(cap(&m, 1)) != helper {
                    not_allowed()
                } else {
                    http(
                        "DELETE",
                        "/api/log?src=xray".to_string(),
                        None,
                        RespKind::ClearLog,
                    )
                }
            }
            RouteKindTag::TailLog => http(
                "GET",
                format!("/api/log?src=xray&lines={}", cap(&m, 1)),
                None,
                RespKind::Log,
            ),
            RouteKindTag::TruncateLog => {
                let p = unq(cap(&m, 1));
                static LOG_SUFFIX: OnceLock<Regex> = OnceLock::new();
                if !cached_re(&LOG_SUFFIX, r"/logs/xray\.log$").is_match(&p) {
                    not_allowed()
                } else {
                    http(
                        "DELETE",
                        "/api/log?src=xray".to_string(),
                        None,
                        RespKind::ClearLog,
                    )
                }
            }
            RouteKindTag::LatencyCombined => http(
                "GET",
                "/api/latency".to_string(),
                None,
                RespKind::LatencyCombined,
            ),
            RouteKindTag::LatencyRunning => http(
                "GET",
                "/api/latency".to_string(),
                None,
                RespKind::LatencyRunning,
            ),
            RouteKindTag::ProxyVerb => {
                let bin = unq(cap(&m, 1));
                let verb = cap(&m, 2);
                let args_raw = mv2r_core::util::js_trim(cap(&m, 3));
                let args: Vec<Value> = if args_raw.is_empty() {
                    Vec::new()
                } else {
                    args_raw
                        .split_whitespace()
                        .map(|s| Value::String(s.to_string()))
                        .collect()
                };
                let tail = cap(&m, 4);
                if bin != helper {
                    return not_allowed();
                }
                static TRAFFIC: OnceLock<Regex> = OnceLock::new();
                if cached_re(
                    &TRAFFIC,
                    r"^traffic_(poll|readonly|start|stop|reset|block|unblock|limit|limit_all|reset_mac)$",
                )
                .is_match(verb)
                {
                    let quiet = tail.contains("echo");
                    let cat = tail.contains("cat");
                    if verb == "poll" || verb == "traffic_poll" || cat {
                        return http("GET", "/api/traffic".to_string(), None, RespKind::TrafficGet);
                    }
                    return http(
                        "POST",
                        "/api/traffic".to_string(),
                        Some(json!({ "verb": verb, "args": args })),
                        RespKind::TrafficPost { quiet },
                    );
                }
                static VERBS: OnceLock<Regex> = OnceLock::new();
                if !cached_re(
                    &VERBS,
                    r"^(start|stop|restart|reload|reapply|status|start_monitor_latency|stop_monitor_latency|latency_heartbeat|reset_mobile_network)$",
                )
                .is_match(verb)
                    || !args.is_empty()
                {
                    return not_allowed();
                }
                if verb == "status" {
                    return http(
                        "GET",
                        "/api/proxy/status".to_string(),
                        None,
                        RespKind::ProxyGo,
                    );
                }
                let restarting = matches!(verb, "start" | "stop" | "restart" | "reload");
                http(
                    "POST",
                    format!("/api/proxy/{verb}"),
                    Some(json!({})),
                    if restarting {
                        RespKind::ProxyRestart
                    } else {
                        RespKind::ProxyGo
                    },
                )
            }
            RouteKindTag::Cat => {
                let path = unq(cap(&m, 1));
                let Some(key) = file_key(&path, data) else {
                    return not_allowed();
                };
                let raw_fb = cap(&m, 2);
                let fb = if raw_fb.is_empty() {
                    String::new()
                } else {
                    unq(raw_fb)
                };
                http(
                    "GET",
                    format!("/api/files/{key}"),
                    None,
                    RespKind::CatFile { fallback: fb },
                )
            }
            RouteKindTag::Rm => {
                let p = unq(cap(&m, 1));
                let key = file_key(&p, data);
                if key == Some("pending") || p.ends_with(".processing") {
                    return finish(0, "", "");
                }
                let Some(key) = key else {
                    return not_allowed();
                };
                http(
                    "DELETE",
                    format!("/api/files/{key}"),
                    None,
                    RespKind::RmFile,
                )
            }
            RouteKindTag::Pending => {
                if file_key(&unq(cap(&m, 1)), data) != Some("pending") {
                    not_allowed()
                } else {
                    http(
                        "GET",
                        "/api/files/pending".to_string(),
                        None,
                        RespKind::TakePending,
                    )
                }
            }
            RouteKindTag::Noop => finish(0, "", ""),
            RouteKindTag::GrepVersion => finish(0, version, ""),
            RouteKindTag::GeoList => {
                if unq(cap(&m, 1)) != geo_dir {
                    not_allowed()
                } else {
                    http("GET", "/api/geo".to_string(), None, RespKind::GeoList)
                }
            }
            RouteKindTag::GeoDelete => {
                if unq(cap(&m, 1)) != geo_dir {
                    not_allowed()
                } else {
                    http(
                        "POST",
                        "/api/geo/delete".to_string(),
                        Some(json!({ "name": unq(cap(&m, 2)) })),
                        RespKind::GeoDelete,
                    )
                }
            }
            RouteKindTag::GeoRename => {
                if unq(cap(&m, 1)) != geo_dir {
                    not_allowed()
                } else {
                    http(
                        "POST",
                        "/api/geo/rename".to_string(),
                        Some(json!({ "from": unq(cap(&m, 3)), "to": unq(cap(&m, 4)) })),
                        RespKind::GeoRename,
                    )
                }
            }
            RouteKindTag::GeoInstall => {
                let dir = geo_dir.clone();
                let tmp = unq(cap(&m, 3));
                if unq(cap(&m, 1)) != dir
                    || !tmp.starts_with(&format!("{dir}/"))
                    || !tmp.ends_with(".new")
                {
                    return not_allowed();
                }
                let prefix_len = dir.len() + 1;
                let name = if tmp.len() >= prefix_len + 4 {
                    tmp[prefix_len..tmp.len() - 4].to_string()
                } else {
                    String::new()
                };
                http(
                    "POST",
                    "/api/geo/install".to_string(),
                    Some(json!({ "src": unq(cap(&m, 2)), "name": name })),
                    RespKind::GeoInstall,
                )
            }
            RouteKindTag::Tcping => {
                if unq(cap(&m, 1)) != helper {
                    return not_allowed();
                }
                let port: i64 = cap(&m, 3).parse().unwrap_or(0);
                let timeout_ms: i64 = cap(&m, 4).parse().unwrap_or(0);
                http(
                    "POST",
                    "/api/tcping".to_string(),
                    Some(json!({ "host": unq(cap(&m, 2)), "port": port, "timeoutMs": timeout_ms })),
                    RespKind::Tcping,
                )
            }
            RouteKindTag::NetAddr => {
                http("GET", "/api/net/addr".to_string(), None, RespKind::NetAddr)
            }
            RouteKindTag::NetIfaces => {
                if platform != "pc" {
                    finish(NOPE, "", "not available over the remote WebUI")
                } else {
                    http(
                        "GET",
                        "/api/net/ifaces".to_string(),
                        None,
                        RespKind::NetIfaces,
                    )
                }
            }
            RouteKindTag::FileZero => finish(0, "0", ""),
        };
    }
    finish(NOPE, "", "not available over the remote WebUI")
}

/// Applies an XHR response to a plan, producing the `ksu.exec` callback
/// arguments for single-request routes (`None` for routes that need another
/// request / the restart poll loop: `TakePending`, `ProxyRestart` with
/// `_status === 0`).
pub fn apply_response(plan: &HttpPlan, r: &Value) -> Option<Finish> {
    let truthy = |k: &str| mv2r_core::util::truthy(r.get(k));
    let code_ok = if truthy("ok") { 0 } else { 1 };
    let err_of = || finish_str(r.get("error"));
    let err_or = || finish_str(first_truthy(r.get("error"), r.get("err")));
    let f = |code: i64, out: String, err: String| Finish { code, out, err };
    match &plan.kind {
        RespKind::Log => Some(f(code_ok, finish_str(r.get("text")), err_of())),
        RespKind::ClearLog => Some(f(code_ok, String::new(), err_of())),
        RespKind::TrafficGet => Some(f(code_ok, finish_str(r.get("text")), err_or())),
        RespKind::TrafficPost { quiet } => {
            if *quiet {
                Some(f(
                    0,
                    if truthy("ok") { "0" } else { "1" }.to_string(),
                    String::new(),
                ))
            } else {
                Some(f(code_ok, finish_str(r.get("out")), err_or()))
            }
        }
        RespKind::ProxyGo => {
            let code = match r.get("code") {
                Some(Value::Number(n)) => n.as_f64().map(|x| x as i64).unwrap_or(1),
                _ => 1,
            };
            Some(f(code, finish_str(r.get("out")), err_or()))
        }
        RespKind::ProxyRestart => {
            let status_zero = r.get("_status").and_then(Value::as_f64) == Some(0.0);
            if status_zero {
                return None;
            }
            apply_response(
                &HttpPlan {
                    kind: RespKind::ProxyGo,
                    ..plan.clone()
                },
                r,
            )
        }
        RespKind::LatencyCombined => {
            let time = finish_str(r.get("time"));
            let addr = finish_str(r.get("addr"));
            Some(f(
                code_ok,
                format!("{time}\n___ADDR_INFO_SPLIT___\n{addr}"),
                err_of(),
            ))
        }
        RespKind::LatencyRunning => Some(f(
            0,
            if truthy("running") { "1" } else { "0" }.to_string(),
            String::new(),
        )),
        RespKind::CatFile { fallback } => {
            if !truthy("ok") {
                return Some(f(1, String::new(), err_of()));
            }
            let content_is_empty_str =
                matches!(r.get("content"), Some(Value::String(s)) if s.is_empty());
            let out = if truthy("exists") && !content_is_empty_str {
                finish_str(r.get("content"))
            } else {
                format!("{fallback}\n")
            };
            Some(f(0, out, String::new()))
        }
        RespKind::RmFile => Some(f(code_ok, String::new(), err_of())),
        RespKind::TakePending => None,
        RespKind::GeoList => Some(f(
            0,
            if truthy("ok") {
                finish_str(r.get("text"))
            } else {
                String::new()
            },
            err_of(),
        )),
        RespKind::GeoDelete => Some(f(
            code_ok,
            if truthy("ok") { "ok" } else { "" }.to_string(),
            err_of(),
        )),
        RespKind::GeoRename => {
            let res = match r.get("result") {
                Some(v) if mv2r_core::util::truthy(Some(v)) => mv2r_core::util::js_to_string(v),
                _ => "FAIL".to_string(),
            };
            Some(f(0, res, err_of()))
        }
        RespKind::GeoInstall => {
            let res = match r.get("result") {
                Some(v) if mv2r_core::util::truthy(Some(v)) => mv2r_core::util::js_to_string(v),
                _ => "FAIL_DL".to_string(),
            };
            Some(f(0, res, err_of()))
        }
        RespKind::Tcping => {
            let status_zero = r.get("_status").and_then(Value::as_f64) == Some(0.0);
            let out = if status_zero || r.get("ms").is_none() {
                "-1".to_string()
            } else {
                mv2r_core::util::js_to_string(r.get("ms").unwrap_or(&Value::Null))
            };
            Some(f(code_ok, out, err_of()))
        }
        RespKind::NetAddr => Some(f(code_ok, finish_str(r.get("text")), err_of())),
        RespKind::NetIfaces => Some(f(code_ok, finish_str(r.get("text")), err_of())),
    }
}

/// `TakePending` second step: content when `ok && exists && content` is
/// truthy, else failure.
pub fn pending_content(r: &Value) -> Option<String> {
    let truthy = |k: &str| mv2r_core::util::truthy(r.get(k));
    if truthy("ok") && truthy("exists") && truthy("content") {
        Some(finish_str(r.get("content")))
    } else {
        None
    }
}

/// `ProxyRestart` poll success line: `(s.out || s.state || 'unknown') + '\n'`.
pub fn poll_success_out(s: &Value) -> String {
    let v = first_truthy(s.get("out"), s.get("state"));
    let base = match v {
        Some(v) if mv2r_core::util::truthy(Some(v)) => mv2r_core::util::js_to_string(v),
        _ => "unknown".to_string(),
    };
    format!("{base}\n")
}

/// `listPackages(type)` over the cached `/api/apps` array.
pub fn list_packages(apps: &[Value], kind: &str) -> String {
    let filtered: Vec<Value> = apps
        .iter()
        .filter(|a| {
            let sys = mv2r_core::util::truthy(a.get("isSystem"));
            match kind {
                "user" => !sys,
                "system" => sys,
                _ => true,
            }
        })
        .map(|a| a.get("packageName").cloned().unwrap_or(Value::Null))
        .collect();
    mv2r_core::util::to_js_json(&Value::Array(filtered))
}

/// `getPackagesInfo(namesJson)` over the cached `/api/apps` array.
pub fn get_packages_info(apps: &[Value], names_json: &str) -> String {
    let parsed: Value = match serde_json::from_str(names_json) {
        Ok(v) => v,
        Err(_) => return "[]".to_string(),
    };
    let Some(arr) = parsed.as_array() else {
        return "[]".to_string();
    };
    let want: Vec<String> = arr.iter().map(mv2r_core::util::js_to_string).collect();
    let filtered: Vec<Value> = apps
        .iter()
        .filter(|a| {
            let pkg = mv2r_core::util::js_to_string(a.get("packageName").unwrap_or(&Value::Null));
            want.iter().any(|w| w == &pkg)
        })
        .cloned()
        .collect();
    mv2r_core::util::to_js_json(&Value::Array(filtered))
}

/// `httpRequest` callback arguments after `POST /api/http`.
pub fn http_request_result(r: &Value) -> (i64, String, String) {
    if r.get("meta").is_none() {
        let e = first_truthy(r.get("error"), None)
            .map(mv2r_core::util::js_to_string)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "request failed".to_string());
        return (
            1,
            String::new(),
            json!({ "ok": false, "error": e }).to_string(),
        );
    }
    let code = r
        .get("code")
        .and_then(Value::as_f64)
        .map(|f| f as i64)
        .unwrap_or(0);
    let body = finish_str(r.get("body"));
    let meta = match r.get("meta") {
        Some(v) if mv2r_core::util::truthy(Some(v)) => mv2r_core::util::js_to_string(v),
        _ => "{}".to_string(),
    };
    (code, body, meta)
}

/// `httpDownload` callback arguments after `POST /api/geo/download`.
pub fn http_download_result(r: &Value) -> (i64, String, String) {
    if r.get("meta").is_none() {
        let e = first_truthy(r.get("error"), None)
            .map(mv2r_core::util::js_to_string)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "download failed".to_string());
        return (
            1,
            String::new(),
            json!({ "ok": false, "error": e }).to_string(),
        );
    }
    let code = r
        .get("code")
        .and_then(Value::as_f64)
        .map(|f| f as i64)
        .unwrap_or(0);
    let path = finish_str(r.get("path"));
    let meta = match r.get("meta") {
        Some(v) if mv2r_core::util::truthy(Some(v)) => mv2r_core::util::js_to_string(v),
        _ => "{}".to_string(),
    };
    (code, path, meta)
}

/// `stubdir` fallback: `info.stubdir || DATA.replace(/\/[^\/]*$/, '') + '/stubs'`.
pub fn stubdir(info: &Value) -> String {
    if let Some(s) = info
        .get("stubdir")
        .filter(|v| mv2r_core::util::truthy(Some(v)))
    {
        return mv2r_core::util::js_to_string(s);
    }
    let data = mv2r_core::util::js_to_string(info.get("datadir").unwrap_or(&Value::Null));
    let stripped = match data.rfind('/') {
        Some(i) => &data[..i],
        None => &data[..],
    };
    format!("{stripped}/stubs")
}

/// `overrideDir` fallback: `DATA.replace(/\/[^\/]*$/, '') + '/override'`.
pub fn override_dir(info: &Value) -> String {
    let data = mv2r_core::util::js_to_string(info.get("datadir").unwrap_or(&Value::Null));
    let stripped = match data.rfind('/') {
        Some(i) => &data[..i],
        None => &data[..],
    };
    format!("{stripped}/override")
}

/// The `ksu://icon/<pkg>` rewrite used by the HTMLImageElement `src` patcher.
pub fn rewrite_icon_src(v: &str) -> String {
    if let Some(rest) = v.strip_prefix("ksu://icon/") {
        format!(
            "/api/app/icon/{}",
            mv2r_core::util::encode_uri_component(rest)
        )
    } else {
        v.to_string()
    }
}

/// Remote-shim's importGeoFile upload result mapping.
pub fn import_geo_result(result: &str, error: &str) -> (i64, String) {
    if result == "OK" {
        (0, String::new())
    } else if result == "FAIL_FORMAT" {
        (1, "not a geo database".to_string())
    } else if result == "FAIL_SIZE" {
        (1, "file too small".to_string())
    } else if error.is_empty() {
        (1, "install failed".to_string())
    } else {
        (1, error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: &str = "/data/user/0/app/files";
    const MOD: &str = "/data/user/0/app/mod";

    fn route(cmd: &str) -> ShimCommand {
        route_command(cmd, DATA, MOD, "7.1.6")
    }

    fn plan(cmd: &str) -> HttpPlan {
        match route(cmd) {
            ShimCommand::Http(p) => p,
            other => panic!("expected http plan for {cmd:?}, got {other:?}"),
        }
    }

    fn fin(cmd: &str) -> Finish {
        match route(cmd) {
            ShimCommand::Finish(f) => f,
            other => panic!("expected finish for {cmd:?}, got {other:?}"),
        }
    }

    #[test]
    fn timeouts_and_file_keys() {
        assert_eq!(timeout_for("/api/geo/download"), 660000);
        assert_eq!(timeout_for("/api/proxy/restart"), 90000);
        assert_eq!(timeout_for("/api/http"), 90000);
        // the JS regex needs the slash after geo/probe: bare /api/geo is 20 s
        assert_eq!(timeout_for("/api/geo"), 20000);
        assert_eq!(timeout_for("/api/geo/install"), 60000);
        assert_eq!(timeout_for("/api/probe/start"), 60000);
        assert_eq!(timeout_for("/api/files/hosts"), 20000);
        assert_eq!(
            file_key("/data/user/0/app/files/hosts", DATA),
            Some("hosts")
        );
        assert_eq!(
            file_key("/data/user/0/app/files/profiles.base64", DATA),
            Some("profiles")
        );
        assert_eq!(file_key("/data/user/0/app/files/other", DATA), None);
        assert_eq!(file_key("/etc/passwd", DATA), None);
    }

    #[test]
    fn unq_and_words() {
        assert_eq!(unq("/data/x"), "/data/x");
        assert_eq!(unq("'/data/x'"), "/data/x");
        assert_eq!(unq("'a'\\''b'"), "a'b");
    }

    #[test]
    fn log_routes() {
        let p = plan(&format!(
            "{MOD}/bin/xhuskydg_helper proxy_control log_read 200"
        ));
        assert_eq!(p.method, "GET");
        assert_eq!(p.path, "/api/log?src=xray&lines=200");
        assert_eq!(p.kind, RespKind::Log);
        // quoted helper path is unquoted before the check
        let p = plan(&format!(
            "'{MOD}/bin/xhuskydg_helper' proxy_control log_read 50"
        ));
        assert_eq!(p.path, "/api/log?src=xray&lines=50");
        // wrong binary
        let f = fin("/other/bin/xhuskydg_helper proxy_control log_read 200");
        assert_eq!((f.code, f.err.as_str()), (NOPE, "not allowed"));
        let p = plan("tail -n 120 '/data/log/xray.log' 2>/dev/null");
        assert_eq!(p.path, "/api/log?src=xray&lines=120");
        let p = plan(&format!(
            "{MOD}/bin/xhuskydg_helper proxy_control log_flush"
        ));
        assert_eq!(
            (p.method, p.path.as_str(), p.kind.clone()),
            ("DELETE", "/api/log?src=xray", RespKind::ClearLog)
        );
        let p = plan(": > '/data/logs/xray.log'");
        assert_eq!(p.method, "DELETE");
        let f = fin(": > '/data/other.log'");
        assert_eq!(f.code, NOPE);
        // response transforms
        let f = apply_response(&p, &json!({"ok": true})).unwrap();
        assert_eq!((f.code, f.out.as_str(), f.err.as_str()), (0, "", ""));
        let log = plan("tail -n 10 x 2>/dev/null");
        let f = apply_response(&log, &json!({"ok": true, "text": "hello"})).unwrap();
        assert_eq!((f.code, f.out.as_str()), (0, "hello"));
        let f = apply_response(&log, &json!({"ok": false, "error": "boom"})).unwrap();
        assert_eq!((f.code, f.out.as_str(), f.err.as_str()), (1, "", "boom"));
    }

    #[test]
    fn latency_and_net_routes() {
        let cmd = " [ -f '/data/run/last' ] && date +%s > '/data/run/last'; cat '/data/run/last' 2>/dev/null; echo '___ADDR_INFO_SPLIT___'; ip -o addr show".trim();
        let p = plan(cmd);
        assert_eq!((p.method, p.path.as_str()), ("GET", "/api/latency"));
        assert_eq!(p.kind, RespKind::LatencyCombined);
        let f = apply_response(
            &p,
            &json!({"ok": true, "time": "1700", "addr": "wlan0 10.0.0.2"}),
        )
        .unwrap();
        assert_eq!(f.out, "1700\n___ADDR_INFO_SPLIT___\nwlan0 10.0.0.2");
        let p = plan("[ -f '/data/run/time_res' ] && echo 1 || echo 0");
        assert_eq!(p.kind, RespKind::LatencyRunning);
        let f = apply_response(&p, &json!({"running": true})).unwrap();
        assert_eq!((f.code, f.out.as_str()), (0, "1"));
        let f = apply_response(&p, &json!({"running": false})).unwrap();
        assert_eq!((f.code, f.out.as_str()), (0, "0"));
        let p = plan("ip -o addr show 2>/dev/null");
        assert_eq!((p.method, p.path.as_str()), ("GET", "/api/net/addr"));
        let f = apply_response(&p, &json!({"ok": true, "text": "1: lo"})).unwrap();
        assert_eq!((f.code, f.out.as_str()), (0, "1: lo"));
        // PC backend network interface list (remote-shim.js `/api/net/ifaces`)
        let ifcmd = "for i in /sys/class/net/*; do n=${i##*/}; echo \"$n\"; done";
        let f = fin(ifcmd);
        assert_eq!(
            (f.code, f.err.as_str()),
            (NOPE, "not available over the remote WebUI")
        );
        match route_command_in(ifcmd, DATA, MOD, "7.1.6", "pc") {
            ShimCommand::Http(p) => {
                assert_eq!((p.method, p.path.as_str()), ("GET", "/api/net/ifaces"));
                assert_eq!(p.kind, RespKind::NetIfaces);
                let f =
                    apply_response(&p, &json!({"ok": true, "text": "Ethernet 2\neth0"})).unwrap();
                assert_eq!((f.code, f.out.as_str()), (0, "Ethernet 2\neth0"));
                let f = apply_response(&p, &json!({"ok": false, "error": "x"})).unwrap();
                assert_eq!((f.code, f.err.as_str()), (1, "x"));
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(fin("[ -f '/data/x' ] && echo 1 || echo 0").out, "0");
    }

    #[test]
    fn proxy_and_traffic_routes() {
        let p = plan(&format!("{MOD}/bin/xhuskydg_helper proxy_control status"));
        assert_eq!(
            (p.method, p.path.as_str(), p.kind.clone()),
            ("GET", "/api/proxy/status", RespKind::ProxyGo)
        );
        let f = apply_response(&p, &json!({"code": 0, "out": "running"})).unwrap();
        assert_eq!((f.code, f.out.as_str()), (0, "running"));
        let f = apply_response(&p, &json!({"out": "x"})).unwrap();
        assert_eq!(f.code, 1);
        let p = plan(&format!("{MOD}/bin/xhuskydg_helper proxy_control restart"));
        assert_eq!((p.method, p.path.as_str()), ("POST", "/api/proxy/restart"));
        assert_eq!(p.body, Some(json!({})));
        assert_eq!(p.kind, RespKind::ProxyRestart);
        // dropped request on a restart verb -> needs the poll loop
        assert!(apply_response(&p, &json!({"_status": 0})).is_none());
        let f = apply_response(&p, &json!({"_status": 200, "code": 0, "out": "ok"})).unwrap();
        assert_eq!((f.code, f.out.as_str()), (0, "ok"));
        assert_eq!(
            poll_success_out(&json!({"out": "running", "state": "x"})),
            "running\n"
        );
        assert_eq!(poll_success_out(&json!({"state": "stopped"})), "stopped\n");
        assert_eq!(poll_success_out(&json!({})), "unknown\n");
        // verb with args is not allowed for non-traffic verbs
        let f = fin(&format!(
            "{MOD}/bin/xhuskydg_helper proxy_control start ff:ff"
        ));
        assert_eq!(f.code, NOPE);
        let f = fin(&format!("{MOD}/bin/xhuskydg_helper proxy_control bogus"));
        assert_eq!(f.code, NOPE);
        // quiet traffic verb (echo $?)
        let p = plan(&format!("{MOD}/bin/xhuskydg_helper proxy_control traffic_block aa:bb:cc:dd:ee:ff >/dev/null 2>&1; echo $?"));
        assert_eq!((p.method, p.path.as_str()), ("POST", "/api/traffic"));
        assert_eq!(
            p.body,
            Some(json!({"verb": "traffic_block", "args": ["aa:bb:cc:dd:ee:ff"]}))
        );
        assert_eq!(p.kind, RespKind::TrafficPost { quiet: true });
        let f = apply_response(&p, &json!({"ok": true, "out": "ignored"})).unwrap();
        assert_eq!((f.code, f.out.as_str(), f.err.as_str()), (0, "0", ""));
        let f = apply_response(&p, &json!({"ok": false})).unwrap();
        assert_eq!((f.code, f.out.as_str()), (0, "1"));
        // non-quiet traffic verb
        let p = plan(&format!(
            "{MOD}/bin/xhuskydg_helper proxy_control traffic_readonly"
        ));
        assert_eq!(p.kind, RespKind::TrafficPost { quiet: false });
        let f = apply_response(&p, &json!({"ok": true, "out": "t:0"} )).unwrap();
        assert_eq!((f.code, f.out.as_str()), (0, "t:0"));
        // traffic poll / cat
        let p = plan(&format!(
            "{MOD}/bin/xhuskydg_helper proxy_control traffic_poll"
        ));
        assert_eq!(
            (p.method, p.path.as_str(), p.kind.clone()),
            ("GET", "/api/traffic", RespKind::TrafficGet)
        );
        let p = plan(&format!(
            "{MOD}/bin/xhuskydg_helper proxy_control traffic_poll >/dev/null 2>&1 && cat '/x'"
        ));
        assert_eq!(p.method, "GET");
        let f = apply_response(&p, &json!({"ok": true, "text": "T=1", "err": "warn"})).unwrap();
        assert_eq!((f.code, f.out.as_str(), f.err.as_str()), (0, "T=1", "warn"));
    }

    #[test]
    fn file_routes() {
        let p = plan(&format!(
            "cat '{DATA}/hosts' 2>/dev/null || echo 'fallback text'"
        ));
        assert_eq!((p.method, p.path.as_str()), ("GET", "/api/files/hosts"));
        assert_eq!(
            p.kind,
            RespKind::CatFile {
                fallback: "fallback text".into()
            }
        );
        let f = apply_response(
            &p,
            &json!({"ok": true, "exists": true, "content": "1.2.3.4 a.com"}),
        )
        .unwrap();
        assert_eq!((f.code, f.out.as_str()), (0, "1.2.3.4 a.com"));
        let f = apply_response(&p, &json!({"ok": true, "exists": false, "content": ""})).unwrap();
        assert_eq!((f.code, f.out.as_str()), (0, "fallback text\n"));
        let f = apply_response(&p, &json!({"ok": true, "exists": true, "content": ""})).unwrap();
        assert_eq!(f.out, "fallback text\n");
        let f = apply_response(&p, &json!({"ok": false, "error": "denied"})).unwrap();
        assert_eq!((f.code, f.out.as_str(), f.err.as_str()), (1, "", "denied"));
        // fallback omitted
        let p = plan(&format!("cat '{DATA}/hosts' 2>/dev/null || echo "));
        assert_eq!(
            p.kind,
            RespKind::CatFile {
                fallback: "".into()
            }
        );
        // unknown path
        assert_eq!(
            fin(&format!("cat '{DATA}/nope' 2>/dev/null || echo x")).code,
            NOPE
        );
        // rm -f
        let p = plan(&format!("rm -f '{DATA}/excludelist.txt'"));
        assert_eq!(
            (p.method, p.path.as_str()),
            ("DELETE", "/api/files/excludelist")
        );
        let f = apply_response(&p, &json!({"ok": true})).unwrap();
        assert_eq!((f.code, f.out.as_str()), (0, ""));
        let f = apply_response(&p, &json!({"ok": false, "error": "nope"})).unwrap();
        assert_eq!((f.code, f.err.as_str()), (1, "nope"));
        // pending / .processing rm are silent no-ops
        assert_eq!(fin(&format!("rm -f '{DATA}/pending_sublist.txt'")).code, 0);
        assert_eq!(fin("rm -f '/data/x.processing'").code, 0);
        // pending take
        let p = plan(&format!("[ -f '{DATA}/pending_sublist.txt' ] && mv -f '{DATA}/pending_sublist.txt' '{DATA}/pending_sublist.txt.processing' && cat '{DATA}/pending_sublist.txt.processing'"));
        assert_eq!(
            (p.method, p.path.as_str(), p.kind.clone()),
            ("GET", "/api/files/pending", RespKind::TakePending)
        );
        assert_eq!(
            pending_content(&json!({"ok": true, "exists": true, "content": "cat1"})),
            Some("cat1".to_string())
        );
        assert_eq!(
            pending_content(&json!({"ok": true, "exists": true, "content": ""})),
            None
        );
        // noops
        assert_eq!(fin("rm -rf '/a' '/b'").code, 0);
        assert_eq!(fin("mkdir -p '/data/x' && chmod 700 '/data/x'").code, 0);
        assert_eq!(
            fin(&format!(
                "grep -m1 '^version=' '{MOD}/module.prop' | cut -d= -f2-"
            ))
            .out,
            "7.1.6"
        );
    }

    #[test]
    fn geo_routes() {
        let list_cmd = format!(
            "cd '{DATA}/location_assets' 2>/dev/null || exit 0\nfor f in *.dat; do\n  echo x\ndone"
        );
        let p = plan(&list_cmd);
        assert_eq!(
            (p.method, p.path.as_str(), p.kind.clone()),
            ("GET", "/api/geo", RespKind::GeoList)
        );
        let f = apply_response(&p, &json!({"ok": true, "text": "geoip.dat|1|2|0"})).unwrap();
        assert_eq!((f.code, f.out.as_str()), (0, "geoip.dat|1|2|0"));
        let f = apply_response(&p, &json!({"ok": false, "error": "e"})).unwrap();
        assert_eq!((f.code, f.out.as_str(), f.err.as_str()), (0, "", "e"));
        let bad = "cd '/other' 2>/dev/null || exit 0\nfor f in *.dat; do\n  echo x\ndone";
        assert_eq!(fin(bad).code, NOPE);

        let p = plan(&format!(
            "rm -f '{DATA}/location_assets'/'geoip.dat'\n\necho ok"
        ));
        assert_eq!((p.method, p.path.as_str()), ("POST", "/api/geo/delete"));
        assert_eq!(p.body, Some(json!({"name": "geoip.dat"})));
        let f = apply_response(&p, &json!({"ok": true})).unwrap();
        assert_eq!((f.code, f.out.as_str()), (0, "ok"));
        let f = apply_response(&p, &json!({"ok": false, "error": "bad"})).unwrap();
        assert_eq!((f.code, f.out.as_str(), f.err.as_str()), (1, "", "bad"));

        let ren = format!("cd '{DATA}/location_assets' 2>/dev/null || {{ echo FAIL; exit 0; }}\n[ -e 'b.dat' ] || [ -L 'b.dat' ] && {{ echo EXISTS; exit 0; }}\nmv 'a.dat' 'b.dat' && echo OK || echo FAIL\n");
        let p = plan(&ren);
        assert_eq!((p.method, p.path.as_str()), ("POST", "/api/geo/rename"));
        assert_eq!(p.body, Some(json!({"from": "a.dat", "to": "b.dat"})));
        let f = apply_response(&p, &json!({"result": "OK"})).unwrap();
        assert_eq!((f.code, f.out.as_str()), (0, "OK"));
        let f = apply_response(&p, &json!({})).unwrap();
        assert_eq!((f.code, f.out.as_str()), (0, "FAIL"));

        let dl = format!("umask 022\nmkdir -p '{DATA}/location_assets' && chmod 755 '{DATA}/location_assets'\ncp -f '/cache/dl' '{DATA}/location_assets/geoip.dat.new' || {{ rm -f '/cache/dl' '{DATA}/location_assets/geoip.dat.new'; echo FAIL_DL; exit 0; }}\nrm -f '/cache/dl'\n...");
        let p = plan(&dl);
        assert_eq!((p.method, p.path.as_str()), ("POST", "/api/geo/install"));
        assert_eq!(
            p.body,
            Some(json!({"src": "/cache/dl", "name": "geoip.dat"}))
        );
        let f = apply_response(&p, &json!({"result": "OK"})).unwrap();
        assert_eq!((f.code, f.out.as_str()), (0, "OK"));
        let f = apply_response(&p, &json!({})).unwrap();
        assert_eq!(f.out, "FAIL_DL");
        // temp file outside the dir is rejected
        let dl_bad = format!("umask 022\nmkdir -p '{DATA}/location_assets' && chmod 755 '{DATA}/location_assets'\ncp -f '/cache/dl' '/tmp/geoip.dat.new' || {{ x");
        assert_eq!(fin(&dl_bad).code, NOPE);
    }

    #[test]
    fn tcping_and_unknown() {
        let cmd = format!("timeout 30 '{MOD}/bin/xhuskydg_helper' tcping 'a.example,b.example' 443 5000 2>/dev/null");
        let p = plan(&cmd);
        assert_eq!((p.method, p.path.as_str()), ("POST", "/api/tcping"));
        assert_eq!(
            p.body,
            Some(json!({"host": "a.example,b.example", "port": 443, "timeoutMs": 5000}))
        );
        let f = apply_response(&p, &json!({"ok": true, "ms": 123.0, "_status": 200})).unwrap();
        assert_eq!((f.code, f.out.as_str()), (0, "123"));
        let f = apply_response(&p, &json!({"ok": false, "ms": 5.0, "_status": 0})).unwrap();
        assert_eq!((f.code, f.out.as_str()), (1, "-1"));
        let f = apply_response(&p, &json!({"ok": false, "error": "t"})).unwrap();
        assert_eq!((f.code, f.out.as_str(), f.err.as_str()), (1, "-1", "t"));

        let f = fin("echo hello");
        assert_eq!(
            (f.code, f.err.as_str()),
            (NOPE, "not available over the remote WebUI")
        );
    }

    #[test]
    fn apps_and_helpers() {
        let apps = vec![
            json!({"packageName": "com.b", "appLabel": "B", "isSystem": true}),
            json!({"packageName": "com.a", "appLabel": "A", "isSystem": false}),
        ];
        assert_eq!(list_packages(&apps, "user"), r#"["com.a"]"#);
        assert_eq!(list_packages(&apps, "system"), r#"["com.b"]"#);
        assert_eq!(list_packages(&apps, "all"), r#"["com.b","com.a"]"#);
        assert_eq!(
            get_packages_info(&apps, r#"["com.a","zz"]"#),
            r#"[{"packageName":"com.a","appLabel":"A","isSystem":false}]"#
        );
        assert_eq!(get_packages_info(&apps, "not json"), "[]");
        let info = json!({"datadir": "/data/user/0/app/files", "moddir": "/mod", "socks": "127.0.0.1:1", "version": "7.1.6", "mode": "root", "platform": "android"});
        assert_eq!(stubdir(&info), "/data/user/0/app/stubs");
        assert_eq!(override_dir(&info), "/data/user/0/app/override");
        assert_eq!(stubdir(&json!({"datadir": "/x", "stubdir": "/s"})), "/s");
        assert_eq!(
            rewrite_icon_src("ksu://icon/com.a.b"),
            "/api/app/icon/com.a.b"
        );
        assert_eq!(rewrite_icon_src("https://x/y.png"), "https://x/y.png");
        assert_eq!(
            rewrite_icon_src("ksu://icon/a b/c"),
            "/api/app/icon/a%20b%2Fc"
        );
        assert_eq!(
            http_request_result(
                &json!({"ok": true, "code": 200, "body": "x", "meta": "{\"ok\":true}"})
            ),
            (200, "x".into(), "{\"ok\":true}".into())
        );
        let (c, b, m) = http_request_result(&json!({"ok": false, "error": "bad"}));
        assert_eq!((c, b.as_str()), (1, ""));
        assert!(m.contains("bad"));
        assert_eq!(
            http_download_result(&json!({"code": 0, "path": "/tmp/f.dat", "meta": "{}"})),
            (0, "/tmp/f.dat".into(), "{}".into())
        );
        assert_eq!(import_geo_result("OK", ""), (0, String::new()));
        assert_eq!(
            import_geo_result("FAIL_FORMAT", ""),
            (1, "not a geo database".into())
        );
        assert_eq!(
            import_geo_result("FAIL_SIZE", ""),
            (1, "file too small".into())
        );
        assert_eq!(import_geo_result("FAIL", "boom"), (1, "boom".into()));
        assert_eq!(import_geo_result("FAIL", ""), (1, "install failed".into()));
        assert!(valid_geo_name("geoip.dat"));
        assert!(!valid_geo_name("a/b.dat"));
        let _ = DATA;
    }
}

// ---------------------------------------------------------------------------
// wasm32 shim installation + XMLHttpRequest bridge
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
pub mod web {
    use super::*;
    use crate::dom;
    use crate::js_async;
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;
    use std::sync::Mutex;
    use wasm_bindgen::JsCast;

    #[derive(Clone)]
    struct ShimCtx {
        data: String,
        moddir: String,
        info: Value,
        version: String,
    }

    static CTX: Mutex<Option<ShimCtx>> = Mutex::new(None);
    static CSRF: Mutex<Option<String>> = Mutex::new(None);
    static APPS: Mutex<Option<Vec<Value>>> = Mutex::new(None);

    macro_rules! put_closure {
        ($obj:expr, $name:expr, $c:expr) => {{
            let c = $c;
            let jsv: JsValue = c.as_ref().clone();
            dom::set_prop(&$obj, $name, jsv);
            c.forget();
        }};
    }

    fn ctx() -> Option<ShimCtx> {
        CTX.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn info_prop(info: &Value, key: &str) -> JsValue {
        match info.get(key) {
            Some(v) => dom::json_to_js(v),
            None => JsValue::UNDEFINED,
        }
    }

    fn truthy(v: Option<&Value>) -> bool {
        mv2r_core::util::truthy(v)
    }

    fn location_replace(url: &str) {
        let loc = dom::global_prop("location");
        if loc.is_object() && dom::has_method(&loc, "replace") {
            let _ = dom::call_method(&loc, "replace", &[JsValue::from_str(url)]);
        }
    }

    fn session_get(key: &str) -> Option<String> {
        let s = dom::global_prop("sessionStorage");
        if !s.is_object() {
            return None;
        }
        dom::call_method(&s, "getItem", &[JsValue::from_str(key)]).and_then(|v| v.as_string())
    }

    fn session_set(key: &str, val: &str) {
        let s = dom::global_prop("sessionStorage");
        if s.is_object() {
            let _ = dom::call_method(
                &s,
                "setItem",
                &[JsValue::from_str(key), JsValue::from_str(val)],
            );
        }
    }

    fn session_remove(key: &str) {
        let s = dom::global_prop("sessionStorage");
        if s.is_object() {
            let _ = dom::call_method(&s, "removeItem", &[JsValue::from_str(key)]);
        }
    }

    fn csrf() -> String {
        {
            let g = CSRF.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(c) = g.as_ref() {
                if !c.is_empty() {
                    return c.clone();
                }
            }
        }
        let mut c = session_get("mv_csrf").unwrap_or_default();
        if c.is_empty() {
            let (status, text) = xhr_sync_raw("GET", "/api/session", None, "");
            if status == 401 {
                location_replace("/login.html");
                return String::new();
            }
            if let Ok(Value::Object(o)) = serde_json::from_str::<Value>(&text) {
                if let Some(s) = o.get("csrf").and_then(Value::as_str) {
                    c = s.to_string();
                    session_set("mv_csrf", &c);
                }
            }
        }
        if !c.is_empty() {
            *CSRF.lock().unwrap_or_else(|e| e.into_inner()) = Some(c.clone());
        }
        c
    }

    fn xhr_sync_raw(
        method: &str,
        path: &str,
        body: Option<&str>,
        csrf_header: &str,
    ) -> (u16, String) {
        let Ok(x) = web_sys::XmlHttpRequest::new() else {
            return (0, String::new());
        };
        let _ = x.open_with_async(method, path, false);
        let _ = x.set_request_header("Content-Type", "application/json");
        if !csrf_header.is_empty() {
            let _ = x.set_request_header("X-MV-CSRF", csrf_header);
        }
        let _ = x.send_with_opt_str(body);
        (
            x.status().unwrap_or(0),
            x.response_text().ok().flatten().unwrap_or_default(),
        )
    }

    fn parse_response(status: u16, text: &str) -> Value {
        match serde_json::from_str::<Value>(text) {
            Ok(Value::Object(mut m)) => {
                m.insert("_status".to_string(), json!(status));
                Value::Object(m)
            }
            Ok(_) => json!({ "_status": status }),
            Err(_) => json!({ "ok": false, "error": "bad response", "_status": status }),
        }
    }

    fn done_response(status: u16, text: &str) -> Option<Value> {
        if status == 401 {
            location_replace("/login.html");
            return None;
        }
        Some(parse_response(status, text))
    }

    fn xhr_sync(method: &str, path: &str, body: Option<&Value>, csrf: &str) -> Option<Value> {
        let body_str = match body {
            None | Some(Value::Null) => None,
            Some(v) => Some(mv2r_core::util::to_js_json(v)),
        };
        let (status, text) = xhr_sync_raw(method, path, body_str.as_deref(), csrf);
        done_response(status, &text)
    }

    fn fail_obj(why: &str) -> Value {
        json!({ "ok": false, "error": why, "_status": 0 })
    }

    fn xhr_async_cb(
        method: &str,
        path: &str,
        body: Option<String>,
        cb: impl FnOnce(Value) + 'static,
    ) {
        let csrf = csrf();
        let Ok(x) = web_sys::XmlHttpRequest::new() else {
            cb(fail_obj("network error"));
            return;
        };
        let _ = x.open_with_async(method, path, true);
        let _ = x.set_request_header("Content-Type", "application/json");
        if !csrf.is_empty() {
            let _ = x.set_request_header("X-MV-CSRF", &csrf);
        }
        x.set_timeout(timeout_for(path));
        let cb_cell = Rc::new(RefCell::new(Some(cb)));
        let x_load = x.clone();
        let cb_load = cb_cell.clone();
        let onload = Closure::once_into_js(move || {
            let status = x_load.status().unwrap_or(0);
            let text = x_load.response_text().ok().flatten().unwrap_or_default();
            if let Some(r) = done_response(status, &text) {
                if let Some(f) = cb_load.borrow_mut().take() {
                    f(r);
                }
            }
        });
        dom::set_prop(&x, "onload", onload);
        for (event, why) in [
            ("onerror", "network error"),
            ("ontimeout", "timeout"),
            ("onabort", "aborted"),
        ] {
            let cb_e = cb_cell.clone();
            let handler = Closure::once_into_js(move || {
                if let Some(f) = cb_e.borrow_mut().take() {
                    f(fail_obj(why));
                }
            });
            dom::set_prop(&x, event, handler);
        }
        let _ = x.send_with_opt_str(body.as_deref());
    }

    async fn xhr_async_value(method: &str, path: &str, body: Option<Value>) -> Value {
        let body_s = match &body {
            None | Some(Value::Null) => None,
            Some(v) => Some(mv2r_core::util::to_js_json(v)),
        };
        let mut body_s = Some(body_s);
        let promise = js_sys::Promise::new(&mut |resolve, _reject| {
            let b = body_s.take().unwrap_or(None);
            xhr_async_cb(method, path, b, move |r| {
                let _ = resolve.call1(&JsValue::UNDEFINED, &dom::json_to_js(&r));
            });
        });
        match js_async::JsFuture::new(promise).await {
            Ok(v) => dom::js_to_json(&v).unwrap_or_else(|| fail_obj("network error")),
            Err(_) => fail_obj("network error"),
        }
    }

    fn call_finish(cb: &js_sys::Function, f: Finish) {
        let _ = cb.call3(
            &JsValue::UNDEFINED,
            &JsValue::from_f64(f.code as f64),
            &JsValue::from_str(&f.out),
            &JsValue::from_str(&f.err),
        );
    }

    fn poll_proxy(plan: HttpPlan, r_initial: Value, cb: js_sys::Function, tries: u32) {
        let plan2 = plan.clone();
        let cb2 = cb.clone();
        xhr_async_cb("GET", "/api/proxy/status", None, move |s| {
            let status_zero = s.get("_status").and_then(Value::as_f64) == Some(0.0);
            if !status_zero {
                call_finish(
                    &cb2,
                    Finish {
                        code: 0,
                        out: poll_success_out(&s),
                        err: String::new(),
                    },
                );
                return;
            }
            let next = tries + 1;
            if next >= 30 {
                if let Some(f) = apply_response(&plan2, &r_initial) {
                    call_finish(&cb2, f);
                }
                return;
            }
            let cb3 = cb2.clone();
            let plan3 = plan2.clone();
            let r3 = r_initial.clone();
            let timeout_cb = Closure::once_into_js(move || {
                poll_proxy(plan3, r3, cb3, next);
            });
            if let Some(win) = dom::window() {
                let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(
                    timeout_cb.unchecked_ref(),
                    2000,
                );
            }
        });
    }

    fn perform_plan(plan: HttpPlan, cb: js_sys::Function) {
        let body = match &plan.body {
            None | Some(Value::Null) => None,
            Some(v) => Some(mv2r_core::util::to_js_json(v)),
        };
        match plan.kind.clone() {
            RespKind::TakePending => {
                let cb2 = cb.clone();
                xhr_async_cb("GET", &plan.path, None, move |r| {
                    if let Some(content) = pending_content(&r) {
                        let cb3 = cb2.clone();
                        xhr_async_cb("DELETE", "/api/files/pending", None, move |_| {
                            call_finish(
                                &cb3,
                                Finish {
                                    code: 0,
                                    out: content,
                                    err: String::new(),
                                },
                            );
                        });
                    } else {
                        call_finish(
                            &cb2,
                            Finish {
                                code: 1,
                                out: String::new(),
                                err: String::new(),
                            },
                        );
                    }
                });
            }
            RespKind::ProxyRestart => {
                let plan2 = plan.clone();
                let cb2 = cb.clone();
                xhr_async_cb("POST", &plan.path, body, move |r| {
                    let status_zero = r.get("_status").and_then(Value::as_f64) == Some(0.0);
                    if !status_zero {
                        if let Some(f) = apply_response(&plan2, &r) {
                            call_finish(&cb2, f);
                        }
                    } else {
                        poll_proxy(plan2, r, cb2, 0);
                    }
                });
            }
            _ => {
                let plan2 = plan.clone();
                xhr_async_cb(plan.method, &plan.path, body, move |r| {
                    if let Some(f) = apply_response(&plan2, &r) {
                        call_finish(&cb, f);
                    }
                });
            }
        }
    }

    fn exec_command(command: JsValue, callback: JsValue) {
        let cb_name = match callback.as_string() {
            Some(s) => s,
            None => dom::js_to_string(&callback),
        };
        let cb = dom::global_prop(&cb_name);
        let Ok(cb) = cb.dyn_into::<js_sys::Function>() else {
            return;
        };
        let cmd_raw = if command.is_null() || command.is_undefined() {
            String::new()
        } else {
            dom::js_to_string(&command)
        };
        let cmd = mv2r_core::util::js_trim(&cmd_raw).to_string();
        let Some(ctx) = ctx() else {
            call_finish(
                &cb,
                Finish {
                    code: NOPE,
                    out: String::new(),
                    err: "not available over the remote WebUI".to_string(),
                },
            );
            return;
        };
        let platform = ctx
            .info
            .get("platform")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        match route_command_in(&cmd, &ctx.data, &ctx.moddir, &ctx.version, &platform) {
            ShimCommand::Finish(f) => call_finish(&cb, f),
            ShimCommand::Http(plan) => perform_plan(plan, cb),
        }
    }

    fn http_request_js(options_json: JsValue, cb_id: JsValue) {
        let cb_name = dom::js_to_string(&cb_id);
        let cb_val = dom::global_prop(&cb_name);
        let Ok(cb) = cb_val.dyn_into::<js_sys::Function>() else {
            return;
        };
        let err = |m: &str, cb: &js_sys::Function| {
            let meta = json!({ "ok": false, "error": m }).to_string();
            let _ = cb.call3(
                &JsValue::UNDEFINED,
                &JsValue::from_f64(1.0),
                &JsValue::from_str(""),
                &JsValue::from_str(&meta),
            );
        };
        let raw = if options_json.is_truthy() {
            dom::js_to_string(&options_json)
        } else {
            "{}".to_string()
        };
        let o: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(_) => {
                err("bad options", &cb);
                return;
            }
        };
        let body = if o.is_null() { None } else { Some(o) };
        let cb2 = cb.clone();
        let body_s = body.as_ref().map(mv2r_core::util::to_js_json);
        xhr_async_cb("POST", "/api/http", body_s, move |r| {
            let (code, b, meta) = http_request_result(&r);
            let _ = cb2.call3(
                &JsValue::UNDEFINED,
                &JsValue::from_f64(code as f64),
                &JsValue::from_str(&b),
                &JsValue::from_str(&meta),
            );
        });
    }

    fn http_download_js(options_json: JsValue, cb_id: JsValue) {
        let cb_name = dom::js_to_string(&cb_id);
        let cb_val = dom::global_prop(&cb_name);
        let Ok(cb) = cb_val.dyn_into::<js_sys::Function>() else {
            return;
        };
        let err = |m: &str, cb: &js_sys::Function| {
            let meta = json!({ "ok": false, "error": m }).to_string();
            let _ = cb.call3(
                &JsValue::UNDEFINED,
                &JsValue::from_f64(1.0),
                &JsValue::from_str(""),
                &JsValue::from_str(&meta),
            );
        };
        let raw = if options_json.is_truthy() {
            dom::js_to_string(&options_json)
        } else {
            "{}".to_string()
        };
        let o: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(_) => {
                err("bad options", &cb);
                return;
            }
        };
        let mut body = serde_json::Map::new();
        if let Some(v) = o.get("url") {
            body.insert("url".to_string(), v.clone());
        }
        if let Some(v) = o.get("maxRedirects") {
            body.insert("maxRedirects".to_string(), v.clone());
        }
        let body_s = Some(mv2r_core::util::to_js_json(&Value::Object(body)));
        let cb2 = cb.clone();
        xhr_async_cb("POST", "/api/geo/download", body_s, move |r| {
            let (code, path, meta) = http_download_result(&r);
            let _ = cb2.call3(
                &JsValue::UNDEFINED,
                &JsValue::from_f64(code as f64),
                &JsValue::from_str(&path),
                &JsValue::from_str(&meta),
            );
        });
    }

    // ---- importGeoFile

    fn done_import(
        settled: &Rc<Cell<bool>>,
        input: &web_sys::Element,
        cb: &js_sys::Function,
        code: i64,
        name: &str,
        why: &str,
    ) {
        if settled.replace(true) {
            return;
        }
        dom::remove(input);
        let _ = cb.call3(
            &JsValue::UNDEFINED,
            &JsValue::from_f64(code as f64),
            &JsValue::from_str(name),
            &JsValue::from_str(why),
        );
    }

    async fn read_chunk_data_url(file: &web_sys::File, start: i64, end: i64) -> Result<String, ()> {
        let slice = dom::call_method(
            file,
            "slice",
            &[
                JsValue::from_f64(start as f64),
                JsValue::from_f64(end as f64),
            ],
        )
        .ok_or(())?;
        let blob: web_sys::Blob = slice.unchecked_into();
        let reader = web_sys::FileReader::new().map_err(|_| ())?;
        let promise = js_sys::Promise::new(&mut |resolve, reject| {
            let r1 = reader.clone();
            let resolve2 = resolve.clone();
            let onload = Closure::once_into_js(move || {
                let data = r1
                    .result()
                    .ok()
                    .map(|v| dom::js_to_string(&v))
                    .unwrap_or_default();
                let _ = resolve2.call1(&JsValue::UNDEFINED, &JsValue::from_str(&data));
            });
            reader.set_onload(Some(onload.unchecked_ref()));
            let reject2 = reject.clone();
            let onerror = Closure::once_into_js(move || {
                let _ = reject2.call1(&JsValue::UNDEFINED, &JsValue::from_str("read"));
            });
            reader.set_onerror(Some(onerror.unchecked_ref()));
            if reader.read_as_data_url(&blob).is_err() {
                let _ = reject.call1(&JsValue::UNDEFINED, &JsValue::from_str("read"));
            }
        });
        match js_async::JsFuture::new(promise).await {
            Ok(v) => {
                let s = dom::js_to_string(&v);
                Ok(match s.find(',') {
                    Some(i) => s[i + 1..].to_string(),
                    None => s,
                })
            }
            Err(_) => Err(()),
        }
    }

    async fn upload_geo_file(
        settled: Rc<Cell<bool>>,
        input: web_sys::Element,
        cb: js_sys::Function,
        file: web_sys::File,
        name: String,
    ) {
        let size = file.size() as i64;
        let mut off: i64 = 0;
        loop {
            let end = (off + CHUNK_SIZE as i64).min(size);
            let last = end >= size;
            let data = match read_chunk_data_url(&file, off, end).await {
                Ok(d) => d,
                Err(_) => {
                    done_import(&settled, &input, &cb, 1, &name, "cannot read the file");
                    return;
                }
            };
            let body = json!({ "name": name, "offset": off, "data": data, "last": last });
            let r = xhr_async_value("POST", "/api/geo/chunk", Some(body)).await;
            let status_zero = r.get("_status").and_then(Value::as_f64) == Some(0.0);
            if status_zero {
                done_import(&settled, &input, &cb, 1, &name, "network error");
                return;
            }
            if !last {
                if !truthy(r.get("ok")) {
                    let e = finish_str(r.get("error"));
                    let why = if e.is_empty() { "upload failed" } else { &e };
                    done_import(&settled, &input, &cb, 1, &name, why);
                    return;
                }
                off = end;
                continue;
            }
            let result = match r.get("result") {
                Some(v) if truthy(Some(v)) => mv2r_core::util::js_to_string(v),
                _ => String::new(),
            };
            if result == "OK" {
                done_import(&settled, &input, &cb, 0, &name, "");
                return;
            }
            let e = finish_str(r.get("error"));
            let (code, why) = import_geo_result(&result, &e);
            done_import(&settled, &input, &cb, code, &name, &why);
            return;
        }
    }

    fn import_geo_file_js(target: JsValue, cb_id: JsValue) {
        let cb_val = dom::global_prop(&dom::js_to_string(&cb_id));
        let Ok(cb) = cb_val.dyn_into::<js_sys::Function>() else {
            return;
        };
        let Some(doc) = dom::document() else { return };
        let Some(body) = doc.body() else { return };
        let Some(inp) = dom::create("input") else {
            return;
        };
        dom::set_prop(&inp, "type", JsValue::from_str("file"));
        dom::set_prop(&inp, "accept", JsValue::from_str(".dat"));
        dom::set_style(&inp, "display", "none");
        dom::append(&body, &inp);
        let settled = Rc::new(Cell::new(false));
        let input_c = inp.clone();
        let cb_c = cb.clone();
        let settled_c = settled.clone();
        let target_c = target.clone();
        let change = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
            let files = dom::get_prop(&input_c, "files");
            let f_val = if files.is_truthy() {
                dom::get_prop(&files, "0")
            } else {
                JsValue::NULL
            };
            if f_val.is_null() || f_val.is_undefined() {
                done_import(&settled_c, &input_c, &cb_c, 1, "", "cancelled");
                return;
            }
            let Ok(file) = f_val.dyn_into::<web_sys::File>() else {
                done_import(&settled_c, &input_c, &cb_c, 1, "", "cancelled");
                return;
            };
            let name = if target_c.is_truthy() {
                dom::js_to_string(&target_c)
            } else {
                dom::string_prop(&file, "name")
            };
            if !valid_geo_name(&name) {
                done_import(&settled_c, &input_c, &cb_c, 1, &name, "invalid file name");
                return;
            }
            js_async::spawn(upload_geo_file(
                settled_c.clone(),
                input_c.clone(),
                cb_c.clone(),
                file,
                name,
            ));
        });
        let et: &web_sys::EventTarget = inp.unchecked_ref();
        let change_val: JsValue = change.as_ref().unchecked_ref::<JsValue>().clone();
        let _ = et.add_event_listener_with_callback(
            "change",
            change_val.unchecked_ref::<js_sys::Function>(),
        );
        // Keep the closure alive for the input's lifetime.
        change.forget();
        let settled_c = settled.clone();
        let input_c = inp.clone();
        let cb_c = cb.clone();
        let cancel = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
            done_import(&settled_c, &input_c, &cb_c, 1, "", "cancelled");
        });
        let et: &web_sys::EventTarget = inp.unchecked_ref();
        let cancel_val: JsValue = cancel.as_ref().unchecked_ref::<JsValue>().clone();
        let _ = et.add_event_listener_with_callback(
            "cancel",
            cancel_val.unchecked_ref::<js_sys::Function>(),
        );
        cancel.forget();
        if let Some(win) = dom::window() {
            let slot: Rc<RefCell<Option<JsValue>>> = Rc::new(RefCell::new(None));
            let slot_c = slot.clone();
            let w_remove = win.clone();
            let input_f = inp.clone();
            let settled_f = settled.clone();
            let cb_f = cb.clone();
            let handler = Closure::once_into_js(move |_e: web_sys::Event| {
                if let Some(f) = slot_c.borrow_mut().take() {
                    let _ = w_remove.remove_event_listener_with_callback(
                        "focus",
                        f.unchecked_ref::<js_sys::Function>(),
                    );
                }
                let inp2 = input_f.clone();
                let settled2 = settled_f.clone();
                let cb2 = cb_f.clone();
                let timer_cb = Closure::once_into_js(move || {
                    if !settled2.get() {
                        let files = dom::get_prop(&inp2, "files");
                        let len = dom::get_prop(&files, "length").as_f64().unwrap_or(0.0);
                        if !(files.is_truthy() && len > 0.0) {
                            done_import(&settled2, &inp2, &cb2, 1, "", "cancelled");
                        }
                    }
                });
                if let Some(win) = dom::window() {
                    let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(
                        timer_cb.unchecked_ref(),
                        1500,
                    );
                }
            });
            let hv: JsValue = handler.unchecked_ref::<JsValue>().clone();
            *slot.borrow_mut() = Some(hv.clone());
            let _ = win
                .add_event_listener_with_callback("focus", hv.unchecked_ref::<js_sys::Function>());
        }
        let _ = dom::call_method(&inp, "click", &[]);
    }

    // ---- apps cache

    fn apps() -> Vec<Value> {
        if let Some(c) = APPS.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            return c;
        }
        let csrf = csrf();
        let r = xhr_sync("GET", "/api/apps", None, &csrf);
        let list = match r {
            Some(v) if truthy(v.get("ok")) => v
                .get("apps")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        *APPS.lock().unwrap_or_else(|e| e.into_inner()) = Some(list.clone());
        list
    }

    fn list_packages_js(kind: JsValue) -> JsValue {
        let k = kind.as_string().unwrap_or_default();
        let s = match k.as_str() {
            "user" => list_packages(&apps(), "user"),
            "system" => list_packages(&apps(), "system"),
            _ => list_packages(&apps(), "all"),
        };
        JsValue::from_str(&s)
    }

    fn get_packages_info_js(names_json: JsValue) -> JsValue {
        let raw = if names_json.is_truthy() {
            dom::js_to_string(&names_json)
        } else {
            "[]".to_string()
        };
        JsValue::from_str(&get_packages_info(&apps(), &raw))
    }

    fn traffic_stats_js() -> JsValue {
        let csrf = csrf();
        let r = xhr_sync("GET", "/api/traffic/host", None, &csrf);
        let out = match r {
            Some(v) if truthy(v.get("ok")) => mv2r_core::util::to_js_json(&v),
            _ => "null".to_string(),
        };
        JsValue::from_str(&out)
    }

    fn open_url_js(u: JsValue) {
        let s = dom::js_to_string(&u);
        let lower = s.to_lowercase();
        if !(lower.starts_with("http://") || lower.starts_with("https://")) {
            return;
        }
        let info = ctx().map(|c| c.info).unwrap_or_else(|| json!({}));
        if info.get("platform").and_then(Value::as_str) == Some("pc") {
            let body = json!({ "url": s });
            xhr_async_cb(
                "POST",
                "/api/open",
                Some(mv2r_core::util::to_js_json(&body)),
                |_| {},
            );
        } else {
            let g = dom::global();
            if let Ok(open) = dom::get_prop(&g, "open").dyn_into::<js_sys::Function>() {
                let _ = open.call3(
                    &g,
                    &JsValue::from_str(&s),
                    &JsValue::from_str("_blank"),
                    &JsValue::from_str("noopener"),
                );
            }
        }
    }

    // ---- HTMLImageElement.src patch

    fn patch_icon_scheme() {
        let g = dom::global();
        let ctor = dom::get_prop(&g, "HTMLImageElement");
        if !ctor.is_object() {
            return;
        }
        let proto = dom::get_prop(&ctor, "prototype");
        if !proto.is_object() {
            return;
        }
        let proto_obj: &js_sys::Object = proto.unchecked_ref();
        let desc =
            js_sys::Object::get_own_property_descriptor(proto_obj, &JsValue::from_str("src"));
        if !desc.is_object() {
            return;
        }
        let set_fn = dom::get_prop(&desc, "set");
        if !set_fn.is_function() {
            return;
        }
        dom::set_prop(&g, "__mvOrigIconSrcSet", set_fn);
        let enumerable = dom::get_prop(&desc, "enumerable");
        let wrapper = js_sys::Function::new_with_args(
            "v",
            "v = String(v); if (v.indexOf('ksu://icon/') === 0) v = '/api/app/icon/' + encodeURIComponent(v.slice(11)); return __mvOrigIconSrcSet.call(this, v);",
        );
        let new_desc = js_sys::Object::new();
        dom::set_prop(&new_desc, "configurable", JsValue::TRUE);
        dom::set_prop(&new_desc, "enumerable", enumerable);
        dom::set_prop(&new_desc, "get", dom::get_prop(&desc, "get"));
        dom::set_prop(&new_desc, "set", wrapper.into());
        let _ = js_sys::Object::define_property(proto_obj, &JsValue::from_str("src"), &new_desc);
    }

    // ---- clipboard fallback

    fn navigator_language() -> String {
        let nav = dom::global_prop("navigator");
        if nav.is_object() {
            dom::string_prop(&nav, "language")
        } else {
            String::new()
        }
    }

    fn is_vi() -> bool {
        navigator_language().to_lowercase().starts_with("vi")
    }

    fn reject_cancelled(reject: &js_sys::Function) {
        let err: JsValue = js_sys::Error::new("cancelled").into();
        let _ = reject.call1(&JsValue::UNDEFINED, &err);
    }

    fn clip_dialog(value: &str, for_paste: bool) -> js_sys::Promise {
        let value = value.to_string();
        js_sys::Promise::new(&mut |resolve, reject| {
            let Some(doc) = dom::document() else {
                reject_cancelled(&reject);
                return;
            };
            let Some(body) = doc.body() else {
                reject_cancelled(&reject);
                return;
            };
            let vi = is_vi();
            let (Some(d), Some(p), Some(ta)) = (
                dom::create("dialog"),
                dom::create("p"),
                dom::create("textarea"),
            ) else {
                reject_cancelled(&reject);
                return;
            };
            dom::set_attr(
                &d,
                "style",
                "width:min(90vw,480px);border-radius:12px;padding:12px",
            );
            let ptext = if for_paste {
                if vi {
                    "Dán nội dung vào đây rồi bấm OK"
                } else {
                    "Paste here, then press OK"
                }
            } else if vi {
                "Hãy sao chép thủ công"
            } else {
                "Copy this manually"
            };
            dom::set_text(&p, ptext);
            dom::set_value(&ta, &value);
            dom::set_attr(
                &ta,
                "style",
                "width:100%;height:160px;box-sizing:border-box",
            );
            dom::append(&d, &p);
            dom::append(&d, &ta);
            for (label, ok) in [
                ("OK".to_string(), true),
                (if vi { "Hủy" } else { "Cancel" }.to_string(), false),
            ] {
                if let Some(b) = dom::create("button") {
                    dom::set_text(&b, &label);
                    dom::set_attr(&b, "style", "margin:8px 8px 0 0;padding:6px 16px");
                    let d_c = d.clone();
                    let onclick = Closure::once_into_js(move || {
                        let _ = dom::call_method(
                            &d_c,
                            "close",
                            &[JsValue::from_str(if ok { "ok" } else { "" })],
                        );
                    });
                    dom::set_prop(&b, "onclick", onclick);
                    dom::append(&d, &b);
                }
            }
            let d_listen = d.clone();
            let d_remove = d.clone();
            let ta_c = ta.clone();
            let close_handler = Closure::once_into_js(move |_e: web_sys::Event| {
                dom::remove(&d_remove);
                if dom::string_prop(&d_listen, "returnValue") == "ok" {
                    let _ = resolve.call1(
                        &JsValue::UNDEFINED,
                        &JsValue::from_str(&dom::get_value(&ta_c)),
                    );
                } else {
                    reject_cancelled(&reject);
                }
            });
            let et: &web_sys::EventTarget = d.unchecked_ref();
            let f: &js_sys::Function = close_handler.unchecked_ref();
            let _ = et.add_event_listener_with_callback("close", f);
            dom::append(&body, &d);
            let _ = dom::call_method(&d, "showModal", &[]);
            dom::select(&ta);
        })
    }

    fn copy_text(text: &str) -> js_sys::Promise {
        let copied = (|| -> bool {
            let Some(doc) = dom::document() else {
                return false;
            };
            let Some(ta) = dom::create("textarea") else {
                return false;
            };
            let host = doc
                .query_selector("dialog[open]")
                .ok()
                .flatten()
                .or_else(|| doc.body().map(|b| b.unchecked_into::<web_sys::Element>()))
                .or_else(|| doc.document_element());
            let Some(host) = host else { return false };
            dom::set_prop(&ta, "value", JsValue::from_str(text));
            dom::set_attr(&ta, "style", "position:fixed;opacity:0");
            dom::append(&host, &ta);
            dom::select(&ta);
            let ok = dom::call_method(doc.as_ref(), "execCommand", &[JsValue::from_str("copy")])
                .map(|v| v.is_truthy())
                .unwrap_or(false);
            dom::remove(&ta);
            ok
        })();
        if copied {
            js_sys::Promise::resolve(&JsValue::UNDEFINED)
        } else {
            let dialog = clip_dialog(text, false);
            js_sys::Promise::new(&mut |resolve, reject| {
                let resolve2 = resolve.clone();
                let ok = Closure::once_into_js(move |_v: JsValue| {
                    let _ = resolve2.call1(&JsValue::UNDEFINED, &JsValue::UNDEFINED);
                });
                let reject2 = reject.clone();
                let err = Closure::once_into_js(move |e: JsValue| {
                    let _ = reject2.call1(&JsValue::UNDEFINED, &e);
                });
                let _ = js_async::then2(&dialog, ok, err);
            })
        }
    }

    fn install_clipboard_fallback() {
        let nav = dom::global_prop("navigator");
        if !nav.is_object() {
            return;
        }
        if dom::get_prop(&nav, "clipboard").is_truthy() {
            return;
        }
        let value = js_sys::Object::new();
        let write_text = Closure::<dyn FnMut(JsValue) -> js_sys::Promise>::new(|text: JsValue| {
            let s = dom::js_to_string(&text);
            copy_text(&s)
        });
        let read_text = Closure::<dyn FnMut() -> js_sys::Promise>::new(|| clip_dialog("", true));
        let wv: JsValue = write_text.as_ref().unchecked_ref::<JsValue>().clone();
        let rv: JsValue = read_text.as_ref().unchecked_ref::<JsValue>().clone();
        dom::set_prop(&value, "writeText", wv);
        dom::set_prop(&value, "readText", rv);
        write_text.forget();
        read_text.forget();
        let desc = js_sys::Object::new();
        dom::set_prop(&desc, "configurable", JsValue::TRUE);
        dom::set_prop(&desc, "value", value.into());
        let nav_obj: &js_sys::Object = nav.unchecked_ref();
        let _ = js_sys::Object::define_property(nav_obj, &JsValue::from_str("clipboard"), &desc);
    }

    // ---- logout link

    fn add_logout_link() {
        let Some(doc) = dom::document() else { return };
        let Some(body) = doc.body() else { return };
        let Some(a) = dom::create("a") else { return };
        dom::set_prop(&a, "href", JsValue::from_str("#"));
        dom::set_text(&a, if is_vi() { "Đăng xuất" } else { "Log out" });
        let info = ctx().map(|c| c.info).unwrap_or_else(|| json!({}));
        let platform = info.get("platform").and_then(Value::as_str).unwrap_or("");
        if platform == "pc" && !truthy(info.get("auth")) {
            return; // local token session, nothing to log out of
        }
        dom::set_attr(
            &a,
            "style",
            "position:fixed;right:8px;bottom:8px;z-index:99999;font:12px system-ui,sans-serif;padding:4px 8px;border-radius:8px;background:rgba(0,0,0,.55);color:#fff;text-decoration:none",
        );
        dom::on_event(&a, "click", move |e: web_sys::Event| {
            e.prevent_default();
            xhr_async_cb("POST", "/api/logout", Some("{}".to_string()), |_| {
                session_remove("mv_csrf");
                location_replace("/login.html");
            });
        });
        dom::append(&body, &a);
    }

    // ---- install

    fn xhr_js(
        method: JsValue,
        path: JsValue,
        body: JsValue,
        async_flag: JsValue,
        cb: JsValue,
    ) -> JsValue {
        let method_s = dom::js_to_string(&method);
        let path_s = dom::js_to_string(&path);
        let body_opt = if body.is_null() || body.is_undefined() {
            None
        } else {
            let text = js_sys::JSON::stringify(&body)
                .ok()
                .and_then(|s| s.as_string());
            text
        };
        if async_flag.is_truthy() {
            let csrf = csrf();
            let Ok(x) = web_sys::XmlHttpRequest::new() else {
                if let Ok(f) = cb.dyn_into::<js_sys::Function>() {
                    let _ = f.call1(
                        &JsValue::UNDEFINED,
                        &dom::json_to_js(&fail_obj("network error")),
                    );
                }
                return JsValue::NULL;
            };
            let _ = x.open_with_async(&method_s, &path_s, true);
            let _ = x.set_request_header("Content-Type", "application/json");
            if !csrf.is_empty() {
                let _ = x.set_request_header("X-MV-CSRF", &csrf);
            }
            x.set_timeout(timeout_for(&path_s));
            let x_load = x.clone();
            let cb_load = cb.clone();
            let onload = Closure::once_into_js(move || {
                let status = x_load.status().unwrap_or(0);
                let text = x_load.response_text().ok().flatten().unwrap_or_default();
                if let Some(r) = done_response(status, &text) {
                    if let Ok(f) = cb_load.clone().dyn_into::<js_sys::Function>() {
                        let _ = f.call1(&JsValue::UNDEFINED, &dom::json_to_js(&r));
                    }
                }
            });
            dom::set_prop(&x, "onload", onload);
            for (event, why) in [
                ("onerror", "network error"),
                ("ontimeout", "timeout"),
                ("onabort", "aborted"),
            ] {
                let cb_e = cb.clone();
                let handler = Closure::once_into_js(move || {
                    if let Ok(f) = cb_e.clone().dyn_into::<js_sys::Function>() {
                        let _ = f.call1(&JsValue::UNDEFINED, &dom::json_to_js(&fail_obj(why)));
                    }
                });
                dom::set_prop(&x, event, handler);
            }
            let _ = x.send_with_opt_str(body_opt.as_deref());
            JsValue::NULL
        } else {
            let csrf = csrf();
            let (status, text) = xhr_sync_raw(&method_s, &path_s, body_opt.as_deref(), &csrf);
            match done_response(status, &text) {
                Some(r) => dom::json_to_js(&r),
                None => JsValue::NULL,
            }
        }
    }

    pub fn install() {
        let g = dom::global();
        if dom::get_prop(&g, "ksu").is_truthy() {
            return;
        }
        // Fetch /api/info synchronously (the X-MV-CSRF header comes from the
        // same csrf() helper the JS xhr() calls).
        let token = csrf();
        let Some(info_val) = xhr_sync("GET", "/api/info", None, &token) else {
            return;
        };
        if !truthy(info_val.get("ok")) {
            return;
        }
        let data = crate::remote_shim::finish_str(info_val.get("datadir"));
        let moddir = crate::remote_shim::finish_str(info_val.get("moddir"));
        if data.is_empty() && info_val.get("datadir").is_none() {
            return;
        }
        let version = crate::remote_shim::finish_str(info_val.get("version"));
        let shim_ctx = ShimCtx {
            data: data.clone(),
            moddir: moddir.clone(),
            info: info_val.clone(),
            version,
        };
        *CTX.lock().unwrap_or_else(|e| e.into_inner()) = Some(shim_ctx);
        *APPS.lock().unwrap_or_else(|e| e.into_inner()) = None;

        let ksu = js_sys::Object::new();
        put_closure!(
            ksu,
            "exec",
            Closure::<dyn FnMut(JsValue, JsValue, JsValue)>::new(|command, _options, cb| {
                exec_command(command, cb);
            })
        );
        put_closure!(
            ksu,
            "httpRequest",
            Closure::<dyn FnMut(JsValue, JsValue)>::new(|opts, cb| {
                http_request_js(opts, cb);
            })
        );
        put_closure!(
            ksu,
            "httpDownload",
            Closure::<dyn FnMut(JsValue, JsValue)>::new(|opts, cb| {
                http_download_js(opts, cb);
            })
        );
        put_closure!(
            ksu,
            "importGeoFile",
            Closure::<dyn FnMut(JsValue, JsValue)>::new(|target, cb| {
                import_geo_file_js(target, cb);
            })
        );
        {
            let info_c = info_val.clone();
            put_closure!(
                ksu,
                "mode",
                Closure::<dyn FnMut() -> JsValue>::new(move || info_prop(&info_c, "mode"))
            );
        }
        {
            let mod_c = moddir.clone();
            put_closure!(
                ksu,
                "moddir",
                Closure::<dyn FnMut() -> JsValue>::new(move || JsValue::from_str(&mod_c))
            );
            let data_c2 = data.clone();
            put_closure!(
                ksu,
                "datadir",
                Closure::<dyn FnMut() -> JsValue>::new(move || JsValue::from_str(&data_c2))
            );
        }
        {
            let info_c = info_val.clone();
            put_closure!(
                ksu,
                "stubdir",
                Closure::<dyn FnMut() -> JsValue>::new(move || JsValue::from_str(&stubdir(
                    &info_c
                )))
            );
        }
        {
            let info_c = info_val.clone();
            put_closure!(
                ksu,
                "overrideDir",
                Closure::<dyn FnMut() -> JsValue>::new(move || JsValue::from_str(&override_dir(
                    &info_c
                )))
            );
        }
        {
            let info_c = info_val.clone();
            put_closure!(
                ksu,
                "socksLoopback",
                Closure::<dyn FnMut() -> JsValue>::new(move || info_prop(&info_c, "socks"))
            );
        }
        put_closure!(
            ksu,
            "sdk",
            Closure::<dyn FnMut() -> JsValue>::new(|| JsValue::from_f64(0.0))
        );
        let platform = info_val
            .get("platform")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if platform == "pc" {
            put_closure!(
                ksu,
                "trafficStats",
                Closure::<dyn FnMut() -> JsValue>::new(traffic_stats_js)
            );
        } else {
            dom::set_prop(&ksu, "trafficStats", JsValue::UNDEFINED);
        }
        put_closure!(
            ksu,
            "listPackages",
            Closure::<dyn FnMut(JsValue) -> JsValue>::new(list_packages_js)
        );
        put_closure!(
            ksu,
            "getPackagesInfo",
            Closure::<dyn FnMut(JsValue) -> JsValue>::new(get_packages_info_js)
        );
        put_closure!(
            ksu,
            "getAppSettings",
            Closure::<dyn FnMut() -> JsValue>::new(|| {
                let store = dom::global_prop("localStorage");
                if !store.is_object() {
                    return JsValue::from_str("");
                }
                let v =
                    dom::call_method(&store, "getItem", &[JsValue::from_str("mv_app_settings")]);
                match v {
                    Some(v) if v.is_truthy() => JsValue::from_str(&dom::js_to_string(&v)),
                    _ => JsValue::from_str(""),
                }
            })
        );
        put_closure!(
            ksu,
            "setAppSettings",
            Closure::<dyn FnMut(JsValue)>::new(|j: JsValue| {
                let store = dom::global_prop("localStorage");
                if store.is_object() {
                    let _ = dom::call_method(
                        &store,
                        "setItem",
                        &[
                            JsValue::from_str("mv_app_settings"),
                            JsValue::from_str(&dom::js_to_string(&j)),
                        ],
                    );
                }
            })
        );
        put_closure!(ksu, "toast", Closure::<dyn FnMut()>::new(|| {}));
        put_closure!(
            ksu,
            "openUrl",
            Closure::<dyn FnMut(JsValue)>::new(open_url_js)
        );
        dom::set_prop(&g, "ksu", ksu.into());

        // window.MV_REMOTE = { xhr, fileKey, info }
        let mv = js_sys::Object::new();
        put_closure!(
            mv,
            "xhr",
            Closure::<dyn FnMut(JsValue, JsValue, JsValue, JsValue, JsValue) -> JsValue>::new(
                xhr_js
            )
        );
        {
            let data_c = data.clone();
            put_closure!(
                mv,
                "fileKey",
                Closure::<dyn FnMut(JsValue) -> JsValue>::new(move |path: JsValue| {
                    let p = dom::js_to_string(&path);
                    match file_key(&p, &data_c) {
                        Some(k) => JsValue::from_str(k),
                        None => JsValue::NULL,
                    }
                })
            );
        }
        dom::set_prop(&mv, "info", dom::json_to_js(&info_val));
        dom::set_prop(&g, "MV_REMOTE", mv.into());

        patch_icon_scheme();
        install_clipboard_fallback();
        let ready = dom::document()
            .map(|d| d.ready_state())
            .unwrap_or_else(|| "complete".to_string());
        if ready == "loading" {
            if let Some(doc) = dom::document() {
                let target: &web_sys::EventTarget = doc.unchecked_ref();
                dom::add_listener(target, "DOMContentLoaded", |_| add_logout_link());
            }
        } else {
            add_logout_link();
        }
    }
}

/// Exported bootstrap helper (`installRemoteShim()`): installs the `window.ksu`
/// remote shim when the page is served over HTTP and has no bridge yet. The
/// original `remote-shim.js` IIFE ran at script load; `webuiInit` calls this
/// first so the theme and other ported modules see `window.ksu`.
#[wasm_bindgen(js_name = installRemoteShim)]
pub fn install_remote_shim() {
    install();
}

/// Bootstrap hook: installs the remote shim when the page has no `window.ksu`.
pub fn install() {
    #[cfg(target_arch = "wasm32")]
    web::install();
}
