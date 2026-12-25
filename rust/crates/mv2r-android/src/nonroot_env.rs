//! Pure logic of `NonRootEnv.java`: the private-storage layout, the random
//! loopback SOCKS5 endpoint selection (stored file, `get_randport` result,
//! legacy fallback, reroll), `settings.base64` / `excludelist.txt` parsing,
//! LAN bypass CIDRs, the non-root runtime config rewrite (strip
//! `sockopt.mark`, pin `socks-test-in`, prepend the IPv6 drop rule) and the
//! hotspot bridge config.
//!
//! File layout in the app's private storage:
//!
//! ```text
//! files/module/bin/{xray,xhuskydg_helper}  symlinks to the native libs
//! files/module/bin/geoip.dat, geosite.dat  copied from the APK
//! files/data/                              DATADIR (profiles, settings, config.v3.json)
//! files/stubs/{run,logs,proc}              STUB_DIR (runtime state, log pipes)
//! ```
//!
//! `android.system.Os` symlink/readlink, `get_randport` process execution,
//! APK zip extraction and root `su` scripts stay platform glue; the
//! deciding parts are here. `parse_loopback`, `socks_loopback` helpers and
//! the config rewrites are host-testable.

use crate::org_json;
use crate::remote_json;
use crate::shell_quote::sq;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Same list as `LAN_BYPASS_CIDRS` in webroot/vars.js.
pub const LAN_CIDRS: [&str; 24] = [
    "10.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "100::/64",
    "2001::/32",
    "2001:10::/28",
    "2001:20::/28",
    "2001:db8::/32",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// Root mode `socks-test-in` endpoint (behind iptables).
pub const SOCKS_TEST_HOST: &str = "127.17.1.3";
pub const SOCKS_TEST_PORT: i64 = 808;
/// Pre-randomisation non-root endpoint: used only while `get_randport`
/// cannot produce one (`808 + 50000`, `NONROOT_PORT_OFFSET` in helper.js).
pub const SOCKS_LEGACY_HOST: &str = "127.17.1.3";
pub const SOCKS_LEGACY_PORT: u16 = 808 + 50000;
/// `NonRootEnv.LOOPBACK_RE`.
pub const LOOPBACK_RE: &str = r"^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3}):(\d{1,5})$";
/// `ExternalSession.SESSION_EXCLUDE_FILE`.
pub const SESSION_EXCLUDE_FILE: &str = "excludelist.session.txt";
/// `HotspotService.TUN_MTU`.
pub const HOTSPOT_TUN_MTU: i64 = 1500;
/// Poll interval / retry count of `rerollSocksLoopback`.
pub const REROLL_ATTEMPTS: usize = 4;
/// `NonRootEnv.ensure` symlink table: `(link name, native lib name)`.
pub const BINARY_LINKS: [(&str, &str); 3] = [
    ("xray", "libxray.so"),
    ("xhuskydg_helper", "libxhuskydg_helper.so"),
    // curl -> helper; argv[0] picks the curl applet
    ("curl", "libxhuskydg_helper.so"),
];
/// Geo databases copied from the APK into `module/bin`.
pub const GEO_FILES: [&str; 2] = ["geoip.dat", "geosite.dat"];

fn loopback_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(LOOPBACK_RE).expect("valid LOOPBACK_RE"))
}

fn pkg_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_.]+$").expect("valid package regex"))
}

fn applet_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9._-]+$").expect("valid applet regex"))
}

// ------------------------------------------------------------------ layout

/// The private-storage tree of non-root mode (`Context.getFilesDir()` root).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonRootLayout {
    root: PathBuf,
}

impl NonRootLayout {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `files/module`.
    pub fn moddir(&self) -> PathBuf {
        self.root.join("module")
    }

    /// `files/data` (DATADIR).
    pub fn datadir(&self) -> PathBuf {
        self.root.join("data")
    }

    /// `files/stubs` (STUB_DIR).
    pub fn stubdir(&self) -> PathBuf {
        self.root.join("stubs")
    }

    /// `files/module/bin/<name>`.
    pub fn bin(&self, name: &str) -> PathBuf {
        self.moddir().join("bin").join(name)
    }

    /// `files/data/location_assets` (`XRAY_LOCATION_ASSET`).
    pub fn assets_dir(&self) -> PathBuf {
        self.datadir().join("location_assets")
    }

    /// `files/stubs/logs/xray.log`.
    pub fn log_file(&self) -> PathBuf {
        self.stubdir().join("logs").join("xray.log")
    }

    /// `files/stubs/logs/hotspot.log`.
    pub fn hotspot_log_file(&self) -> PathBuf {
        self.stubdir().join("logs").join("hotspot.log")
    }

    /// `files/socks_loopback`: permanent random endpoint, outside DATADIR.
    pub fn socks_loopback_file(&self) -> PathBuf {
        self.root.join("socks_loopback")
    }

    /// Directories `ensure` creates, in order.
    pub fn dirs_to_create(&self) -> Vec<PathBuf> {
        vec![
            self.datadir(),
            self.moddir().join("bin"),
            self.stubdir().join("run"),
            self.stubdir().join("logs"),
            self.stubdir().join("proc"),
        ]
    }

    /// `(symlink path, native library file name)` for `ensure`.
    pub fn binary_links(&self) -> Vec<(PathBuf, &'static str)> {
        BINARY_LINKS
            .iter()
            .map(|(name, lib)| (self.bin(name), *lib))
            .collect()
    }

    /// BusyBox applet symlink stamp file.
    pub fn busybox_stamp_file(&self) -> PathBuf {
        self.bin(".busybox.stamp")
    }

    /// `workdir`: where derived configs (`config.nonroot.json`,
    /// `config.hotspot.json`) are written: the override dir while a session
    /// owns the engine, else DATADIR.
    pub fn workdir(&self, override_active: bool, override_dir: &Path) -> PathBuf {
        if override_active {
            override_dir.to_path_buf()
        } else {
            self.datadir()
        }
    }

    /// `NonRootEnv.config`: the session's `config.v3.json` when a session is
    /// active and has one, else the user's.
    pub fn config_file(&self, override_active: bool, override_dir: &Path) -> PathBuf {
        if override_active {
            let o = override_dir.join("config.v3.json");
            if o.is_file() {
                return o;
            }
        }
        self.datadir().join("config.v3.json")
    }

    /// `NonRootEnv.pick`: a file a session may replace with its own copy.
    pub fn pick_file(&self, name: &str, override_active: bool, override_dir: &Path) -> PathBuf {
        if override_active {
            let o = override_dir.join(name);
            if o.is_file() {
                return o;
            }
        }
        self.datadir().join(name)
    }

    /// `settings.base64` path (`pick(c, "settings.base64")`).
    pub fn settings_file(&self, override_active: bool, override_dir: &Path) -> PathBuf {
        self.pick_file("settings.base64", override_active, override_dir)
    }

    /// `excludelist.txt` path (`pick(c, "excludelist.txt")`).
    pub fn exclude_list_file(&self, override_active: bool, override_dir: &Path) -> PathBuf {
        self.pick_file("excludelist.txt", override_active, override_dir)
    }

    pub fn runtime_config_file(&self, override_active: bool, override_dir: &Path) -> PathBuf {
        self.workdir(override_active, override_dir)
            .join("config.nonroot.json")
    }

    pub fn hotspot_config_file(&self, override_active: bool, override_dir: &Path) -> PathBuf {
        self.workdir(override_active, override_dir)
            .join("config.hotspot.json")
    }

    /// `overrideActive`: a non-empty `config.v3.json` in the override dir
    /// while an external session is active.
    pub fn override_active(override_dir: &Path, session_active: bool) -> bool {
        if !session_active {
            return false;
        }
        let f = override_dir.join("config.v3.json");
        f.is_file() && f.metadata().map(|m| m.len() > 0).unwrap_or(false)
    }
}

/// `NonRootEnv.overrideDir`: `<cacheDir>/override` (non-root) or
/// `STUB_DIR/run/override` (root, see `ExternalSession.overrideDir`).
pub fn override_dir(cache_dir: &Path) -> PathBuf {
    cache_dir.join("override")
}

// ------------------------------------------------------------------ loopback

/// `NonRootEnv.parseLoopback`: `"127.a.b.c:port"` when `s` is a usable
/// loopback endpoint (a,b <= 255, 1 <= d <= 254, 1024 <= port <= 65535),
/// normalized without leading zeros; `None` otherwise.
pub fn parse_loopback(s: Option<&str>) -> Option<String> {
    let s = s?.trim();
    let caps = loopback_re().captures(s)?;
    let a: u32 = caps.get(1)?.as_str().parse().ok()?;
    let b: u32 = caps.get(2)?.as_str().parse().ok()?;
    let d: u32 = caps.get(3)?.as_str().parse().ok()?;
    let port: u32 = caps.get(4)?.as_str().parse().ok()?;
    if a > 255 || b > 255 || !(1..=254).contains(&d) || !(1024..=65535).contains(&port) {
        return None;
    }
    Some(format!("127.{a}.{b}.{d}:{port}"))
}

/// Splits a valid loopback spec into `(host, port)` (`socksHost`/`socksPort`).
pub fn split_host_port(spec: &str) -> Option<(String, u16)> {
    let (host, port) = spec.rsplit_once(':')?;
    Some((host.to_string(), port.parse().ok()?))
}

/// The permanent random endpoint decision of `socksLoopback`: a valid saved
/// value wins; else a fresh endpoint from `fresh` (standing for
/// `xhuskydg_helper get_randport`) is stored through `store` and returned;
/// when that fails the legacy fixed endpoint is returned and nothing is
/// stored.
pub fn choose_socks_loopback(
    saved_text: Option<&str>,
    fresh: &mut dyn FnMut() -> Option<String>,
    store: &mut dyn FnMut(&str) -> bool,
) -> String {
    if let Some(saved) = parse_loopback(saved_text) {
        return saved;
    }
    let fresh = fresh().and_then(|f| parse_loopback(Some(&f)));
    if let Some(f) = fresh {
        if store(&f) {
            return f;
        }
    }
    format!("{SOCKS_LEGACY_HOST}:{SOCKS_LEGACY_PORT}")
}

/// `rerollSocksLoopback`: up to [`REROLL_ATTEMPTS`] fresh endpoints, skipping
/// the value already stored; returns the stored new endpoint or `None` when
/// nothing changed.
pub fn choose_reroll_socks_loopback(
    saved_text: Option<&str>,
    fresh: &mut dyn FnMut() -> Option<String>,
    store: &mut dyn FnMut(&str) -> bool,
) -> Option<String> {
    let old = parse_loopback(saved_text);
    for _ in 0..REROLL_ATTEMPTS {
        let candidate = fresh().and_then(|f| parse_loopback(Some(&f)))?;
        if Some(candidate.as_str()) == old.as_deref() {
            continue;
        }
        return if store(&candidate) {
            Some(candidate)
        } else {
            None
        };
    }
    None
}

fn read_text_opt(path: &Path) -> Option<String> {
    fs::read(path)
        .ok()
        .map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// `storeLoopback`: write `spec + "\n"` to `<path>.new`, fsync, rename over
/// `path`. Returns `false` on any failure (temp removed).
pub fn store_loopback_file(path: &Path, spec: &str) -> bool {
    let tmp = PathBuf::from(format!("{}.new", path.display()));
    let ok = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(format!("{spec}\n").as_bytes())?;
        f.sync_all()?;
        drop(f);
        #[cfg(windows)]
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        fs::rename(&tmp, path)
    })()
    .is_ok();
    if !ok {
        let _ = fs::remove_file(&tmp);
    }
    ok
}

/// File-backed `NonRootEnv.socksLoopback`: read the saved endpoint, choose
/// one with [`choose_socks_loopback`] and store it at `loopback_file`.
pub fn socks_loopback_with_file(
    loopback_file: &Path,
    fresh: &mut dyn FnMut() -> Option<String>,
) -> String {
    let saved = read_text_opt(loopback_file);
    choose_socks_loopback(saved.as_deref(), fresh, &mut |spec| {
        store_loopback_file(loopback_file, spec)
    })
}

/// File-backed `rerollSocksLoopback`.
pub fn reroll_socks_loopback_with_file(
    loopback_file: &Path,
    fresh: &mut dyn FnMut() -> Option<String>,
) -> Option<String> {
    let saved = read_text_opt(loopback_file);
    choose_reroll_socks_loopback(saved.as_deref(), fresh, &mut |spec| {
        store_loopback_file(loopback_file, spec)
    })
}

// ------------------------------------------------------------------ settings

/// `NonRootEnv.settings`: `settings.base64` = base64(JSON object). Missing
/// file, bad base64 or non-object JSON -> empty object (defaults apply).
/// Whitespace is stripped before decoding; Android `Base64.DEFAULT`
/// tolerates missing padding, so both padded and unpadded input decode.
pub fn parse_settings_base64(raw: &str) -> Value {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\n' | '\u{0b}' | '\u{0c}' | '\r'))
        .collect();
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(cleaned.as_bytes())
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(cleaned.as_bytes()));
    let Ok(bytes) = decoded else {
        return Value::Object(Map::new());
    };
    let text = String::from_utf8_lossy(&bytes);
    match remote_json::parse(&text) {
        Ok(v @ Value::Object(_)) => v,
        _ => Value::Object(Map::new()),
    }
}

/// `NonRootEnv.readPkgList`: package names (`[A-Za-z0-9_.]+`) after trimming,
/// in file order, deduplicated. `"<pkg>@<user>"` lines are dropped.
pub fn parse_pkg_list(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.split('\n') {
        let p = line.trim();
        if pkg_re().is_match(p) && !out.iter().any(|x| x == p) {
            out.push(p.to_string());
        }
    }
    out
}

/// `NonRootEnv.excludedApps`: the Exclude Apps list when `excludeApps` is on,
/// plus the running external session's apps (which apply regardless of the
/// switch). `exclude_text` is the content of `pick("excludelist.txt")`,
/// `session_exclude_text` that of `<overrideDir>/excludelist.session.txt`
/// when a session is active.
pub fn excluded_apps(
    settings: &Value,
    session_active: bool,
    exclude_text: Option<&str>,
    session_exclude_text: Option<&str>,
) -> Vec<String> {
    let mut out = Vec::new();
    if org_json::opt_bool(settings, "excludeApps", false) {
        if let Some(text) = exclude_text {
            for p in parse_pkg_list(text) {
                if !out.contains(&p) {
                    out.push(p);
                }
            }
        }
    }
    if session_active {
        if let Some(text) = session_exclude_text {
            for p in parse_pkg_list(text) {
                if !out.contains(&p) {
                    out.push(p);
                }
            }
        }
    }
    out
}

/// `NonRootEnv.lanBypass`: all [`LAN_CIDRS`] except the ones listed in the
/// space-separated `lanProxyCidrs` setting.
pub fn lan_bypass(settings: &Value) -> Vec<String> {
    let raw = org_json::opt_string(settings, "lanProxyCidrs", "");
    let proxied: Vec<&str> = raw.split_whitespace().filter(|s| !s.is_empty()).collect();
    LAN_CIDRS
        .iter()
        .filter(|cidr| !proxied.contains(cidr))
        .map(|s| s.to_string())
        .collect()
}

// ------------------------------------------------------------------ configs

fn pin_socks_inbound(cfg: &mut Map<String, Value>, host: &str, port: u16) {
    let Some(Value::Array(inbounds)) = cfg.get_mut("inbounds") else {
        return;
    };
    for item in inbounds.iter_mut() {
        let Some(inb) = item.as_object_mut() else {
            continue;
        };
        let tag_ok = matches!(inb.get("tag"), Some(Value::String(s)) if s == "socks-test-in");
        let proto_ok = matches!(inb.get("protocol"), Some(Value::String(s)) if s == "socks");
        if tag_ok && proto_ok {
            inb.insert("listen".to_string(), Value::String(host.to_string()));
            inb.insert("port".to_string(), Value::from(u64::from(port)));
        }
    }
}

fn drop_ipv6(cfg: &mut Map<String, Value>) {
    // A config written by an older WebUI, or a Professional-mode one, may have no "drop" outbound:
    // add it, or the rule below would point at a missing tag and the IPv6 traffic would leak to the default outbound.
    let outbounds = cfg
        .entry("outbounds".to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if !outbounds.is_array() {
        *outbounds = Value::Array(Vec::new());
    }
    if let Some(outbounds) = outbounds.as_array_mut() {
        let has_drop = outbounds
            .iter()
            .any(|ob| ob.is_object() && org_json::opt_str(ob, "tag") == "drop");
        if !has_drop {
            let drop_rule = json!({"action": "block", "delay": 0, "logLevel": "none"});
            outbounds.push(json!({
                "tag": "drop",
                "protocol": "freedom",
                "settings": {"firewall": [drop_rule]}
            }));
        }
    }
    let routing = cfg
        .entry("routing".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !routing.is_object() {
        *routing = Value::Object(Map::new());
    }
    let Some(routing) = routing.as_object_mut() else {
        return;
    };
    let old_rules = match routing.get("rules") {
        Some(Value::Array(a)) => a.clone(),
        _ => Vec::new(),
    };
    let mut drop = Map::new();
    drop.insert("type".into(), Value::String("field".into()));
    drop.insert("inboundTag".into(), json!(["tun-in"]));
    drop.insert("ip".into(), json!(["::/0"]));
    drop.insert("outboundTag".into(), Value::String("drop".into()));
    let mut out = Vec::with_capacity(old_rules.len() + 1);
    out.push(Value::Object(drop));
    out.extend(old_rules);
    routing.insert("rules".into(), Value::Array(out));
}

/// `NonRootEnv.stripMarks`: remove every `sockopt.mark` recursively.
pub fn strip_marks(node: &mut Value) {
    crate::remote_api::strip_sockopt_marks(node);
}

/// `NonRootEnv.runtimeConfig` transform: strip `sockopt.mark` everywhere,
/// pin the `socks-test-in` SOCKS inbound to `host:port`, optionally prepend
/// the IPv6 drop rule. Error text matches the Java `IOException`:
/// `"config.v3.json is not valid JSON: <message>"`.
pub fn runtime_config(
    cfg_text: &str,
    socks_host: &str,
    socks_port: u16,
    block_ipv6: bool,
) -> Result<String, String> {
    let mut root = match remote_json::parse(cfg_text) {
        Ok(v) => v,
        Err(e) => return Err(format!("config.v3.json is not valid JSON: {}", e.0)),
    };
    strip_marks(&mut root);
    if let Value::Object(cfg) = &mut root {
        pin_socks_inbound(cfg, socks_host, socks_port);
        if block_ipv6 {
            drop_ipv6(cfg);
        }
    }
    Ok(org_json::to_string(&root))
}

/// The hotspot bridge endpoint: root mode uses the fixed test endpoint
/// ([`SOCKS_TEST_HOST`]:[`SOCKS_TEST_PORT`]); non-root starts from the
/// stored random endpoint and lets the main runtime config's `socks-test-in`
/// inbound override `listen` / `port` when readable (`optString`/`optInt`
/// semantics, later matching inbounds win).
pub fn hotspot_endpoint(
    root_engine: bool,
    default_host: &str,
    default_port: i64,
    main_runtime_config: Option<&str>,
) -> (String, i64) {
    if root_engine {
        return (SOCKS_TEST_HOST.to_string(), SOCKS_TEST_PORT);
    }
    let mut host = default_host.to_string();
    let mut port = default_port;
    if let Some(text) = main_runtime_config {
        if let Ok(main) = remote_json::parse(text) {
            if let Some(Value::Array(inbounds)) = main.get("inbounds") {
                for item in inbounds {
                    let Some(inb) = item.as_object() else {
                        continue;
                    };
                    let tag = org_json::opt_str(item, "tag");
                    if tag == "socks-test-in" {
                        let inb_value = Value::Object(inb.clone());
                        host = org_json::opt_string(&inb_value, "listen", &host);
                        port = org_json::opt_int(&inb_value, "port", port);
                    }
                }
            }
        }
    }
    (host, port)
}

/// `NonRootEnv.hotspotConfig`: the hotspot bridge xray config, compact JSON
/// with Java's key order. `block_ipv6` prepends the `::/0 -> drop` rule.
pub fn hotspot_config(host: &str, port: i64, block_ipv6: bool) -> String {
    let mut cfg = Map::new();
    cfg.insert("log".into(), json!({"loglevel": "warning"}));

    let tun = json!({
        "tag": "tun-in",
        "protocol": "tun",
        "settings": {"name": "xraytun1", "mtu": HOTSPOT_TUN_MTU}
    });
    cfg.insert("inbounds".into(), json!([tun]));

    let server = json!({"address": host, "port": port});
    let main_out = json!({
        "tag": "main",
        "protocol": "socks",
        "settings": {"servers": [server]}
    });
    let reject = json!({"action": "block", "delay": 0, "logLevel": "none"});
    let block = json!({
        "tag": "block",
        "protocol": "freedom",
        "settings": {"firewall": [reject]}
    });
    // "drop": silent block (delay 0, no log, no reply), used for the IPv6 drop rule
    let drop_rule = json!({"action": "block", "delay": 0, "logLevel": "none"});
    let drop_out = json!({
        "tag": "drop",
        "protocol": "freedom",
        "settings": {"firewall": [drop_rule]}
    });
    cfg.insert("outbounds".into(), json!([main_out, block, drop_out]));

    let mut rules: Vec<Value> = Vec::new();
    if block_ipv6 {
        rules.push(json!({"type": "field", "ip": ["::/0"], "outboundTag": "drop"}));
    }
    rules.push(json!({"type": "field", "inboundTag": ["tun-in"], "outboundTag": "main"}));
    cfg.insert(
        "routing".into(),
        json!({"domainStrategy": "AsIs", "rules": rules}),
    );
    org_json::to_string(&Value::Object(cfg))
}

// ------------------------------------------------------------------ busybox

/// Stamp content `want = path|length|lastModified` of the BusyBox copy.
pub fn busybox_stamp(path: &str, length: u64, modified: i64) -> String {
    format!("{path}|{length}|{modified}")
}

/// `installBusyboxRoot` script (root mode, runs through `RootShell.run`).
pub fn busybox_root_script(src_path: &str, want: &str, moddir: &str) -> String {
    let b = format!("{moddir}/bin");
    format!(
        "SRC={src}\nWANT={want}\nB={b}\n\
[ -d \"$B\" ] || exit 0\n\
umask 022\n\
if [ -x \"$B/busybox\" ] && [ \"$(cat \"$B/.busybox.stamp\" 2>/dev/null)\" = \"$WANT\" ]; then exit 0; fi\n\
cp \"$SRC\" \"$B/busybox.new\" || exit 1\n\
chmod 0755 \"$B/busybox.new\" && chown 0:0 \"$B/busybox.new\" || exit 1\n\
chcon u:object_r:system_file:s0 \"$B/busybox.new\" 2>/dev/null\n\
mv -f \"$B/busybox.new\" \"$B/busybox\" || exit 1\n\
LIST=$(\"$B/busybox\" --list) || exit 1\n\
for a in $LIST; do\n\
\x20 case \"$a\" in busybox|xray|curl|xhuskydg_helper|'') continue ;; esac\n\
\x20 case \"$a\" in *[!A-Za-z0-9._-]*) continue ;; esac\n\
\x20 if [ -L \"$B/$a\" ]; then\n\
\x20   [ \"$(readlink \"$B/$a\")\" = \"$B/busybox\" ] && continue\n\
\x20   rm -f \"$B/$a\"\n\
\x20 elif [ -e \"$B/$a\" ]; then continue; fi\n\
\x20 ln -s \"$B/busybox\" \"$B/$a\" 2>/dev/null\n\
done\n\
printf '%s' \"$WANT\" > \"$B/.busybox.stamp\"\n\
exit 0\n",
        src = sq(src_path),
        want = sq(want),
        b = sq(&b),
    )
}

/// `installBusyboxNonRoot` applet list: `"busybox"` followed by every plain
/// name (`[A-Za-z0-9._-]+`) of the `--list` output except `xray`, `curl`
/// and `xhuskydg_helper`.
pub fn busybox_applet_names(list_output: &str) -> Vec<String> {
    let mut names: Vec<String> = vec!["busybox".to_string()];
    for a in list_output.split(char::is_whitespace) {
        if a.is_empty() {
            continue;
        }
        if applet_re().is_match(a) && !matches!(a, "xray" | "curl" | "xhuskydg_helper") {
            names.push(a.to_string());
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn layout_paths_match_nonroot_env() {
        let l = NonRootLayout::new("/data/user/0/com.huskydg.magicv2ray/files");
        let root = l.root();
        assert_eq!(l.moddir(), root.join("module"));
        assert_eq!(l.datadir(), root.join("data"));
        assert_eq!(l.stubdir(), root.join("stubs"));
        assert_eq!(l.bin("xray"), root.join("module").join("bin").join("xray"));
        assert_eq!(l.assets_dir(), root.join("data").join("location_assets"));
        assert_eq!(
            l.log_file(),
            root.join("stubs").join("logs").join("xray.log")
        );
        assert_eq!(
            l.hotspot_log_file(),
            root.join("stubs").join("logs").join("hotspot.log")
        );
        assert_eq!(l.socks_loopback_file(), root.join("socks_loopback"));
        assert_eq!(
            l.dirs_to_create(),
            vec![
                root.join("data"),
                root.join("module").join("bin"),
                root.join("stubs").join("run"),
                root.join("stubs").join("logs"),
                root.join("stubs").join("proc"),
            ]
        );
        let links = l.binary_links();
        assert_eq!(links.len(), 3);
        assert_eq!(links[0], (l.bin("xray"), "libxray.so"));
        assert_eq!(
            links[1],
            (l.bin("xhuskydg_helper"), "libxhuskydg_helper.so")
        );
        assert_eq!(links[2], (l.bin("curl"), "libxhuskydg_helper.so"));
        assert_eq!(
            l.busybox_stamp_file(),
            root.join("module").join("bin").join(".busybox.stamp")
        );

        let cache = Path::new("/data/user/0/com.huskydg.magicv2ray/cache");
        let ov = override_dir(cache);
        assert_eq!(ov, cache.join("override"));
        assert_eq!(l.workdir(false, &ov), l.datadir());
        assert_eq!(l.workdir(true, &ov), ov);
        assert_eq!(
            l.runtime_config_file(false, &ov),
            l.datadir().join("config.nonroot.json")
        );
        assert_eq!(
            l.hotspot_config_file(true, &ov),
            ov.join("config.hotspot.json")
        );
        assert_eq!(
            l.config_file(false, &ov),
            l.datadir().join("config.v3.json")
        );
        assert_eq!(
            l.settings_file(false, &ov),
            l.datadir().join("settings.base64")
        );
        assert_eq!(
            l.exclude_list_file(false, &ov),
            l.datadir().join("excludelist.txt")
        );
    }

    #[test]
    fn pick_and_override_active_use_files_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let l = NonRootLayout::new(dir.path().join("files"));
        let ov = dir.path().join("cache/override");
        fs::create_dir_all(&ov).unwrap();
        assert!(!NonRootLayout::override_active(&ov, true));
        assert!(!NonRootLayout::override_active(&ov, false));
        fs::write(ov.join("config.v3.json"), "").unwrap();
        assert!(
            !NonRootLayout::override_active(&ov, true),
            "empty file is not active"
        );
        fs::write(ov.join("config.v3.json"), "{}").unwrap();
        assert!(NonRootLayout::override_active(&ov, true));
        assert!(!NonRootLayout::override_active(&ov, false));

        fs::create_dir_all(l.datadir()).unwrap();
        fs::write(l.datadir().join("config.v3.json"), "{}").unwrap();
        fs::write(l.datadir().join("settings.base64"), "e30=").unwrap();
        fs::write(ov.join("settings.base64"), "e30=").unwrap();
        // Session files win when present; the user's config is used when the session has none.
        assert_eq!(l.settings_file(true, &ov), ov.join("settings.base64"));
        fs::remove_file(ov.join("settings.base64")).unwrap();
        assert_eq!(
            l.settings_file(true, &ov),
            l.datadir().join("settings.base64")
        );
        assert_eq!(l.config_file(true, &ov), ov.join("config.v3.json"));
    }

    #[test]
    fn parse_loopback_rules_and_normalization() {
        assert_eq!(
            parse_loopback(Some("127.17.1.3:8080")),
            Some("127.17.1.3:8080".into())
        );
        assert_eq!(
            parse_loopback(Some(" 127.0.0.1:1024 ")),
            Some("127.0.0.1:1024".into())
        );
        // The root test endpoint (port 808) is not a usable random loopback.
        assert_eq!(parse_loopback(Some("127.17.1.3:808")), None);
        assert_eq!(
            parse_loopback(Some("127.001.002.003:01024")),
            Some("127.1.2.3:1024".into())
        );
        assert_eq!(
            parse_loopback(Some("127.255.255.254:65535")),
            Some("127.255.255.254:65535".into())
        );
        for bad in [
            None,
            Some(""),
            Some("127.17.1.3:1023"),  // port < 1024
            Some("127.17.1.3:65536"), // port > 65535
            Some("127.17.1.3:99999"),
            Some("127.256.1.3:8080"),  // a > 255
            Some("127.17.256.3:8080"), // b > 255
            Some("127.17.1.0:8080"),   // d < 1
            Some("127.17.1.255:8080"), // d > 254
            Some("127.17.1.3"),        // no port
            Some("127.17.1:8080"),     // short host
            Some("127.17.1.3:8080\nx"),
            Some("128.17.1.3:8080"),
            Some("127.17.1.3000:8080"), // 4-digit octet
        ] {
            assert_eq!(parse_loopback(bad), None, "{bad:?}");
        }
        assert_eq!(
            split_host_port("127.9.8.7:50808"),
            Some(("127.9.8.7".into(), 50808))
        );
        assert_eq!(split_host_port("nope"), None);
    }

    #[test]
    fn socks_loopback_decision_and_fallback() {
        // Saved valid value wins; fresh/store never called.
        let mut fresh_calls = 0;
        let mut store_calls = 0;
        let out = choose_socks_loopback(
            Some("127.5.6.7:40000\n"),
            &mut || {
                fresh_calls += 1;
                Some("127.1.1.1:20000".into())
            },
            &mut |_| {
                store_calls += 1;
                true
            },
        );
        assert_eq!(out, "127.5.6.7:40000");
        assert_eq!((fresh_calls, store_calls), (0, 0));

        // Missing / invalid saved: fresh from helper is stored.
        let mut stored: Option<String> = None;
        let out = choose_socks_loopback(
            Some("garbage"),
            &mut || Some("127.8.9.10:41000".into()),
            &mut |s| {
                stored = Some(s.to_string());
                true
            },
        );
        assert_eq!(out, "127.8.9.10:41000");
        assert_eq!(stored.as_deref(), Some("127.8.9.10:41000"));

        // Fresh invalid or store fails -> legacy endpoint, nothing stored.
        let out = choose_socks_loopback(None, &mut || Some("10.0.0.1:8080".into()), &mut |_| {
            panic!("must not store")
        });
        assert_eq!(out, "127.17.1.3:50808");
        let out = choose_socks_loopback(None, &mut || Some("127.8.9.10:41000".into()), &mut |_| {
            false
        });
        assert_eq!(out, "127.17.1.3:50808");
        let out = choose_socks_loopback(None, &mut || None, &mut |_| true);
        assert_eq!(out, "127.17.1.3:50808");
        assert_eq!(SOCKS_LEGACY_PORT, 50808);
    }

    #[test]
    fn reroll_skips_old_value_and_gives_up_after_four_attempts() {
        let old = Some("127.1.2.3:40000");
        let mut seq = vec![
            Some("127.1.2.3:40000".to_string()), // same as old -> skip
            Some("127.1.2.3:40001".to_string()), // accepted
            Some("127.1.2.3:40002".to_string()),
        ];
        let mut stored = None;
        let out = choose_reroll_socks_loopback(old, &mut || seq.remove(0), &mut |s| {
            stored = Some(s.to_string());
            true
        });
        assert_eq!(out.as_deref(), Some("127.1.2.3:40001"));
        assert_eq!(stored.as_deref(), Some("127.1.2.3:40001"));

        // Four attempts all equal the old value -> None.
        let mut attempts = 0;
        let out = choose_reroll_socks_loopback(
            old,
            &mut || {
                attempts += 1;
                Some("127.1.2.3:40000".into())
            },
            &mut |_| panic!("must not store"),
        );
        assert_eq!(out, None);
        assert_eq!(attempts, REROLL_ATTEMPTS);

        // Helper failure stops at once.
        let mut attempts = 0;
        let out = choose_reroll_socks_loopback(
            old,
            &mut || {
                attempts += 1;
                None
            },
            &mut |_| true,
        );
        assert_eq!(out, None);
        assert_eq!(attempts, 1);

        // Store failure returns None immediately (no retry).
        let mut attempts = 0;
        let out = choose_reroll_socks_loopback(
            old,
            &mut || {
                attempts += 1;
                Some(format!("127.1.2.3:{}", 40000 + attempts))
            },
            &mut |_| false,
        );
        assert_eq!(out, None);
        assert_eq!(attempts, 1);
    }

    #[test]
    fn loopback_file_roundtrip_and_reroll() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("socks_loopback");
        // No file yet and no helper -> legacy endpoint, nothing stored.
        let out = socks_loopback_with_file(&file, &mut || None);
        assert_eq!(out, "127.17.1.3:50808");
        assert!(!file.exists());

        // Helper produces a value -> stored with trailing newline.
        let out = socks_loopback_with_file(&file, &mut || Some("127.4.5.6:41234".into()));
        assert_eq!(out, "127.4.5.6:41234");
        assert_eq!(fs::read_to_string(&file).unwrap(), "127.4.5.6:41234\n");
        assert!(!dir.path().join("socks_loopback.new").exists());

        // Next call reads the stored endpoint, helper not called.
        let out = socks_loopback_with_file(&file, &mut || panic!("must use saved value"));
        assert_eq!(out, "127.4.5.6:41234");

        // Reroll: first candidate equals old -> second is stored.
        let mut seq = vec!["127.4.5.6:41234".to_string(), "127.4.5.7:42000".to_string()];
        let out = reroll_socks_loopback_with_file(&file, &mut || Some(seq.remove(0)));
        assert_eq!(out.as_deref(), Some("127.4.5.7:42000"));
        assert_eq!(fs::read_to_string(&file).unwrap(), "127.4.5.7:42000\n");

        // Corrupt file -> replaced by a fresh endpoint.
        fs::write(&file, "not an endpoint").unwrap();
        let out = socks_loopback_with_file(&file, &mut || Some("127.4.5.8:43000".into()));
        assert_eq!(out, "127.4.5.8:43000");
    }

    #[test]
    fn settings_base64_parsing() {
        use base64::Engine as _;
        let enc = |s: &str| base64::engine::general_purpose::STANDARD.encode(s.as_bytes());
        assert_eq!(
            parse_settings_base64(&enc(r#"{"excludeApps":true,"lanProxyCidrs":"10.0.0.0/8"}"#)),
            json!({"excludeApps": true, "lanProxyCidrs": "10.0.0.0/8"})
        );
        // Whitespace and line breaks inside base64 are ignored; missing padding is tolerated.
        let wrapped = format!(
            "  {}\n{}\r\n",
            &enc(r#"{"a":1}"#)[..2],
            &enc(r#"{"a":1}"#)[2..]
        );
        assert_eq!(parse_settings_base64(&wrapped), json!({"a": 1}));
        let unpadded = enc(r#"{"a":1}"#).trim_end_matches('=').to_string();
        assert_eq!(parse_settings_base64(&unpadded), json!({"a": 1}));

        // Invalid base64, non-UTF8 JSON, non-JSON and non-object JSON -> {}.
        assert_eq!(parse_settings_base64("!!!"), json!({}));
        assert_eq!(parse_settings_base64(&enc("not json")), json!({}));
        assert_eq!(parse_settings_base64(&enc("[1,2]")), json!({}));
        assert_eq!(parse_settings_base64(&enc("null")), json!({}));
        assert_eq!(parse_settings_base64(""), json!({}));
        let bad_utf8 = base64::engine::general_purpose::STANDARD.encode([0xff, 0xfe, 0x7b]);
        assert_eq!(parse_settings_base64(&bad_utf8), json!({}));
    }

    #[test]
    fn package_lists_excluded_apps_and_lan_bypass() {
        let list = "com.a\n  com.b  \r\ncom.a\nbad-pkg\ncom.c@10\n\ncom.d_e.f\ncom.b\n";
        assert_eq!(parse_pkg_list(list), vec!["com.a", "com.b", "com.d_e.f"]);

        let settings_off = json!({});
        assert!(excluded_apps(&settings_off, false, Some("com.a\n"), None).is_empty());
        // excludeApps is off: the user's list is ignored, only session apps apply.
        assert_eq!(
            excluded_apps(
                &settings_off,
                true,
                Some("com.a\n"),
                Some("com.s\ncom.b@10\n")
            ),
            vec!["com.s"]
        );
        let settings_on = json!({"excludeApps": true});
        assert_eq!(
            excluded_apps(
                &settings_on,
                true,
                Some("com.a\ncom.b\n"),
                Some("com.b\ncom.s\n")
            ),
            vec!["com.a", "com.b", "com.s"]
        );
        // A string "true" counts (org.json optBoolean).
        assert_eq!(
            excluded_apps(&json!({"excludeApps": "true"}), false, Some("com.a"), None),
            vec!["com.a"]
        );
        assert_eq!(
            excluded_apps(&json!({"excludeApps": 1}), false, Some("com.a"), None),
            Vec::<String>::new()
        );

        // All CIDRs when unset.
        assert_eq!(lan_bypass(&settings_off), LAN_CIDRS.to_vec());
        let bypass = lan_bypass(&json!({
            "lanProxyCidrs": "  10.0.0.0/8   192.168.0.0/16  fc00::/7  unknown/99 "
        }));
        assert_eq!(bypass.len(), LAN_CIDRS.len() - 3);
        assert!(!bypass.iter().any(|c| c == "10.0.0.0/8"));
        assert!(!bypass.iter().any(|c| c == "192.168.0.0/16"));
        assert!(!bypass.iter().any(|c| c == "fc00::/7"));
        assert!(bypass.iter().any(|c| c == "172.16.0.0/12"));
        assert_eq!(LAN_CIDRS.len(), 24);
    }

    #[test]
    fn runtime_config_strips_marks_pins_socks_and_drops_ipv6() {
        let cfg = r#"{
            "log":{"loglevel":"warning"},
            "inbounds":[
                {"tag":"socks-test-in","protocol":"socks","listen":"127.17.1.3","port":50808,"settings":{"udp":true}},
                {"tag":"other","protocol":"socks","listen":"127.0.0.1","port":1080},
                "not-an-object",
                {"tag":"socks-test-in","protocol":"http","listen":"127.0.0.1","port":1}
            ],
            "outbounds":[{"protocol":"vless","streamSettings":{"sockopt":{"mark":255,"tcpFastOpen":true}}}],
            "routing":{"rules":[{"type":"field","ip":["geoip:private"],"outboundTag":"direct"}]},
            "fakedns":{"pools":[{"sockopt":{"mark":255}}]}
        }"#;
        let out = runtime_config(cfg, "127.9.8.7", 41234, true).unwrap();
        let v: Value = remote_json::parse(&out).unwrap();
        let ins = v["inbounds"].as_array().unwrap();
        assert_eq!(ins[0]["listen"], "127.9.8.7");
        assert_eq!(ins[0]["port"], 41234);
        assert_eq!(ins[0]["settings"]["udp"], true);
        // Other socks inbound is untouched.
        assert_eq!(ins[1]["listen"], "127.0.0.1");
        assert_eq!(ins[1]["port"], 1080);
        // socks-test-in with another protocol is untouched.
        assert_eq!(ins[3]["listen"], "127.0.0.1");
        // Marks stripped everywhere.
        assert_eq!(
            v["outbounds"][0]["streamSettings"]["sockopt"]["mark"],
            Value::Null
        );
        assert!(v["outbounds"][0]["streamSettings"]["sockopt"]
            .get("mark")
            .is_none());
        assert_eq!(
            v["outbounds"][0]["streamSettings"]["sockopt"]["tcpFastOpen"],
            true
        );
        assert!(v["fakedns"]["pools"][0]["sockopt"].get("mark").is_none());
        // IPv6 drop rule prepended, existing rule kept after it.
        let rules = v["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(
            rules[0],
            json!({"type": "field", "inboundTag": ["tun-in"], "ip": ["::/0"], "outboundTag": "drop"})
        );
        assert_eq!(rules[1]["outboundTag"], "direct");
        // Key order preserved.
        assert!(out.starts_with(r#"{"log":{"loglevel":"warning"},"inbounds":["#));

        // No IPv6 block -> rule list unchanged.
        let out = runtime_config(cfg, "127.9.8.7", 41234, false).unwrap();
        let v: Value = remote_json::parse(&out).unwrap();
        assert_eq!(v["routing"]["rules"].as_array().unwrap().len(), 1);
        assert_eq!(v["routing"]["rules"][0]["outboundTag"], "direct");
    }

    #[test]
    fn runtime_config_ipv6_drop_creates_routing_and_handles_non_objects() {
        // No routing section -> created with just the drop rule.
        let out = runtime_config(r#"{"log":{}}"#, "127.1.2.3", 40000, true).unwrap();
        let v: Value = remote_json::parse(&out).unwrap();
        assert_eq!(
            v["routing"],
            json!({"rules": [{"type": "field", "inboundTag": ["tun-in"], "ip": ["::/0"], "outboundTag": "drop"}]})
        );
        // Non-object routing -> replaced.
        let out = runtime_config(r#"{"routing":"x"}"#, "127.1.2.3", 40000, true).unwrap();
        assert!(remote_json::parse(&out).unwrap()["routing"]["rules"].is_array());
        // Non-array rules -> replaced by just the drop rule.
        let out = runtime_config(
            r#"{"routing":{"rules":{},"domainStrategy":"AsIs"}}"#,
            "127.1.2.3",
            40000,
            true,
        )
        .unwrap();
        let v: Value = remote_json::parse(&out).unwrap();
        assert_eq!(v["routing"]["rules"].as_array().unwrap().len(), 1);
        assert_eq!(v["routing"]["domainStrategy"], "AsIs");
        // Non-object root: marks still stripped, no pin/drop.
        let out =
            runtime_config(r#"[{"sockopt":{"mark":255}}]"#, "127.1.2.3", 40000, true).unwrap();
        assert_eq!(out, r#"[{"sockopt":{}}]"#);
        // Invalid JSON error wording.
        let err = runtime_config("{oops", "127.1.2.3", 40000, false).unwrap_err();
        assert!(
            err.starts_with("config.v3.json is not valid JSON: "),
            "{err}"
        );
    }

    #[test]
    fn hotspot_endpoint_and_config() {
        assert_eq!(
            hotspot_endpoint(
                true,
                "127.1.1.1",
                40000,
                Some(r#"{"inbounds":[{"tag":"socks-test-in","listen":"10.0.0.1","port":1}]}"#)
            ),
            ("127.17.1.3".to_string(), 808)
        );
        assert_eq!(
            hotspot_endpoint(false, "127.1.1.1", 40000, None),
            ("127.1.1.1".to_string(), 40000)
        );
        assert_eq!(
            hotspot_endpoint(false, "127.1.1.1", 40000, Some("garbage")),
            ("127.1.1.1".to_string(), 40000)
        );
        let main = r#"{"inbounds":[
            {"tag":"socks-test-in","listen":"127.9.8.7","port":41234},
            {"tag":"socks-test-in","port":"42000"},
            {"tag":"other","listen":"1.2.3.4","port":1}
        ]}"#;
        // Later matching inbound wins; missing listen keeps the previous host; string port parsed.
        assert_eq!(
            hotspot_endpoint(false, "127.1.1.1", 40000, Some(main)),
            ("127.9.8.7".to_string(), 42000)
        );

        let cfg = hotspot_config("127.17.1.3", 808, false);
        assert_eq!(
            cfg,
            r#"{"log":{"loglevel":"warning"},"inbounds":[{"tag":"tun-in","protocol":"tun","settings":{"name":"xraytun1","mtu":1500}}],"outbounds":[{"tag":"main","protocol":"socks","settings":{"servers":[{"address":"127.17.1.3","port":808}]}},{"tag":"block","protocol":"freedom","settings":{"firewall":[{"action":"block","delay":0,"logLevel":"none"}]}},{"tag":"drop","protocol":"freedom","settings":{"firewall":[{"action":"block","delay":0,"logLevel":"none"}]}}],"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","inboundTag":["tun-in"],"outboundTag":"main"}]}}"#
        );
        let cfg = hotspot_config("127.9.8.7", 41234, true);
        let v: Value = remote_json::parse(&cfg).unwrap();
        assert_eq!(v["inbounds"][0]["settings"]["mtu"], 1500);
        assert_eq!(
            v["outbounds"][0]["settings"]["servers"][0],
            json!({"address": "127.9.8.7", "port": 41234})
        );
        assert_eq!(
            v["routing"]["rules"],
            json!([
                {"type": "field", "ip": ["::/0"], "outboundTag": "drop"},
                {"type": "field", "inboundTag": ["tun-in"], "outboundTag": "main"}
            ])
        );
    }

    #[test]
    fn busybox_helpers_and_root_script() {
        assert_eq!(
            busybox_stamp("/lib/libbusybox.so", 123, 456),
            "/lib/libbusybox.so|123|456"
        );
        let names =
            busybox_applet_names("  ls  cat\nxray curl xhuskydg_helper busybox bad;name ok.tool\n");
        // Java prepends "busybox" and does not filter the literal name from the
        // --list output, so it can appear a second time.
        assert_eq!(names, vec!["busybox", "ls", "cat", "busybox", "ok.tool"]);
        let script = busybox_root_script(
            "/lib/libbusybox.so",
            "/lib/libbusybox.so|1|2",
            "/data/adb/modules/magic_v2ray",
        );
        assert!(script.starts_with("SRC='/lib/libbusybox.so'\nWANT='/lib/libbusybox.so|1|2'\nB='/data/adb/modules/magic_v2ray/bin'\n"));
        assert!(script.contains("cp \"$SRC\" \"$B/busybox.new\" || exit 1\n"));
        assert!(script
            .contains("case \"$a\" in busybox|xray|curl|xhuskydg_helper|'') continue ;; esac\n"));
        assert!(script.contains("printf '%s' \"$WANT\" > \"$B/.busybox.stamp\"\n"));
    }
}
