//! Pure logic of `MagicVpnService.java` and `VpnController.java` (non-root
//! VpnService engine):
//!
//! * [`VpnSettings`] — the settings snapshot (`settings.base64` / JSON) the
//!   service reads on start and on every network switch.
//! * [`build_tun_plan`] — everything `openTun` configures on the
//!   `VpnService.Builder`: session name, MTU clamp, addresses (IPv4 always,
//!   IPv6 only with "Enable IPv6"), routes and DNS (only while routed; the
//!   `::/0` route is always present when routed so IPv6 cannot leak when IPv6
//!   is off), metered flag, LAN/special-use excluded routes (API 33+, skipping
//!   IPv6 ranges when IPv6 is off), disallowed packages (the app itself +
//!   Exclude Apps + session excludes) and the `establish()` failure text.
//! * [`trim_log`] — xray log rotation (`LOG_MAX_BYTES` / `LOG_KEEP_BYTES`).
//! * [`NetworkSwitch`], [`want_routed`], [`kind_of`] — "Apply proxy on"
//!   (`networkMode` 0 all / 1 Wi-Fi+Ethernet only / 2 mobile only), including
//!   the debounce rule (resume at once, suspend after 1.5 s) and the
//!   `onLost` only-for-the-tracked-network rule. On an unselected network the
//!   tunnel stays up without routes while xray keeps running (its local
//!   inbounds stay usable); each switch restarts xray because the new
//!   interface has a new tun fd.
//! * [`start_command_plan`] — `onStartCommand` decision table, including the
//!   Always-on VPN path and its exact error strings.
//! * [`VpnController`] over the [`VpnHost`] trait — the `proxy_control` verb
//!   interception/state machine with the same status words and exit codes
//!   (`running\n` 0, `crashed\n` 2, `stopped\n` 1/0, `started\n` 0,
//!   `reloaded\n` 0) and error strings as `VpnController.java`.

use crate::nonroot_env;
use crate::org_json;
use regex::Regex;
use serde_json::Value;
use std::net::IpAddr;
use std::sync::OnceLock;

// ------------------------------------------------------------------ constants

/// `MagicVpnService.ACTION_START`.
pub const ACTION_START: &str = "com.huskydg.magicv2ray.VPN_START";
/// `MagicVpnService.SERVICE_INTERFACE_ACTION` (what the system sends for Always-on VPN).
pub const SERVICE_INTERFACE_ACTION: &str = "android.net.VpnService";
pub const SESSION_NAME: &str = "Magic V2Ray";
pub const DEFAULT_MTU: i64 = 1350;
pub const MIN_MTU: i64 = 1280;
pub const MAX_MTU: i64 = 9000;
pub const TUN_IPV4: (&str, u8) = ("198.18.0.1", 16);
pub const TUN_IPV6_ULA: (&str, u8) = ("fdfe:dcba:9876::1", 64);
pub const TUN_IPV6_GLOBAL: (&str, u8) = ("2001:db8:7872:6179::1", 64);
pub const DNS_V4: [&str; 2] = ["1.1.1.1", "1.0.0.1"];
pub const DNS_V6: &str = "2606:4700:4700::1111";
/// `openTun` throws `IOException("VPN permission not granted")` when `establish()` returns null.
pub const ESTABLISH_FAILED: &str = "VPN permission not granted";
/// `MagicVpnService.onStartCommand`: Always-on VPN could not auto-start.
pub const ALWAYS_ON_NO_CONFIG_ERROR: &str =
    "Always-on VPN: no saved config or VPN permission missing, open the app once";
/// `MagicVpnService.onRevoke`.
pub const VPN_PERMISSION_REVOKED_ERROR: &str = "VPN permission revoked";
/// `startXray`: the helper did not take the tun fd in time.
pub const HANDOFF_FAILED_ERROR: &str = "could not hand the VPN interface to xray";
/// `MagicVpnService.LOG_MAX_BYTES` / `LOG_KEEP_BYTES`.
pub const LOG_MAX_BYTES: usize = 1024 * 1024;
pub const LOG_KEEP_BYTES: usize = 256 * 1024;

/// `MagicVpnService.NET_UNKNOWN`.
pub const NET_UNKNOWN: i32 = -1;
/// `MagicVpnService.NET_OTHER`.
pub const NET_OTHER: i32 = 0;
/// `MagicVpnService.NET_MOBILE`.
pub const NET_MOBILE: i32 = 1;
/// `MagicVpnService.NET_DEBOUNCE_MS`.
pub const NET_DEBOUNCE_MS: u64 = 1500;

/// `VpnController.REQ_VPN`.
pub const REQ_VPN: i32 = 2;
/// `VpnController.CTL_RE`: `xhuskydg_helper['"]?\s+proxy_control\s+([a-z_]+)`.
pub const CTL_RE: &str =
    r#"xhuskydg_helper['"]?[ \t\n\x0B\x0C\r]+proxy_control[ \t\n\x0B\x0C\r]+([a-z_]+)"#;

// ------------------------------------------------------------------ settings snapshot

/// The subset of the WebUI's settings (`settings.base64` JSON) the non-root
/// service reads. `network_mode` is normalised like `MagicVpnService.bringUp`
/// (`1` or `2` kept, anything else `0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnSettings {
    pub network_mode: i32,
    /// Raw `mtu` value; [`build_tun_plan`] applies the 1280..=9000 clamp.
    pub mtu: i64,
    pub enable_ipv6: bool,
    pub exclude_apps: bool,
    pub lan_proxy_cidrs: String,
}

impl Default for VpnSettings {
    fn default() -> Self {
        Self {
            network_mode: 0,
            mtu: DEFAULT_MTU,
            enable_ipv6: false,
            exclude_apps: false,
            lan_proxy_cidrs: String::new(),
        }
    }
}

impl VpnSettings {
    /// `MagicVpnService.bringUp` / `openTun` / `NonRootEnv.settings` reads.
    pub fn from_json(st: &Value) -> Self {
        let mode = org_json::opt_int(st, "networkMode", 0);
        Self {
            network_mode: if (1..=2).contains(&mode) {
                mode as i32
            } else {
                0
            },
            mtu: org_json::opt_int(st, "mtu", DEFAULT_MTU),
            enable_ipv6: org_json::opt_bool(st, "enableIPv6", false),
            exclude_apps: org_json::opt_bool(st, "excludeApps", false),
            lan_proxy_cidrs: org_json::opt_string(st, "lanProxyCidrs", ""),
        }
    }

    /// `NonRootEnv.settings(c)` from the raw `settings.base64` text.
    pub fn from_base64(raw: &str) -> Self {
        Self::from_json(&nonroot_env::parse_settings_base64(raw))
    }
}

// ------------------------------------------------------------------ tun plan

/// The interface `MagicVpnService.openTun` builds. The Android glue feeds it
/// to `VpnService.Builder`; host tests assert its fields.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TunPlan {
    pub session: String,
    pub mtu: i64,
    /// `addAddress(addr, prefix)` in call order.
    pub addresses: Vec<(String, u8)>,
    /// `addRoute(addr, prefix)` in call order.
    pub routes: Vec<(String, u8)>,
    /// `addDnsServer` in call order.
    pub dns_servers: Vec<String>,
    /// `setMetered(false)` when `Some(false)` (API 29+).
    pub metered: Option<bool>,
    /// `excludeRoute(new IpPrefix(addr, prefix))` in call order (API 33+ while routed).
    pub exclude_routes: Vec<(IpAddr, u8)>,
    /// `addDisallowedApplication` in call order; the app's own package first.
    pub disallowed: Vec<String>,
}

impl TunPlan {
    /// Whether `establish()` returning null fails with [`ESTABLISH_FAILED`].
    pub fn establish_error(&self) -> &'static str {
        ESTABLISH_FAILED
    }
}

fn parse_cidr(cidr: &str) -> Option<(IpAddr, u8)> {
    let (host, prefix) = cidr.split_once('/')?;
    let ip: IpAddr = host.parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    let max = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max {
        return None;
    }
    Some((ip, prefix))
}

/// `MagicVpnService.openTun`: computes the builder calls for `settings`.
/// `excluded_apps` is `NonRootEnv.excludedApps` (Exclude Apps list plus session
/// excludes); `sdk` is `Build.VERSION.SDK_INT`.
pub fn build_tun_plan(
    settings: &Value,
    routed: bool,
    sdk: i32,
    package_name: &str,
    excluded_apps: &[String],
) -> TunPlan {
    let raw_mtu = org_json::opt_int(settings, "mtu", DEFAULT_MTU);
    let mtu = if (MIN_MTU..=MAX_MTU).contains(&raw_mtu) {
        raw_mtu
    } else {
        DEFAULT_MTU
    };
    let v6 = org_json::opt_bool(settings, "enableIPv6", false);

    let mut addresses = vec![(TUN_IPV4.0.to_string(), TUN_IPV4.1)];
    if v6 {
        addresses.push((TUN_IPV6_ULA.0.to_string(), TUN_IPV6_ULA.1));
        addresses.push((TUN_IPV6_GLOBAL.0.to_string(), TUN_IPV6_GLOBAL.1));
    }

    let mut routes = Vec::new();
    let mut dns_servers = Vec::new();
    if routed {
        routes.push(("0.0.0.0".to_string(), 0));
        dns_servers.push(DNS_V4[0].to_string());
        dns_servers.push(DNS_V4[1].to_string());
        // "Enable IPv6" off: the Builder gets no IPv6 address, route or DNS server (and no
        // allowFamily(AF_INET6)), so Android adds an unreachable ::/0 route to the VPN network
        // and IPv6 fails at once with ENETUNREACH, neither entering the tunnel nor leaving
        // through the physical interface. Do not call allowBypass().
        if v6 {
            routes.push(("::".to_string(), 0));
            dns_servers.push(DNS_V6.to_string());
        }
    }

    let mut exclude_routes = Vec::new();
    if routed && sdk >= 33 {
        for cidr in nonroot_env::lan_bypass(settings) {
            let Some((ip, prefix)) = parse_cidr(&cidr) else {
                continue;
            };
            if ip.is_ipv6() && !v6 {
                continue;
            }
            exclude_routes.push((ip, prefix));
        }
    }

    let mut disallowed = vec![package_name.to_string()];
    disallowed.extend(excluded_apps.iter().cloned());

    TunPlan {
        session: SESSION_NAME.to_string(),
        mtu,
        addresses,
        routes,
        dns_servers,
        metered: if sdk >= 29 { Some(false) } else { None },
        exclude_routes,
        disallowed,
    }
}

/// `MagicVpnService.trimLog`: for a log longer than [`LOG_KEEP_BYTES`], the
/// newest [`LOG_KEEP_BYTES`] starting after the first line break in that tail
/// (or the whole tail when it holds no line break). `None` when the file does
/// not need trimming.
pub fn trim_log(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() <= LOG_KEEP_BYTES {
        return None;
    }
    let tail = &data[data.len() - LOG_KEEP_BYTES..];
    let off = match tail.iter().position(|&b| b == b'\n') {
        Some(i) => i + 1,
        None => 0,
    };
    Some(tail[off..].to_vec())
}

/// xray exit notice: `"xray exited (code <code>), see the log tab"`.
pub fn xray_exited_message(code: i32) -> String {
    format!("xray exited (code {code}), see the log tab")
}

/// `startXray` error when the process died within 800 ms:
/// `"xray exited right after start (code <code>)"`.
pub fn xray_exit_after_start_message(code: i32) -> String {
    format!("xray exited right after start (code {code})")
}

// ------------------------------------------------------------------ apply proxy on

/// `MagicVpnService.wantRouted`: should traffic go through xray? `keep` is
/// the answer when the network is unknown.
pub fn want_routed(mode: i32, kind: i32, keep: bool) -> bool {
    if mode == 0 || kind == NET_UNKNOWN {
        return keep;
    }
    if mode == 1 {
        kind != NET_MOBILE
    } else {
        kind == NET_MOBILE
    }
}

/// The transport flags `NetworkCapabilities` exposes that `kindOf` reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Capabilities {
    pub wifi: bool,
    pub ethernet: bool,
    pub cellular: bool,
    pub vpn: bool,
}

/// `MagicVpnService.kindOf`: Wi-Fi/Ethernet -> other, cellular -> mobile, VPN
/// -> unknown (the app is excluded from its own VPN, but be safe), anything
/// else (Bluetooth, USB, ...) -> other.
pub fn kind_of(caps: Option<&Capabilities>) -> i32 {
    let Some(c) = caps else {
        return NET_UNKNOWN;
    };
    if c.wifi || c.ethernet {
        return NET_OTHER;
    }
    if c.cellular {
        return NET_MOBILE;
    }
    if c.vpn {
        return NET_UNKNOWN;
    }
    NET_OTHER
}

/// `MagicVpnService.onNetKind` outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetChange {
    /// Unknown network kind: ignored, the previous state is kept.
    Ignore,
    /// Already in the right state (routed or standby): nothing to schedule.
    NoChange,
    /// Arriving on the selected network: apply at once (delay 0).
    ApplyNow,
    /// Leaving the selected network: apply after the debounce delay.
    ApplyAfterDebounce(u64),
}

/// `MagicVpnService.applyNetwork` outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyAction {
    None,
    /// Back on the selected network: `openTun(true)`, `killXray()`, refresh
    /// DNS config ("back on the selected network"), `startXray()`,
    /// `standby = false`, refresh notification.
    Resume,
    /// Leaving it: `standby = true` (keeps `engineUp()` true while xray
    /// restarts), `openTun(false)`, `killXray()`, refresh DNS config
    /// ("leaving the selected network"), `startXray()`, `standby = true`,
    /// refresh notification.
    Suspend,
}

/// The fields of `MagicVpnService` that drive "Apply proxy on".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkSwitch {
    pub net_mode: i32,
    pub net_kind: i32,
    pub standby: bool,
    pub tun_present: bool,
    pub closing: bool,
}

impl NetworkSwitch {
    /// `bringUp` start: `netMode` normalised to 0..=2; `netKind` is only read
    /// when `netMode != 0` (`currentKind` or [`NET_UNKNOWN`]).
    pub fn from_settings(settings: &VpnSettings, current_kind: i32) -> Self {
        let mode = settings.network_mode;
        let net_kind = if mode == 0 { NET_UNKNOWN } else { current_kind };
        Self {
            net_mode: mode,
            net_kind,
            standby: false,
            tun_present: false,
            closing: false,
        }
    }

    /// Initial routing decision of `bringUp` (`keep = true`).
    pub fn initial_routed(&self) -> bool {
        want_routed(self.net_mode, self.net_kind, true)
    }

    /// `onNetKind`: default network changed (debounced: Wi-Fi <-> mobile
    /// hand-overs flap for a moment). Arriving on the selected network is
    /// applied at once so IPv6 and new connections cannot leak meanwhile;
    /// leaving it waits out [`NET_DEBOUNCE_MS`].
    pub fn on_net_kind(&mut self, kind: i32) -> NetChange {
        if kind == NET_UNKNOWN {
            return NetChange::Ignore;
        }
        self.net_kind = kind;
        let want = want_routed(self.net_mode, kind, !self.standby);
        if want == !self.standby {
            return NetChange::NoChange;
        }
        if want {
            NetChange::ApplyNow
        } else {
            NetChange::ApplyAfterDebounce(NET_DEBOUNCE_MS)
        }
    }

    /// `NetworkCallback.onLost`: only the network being tracked may reset
    /// the kind, a late `onLost` of the previous network must not wipe out
    /// the kind of the one that replaced it.
    pub fn on_lost(&mut self, is_current: bool) {
        if is_current {
            self.net_kind = NET_UNKNOWN;
        }
    }

    /// `applyNetwork` decision (state only; the glue does the tunnel/xray
    /// work and calls `setFailed` + teardown when that throws). On an
    /// unselected network xray keeps running in standby; both directions
    /// restart it on the new tun fd.
    pub fn apply_network(&mut self) -> ApplyAction {
        if !self.tun_present || self.closing {
            return ApplyAction::None;
        }
        let want = want_routed(self.net_mode, self.net_kind, !self.standby);
        if want == !self.standby {
            return ApplyAction::None;
        }
        if !want {
            self.standby = true; // keeps engineUp() true while xray restarts
        }
        self.closing = true; // quiet the watcher while openTun/killXray run
        self.closing = false;
        self.standby = !want;
        if want {
            ApplyAction::Resume
        } else {
            ApplyAction::Suspend
        }
    }
}

// ------------------------------------------------------------------ onStartCommand

/// `MagicVpnService.onStartCommand` decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartCommandPlan {
    /// `ACTION_START`: start `bringUp` on a worker thread.
    BringUp,
    /// System-started Always-on VPN while already up / coming up: do nothing.
    Ignore,
    /// System-started and `canAutoStart()`: `markStarting()` + `bringUp`.
    AutoStart,
    /// System-started but cannot auto-start: `setFailed(ALWAYS_ON_NO_CONFIG_ERROR)` + `stopSelf()`.
    FailAlwaysOn,
    /// Some other action while not starting: `stopSelf()`.
    StopSelf,
    /// Some other action while starting: nothing.
    Keep,
}

/// `MagicVpnService.canAutoStart`: VpnService mode, a saved config, VPN consent given.
pub fn can_auto_start(is_non_root: bool, config_ready: bool, vpn_consent_given: bool) -> bool {
    is_non_root && config_ready && vpn_consent_given
}

/// `MagicVpnService.onStartCommand` decision table.
pub fn start_command_plan(
    intent_present: bool,
    action: Option<&str>,
    tun_present: bool,
    starting: bool,
    can_auto_start: bool,
) -> StartCommandPlan {
    if action == Some(ACTION_START) {
        StartCommandPlan::BringUp
    } else if !intent_present || action == Some(SERVICE_INTERFACE_ACTION) {
        if tun_present || starting {
            StartCommandPlan::Ignore
        } else if can_auto_start {
            StartCommandPlan::AutoStart
        } else {
            StartCommandPlan::FailAlwaysOn
        }
    } else if !starting {
        StartCommandPlan::StopSelf
    } else {
        StartCommandPlan::Keep
    }
}

// ------------------------------------------------------------------ VpnController

/// `MagicVpnService`/`VpnController` service state (`STOPPED` 0, `STARTING` 1,
/// `RUNNING` 2, `FAILED` 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnState {
    Stopped = 0,
    Starting = 1,
    Running = 2,
    Failed = 3,
}

/// `ExternalApi.engine` reason strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineReason {
    Started,
    Stopped,
    Error,
}

impl EngineReason {
    pub fn as_str(self) -> &'static str {
        match self {
            EngineReason::Started => "started",
            EngineReason::Stopped => "stopped",
            EngineReason::Error => "error",
        }
    }
}

/// An asynchronous state report from `MagicVpnService` to `VpnController`
/// (`setRunning`, `setFailed`, `setStopped`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceUpdate {
    Running,
    Failed(String),
    Stopped,
}

/// `RootShell.Result`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VpnResult {
    pub code: i32,
    pub out: String,
    pub err: String,
}

impl VpnResult {
    pub fn new(code: i32, out: impl Into<String>, err: impl Into<String>) -> Self {
        Self {
            code,
            out: out.into(),
            err: err.into(),
        }
    }
}

/// Platform side of `VpnController`: `NonRootEnv.configReady`, `VpnService.prepare`
/// / permission prompt, the service object (`MagicVpnService`), `ExternalApi.engine`.
pub trait VpnHost {
    /// `NonRootEnv.configReady(ctx)`.
    fn config_ready(&mut self) -> bool {
        false
    }
    /// `VpnService.prepare(ctx) != null`.
    fn vpn_permission_required(&mut self) -> bool {
        false
    }
    /// `host != null` (an Activity is available for the permission prompt).
    fn has_activity(&mut self) -> bool {
        false
    }
    /// `awaitPermission(host)`: whether the user granted VPN consent (up to 120 s).
    fn await_permission(&mut self) -> bool {
        false
    }
    /// `startForegroundService`/`startService` with `ACTION_START`; `Err` is `e.getMessage()`.
    fn start_vpn_service(&mut self) -> Result<(), String> {
        Ok(())
    }
    /// `VpnController.svc != null`.
    fn has_service(&mut self) -> bool {
        false
    }
    /// `svc.engineUp()`: xray is alive, or it is being restarted on an
    /// unselected network (`standby || xrayAlive()`).
    fn service_engine_up(&mut self) -> bool {
        false
    }
    /// `svc.shutdown()`.
    fn shutdown_service(&mut self) {}
    /// `svc.reloadXray()`; `Err` is `String.valueOf(e.getMessage())`.
    fn reload_xray(&mut self) -> Result<(), String> {
        Ok(())
    }
    /// One 100 ms wait (`Thread.sleep(100)`) while waiting for the service;
    /// returns a state report the service made meanwhile, if any.
    fn wait_tick(&mut self, _attempt: usize) -> Option<ServiceUpdate> {
        None
    }
    /// `ExternalApi.engine(appContext, running, reason)`.
    fn on_engine(&mut self, _running: bool, _reason: EngineReason) {}
}

/// `VpnController.java`: non-root counterpart of `xhuskydg_helper proxy_control`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnController {
    state: VpnState,
    last_error: String,
}

impl Default for VpnController {
    fn default() -> Self {
        Self::new()
    }
}

fn ctl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(CTL_RE).expect("valid CTL_RE"))
}

/// `VpnController.intercept` matcher: the `proxy_control` verb of a command
/// line, or `None` when the command is something else.
pub fn match_proxy_control(command: Option<&str>) -> Option<String> {
    let command = command.unwrap_or("");
    ctl_re()
        .captures(command)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
}

impl VpnController {
    pub fn new() -> Self {
        Self {
            state: VpnState::Stopped,
            last_error: String::new(),
        }
    }

    pub fn state(&self) -> VpnState {
        self.state
    }

    pub fn last_error(&self) -> &str {
        &self.last_error
    }

    pub fn is_starting(&self) -> bool {
        self.state == VpnState::Starting
    }

    /// The service was started by the system (Always-on VPN), not through `start`.
    pub fn mark_starting(&mut self) {
        self.last_error.clear();
        self.state = VpnState::Starting;
    }

    /// `VpnController.setRunning`.
    pub fn set_running(&mut self, host: &mut dyn VpnHost) {
        self.state = VpnState::Running;
        host.on_engine(true, EngineReason::Started);
    }

    /// `VpnController.setStopped`.
    pub fn set_stopped(&mut self, host: &mut dyn VpnHost) {
        self.state = VpnState::Stopped;
        // after setFailed() this is already announced (reason "error"), the
        // second call changes nothing in ExternalApi.engine.
        host.on_engine(false, EngineReason::Stopped);
    }

    /// `VpnController.setFailed`.
    pub fn set_failed(&mut self, host: &mut dyn VpnHost, why: Option<&str>) {
        self.last_error = why.unwrap_or("").to_string();
        self.state = VpnState::Failed;
        host.on_engine(false, EngineReason::Error);
    }

    /// `VpnController.isRunning`: service present, state running and engine up.
    pub fn is_running(&mut self, host: &mut dyn VpnHost) -> bool {
        host.has_service() && self.state == VpnState::Running && host.service_engine_up()
    }

    fn apply_update(&mut self, host: &mut dyn VpnHost, update: ServiceUpdate) {
        match update {
            ServiceUpdate::Running => self.set_running(host),
            ServiceUpdate::Failed(why) => self.set_failed(host, Some(&why)),
            ServiceUpdate::Stopped => self.set_stopped(host),
        }
    }

    /// `VpnController.intercept`: the result for a `proxy_control` command line,
    /// or `None` when it is something else.
    pub fn intercept(
        &mut self,
        host: &mut dyn VpnHost,
        command: Option<&str>,
    ) -> Option<VpnResult> {
        let verb = match_proxy_control(command)?;
        Some(self.handle(host, &verb))
    }

    /// `VpnController.handle`.
    pub fn handle(&mut self, host: &mut dyn VpnHost, verb: &str) -> VpnResult {
        match verb {
            "status" => {
                if self.is_running(host) {
                    VpnResult::new(0, "running\n", "")
                } else if host.has_service() && self.state == VpnState::Running {
                    VpnResult::new(2, "crashed\n", "")
                } else {
                    VpnResult::new(1, "stopped\n", "")
                }
            }
            "start" => {
                if self.is_running(host) {
                    VpnResult::new(0, "running\n", "")
                } else {
                    self.start(host)
                }
            }
            "stop" => {
                self.stop(host);
                VpnResult::new(0, "stopped\n", "")
            }
            "restart" => {
                self.stop(host);
                self.start(host)
            }
            "reload" => self.reload(host),
            // reapply, the monitors, latency heartbeat, reset_mobile_network: root-engine only
            _ => VpnResult::new(0, "", ""),
        }
    }

    /// First half of `start`: checks config and VPN consent, marks the
    /// controller `Starting` and asks the host to start the service. `Err`
    /// carries the final error result; `Ok(())` means the caller must wait
    /// for a service update (up to 300 x 100 ms) and call [`Self::finish_start`].
    /// Splitting the wait lets the Android JNI bridge release its engine lock
    /// while the service thread runs.
    pub fn begin_start(&mut self, host: &mut dyn VpnHost) -> Result<(), VpnResult> {
        if !host.config_ready() {
            return Err(VpnResult::new(1, "", "no config"));
        }
        if host.vpn_permission_required() {
            if !host.has_activity() {
                return Err(VpnResult::new(
                    1,
                    "",
                    "VPN permission required: open the app once",
                ));
            }
            if !host.await_permission() {
                return Err(VpnResult::new(1, "", "VPN permission denied"));
            }
        }
        self.state = VpnState::Starting;
        self.last_error.clear();
        if let Err(e) = host.start_vpn_service() {
            self.state = VpnState::Stopped;
            return Err(VpnResult::new(
                1,
                "",
                format!("cannot start the VPN service: {e}"),
            ));
        }
        Ok(())
    }

    /// Second half of `start`: applies the final polled service update (if
    /// any) and turns the controller state into the result.
    pub fn finish_start(
        &mut self,
        host: &mut dyn VpnHost,
        update: Option<ServiceUpdate>,
    ) -> VpnResult {
        if let Some(update) = update {
            self.apply_update(host, update);
        }
        if self.state == VpnState::Running {
            VpnResult::new(0, "started\n", "")
        } else {
            let err = if self.last_error.is_empty() {
                "VPN did not start".to_string()
            } else {
                self.last_error.clone()
            };
            VpnResult::new(1, "", err)
        }
    }

    /// `VpnController.start`.
    pub fn start(&mut self, host: &mut dyn VpnHost) -> VpnResult {
        if let Err(r) = self.begin_start(host) {
            return r;
        }
        // up to 30 s (300 x 100 ms)
        for attempt in 0..300 {
            if self.state != VpnState::Starting {
                break;
            }
            if let Some(update) = host.wait_tick(attempt) {
                self.apply_update(host, update);
            }
        }
        self.finish_start(host, None)
    }

    /// `VpnController.stop`.
    pub fn stop(&mut self, host: &mut dyn VpnHost) {
        if !host.has_service() {
            self.set_stopped(host);
            return;
        }
        host.shutdown_service();
        // `MagicVpnService.shutdown()` calls `VpnController.setStopped()` before
        // `stopSelf()`; the loop waits (up to 10 s) for `svc` to become null.
        self.set_stopped(host);
        for attempt in 0..100 {
            if !host.has_service() {
                break;
            }
            let _ = host.wait_tick(attempt);
        }
    }

    /// `VpnController.reload`: only swaps a live xray: when the core is stopped
    /// it must stay stopped.
    pub fn reload(&mut self, host: &mut dyn VpnHost) -> VpnResult {
        if !host.has_service() || self.state != VpnState::Running {
            return VpnResult::new(0, "stopped\n", "");
        }
        match host.reload_xray() {
            Ok(()) => VpnResult::new(0, "reloaded\n", ""),
            Err(msg) => VpnResult::new(1, "", msg),
        }
    }
}

/// `VpnService.prepare` consent wrapper used by [`VpnController::start`]
/// (`MagicVpnService.canAutoStart`): consent given when `prepare` returns null.
pub fn vpn_consent_given(prepare_returns_intent: bool) -> bool {
    !prepare_returns_intent
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn settings_snapshot_parser_defaults_and_normalises() {
        let s = VpnSettings::from_json(&json!({}));
        assert_eq!(s, VpnSettings::default());
        assert_eq!(s.network_mode, 0);
        assert_eq!(s.mtu, 1350);
        assert!(!s.enable_ipv6);
        assert!(!s.exclude_apps);
        assert_eq!(s.lan_proxy_cidrs, "");

        let s = VpnSettings::from_json(&json!({
            "networkMode": 2, "mtu": 1500, "enableIPv6": true, "excludeApps": "true",
            "lanProxyCidrs": "10.0.0.0/8"
        }));
        assert_eq!(s.network_mode, 2);
        assert_eq!(s.mtu, 1500);
        assert!(s.enable_ipv6);
        assert!(s.exclude_apps);
        assert_eq!(s.lan_proxy_cidrs, "10.0.0.0/8");

        // Out-of-range / wrong-typed networkMode falls back to 0; strings parse as ints.
        assert_eq!(
            VpnSettings::from_json(&json!({"networkMode": 3})).network_mode,
            0
        );
        assert_eq!(
            VpnSettings::from_json(&json!({"networkMode": -1})).network_mode,
            0
        );
        assert_eq!(
            VpnSettings::from_json(&json!({"networkMode": "1"})).network_mode,
            1
        );
        assert_eq!(
            VpnSettings::from_json(&json!({"networkMode": 1.9})).network_mode,
            1
        );
        assert_eq!(VpnSettings::from_json(&json!({"mtu": "1400"})).mtu, 1400);

        // settings.base64: base64(JSON), whitespace stripped, bad input -> defaults.
        use base64::Engine as _;
        let raw = format!(
            "  {}\n",
            base64::engine::general_purpose::STANDARD
                .encode(r#"{"networkMode":1,"mtu":1400,"enableIPv6":true}"#)
        );
        let s = VpnSettings::from_base64(&raw);
        assert_eq!(
            s,
            VpnSettings {
                network_mode: 1,
                mtu: 1400,
                enable_ipv6: true,
                exclude_apps: false,
                lan_proxy_cidrs: String::new(),
            }
        );
        assert_eq!(
            VpnSettings::from_base64("!!!notbase64"),
            VpnSettings::default()
        );
        assert_eq!(VpnSettings::from_base64(""), VpnSettings::default());
        assert_eq!(
            VpnSettings::from_base64(&base64::engine::general_purpose::STANDARD.encode("[1]")),
            VpnSettings::default()
        );
    }

    #[test]
    fn tun_plan_routed_ipv4_only() {
        let st = json!({"mtu": 1400});
        let plan = build_tun_plan(&st, true, 30, "com.huskydg.magicv2ray", &["com.a.b".into()]);
        assert_eq!(plan.session, "Magic V2Ray");
        assert_eq!(plan.mtu, 1400);
        assert_eq!(plan.addresses, vec![("198.18.0.1".to_string(), 16)]);
        // "Enable IPv6" off: no IPv6 route at all (Android adds an unreachable ::/0 route).
        assert_eq!(plan.routes, vec![("0.0.0.0".to_string(), 0)]);
        assert_eq!(plan.dns_servers, vec!["1.1.1.1", "1.0.0.1"]);
        assert_eq!(plan.metered, Some(false)); // sdk 30 >= 29
                                               // API 30 < 33: no excludeRoute for LAN bypass.
        assert!(plan.exclude_routes.is_empty());
        assert_eq!(plan.disallowed, vec!["com.huskydg.magicv2ray", "com.a.b"]);
        assert_eq!(plan.establish_error(), "VPN permission not granted");
    }

    #[test]
    fn tun_plan_mtu_clamp_and_sdk_gates() {
        let p = build_tun_plan(&json!({}), false, 28, "pkg", &[]);
        assert_eq!(p.mtu, 1350);
        assert_eq!(p.metered, None); // sdk 28 < 29
        assert!(p.routes.is_empty());
        assert!(p.dns_servers.is_empty());
        assert!(p.exclude_routes.is_empty());
        assert_eq!(p.addresses, vec![("198.18.0.1".to_string(), 16)]);
        assert_eq!(p.disallowed, vec!["pkg"]);

        for (raw, want) in [
            (1279, 1350),
            (1280, 1280),
            (9000, 9000),
            (9001, 1350),
            (0, 1350),
            (-5, 1350),
        ] {
            let p = build_tun_plan(&json!({"mtu": raw}), false, 30, "pkg", &[]);
            assert_eq!(p.mtu, want, "raw mtu {raw}");
        }
    }

    #[test]
    fn tun_plan_ipv6_and_excluded_lan_routes() {
        // IPv6 enabled, API 33: IPv6 addresses/DNS present; LAN bypass minus proxies,
        // IPv6 ranges included.
        let st = json!({
            "enableIPv6": true,
            "lanProxyCidrs": "10.0.0.0/8 fc00::/7"
        });
        let plan = build_tun_plan(&st, true, 33, "pkg", &[]);
        assert_eq!(
            plan.addresses,
            vec![
                ("198.18.0.1".to_string(), 16),
                ("fdfe:dcba:9876::1".to_string(), 64),
                ("2001:db8:7872:6179::1".to_string(), 64)
            ]
        );
        assert_eq!(
            plan.dns_servers,
            vec!["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111"]
        );
        // 24 LAN CIDRs, 2 proxied -> 22 excluded.
        assert_eq!(plan.exclude_routes.len(), 22);
        assert!(!plan
            .exclude_routes
            .contains(&("10.0.0.0".parse().unwrap(), 8)));
        assert!(!plan
            .exclude_routes
            .contains(&("fc00::".parse().unwrap(), 7)));
        assert!(plan
            .exclude_routes
            .contains(&("192.168.0.0".parse().unwrap(), 16)));
        assert!(plan
            .exclude_routes
            .contains(&("fe80::".parse().unwrap(), 10)));
        assert!(plan
            .exclude_routes
            .contains(&("::ffff:0:0".parse::<IpAddr>().unwrap(), 96)));

        // IPv6 off, API 33: IPv6 LAN ranges skipped, IPv4 kept; no ::/0 route (Android adds an
        // unreachable ::/0 route to the VPN network when the builder has no IPv6 address).
        let plan = build_tun_plan(&json!({}), true, 33, "pkg", &[]);
        assert_eq!(plan.addresses, vec![("198.18.0.1".to_string(), 16)]);
        assert_eq!(plan.dns_servers, vec!["1.1.1.1", "1.0.0.1"]);
        assert_eq!(plan.routes, vec![("0.0.0.0".to_string(), 0)]);
        assert_eq!(plan.exclude_routes.len(), 13); // 13 IPv4 LAN CIDRs in LAN_CIDRS
        assert!(plan.exclude_routes.iter().all(|(ip, _)| ip.is_ipv4()));

        // Not routed: no routes, no DNS, no excluded routes even on API 33.
        let plan = build_tun_plan(&json!({"enableIPv6": true}), false, 34, "pkg", &[]);
        assert!(plan.routes.is_empty());
        assert!(plan.dns_servers.is_empty());
        assert!(plan.exclude_routes.is_empty());
        assert_eq!(plan.addresses.len(), 3);
        assert_eq!(plan.metered, Some(false));
    }

    #[test]
    fn tun_plan_lan_bypass_uses_settings_cidrs() {
        // All CIDRs proxied -> nothing excluded; unknown/invalid entries ignored by parsing.
        let all: Vec<&str> = crate::nonroot_env::LAN_CIDRS.to_vec();
        let st = json!({"lanProxyCidrs": all.join(" ")});
        let plan = build_tun_plan(&st, true, 33, "pkg", &[]);
        assert!(plan.exclude_routes.is_empty());
        // Double call to build_tun_plan is deterministic.
        let plan2 = build_tun_plan(&st, true, 33, "pkg", &[]);
        assert_eq!(plan, plan2);
        // parse_cidr edge cases.
        assert!(parse_cidr("no-slash").is_none());
        assert!(parse_cidr("10.0.0.0/33").is_none());
        assert!(parse_cidr("::/129").is_none());
        assert!(parse_cidr("bad/8").is_none());
        assert_eq!(
            parse_cidr("10.0.0.0/8"),
            Some(("10.0.0.0".parse().unwrap(), 8))
        );
    }

    #[test]
    fn trim_log_keeps_newest_tail_from_line_boundary() {
        assert!(trim_log(&vec![b'a'; LOG_KEEP_BYTES]).is_none());
        // Longer file, no newline in the tail: keep the whole tail.
        let data = vec![b'x'; LOG_KEEP_BYTES + 100];
        assert_eq!(trim_log(&data).unwrap().len(), LOG_KEEP_BYTES);
        // A newline at the very start of the tail: drop the first byte.
        let mut data = vec![b'x'; LOG_KEEP_BYTES + 1];
        data[1] = b'\n';
        let tail = trim_log(&data).unwrap();
        assert_eq!(tail.len(), LOG_KEEP_BYTES - 1);
        assert!(tail.iter().all(|&b| b == b'x'));
        // First newline in the tail at offset 4 -> drop 5 bytes.
        let mut data = vec![b'y'; LOG_KEEP_BYTES + 10];
        let start = data.len() - LOG_KEEP_BYTES;
        data[start + 4] = b'\n';
        let tail = trim_log(&data).unwrap();
        assert_eq!(tail.len(), LOG_KEEP_BYTES - 5);
        // Newline only at the last tail byte -> off = len -> empty result.
        let mut data = vec![b'z'; LOG_KEEP_BYTES + 1];
        let last = data.len() - 1;
        data[last] = b'\n';
        assert_eq!(trim_log(&data).unwrap().len(), 0);
    }

    #[test]
    fn want_routed_and_kind_of_rules() {
        // mode 0: always keep; unknown kind: keep.
        assert!(want_routed(0, NET_MOBILE, true));
        assert!(!want_routed(0, NET_MOBILE, false));
        assert!(want_routed(1, NET_UNKNOWN, true));
        assert!(!want_routed(2, NET_UNKNOWN, false));
        // mode 1 (Wi-Fi/Ethernet only): other routed, mobile not.
        assert!(want_routed(1, NET_OTHER, false));
        assert!(!want_routed(1, NET_MOBILE, true));
        // mode 2 (mobile only): mobile routed, other not.
        assert!(want_routed(2, NET_MOBILE, false));
        assert!(!want_routed(2, NET_OTHER, true));

        assert_eq!(kind_of(None), NET_UNKNOWN);
        assert_eq!(
            kind_of(Some(&Capabilities {
                wifi: true,
                cellular: true,
                ..Default::default()
            })),
            NET_OTHER
        );
        assert_eq!(
            kind_of(Some(&Capabilities {
                ethernet: true,
                ..Default::default()
            })),
            NET_OTHER
        );
        assert_eq!(
            kind_of(Some(&Capabilities {
                cellular: true,
                ..Default::default()
            })),
            NET_MOBILE
        );
        assert_eq!(
            kind_of(Some(&Capabilities {
                vpn: true,
                ..Default::default()
            })),
            NET_UNKNOWN
        );
        assert_eq!(kind_of(Some(&Capabilities::default())), NET_OTHER);
        assert_eq!(
            kind_of(Some(&Capabilities {
                cellular: true,
                vpn: true,
                ..Default::default()
            })),
            NET_MOBILE
        );
        // A VPN transport on top of Wi-Fi still counts as Wi-Fi (check order).
        assert_eq!(
            kind_of(Some(&Capabilities {
                wifi: true,
                vpn: true,
                ..Default::default()
            })),
            NET_OTHER
        );
    }

    #[test]
    fn network_switch_suspend_and_resume_flow() {
        // mode 1 (Wi-Fi only), started on Wi-Fi.
        let mut sw = NetworkSwitch::from_settings(
            &VpnSettings {
                network_mode: 1,
                ..Default::default()
            },
            NET_OTHER,
        );
        assert!(sw.initial_routed());
        sw.tun_present = true;

        // Unknown kind is ignored; the old state stays.
        assert_eq!(sw.on_net_kind(NET_UNKNOWN), NetChange::Ignore);
        // Already routed on another Wi-Fi kind: no change.
        assert_eq!(sw.on_net_kind(NET_OTHER), NetChange::NoChange);
        assert_eq!(sw.apply_network(), ApplyAction::None);

        // Moving to mobile: debounce 1500 ms.
        assert_eq!(
            sw.on_net_kind(NET_MOBILE),
            NetChange::ApplyAfterDebounce(1500)
        );
        // Before the debounce fires, another callback to the old network cancels the intent.
        assert_eq!(sw.on_net_kind(NET_OTHER), NetChange::NoChange);
        // Leave again and apply: suspend.
        assert_eq!(
            sw.on_net_kind(NET_MOBILE),
            NetChange::ApplyAfterDebounce(1500)
        );
        assert_eq!(sw.apply_network(), ApplyAction::Suspend);
        assert!(sw.standby);
        assert!(!sw.closing);
        // Already standby on mobile: no further change.
        assert_eq!(sw.on_net_kind(NET_MOBILE), NetChange::NoChange);
        assert_eq!(sw.apply_network(), ApplyAction::None);

        // Back on Wi-Fi: apply at once (delay 0), resume.
        assert_eq!(sw.on_net_kind(NET_OTHER), NetChange::ApplyNow);
        assert_eq!(sw.apply_network(), ApplyAction::Resume);
        assert!(!sw.standby);

        // onLost of the current network resets kind to unknown; a stale onLost is ignored.
        sw.on_net_kind(NET_MOBILE);
        sw.on_lost(false);
        assert_eq!(sw.net_kind, NET_MOBILE);
        sw.on_lost(true);
        assert_eq!(sw.net_kind, NET_UNKNOWN);
        // Unknown kind makes apply keep the current state (routed).
        assert_eq!(sw.apply_network(), ApplyAction::None);
        assert!(!sw.standby);
    }

    #[test]
    fn network_switch_mode2_and_mode0_guards() {
        // mode 2 (mobile only) starts on Wi-Fi -> standby at bringUp.
        let mut sw = NetworkSwitch::from_settings(
            &VpnSettings {
                network_mode: 2,
                ..Default::default()
            },
            NET_OTHER,
        );
        assert!(!sw.initial_routed());
        sw.tun_present = true;
        sw.standby = true;
        // On Wi-Fi: no change (want=false == !standby=true). On mobile: apply now.
        assert_eq!(sw.on_net_kind(NET_OTHER), NetChange::NoChange);
        assert_eq!(sw.on_net_kind(NET_MOBILE), NetChange::ApplyNow);
        assert_eq!(sw.apply_network(), ApplyAction::Resume);
        assert!(!sw.standby);
        // Leaving mobile: debounce suspend.
        assert_eq!(
            sw.on_net_kind(NET_OTHER),
            NetChange::ApplyAfterDebounce(1500)
        );
        assert_eq!(sw.apply_network(), ApplyAction::Suspend);
        assert!(sw.standby);

        // mode 0: never switches.
        let mut sw0 = NetworkSwitch::from_settings(&VpnSettings::default(), NET_MOBILE);
        assert_eq!(sw0.net_kind, NET_UNKNOWN);
        assert!(sw0.initial_routed());
        sw0.net_kind = NET_MOBILE;
        sw0.tun_present = true;
        assert_eq!(sw0.on_net_kind(NET_OTHER), NetChange::NoChange);
        assert_eq!(sw0.on_net_kind(NET_MOBILE), NetChange::NoChange);
        assert_eq!(sw0.apply_network(), ApplyAction::None);

        // No tun or closing: apply does nothing.
        let mut sw = NetworkSwitch::from_settings(
            &VpnSettings {
                network_mode: 1,
                ..Default::default()
            },
            NET_MOBILE,
        );
        assert!(!sw.initial_routed());
        assert_eq!(sw.apply_network(), ApplyAction::None);
        sw.tun_present = true;
        sw.closing = true;
        assert_eq!(sw.apply_network(), ApplyAction::None);
    }

    #[test]
    fn start_command_plan_table() {
        // ACTION_START wins even when the system says another action is expected.
        assert_eq!(
            start_command_plan(false, Some(ACTION_START), true, true, false),
            StartCommandPlan::BringUp
        );
        assert_eq!(
            start_command_plan(true, Some(ACTION_START), false, false, false),
            StartCommandPlan::BringUp
        );
        // System-started (null intent or VpnService action).
        assert_eq!(
            start_command_plan(false, None, true, false, true),
            StartCommandPlan::Ignore
        );
        assert_eq!(
            start_command_plan(false, None, true, true, false),
            StartCommandPlan::Ignore
        );
        assert_eq!(
            start_command_plan(true, Some(SERVICE_INTERFACE_ACTION), false, true, true),
            StartCommandPlan::Ignore
        );
        assert_eq!(
            start_command_plan(true, Some(SERVICE_INTERFACE_ACTION), false, false, true),
            StartCommandPlan::AutoStart
        );
        assert_eq!(
            start_command_plan(false, None, false, false, false),
            StartCommandPlan::FailAlwaysOn
        );
        // Other actions.
        assert_eq!(
            start_command_plan(true, Some("com.example.OTHER"), false, false, true),
            StartCommandPlan::StopSelf
        );
        assert_eq!(
            start_command_plan(true, Some("com.example.OTHER"), false, true, true),
            StartCommandPlan::Keep
        );
        assert!(can_auto_start(true, true, true));
        assert!(!can_auto_start(false, true, true));
        assert!(!can_auto_start(true, false, true));
        assert!(!can_auto_start(true, true, false));
        assert!(vpn_consent_given(false));
        assert!(!vpn_consent_given(true));
        assert_eq!(
            xray_exited_message(2),
            "xray exited (code 2), see the log tab"
        );
        assert_eq!(
            xray_exit_after_start_message(7),
            "xray exited right after start (code 7)"
        );
        assert_eq!(EngineReason::Started.as_str(), "started");
        assert_eq!(EngineReason::Stopped.as_str(), "stopped");
        assert_eq!(EngineReason::Error.as_str(), "error");
    }

    #[derive(Default)]
    struct FakeVpnHost {
        config_ready: bool,
        permission_required: bool,
        has_activity: bool,
        grant_permission: bool,
        start_result: Option<Result<(), String>>,
        service: bool,
        engine_up: bool,
        shutdown_ticks_to_clear: usize,
        shutdown_ticks: usize,
        reload: Option<Result<(), String>>,
        updates: std::collections::VecDeque<ServiceUpdate>,
        ticks: usize,
        started: usize,
        shutdowns: usize,
        engines: Vec<(bool, EngineReason)>,
    }

    impl VpnHost for FakeVpnHost {
        fn config_ready(&mut self) -> bool {
            self.config_ready
        }
        fn vpn_permission_required(&mut self) -> bool {
            self.permission_required
        }
        fn has_activity(&mut self) -> bool {
            self.has_activity
        }
        fn await_permission(&mut self) -> bool {
            self.grant_permission
        }
        fn start_vpn_service(&mut self) -> Result<(), String> {
            self.started += 1;
            self.start_result.clone().unwrap_or(Ok(()))
        }
        fn has_service(&mut self) -> bool {
            self.service
        }
        fn service_engine_up(&mut self) -> bool {
            self.engine_up
        }
        fn shutdown_service(&mut self) {
            self.shutdowns += 1;
            if self.shutdown_ticks_to_clear == 0 {
                self.service = false;
            }
        }
        fn reload_xray(&mut self) -> Result<(), String> {
            self.reload.clone().unwrap_or(Ok(()))
        }
        fn wait_tick(&mut self, _attempt: usize) -> Option<ServiceUpdate> {
            self.ticks += 1;
            if self.shutdowns > 0 && self.service && self.shutdown_ticks_to_clear > 0 {
                self.shutdown_ticks += 1;
                if self.shutdown_ticks >= self.shutdown_ticks_to_clear {
                    self.service = false;
                }
            }
            self.updates.pop_front()
        }
        fn on_engine(&mut self, running: bool, reason: EngineReason) {
            self.engines.push((running, reason));
        }
    }

    fn ready_host() -> FakeVpnHost {
        FakeVpnHost {
            config_ready: true,
            service: false,
            start_result: Some(Ok(())),
            ..Default::default()
        }
    }

    #[test]
    fn controller_intercept_matches_java_regex() {
        assert_eq!(
            match_proxy_control(Some(
                "/data/adb/modules/magic_v2ray/bin/xhuskydg_helper proxy_control status"
            )),
            Some("status".into())
        );
        assert_eq!(
            match_proxy_control(Some("xhuskydg_helper' proxy_control restart")),
            Some("restart".into())
        );
        assert_eq!(
            match_proxy_control(Some(
                "xhuskydg_helper\"\tproxy_control reset_mobile_network"
            )),
            Some("reset_mobile_network".into())
        );
        // find() semantics: anything may precede; verb is [a-z_]+ only.
        assert_eq!(
            match_proxy_control(Some("echo xhuskydg_helper proxy_control status2")),
            Some("status".into())
        );
        assert_eq!(
            match_proxy_control(Some("xhuskydg_helper proxy_control Status")),
            None
        );
        assert_eq!(match_proxy_control(Some("xhuskydg_helper status")), None);
        assert_eq!(
            match_proxy_control(Some("xhuskydg_helperproxy_controlstatus")),
            None
        );
        assert_eq!(
            match_proxy_control(Some("xhuskydg_helper  proxy_control  reload extra")),
            Some("reload".into())
        );
        assert_eq!(match_proxy_control(None), None);
        assert_eq!(match_proxy_control(Some("")), None);

        // intercept returns None for other commands and handles matched verbs.
        let mut host = ready_host();
        let mut ctl = VpnController::new();
        assert!(ctl.intercept(&mut host, Some("ls -la")).is_none());
        assert_eq!(
            ctl.intercept(&mut host, Some("xhuskydg_helper proxy_control status"))
                .unwrap(),
            VpnResult::new(1, "stopped\n", "")
        );
        assert_eq!(
            ctl.intercept(&mut host, Some("xhuskydg_helper proxy_control reapply"))
                .unwrap(),
            VpnResult::new(0, "", "")
        );
    }

    #[test]
    fn controller_status_and_crashed_rules() {
        let mut host = ready_host();
        let mut ctl = VpnController::new();
        // No service: stopped (1).
        assert_eq!(
            ctl.handle(&mut host, "status"),
            VpnResult::new(1, "stopped\n", "")
        );

        // Service present + state RUNNING but engine down -> crashed (2).
        host.service = true;
        host.engine_up = false;
        ctl.mark_starting();
        ctl.set_running(&mut host);
        assert!(!ctl.is_running(&mut host));
        assert_eq!(
            ctl.handle(&mut host, "status"),
            VpnResult::new(2, "crashed\n", "")
        );
        assert_eq!(host.engines, vec![(true, EngineReason::Started)]);

        // Engine up -> running (0).
        host.engine_up = true;
        assert!(ctl.is_running(&mut host));
        assert_eq!(
            ctl.handle(&mut host, "status"),
            VpnResult::new(0, "running\n", "")
        );

        // Standby counts as engine up through service_engine_up(); when the
        // service reports the engine down while RUNNING, status is crashed.
        host.engine_up = false;
        host.service = true;
        ctl.set_running(&mut host);
        assert_eq!(
            ctl.handle(&mut host, "status"),
            VpnResult::new(2, "crashed\n", "")
        );

        // After stop: stopped, not crashed, engine event stopped once.
        ctl.stop(&mut host);
        assert_eq!(ctl.state(), VpnState::Stopped);
        assert!(!host.service);
        assert_eq!(
            ctl.handle(&mut host, "status"),
            VpnResult::new(1, "stopped\n", "")
        );
        assert_eq!(host.engines.last(), Some(&(false, EngineReason::Stopped)));
        // start when state STOPPED but service somehow present -> not "crashed".
        host.service = true;
        assert_eq!(
            ctl.handle(&mut host, "status"),
            VpnResult::new(1, "stopped\n", "")
        );
    }

    #[test]
    fn controller_start_error_paths() {
        let mut ctl = VpnController::new();
        let mut host = FakeVpnHost::default();
        // No config.
        assert_eq!(ctl.start(&mut host), VpnResult::new(1, "", "no config"));
        assert_eq!(host.started, 0);

        // Permission required without an activity (Always-on/headless).
        host.config_ready = true;
        host.permission_required = true;
        assert_eq!(
            ctl.start(&mut host),
            VpnResult::new(1, "", "VPN permission required: open the app once")
        );
        assert_eq!(host.started, 0);

        // Permission prompt denied.
        host.has_activity = true;
        host.grant_permission = false;
        assert_eq!(
            ctl.start(&mut host),
            VpnResult::new(1, "", "VPN permission denied")
        );
        assert_eq!(host.started, 0);

        // Starting the service throws RuntimeException(message).
        host.grant_permission = true;
        host.start_result = Some(Err("boom".into()));
        assert_eq!(
            ctl.start(&mut host),
            VpnResult::new(1, "", "cannot start the VPN service: boom")
        );
        assert_eq!(ctl.state(), VpnState::Stopped);
        assert_eq!(host.started, 1);
        assert_eq!(ctl.last_error(), "");
        assert!(host.engines.is_empty());

        // Service never reports back: 300 ticks then "VPN did not start".
        host.start_result = Some(Ok(()));
        host.updates.clear();
        host.ticks = 0;
        assert_eq!(
            ctl.start(&mut host),
            VpnResult::new(1, "", "VPN did not start")
        );
        assert_eq!(host.ticks, 300);
        assert_eq!(ctl.state(), VpnState::Starting);
    }

    #[test]
    fn controller_start_async_running_and_failed() {
        let mut host = ready_host();
        // mark_starting clears a previous error without announcing anything.
        let mut ctl = VpnController::new();
        ctl.set_failed(&mut host, Some("old"));
        ctl.mark_starting();
        assert_eq!(ctl.last_error(), "");
        assert_eq!(ctl.state(), VpnState::Starting);
        host.engines.clear();

        // A Failed update stops the wait loop at once.
        host.updates
            .push_back(ServiceUpdate::Failed("engine exploded".into()));
        ctl.set_failed(&mut host, Some("old"));
        host.engines.clear();
        let r = ctl.start(&mut host);
        assert_eq!(r, VpnResult::new(1, "", "engine exploded"));
        assert_eq!(ctl.state(), VpnState::Failed);
        assert_eq!(ctl.last_error(), "engine exploded");
        assert_eq!(host.ticks, 1);
        assert_eq!(host.engines, vec![(false, EngineReason::Error)]);
        // set_failed(None) -> "".
        ctl.set_failed(&mut host, None);
        assert_eq!(ctl.last_error(), "");
    }

    #[test]
    fn controller_start_async_ok_and_running_shortcut() {
        let mut host = ready_host();
        host.updates.push_back(ServiceUpdate::Running);
        let mut ctl = VpnController::new();
        assert_eq!(ctl.start(&mut host), VpnResult::new(0, "started\n", ""));
        assert_eq!(ctl.state(), VpnState::Running);
        assert_eq!(host.ticks, 1);
        assert_eq!(host.engines, vec![(true, EngineReason::Started)]);

        // Already running (service + engine up): "start" returns running without starting again.
        host.service = true;
        host.engine_up = true;
        assert_eq!(
            ctl.handle(&mut host, "start"),
            VpnResult::new(0, "running\n", "")
        );
        assert_eq!(host.started, 1);

        // Crashed service (state RUNNING, engine down): "start" starts it again.
        host.engine_up = false;
        host.updates.push_back(ServiceUpdate::Running);
        assert_eq!(
            ctl.handle(&mut host, "start"),
            VpnResult::new(0, "started\n", "")
        );
        assert_eq!(host.started, 2);
        assert_eq!(
            host.engines,
            vec![(true, EngineReason::Started), (true, EngineReason::Started)]
        );
    }

    #[test]
    fn controller_stop_restart_and_reload() {
        let mut host = ready_host();
        let mut ctl = VpnController::new();
        // Stop without a service: state STOPPED + engine(false, stopped), returns stopped.
        assert_eq!(
            ctl.handle(&mut host, "stop"),
            VpnResult::new(0, "stopped\n", "")
        );
        assert_eq!(host.shutdowns, 0);
        assert_eq!(host.engines, vec![(false, EngineReason::Stopped)]);

        // With a service: shutdown called; loops until svc == null.
        host.service = true;
        host.shutdown_ticks_to_clear = 3;
        host.engines.clear();
        ctl.set_running(&mut host);
        assert_eq!(
            ctl.handle(&mut host, "stop"),
            VpnResult::new(0, "stopped\n", "")
        );
        assert_eq!(host.shutdowns, 1);
        assert_eq!(host.ticks, 3);
        assert!(!host.service);
        assert_eq!(ctl.state(), VpnState::Stopped);
        assert_eq!(
            host.engines,
            vec![
                (true, EngineReason::Started),
                (false, EngineReason::Stopped)
            ]
        );

        // Service that never clears: loop stops after 100 ticks.
        host.service = true;
        host.shutdown_ticks_to_clear = 0; // shutdown clears immediately -> no ticks
        host.ticks = 0;
        ctl.set_running(&mut host);
        ctl.stop(&mut host);
        assert_eq!(host.ticks, 0);
        host.service = true;
        host.shutdown_ticks_to_clear = 500;
        ctl.set_running(&mut host);
        ctl.stop(&mut host);
        assert_eq!(host.ticks, 100);

        // Restart = stop then start.
        host.shutdown_ticks_to_clear = 0;
        host.service = false;
        host.updates.push_back(ServiceUpdate::Running);
        host.started = 0;
        assert_eq!(
            ctl.handle(&mut host, "restart"),
            VpnResult::new(0, "started\n", "")
        );
        assert_eq!(host.started, 1);
        assert_eq!(host.shutdowns, 3);
        assert_eq!(ctl.state(), VpnState::Running);

        // Reload: no service or not running -> "stopped\n" (core must stay stopped).
        host.service = false;
        assert_eq!(
            ctl.handle(&mut host, "reload"),
            VpnResult::new(0, "stopped\n", "")
        );
        host.service = true;
        ctl.mark_starting(); // STARTING is not RUNNING
        assert_eq!(
            ctl.handle(&mut host, "reload"),
            VpnResult::new(0, "stopped\n", "")
        );
        // Running: Ok -> reloaded; Err(message) -> exit 1 with the message.
        host.updates.clear();
        host.updates.push_back(ServiceUpdate::Running);
        ctl.start(&mut host);
        host.reload = Some(Ok(()));
        assert_eq!(
            ctl.handle(&mut host, "reload"),
            VpnResult::new(0, "reloaded\n", "")
        );
        host.reload = Some(Err("bad config".into()));
        assert_eq!(
            ctl.handle(&mut host, "reload"),
            VpnResult::new(1, "", "bad config")
        );
        host.reload = Some(Err("null".into()));
        assert_eq!(
            ctl.handle(&mut host, "reload"),
            VpnResult::new(1, "", "null")
        );

        // Unknown verbs are accepted as no-ops (root-engine only verbs).
        assert_eq!(ctl.handle(&mut host, "reapply"), VpnResult::new(0, "", ""));
        assert_eq!(
            ctl.handle(&mut host, "reset_mobile_network"),
            VpnResult::new(0, "", "")
        );
    }
}
