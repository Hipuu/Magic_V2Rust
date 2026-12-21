//! Pure parts of the ADB pairing / Wireless-debugging helpers:
//!
//! * `AdbPorts.java`: reading the `service.adb.tls.port` property output
//!   (`parse_tls_port`), the polling loop that combines the mDNS-discovered
//!   `_adb-tls-connect._tcp` port with that property and a real TCP probe
//!   (`find_connect_port` over injected clock/sleep/sources), and the
//!   127.0.0.1:port reachability probe (`listening`).
//! * `AdbPairReplyReceiver.java` / `AdbPairingService.java`: pairing-code
//!   trimming and the "port closed / empty code / pair" decision, plus the
//!   service action/notification constants.
//! * `AdbHelper.java`: the nonce hex string, the detached helper launch
//!   command sent over the ADB shell stream, the root launch script, the
//!   shell-reply uid check and the `AdbFailure` codes/messages.
//!
//! NsdManager discovery/resolve, libadb streams and binder futures stay
//! platform glue.

use crate::external_nodes::java_trim;
use crate::shell_quote::sq;
use crate::vpn_plan::VpnResult;

pub const TLS_CONNECT: &str = "_adb-tls-connect._tcp";
pub const TLS_PAIRING: &str = "_adb-tls-pairing._tcp";
pub const CONNECT_TIMEOUT_MS: i64 = 10_000;
pub const CONNECT_POLL_MS: u64 = 300;
pub const CONNECT_SOCKET_TIMEOUT_MS: u64 = 400;
pub const BINDER_TIMEOUT_S: u64 = 25;
pub const LOG_FILE: &str = "/data/local/tmp/mv2r_hotspot.log";
pub const RUN_TIMEOUT_MS: u64 = 8_000;
pub const HOTSPOT_MAIN_CLASS: &str = "com.huskydg.magicv2ray.HotspotMain";

pub const ACTION_PAIR_START: &str = "com.huskydg.magicv2ray.action.ADB_PAIR_START";
pub const ACTION_PAIR_STOP: &str = "com.huskydg.magicv2ray.action.ADB_PAIR_STOP";
pub const KEY_CODE: &str = "pairing_code";
pub const PAIRING_CHANNEL: &str = "adb_pairing";
pub const PAIRING_NOTIF_ID: i32 = 7411;

/// `AdbHelper.AdbFailure`: a short machine-readable code plus a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdbFailure {
    pub code: &'static str,
    pub message: String,
}

impl AdbFailure {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for AdbFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for AdbFailure {}

// ------------------------------------------------------------------ AdbPorts

/// First line of `BufferedReader.readLine()` output.
fn first_line(text: &str) -> Option<&str> {
    if text.is_empty() {
        return None;
    }
    let end = text.find(['\n', '\r']).unwrap_or(text.len());
    Some(&text[..end])
}

/// `AdbPorts.readProperty`: parses `getprop service.adb.tls.port` output. The
/// first line is trimmed; empty, missing, non-numeric or out-of-range -> `-1`.
pub fn parse_tls_port(stdout: Option<&str>) -> i32 {
    let Some(line) = stdout.and_then(first_line) else {
        return -1;
    };
    let t = java_trim(line);
    if t.is_empty() {
        return -1;
    }
    // Integer.parseInt: optional sign + ASCII digits, i32 range.
    let body = t
        .strip_prefix('+')
        .or_else(|| t.strip_prefix('-'))
        .unwrap_or(t);
    if body.is_empty() || !body.bytes().all(|b| b.is_ascii_digit()) {
        return -1;
    }
    t.parse::<i32>().unwrap_or(-1)
}

/// `AdbPorts.findConnectPort` loop (without the NsdManager thread): while
/// `now < deadline`, a discovered port > 0 wins; else the TLS port property
/// is probed with `listening`; else sleep [`CONNECT_POLL_MS`]. At the end the
/// currently discovered value is returned (`-1` when none). `sleep_ms`
/// returns `false` when interrupted (result `-1`).
pub fn find_connect_port(
    timeout_ms: i64,
    now_ms: &mut dyn FnMut() -> i64,
    sleep_ms: &mut dyn FnMut(u64) -> bool,
    discovered: &mut dyn FnMut() -> i32,
    read_property: &mut dyn FnMut() -> i32,
    listening: &mut dyn FnMut(i32) -> bool,
) -> i32 {
    let end = now_ms() + timeout_ms;
    while now_ms() < end {
        let p = discovered();
        if p > 0 {
            return p;
        }
        let p = read_property();
        if p > 0 && listening(p) {
            return p;
        }
        if !sleep_ms(CONNECT_POLL_MS) {
            return -1;
        }
    }
    discovered()
}

/// `AdbPorts.listening`: can a TCP connection be opened to `127.0.0.1:port`
/// within 400 ms? Invalid ports / refused / timed out -> `false`.
pub fn listening(port: i32) -> bool {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
    use std::time::Duration;
    let Ok(port) = u16::try_from(port) else {
        return false;
    };
    if port == 0 {
        return false;
    }
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    TcpStream::connect_timeout(&addr, Duration::from_millis(CONNECT_SOCKET_TIMEOUT_MS)).is_ok()
}

// ------------------------------------------------------------------ pairing

/// `AdbPairReplyReceiver`: the code typed into the notification, trimmed
/// (`cs == null ? "" : cs.toString().trim()`).
pub fn parse_pairing_code(raw: Option<&str>) -> String {
    raw.map(|s| java_trim(s).to_string()).unwrap_or_default()
}

/// `AdbPairReplyReceiver` decision before calling `AdbHelper.pair`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairReplyPlan {
    /// `port <= 0`: the Settings dialog was closed (resource `adb_notif_closed`).
    Closed,
    /// Code empty after trim (resource `adb_notif_no_code`).
    NoCode,
    /// Pair with `(port, code)`.
    Pair { port: i32, code: String },
}

/// `AdbPairReplyReceiver` branch selection.
pub fn pair_reply_plan(port: i32, raw_code: Option<&str>) -> PairReplyPlan {
    if port <= 0 {
        return PairReplyPlan::Closed;
    }
    let code = parse_pairing_code(raw_code);
    if code.is_empty() {
        PairReplyPlan::NoCode
    } else {
        PairReplyPlan::Pair { port, code }
    }
}

// ------------------------------------------------------------------ AdbHelper

/// 16 random bytes as 32 lower-case hex characters (`%02x` per byte).
pub fn nonce_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Fresh 16-byte nonce as hex (32 chars).
pub fn new_nonce_hex() -> String {
    let mut r = [0u8; 16];
    let _ = getrandom::fill(&mut r);
    nonce_hex(&r)
}

/// `AdbHelper.launch` shell command sent as `shell:<cmd>`: starts HotspotMain
/// detached and prints `launched uid=$(id -u)`. `apk` is interpolated as-is
/// inside the single quotes, exactly like the Java string concatenation.
pub fn launch_command(apk: &str, package: &str, nonce: &str) -> String {
    format!(
        "(CLASSPATH='{apk}' setsid app_process /system/bin --nice-name=mv2r_hotspot {HOTSPOT_MAIN_CLASS} {package} {nonce} >{LOG_FILE} 2>&1 </dev/null &); echo launched uid=$(id -u)"
    )
}

/// `AdbHelper.launch` shell-reply check: a reply with `uid=` that is not
/// `uid=2000` means adbd is not the shell.
pub fn check_launch_reply(out: &str) -> Result<(), AdbFailure> {
    if out.contains("uid=") && !out.contains("uid=2000") {
        return Err(AdbFailure::new(
            "adb_launch_failed",
            format!("unexpected shell reply: {}", java_trim(out)),
        ));
    }
    Ok(())
}

/// The `--nice-name=mv2r_hotspot` helper command wrapped for `su 2000`/root.
fn inner_command(apk: &str, package: &str, nonce: &str) -> String {
    format!(
        "(CLASSPATH='{apk}' setsid app_process /system/bin --nice-name=mv2r_hotspot {HOTSPOT_MAIN_CLASS} {package} {nonce} >{LOG_FILE} 2>&1 </dev/null &)"
    )
}

/// `AdbHelper.launchRoot` root script: drops to uid 2000 when `su 2000`
/// works, else runs as root.
pub fn launch_root_script(apk: &str, package: &str, nonce: &str) -> String {
    let inner = inner_command(apk, package, nonce);
    format!(
        "rm -f {LOG_FILE}\nINNER={}\nU=$(su 2000 -c 'id -u' </dev/null 2>/dev/null)\nif [ \"$U\" = 2000 ]; then\n  su 2000 -c \"$INNER\" </dev/null\n  echo launched uid=2000\nelse\n  sh -c \"$INNER\" </dev/null\n  echo launched uid=$(id -u)\nfi\n",
        sq(&inner)
    )
}

/// `AdbHelper.launchRoot` result check: exit 0 and output with `launched uid=`.
pub fn check_root_launch(res: &VpnResult) -> Result<(), AdbFailure> {
    if res.code != 0 || !res.out.contains("launched uid=") {
        return Err(AdbFailure::new(
            "root_launch_failed",
            format!("root shell: exit {} {}", res.code, java_trim(&res.err)),
        ));
    }
    Ok(())
}

/// `AdbHelper.connectWireless` failure message.
pub fn connect_failure(why: Option<&str>) -> AdbFailure {
    let why = why.unwrap_or("");
    let suffix = if why.is_empty() {
        String::new()
    } else {
        format!(": {why}")
    };
    AdbFailure::new(
        "adb_connect_failed",
        format!("no Wireless debugging port found (is it on, with Wi-Fi connected?){suffix}"),
    )
}

/// `AdbHelper.launch` timeout failure message.
pub fn no_binder_failure() -> AdbFailure {
    AdbFailure::new(
        "adb_no_binder",
        format!("the helper started but never reported back; see {LOG_FILE}"),
    )
}

/// `AdbHelper.launch` not-paired failure.
pub fn not_paired_failure() -> AdbFailure {
    AdbFailure::new("adb_not_paired", "adb is not paired yet")
}

/// `AdbHelper.openTcpPort` stream name: `tcpip:<port>`.
pub fn tcpip_command(port: i32) -> String {
    format!("tcpip:{port}")
}

/// `AdbHelper.run` stops reading once the reply line `launched uid=...` is
/// complete (newline after it) or the buffer reaches 8192 bytes. Returns true
/// when a complete `launched uid=` line is present in `text`.
pub fn reply_line_complete(text: &str) -> bool {
    if let Some(at) = text.find("launched uid=") {
        text[at..].contains('\n')
    } else {
        false
    }
}

/// `AdbHelper.run` buffer limit.
pub const RUN_BUFFER_LIMIT: usize = 8192;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn parse_tls_port_rules() {
        assert_eq!(parse_tls_port(None), -1);
        assert_eq!(parse_tls_port(Some("")), -1);
        assert_eq!(parse_tls_port(Some("  \n")), -1);
        assert_eq!(parse_tls_port(Some("37099\n")), 37_099);
        assert_eq!(parse_tls_port(Some("  37099  \r\nsecond\n")), 37_099);
        assert_eq!(parse_tls_port(Some("+42")), 42);
        assert_eq!(parse_tls_port(Some("-1")), -1);
        assert_eq!(parse_tls_port(Some("0")), 0);
        assert_eq!(parse_tls_port(Some("abc")), -1);
        assert_eq!(parse_tls_port(Some("37099abc")), -1);
        assert_eq!(parse_tls_port(Some("99999999999")), -1);
        assert_eq!(parse_tls_port(Some("\n5555")), -1); // first line empty
        assert_eq!(parse_tls_port(Some("123\r456")), 123);
        assert_eq!(parse_tls_port(Some("12 34")), -1);
    }

    #[test]
    fn find_connect_port_discovered_wins_immediately() {
        use std::cell::Cell;
        let now = Cell::new(1000i64);
        let sleeps = Cell::new(0);
        let props = Cell::new(0);
        let port = find_connect_port(
            10_000,
            &mut || now.get(),
            &mut |ms| {
                sleeps.set(sleeps.get() + 1);
                now.set(now.get() + ms as i64);
                true
            },
            &mut || 41234,
            &mut || {
                props.set(props.get() + 1);
                1111
            },
            &mut |_| false,
        );
        assert_eq!(port, 41_234);
        assert_eq!(sleeps.get(), 0);
        assert_eq!(props.get(), 0);
    }

    #[test]
    fn find_connect_port_property_needs_listening_and_polls() {
        use std::cell::{Cell, RefCell};
        // Property says 5555, not listening first two polls, then listening.
        let now = Cell::new(0i64);
        let polls = Cell::new(0);
        let sleeps = Cell::new(0);
        let probed = RefCell::new(Vec::new());
        let port = find_connect_port(
            1000,
            &mut || now.get(),
            &mut |ms| {
                sleeps.set(sleeps.get() + 1);
                now.set(now.get() + ms as i64);
                true
            },
            &mut || -1,
            &mut || {
                polls.set(polls.get() + 1);
                5555
            },
            &mut |p| {
                probed.borrow_mut().push(p);
                polls.get() >= 3
            },
        );
        assert_eq!(port, 5555);
        assert_eq!(sleeps.get(), 2);
        assert_eq!(*probed.borrow(), vec![5555, 5555, 5555]);

        // Not listening before the deadline: returns the discovered value at the end
        // (0 when none yet), not the unlistened property.
        let now = Cell::new(0i64);
        let reads = Cell::new(0);
        let port = find_connect_port(
            1000,
            &mut || now.get(),
            &mut |ms| {
                now.set(now.get() + ms as i64);
                true
            },
            &mut || 0,
            &mut || {
                reads.set(reads.get() + 1);
                5555
            },
            &mut |_| false,
        );
        assert_eq!(port, 0);
        // t=0,300,600,900 -> 4 polls, then the loop ends at t=1200.
        assert_eq!(reads.get(), 4);

        // Discovery during the wait wins on the next iteration.
        let now = Cell::new(0i64);
        let calls = Cell::new(0);
        let port = find_connect_port(
            1000,
            &mut || now.get(),
            &mut |ms| {
                now.set(now.get() + ms as i64);
                true
            },
            &mut || {
                calls.set(calls.get() + 1);
                if calls.get() >= 3 {
                    7777
                } else {
                    -1
                }
            },
            &mut || -1,
            &mut |_| false,
        );
        assert_eq!(port, 7777);

        // Timeout 0: loop never runs, returns the current discovered value.
        let now = Cell::new(5i64);
        let port = find_connect_port(
            0,
            &mut || now.get(),
            &mut |_| unreachable!(),
            &mut || 0,
            &mut || unreachable!(),
            &mut |_| unreachable!(),
        );
        assert_eq!(port, 0);

        // Interrupted sleep -> -1.
        let now = Cell::new(0i64);
        let port = find_connect_port(
            10_000,
            &mut || now.get(),
            &mut |_| false,
            &mut || -1,
            &mut || 5555,
            &mut |_| false,
        );
        assert_eq!(port, -1);

        // Non-positive candidates are never probed.
        let now = Cell::new(0i64);
        let probed = RefCell::new(Vec::new());
        let port = find_connect_port(
            600,
            &mut || now.get(),
            &mut |ms| {
                now.set(now.get() + ms as i64);
                true
            },
            &mut || -1,
            &mut || 0,
            &mut |p| {
                probed.borrow_mut().push(p);
                true
            },
        );
        assert_eq!(port, -1);
        assert!(probed.borrow().is_empty());
    }

    #[test]
    fn listening_probes_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port() as i32;
        assert!(listening(port));
        // Invalid ports never connect.
        assert!(!listening(-1));
        assert!(!listening(0));
        assert!(!listening(70_000));
        // Close the listener: the same port refuses (best effort; skip the
        // assertion if the OS handed it to someone else in between).
        drop(listener);
        assert!(!listening(port));
    }

    #[test]
    fn pairing_code_and_reply_plan() {
        assert_eq!(parse_pairing_code(None), "");
        assert_eq!(parse_pairing_code(Some("  123456 \n")), "123456");
        assert_eq!(parse_pairing_code(Some("\t")), "");
        assert_eq!(pair_reply_plan(-1, Some("123456")), PairReplyPlan::Closed);
        assert_eq!(pair_reply_plan(0, Some("123456")), PairReplyPlan::Closed);
        assert_eq!(pair_reply_plan(37099, None), PairReplyPlan::NoCode);
        assert_eq!(pair_reply_plan(37099, Some("   ")), PairReplyPlan::NoCode);
        assert_eq!(
            pair_reply_plan(37099, Some(" 654321 ")),
            PairReplyPlan::Pair {
                port: 37_099,
                code: "654321".into()
            }
        );
        // Constants mirror the Java classes.
        assert_eq!(KEY_CODE, "pairing_code");
        assert_eq!(TLS_CONNECT, "_adb-tls-connect._tcp");
        assert_eq!(TLS_PAIRING, "_adb-tls-pairing._tcp");
        assert_eq!(PAIRING_NOTIF_ID, 7411);
        assert_eq!(PAIRING_CHANNEL, "adb_pairing");
        assert_eq!(
            ACTION_PAIR_START,
            "com.huskydg.magicv2ray.action.ADB_PAIR_START"
        );
        assert_eq!(
            ACTION_PAIR_STOP,
            "com.huskydg.magicv2ray.action.ADB_PAIR_STOP"
        );
    }

    #[test]
    fn helper_launch_commands_and_reply_checks() {
        assert_eq!(nonce_hex(&[0x00, 0x0a, 0xff]), "000aff");
        let n = new_nonce_hex();
        assert_eq!(n.len(), 32);
        assert!(n
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

        let cmd = launch_command("/data/app/base.apk", "com.huskydg.magicv2ray", "abcd");
        assert_eq!(
            cmd,
            "(CLASSPATH='/data/app/base.apk' setsid app_process /system/bin --nice-name=mv2r_hotspot com.huskydg.magicv2ray.HotspotMain com.huskydg.magicv2ray abcd >/data/local/tmp/mv2r_hotspot.log 2>&1 </dev/null &); echo launched uid=$(id -u)"
        );
        // Reply checks.
        assert_eq!(check_launch_reply(""), Ok(()));
        assert_eq!(check_launch_reply("launched uid=2000\n"), Ok(()));
        assert_eq!(check_launch_reply("something\n"), Ok(()));
        let err = check_launch_reply("launched uid=0  \n").unwrap_err();
        assert_eq!(err.code, "adb_launch_failed");
        assert_eq!(err.message, "unexpected shell reply: launched uid=0");
        assert_eq!(
            err.to_string(),
            "adb_launch_failed: unexpected shell reply: launched uid=0"
        );

        // Root launch script: exact text with sq(inner) quoting.
        let inner = "(CLASSPATH='/data/app/a b.apk' setsid app_process /system/bin --nice-name=mv2r_hotspot com.huskydg.magicv2ray.HotspotMain pkg n'once >/data/local/tmp/mv2r_hotspot.log 2>&1 </dev/null &)";
        let script = launch_root_script("/data/app/a b.apk", "pkg", "n'once");
        assert_eq!(
            script,
            format!(
                "rm -f /data/local/tmp/mv2r_hotspot.log\nINNER={}\nU=$(su 2000 -c 'id -u' </dev/null 2>/dev/null)\nif [ \"$U\" = 2000 ]; then\n  su 2000 -c \"$INNER\" </dev/null\n  echo launched uid=2000\nelse\n  sh -c \"$INNER\" </dev/null\n  echo launched uid=$(id -u)\nfi\n",
                sq(inner)
            )
        );
        assert!(script.contains("INNER='(CLASSPATH='\\''/data/app/a b.apk'\\'' setsid"));
        // Root launch result check.
        assert_eq!(
            check_root_launch(&VpnResult::new(0, "launched uid=2000\n", "")),
            Ok(())
        );
        let err = check_root_launch(&VpnResult::new(1, "", " denied \n")).unwrap_err();
        assert_eq!(err.code, "root_launch_failed");
        assert_eq!(err.message, "root shell: exit 1 denied");
        let err = check_root_launch(&VpnResult::new(0, "no marker\n", "")).unwrap_err();
        assert_eq!(err.code, "root_launch_failed");
        assert_eq!(err.message, "root shell: exit 0 ");

        // Failure helpers.
        let f = connect_failure(None);
        assert_eq!(f.code, "adb_connect_failed");
        assert_eq!(
            f.message,
            "no Wireless debugging port found (is it on, with Wi-Fi connected?)"
        );
        let f = connect_failure(Some("timeout"));
        assert_eq!(
            f.message,
            "no Wireless debugging port found (is it on, with Wi-Fi connected?): timeout"
        );
        assert_eq!(
            connect_failure(Some("")).message,
            connect_failure(None).message
        );
        assert_eq!(
            no_binder_failure().message,
            "the helper started but never reported back; see /data/local/tmp/mv2r_hotspot.log"
        );
        assert_eq!(not_paired_failure().code, "adb_not_paired");
        assert_eq!(tcpip_command(5555), "tcpip:5555");

        // AdbHelper.run stops on a complete "launched uid=" line.
        assert!(!reply_line_complete("launched uid="));
        assert!(!reply_line_complete("launched uid=2000"));
        assert!(reply_line_complete("launched uid=2000\n"));
        assert!(reply_line_complete("noise\nlaunched uid=$(id -u)\nmore"));
        assert!(!reply_line_complete("noise\n"));
    }
}
