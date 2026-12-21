//! Pure logic of `TrafficMeter.java`: the sampling state machine (baseline on
//! interface change / counter reset, rate and totals strings, `rootCatOnly`
//! back-off every second tick), interface-name validation, root `cat`
//! output parsing and the byte/rate formatters used by the proxy
//! notification.
//!
//! `TrafficStats`, `/sys/class/net` reads, `ConnectivityManager` interface
//! lookup, the scheduler and `ProxyNotifier.repost` stay platform glue: the
//! sampler takes counters through closures and reports whether a repost is
//! needed.

use regex::Regex;
use std::sync::OnceLock;

pub const ROOT_IFACE: &str = "xraytun0";
/// `TrafficMeter.IFACE_RE`: interface names accepted for root `cat` / sysfs.
pub const IFACE_RE: &str = r"^[A-Za-z0-9_.:-]{1,15}$";
pub const PERIOD_MS: u64 = 1000;
pub const ROOT_CAT_EVERY: u64 = 2;
pub const ROOT_CAT_TIMEOUT_MS: u64 = 5000;

fn iface_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(IFACE_RE).expect("valid IFACE_RE"))
}

/// Whether `iface` is safe to put into the sysfs path / root `cat` command.
pub fn iface_valid(iface: &str) -> bool {
    iface_re().is_match(iface)
}

/// `/sys/class/net/<iface>/statistics/<name>`, or `None` for an invalid name.
pub fn sysfs_path(iface: &str, name: &str) -> Option<String> {
    if iface_valid(iface) {
        Some(format!("/sys/class/net/{iface}/statistics/{name}"))
    } else {
        None
    }
}

/// The root command of `rootCat` for a validated interface.
pub fn root_cat_command(iface: &str) -> Option<String> {
    if !iface_valid(iface) {
        return None;
    }
    let base = format!("/sys/class/net/{iface}/statistics");
    Some(format!("cat {base}/tx_bytes {base}/rx_bytes 2>/dev/null"))
}

/// `rootCat` output: two whitespace-separated integers `tx rx`.
pub fn parse_root_cat_output(text: &str) -> Option<(i64, i64)> {
    let parts: Vec<&str> = text.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }
    Some((parts[0].parse().ok()?, parts[1].parse().ok()?))
}

/// A single sysfs counter line (`Long.parseLong(trim)`), `None` on failure.
pub fn parse_sysfs_counter(line: Option<&str>) -> Option<i64> {
    line?.trim().parse().ok()
}

/// `TrafficMeter.counters` fallback: the `TrafficStats` pair when both
/// values are non-negative, else the sysfs pair when both are non-negative.
pub fn pick_counters(
    traffic_stats: Option<(i64, i64)>,
    sysfs: Option<(i64, i64)>,
) -> Option<(i64, i64)> {
    if let Some((tx, rx)) = traffic_stats {
        if tx >= 0 && rx >= 0 {
            return Some((tx, rx));
        }
    }
    match sysfs {
        Some((tx, rx)) if tx >= 0 && rx >= 0 => Some((tx, rx)),
        _ => None,
    }
}

fn round_half_up(n: f64, decimals: usize) -> f64 {
    let scale = 10f64.powi(decimals as i32);
    (n * scale + 0.5).floor() / scale
}

fn fmt_fixed(n: f64, decimals: usize) -> String {
    format!("{:.*}", decimals, round_half_up(n, decimals))
}

/// `TrafficMeter.bytes`: `B`, `KB`, `MB`, `GB`, `TB` with Java `String.format`
/// precision (`%.0f` for bytes, `%.0f` >= 100, `%.1f` >= 10, `%.2f` else),
/// negative and NaN inputs become 0.
pub fn bytes(n: f64) -> String {
    let mut n = if n < 0.0 || n.is_nan() { 0.0 } else { n };
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut i = 0;
    while n >= 1024.0 && i < units.len() - 1 {
        n /= 1024.0;
        i += 1;
    }
    if i == 0 || n >= 100.0 {
        format!("{} {}", fmt_fixed(n, 0), units[i])
    } else if n >= 10.0 {
        format!("{} {}", fmt_fixed(n, 1), units[i])
    } else {
        format!("{} {}", fmt_fixed(n, 2), units[i])
    }
}

/// `TrafficMeter.rate`.
pub fn rate(bps: f64) -> String {
    format!("{}/s", bytes(bps))
}

/// What the notification needs to know after one sampler tick.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TickResult {
    /// `ProxyNotifier.repost(c)` would be called: the line/totals changed.
    pub repost: bool,
    /// `true` when the sample was taken through the root `cat` fallback.
    pub used_root_cat: bool,
}

/// The sampler state, touched only by the sampler thread in Java.
#[derive(Debug, Clone)]
pub struct MeterState {
    pub line: String,
    pub totals: String,
    last_iface: String,
    prev_t: i64,
    prev_tx: i64,
    prev_rx: i64,
    base_tx: i64,
    base_rx: i64,
    tick: u64,
    root_cat_only: bool,
}

impl Default for MeterState {
    fn default() -> Self {
        Self {
            line: String::new(),
            totals: String::new(),
            last_iface: String::new(),
            prev_t: 0,
            prev_tx: -1,
            prev_rx: -1,
            base_tx: 0,
            base_rx: 0,
            tick: 0,
            root_cat_only: false,
        }
    }
}

impl MeterState {
    /// `resetState`: fresh start (first `start`).
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// `clearSamples`: no interface or no counters. Returns `true` when a
    /// previous line was visible (needs a repost).
    fn clear_samples(&mut self) -> bool {
        self.prev_tx = -1;
        self.prev_rx = -1;
        self.last_iface.clear();
        if !self.line.is_empty() {
            self.line.clear();
            self.totals.clear();
            return true;
        }
        false
    }

    /// One sampler tick of `TrafficMeter.sample`.
    ///
    /// * `iface`: VPN interface name (non-root) or [`ROOT_IFACE`] (root);
    ///   `None` = no VPN network yet / anymore.
    /// * `counters`: `{tx, rx}` through `TrafficStats`/sysfs, `None` unavailable.
    /// * `root_cat`: root `cat` fallback, only called when `!non_root` and
    ///   `counters` failed (every [`ROOT_CAT_EVERY`]-th tick at most).
    pub fn sample<C, R>(
        &mut self,
        non_root: bool,
        iface: Option<&str>,
        mut counters: C,
        mut root_cat: R,
        now_ms: i64,
    ) -> TickResult
    where
        C: FnMut(&str) -> Option<(i64, i64)>,
        R: FnMut(&str) -> Option<(i64, i64)>,
    {
        let Some(iface) = iface else {
            return TickResult {
                repost: self.clear_samples(),
                used_root_cat: false,
            };
        };
        let mut v = if self.root_cat_only {
            None
        } else {
            counters(iface)
        };
        let mut used_root_cat = false;
        if v.is_none() && !non_root {
            self.root_cat_only = true;
            let t = self.tick;
            self.tick = self.tick.wrapping_add(1);
            if t % ROOT_CAT_EVERY != 0 {
                return TickResult::default();
            }
            v = root_cat(iface);
            used_root_cat = true;
        }
        let Some((tx, rx)) = v else {
            return TickResult {
                repost: self.clear_samples(),
                used_root_cat,
            };
        };
        if iface != self.last_iface || self.prev_tx < 0 || tx < self.prev_tx || rx < self.prev_rx {
            // new interface, or the counters restarted (tun re-created): start a new baseline
            if iface != self.last_iface || self.prev_tx < 0 {
                self.base_tx = tx;
                self.base_rx = rx;
            } else {
                self.base_tx = 0;
                self.base_rx = 0;
            }
            self.last_iface = iface.to_string();
            self.prev_t = now_ms;
            self.prev_tx = tx;
            self.prev_rx = rx;
            return TickResult {
                repost: false,
                used_root_cat,
            };
        }
        let dt = (now_ms - self.prev_t) as f64 / 1000.0;
        if dt <= 0.0 {
            return TickResult {
                repost: false,
                used_root_cat,
            };
        }
        let up = (tx - self.prev_tx) as f64 / dt;
        let down = (rx - self.prev_rx) as f64 / dt;
        self.prev_t = now_ms;
        self.prev_tx = tx;
        self.prev_rx = rx;
        self.line = format!("↑ {}   ↓ {}", rate(up), rate(down));
        self.totals = format!(
            "Σ ↑ {}   ↓ {}",
            bytes((tx - self.base_tx) as f64),
            bytes((rx - self.base_rx) as f64)
        );
        TickResult {
            repost: true,
            used_root_cat,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_and_rate_match_java_formatting() {
        assert_eq!(bytes(0.0), "0 B");
        assert_eq!(bytes(512.0), "512 B");
        assert_eq!(bytes(1023.0), "1023 B");
        assert_eq!(bytes(1024.0), "1.00 KB");
        assert_eq!(bytes(1536.0), "1.50 KB");
        assert_eq!(bytes(10.0 * 1024.0), "10.0 KB");
        // 99.99 is below 100, so Java picks "%.1f" and String.format prints "100.0".
        assert_eq!(bytes(99.99 * 1024.0), "100.0 KB");
        assert_eq!(bytes(100.0 * 1024.0), "100 KB");
        assert_eq!(bytes(1024.0 * 1024.0), "1.00 MB");
        assert_eq!(bytes(3.1 * 1024.0 * 1024.0), "3.10 MB");
        assert_eq!(bytes(1024.0_f64.powi(4) * 2.0), "2.00 TB");
        assert_eq!(bytes(-5.0), "0 B");
        assert_eq!(bytes(f64::NAN), "0 B");
        // Java HALF_UP rounding: 2.5 -> 3, 1.005 -> 1.00 (binary 1.00499...)
        assert_eq!(bytes(2.5), "3 B");
        assert_eq!(bytes(1.005 * 1024.0), "1.00 KB");
        assert_eq!(bytes(1.25 * 1024.0), "1.25 KB");
        assert_eq!(rate(2048.0), "2.00 KB/s");
    }

    #[test]
    fn root_cat_and_counter_helpers() {
        assert_eq!(parse_root_cat_output(" 123 456 \n"), Some((123, 456)));
        assert_eq!(parse_root_cat_output("1 2 3"), Some((1, 2)));
        assert_eq!(parse_root_cat_output("12"), None);
        assert_eq!(parse_root_cat_output("x 2"), None);
        assert_eq!(parse_root_cat_output(""), None);
        assert_eq!(parse_root_cat_output("1 x"), None);

        assert_eq!(parse_sysfs_counter(Some(" 42\n")), Some(42));
        assert_eq!(parse_sysfs_counter(Some("")), None);
        assert_eq!(parse_sysfs_counter(Some("-1")), Some(-1));
        assert_eq!(parse_sysfs_counter(Some("4x")), None);
        assert_eq!(parse_sysfs_counter(None), None);

        assert_eq!(pick_counters(Some((1, 2)), Some((3, 4))), Some((1, 2)));
        assert_eq!(pick_counters(Some((1, -1)), Some((3, 4))), Some((3, 4)));
        assert_eq!(pick_counters(Some((-1, -1)), Some((-1, 4))), None);
        assert_eq!(pick_counters(None, None), None);
    }

    #[test]
    fn iface_validation_and_paths() {
        for ok in ["xraytun0", "tun0", "wlan0", "rmnet_data0", "a.b:c-d_e"] {
            assert!(iface_valid(ok), "{ok}");
        }
        for bad in [
            "",
            "a b",
            "tun0;reboot",
            "0123456789abcdef",
            "a/b",
            "tun0\n",
        ] {
            assert!(!iface_valid(bad), "{bad}");
        }
        assert_eq!(
            sysfs_path("tun0", "tx_bytes").as_deref(),
            Some("/sys/class/net/tun0/statistics/tx_bytes")
        );
        assert_eq!(sysfs_path("tun0;id", "tx_bytes"), None);
        assert_eq!(
            root_cat_command("xraytun0").as_deref(),
            Some("cat /sys/class/net/xraytun0/statistics/tx_bytes /sys/class/net/xraytun0/statistics/rx_bytes 2>/dev/null")
        );
        assert_eq!(root_cat_command("bad name"), None);
    }

    #[test]
    fn sampler_baseline_rates_totals_and_clears() {
        let mut m = MeterState::default();
        let none = |_: &str| None;
        // First sample on an interface only sets the baseline.
        let r = m.sample(
            false,
            Some("xraytun0"),
            |_| Some((1000, 5000)),
            none,
            10_000,
        );
        assert!(!r.repost);
        assert_eq!(m.line, "");
        assert_eq!(m.totals, "");

        // +1024 tx, +5120 rx over 1 s.
        let r = m.sample(
            false,
            Some("xraytun0"),
            |_| Some((2024, 10120)),
            none,
            11_000,
        );
        assert!(r.repost);
        assert_eq!(m.line, "↑ 1.00 KB/s   ↓ 5.00 KB/s");
        assert_eq!(m.totals, "Σ ↑ 1.00 KB   ↓ 5.00 KB");

        // dt <= 0 is ignored, counters are not advanced.
        let r = m.sample(
            false,
            Some("xraytun0"),
            |_| Some((9999, 9999)),
            none,
            11_000,
        );
        assert!(!r.repost);
        assert_eq!(m.line, "↑ 1.00 KB/s   ↓ 5.00 KB/s");

        // Interface change resets the baseline.
        let r = m.sample(true, Some("tun0"), |_| Some((10, 20)), none, 12_000);
        assert!(!r.repost);
        let r = m.sample(
            true,
            Some("tun0"),
            |_| Some((10 + 512, 20 + 1024)),
            none,
            13_000,
        );
        assert!(r.repost);
        assert_eq!(m.line, "↑ 512 B/s   ↓ 1.00 KB/s");
        assert_eq!(m.totals, "Σ ↑ 512 B   ↓ 1.00 KB");

        // Counters going backwards on the same interface: totals start at zero.
        let r = m.sample(true, Some("tun0"), |_| Some((100, 200)), none, 14_000);
        assert!(!r.repost);
        let r = m.sample(
            true,
            Some("tun0"),
            |_| Some((100 + 2048, 200)),
            none,
            15_000,
        );
        assert!(r.repost);
        assert_eq!(m.line, "↑ 2.00 KB/s   ↓ 0 B/s");
        // After a counter reset the totals baseline is 0, so the new counter value counts.
        // 2148 B from the zeroed baseline: 2148 / 1024 = 2.098 -> "2.10 KB".
        assert_eq!(m.totals, "Σ ↑ 2.10 KB   ↓ 200 B");

        // No interface: line cleared, repost once; clearing again is quiet.
        let r = m.sample(true, None, |_| None, none, 16_000);
        assert!(r.repost);
        assert_eq!(m.line, "");
        assert_eq!(m.totals, "");
        let r = m.sample(true, None, |_| None, none, 17_000);
        assert!(!r.repost);

        // Counters unavailable on non-root: also cleared (already empty).
        let r = m.sample(true, Some("tun0"), |_| None, none, 18_000);
        assert!(!r.repost);
    }

    #[test]
    fn sampler_root_cat_fallback_runs_every_second_tick() {
        use std::cell::Cell;
        let mut m = MeterState::default();
        let calls = Cell::new(0usize);
        let counters = |_: &str| None;
        // tick 0: tries counters (fails), rootCatOnly=true, tick 0 % 2 == 0 -> root cat.
        let mut root_cat = |iface: &str| {
            calls.set(calls.get() + 1);
            assert_eq!(iface, ROOT_IFACE);
            Some((100, 100))
        };
        let r = m.sample(false, Some(ROOT_IFACE), counters, &mut root_cat, 1_000);
        assert!(r.used_root_cat);
        assert!(!r.repost);
        assert_eq!(calls.get(), 1);

        // tick 1: skipped (tick 1 % 2 != 0), then tick becomes 2.
        let r = m.sample(false, Some(ROOT_IFACE), counters, &mut root_cat, 2_000);
        assert_eq!(r, TickResult::default());
        assert_eq!(calls.get(), 1);

        // tick 2: root cat again -> second sample produces the line.
        let mut root_cat = |_: &str| {
            calls.set(calls.get() + 1);
            Some((100 + 4096, 100))
        };
        let r = m.sample(false, Some(ROOT_IFACE), counters, &mut root_cat, 3_000);
        assert!(r.repost);
        assert!(r.used_root_cat);
        // Two seconds passed since the baseline (tick 1 was skipped): 4096 B / 2 s.
        assert_eq!(m.line, "↑ 2.00 KB/s   ↓ 0 B/s");
        assert_eq!(m.totals, "Σ ↑ 4.00 KB   ↓ 0 B");
        assert_eq!(calls.get(), 2);

        // Once rootCatOnly is set, counters() is never consulted again.
        let counter_calls = Cell::new(0usize);
        let mut counters2 = |_: &str| {
            counter_calls.set(counter_calls.get() + 1);
            Some((1, 1))
        };
        // Cloned at tick 3: the next tick is odd and skipped without calling
        // root cat or counters.
        let mut fail_cat = |_: &str| None;
        let mut m2 = m.clone();
        let r = m2.sample(
            false,
            Some(ROOT_IFACE),
            &mut counters2,
            &mut fail_cat,
            4_000,
        );
        assert!(!r.repost);
        assert_eq!(m2.line, "↑ 2.00 KB/s   ↓ 0 B/s");
        assert_eq!(counter_calls.get(), 0);
        // Tick 4: root cat returns None -> the previous line is cleared.
        let r = m2.sample(
            false,
            Some(ROOT_IFACE),
            &mut counters2,
            &mut fail_cat,
            5_000,
        );
        assert!(r.repost, "line from before is cleared when root cat fails");
        assert_eq!(m2.line, "");
        assert_eq!(counter_calls.get(), 0);
    }
}
