//! Pure logic of `ProxyNotifier.java` and the notification parts of
//! `TrafficMeter.java`: channel/notification ids, node-name sanitising,
//! title/collapsed/big-text composition for the "proxy is active"
//! notification (node, standby, external session, opt-in speed lines) and the
//! exact strings from `app/src/main/res/values/strings.xml`.
//!
//! The Android framework side (Notification.Builder, channels, pending
//! intents, the traffic sampler) lives in the generated shim and reads the
//! content computed here through the `notifContent` JNI entry point.

use crate::external_nodes::java_trim;
use serde_json::{json, Value};

/// `ProxyNotifier.CHANNEL`.
pub const CHANNEL: &str = "mv_vpn";
/// `ProxyNotifier.NOTIF_ID`.
pub const NOTIF_ID: i32 = 1;
/// `ProxyNotifier.ACTION_STOP`.
pub const ACTION_STOP: &str = "com.huskydg.magicv2ray.STOP_PROXY";
/// `ProxyNotifier.PREFS`.
pub const PREFS: &str = "proxy_state";
/// `ProxyNotifier.K_NODE` / `K_TRAFFIC` / `asked_notif` / `asked_battery`.
pub const K_NODE: &str = "node";
pub const K_TRAFFIC: &str = "notif_traffic";
pub const K_ASKED_NOTIF: &str = "asked_notif";
pub const K_ASKED_BATTERY: &str = "asked_battery";
/// `ProxyNotifier.MAX_NAME`.
pub const MAX_NAME: usize = 120;
/// `ProxyNotifier.REQ_NOTIF`.
pub const REQ_NOTIF: i32 = 3;
/// `R.string.vpn_channel`.
pub const CHANNEL_NAME: &str = "Proxy status";

// strings.xml (`values/strings.xml`)
pub const TITLE_ON: &str = "Proxy is active";
pub const TITLE_PAUSED: &str = "Proxy paused";
pub const NODE_PREFIX: &str = "Node: ";
pub const STOP_LABEL: &str = "Turn off proxy";
pub const VPN_TEXT: &str = "Xray is running (VpnService)";
pub const VPN_PAUSED: &str = "VPN connected, proxy paused on this network";
pub const EXT_TITLE_PREFIX: &str = "RUNNING - ";
pub const EXT_TEXT: &str = "Connected by an external app";
pub const EXT_TEXT_FROM_PREFIX: &str = "Requested by ";
pub const EXT_STOP_LABEL: &str = "Disconnect";

/// `ProxyNotifier.setNode`: null -> `""`, runs of `\r`/`\n` collapse to one
/// space, trimmed (Java `String.trim`), length capped at [`MAX_NAME`] UTF-16
/// code units with `…` appended when longer.
pub fn sanitize_node(name: Option<&str>) -> String {
    let Some(name) = name else {
        return String::new();
    };
    let mut cleaned = String::with_capacity(name.len());
    let mut in_break = false;
    for c in name.chars() {
        if c == '\r' || c == '\n' {
            if !in_break {
                cleaned.push(' ');
                in_break = true;
            }
        } else {
            in_break = false;
            cleaned.push(c);
        }
    }
    // Java String.trim(): strips leading/trailing chars <= U+0020.
    let trimmed = java_trim(&cleaned);
    let units: Vec<u16> = trimmed.encode_utf16().collect();
    if units.len() > MAX_NAME {
        let mut prefix = String::new();
        for &u in &units[..MAX_NAME] {
            if let Some(c) = char::from_u32(u as u32) {
                prefix.push(c);
            } else {
                // Lone surrogate in the prefix: Java keeps the half code unit;
                // Rust strings cannot represent it, substitute U+FFFD.
                prefix.push('\u{FFFD}');
            }
        }
        prefix.push('…');
        prefix
    } else {
        trimmed.to_string()
    }
}

/// Inputs of `ProxyNotifier.build`.
#[derive(Debug, Clone, Default)]
pub struct NotificationInput {
    /// `ExternalSession.name(c)`: non-empty while an external session runs.
    pub external_name: String,
    /// `ExternalSession.callerLabel(c)`.
    pub caller_label: String,
    /// `ProxyNotifier.node(c)` (already sanitised in storage).
    pub node: String,
    /// VPN up but idle on the unselected network ("Apply proxy on").
    pub standby: bool,
    pub traffic_enabled: bool,
    /// `TrafficMeter.running()`.
    pub meter_running: bool,
    /// `TrafficMeter.line()`.
    pub speed: String,
    /// `TrafficMeter.totals()`.
    pub totals: String,
}

/// The notification texts handed to the Android `Notification.Builder`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NotificationContent {
    pub title: String,
    /// `setContentText`: single-line collapsed text.
    pub content_text: String,
    /// `BigTextStyle().bigText`: expanded text.
    pub big_text: String,
    pub stop_label: String,
    /// True for an external session: the stop button disconnects the session.
    pub external: bool,
    /// The stop action uses the external-session label ("Disconnect").
    pub paused: bool,
    pub traffic: bool,
}

/// `ProxyNotifier.build`: text selection exactly as the Java method composes
/// it from the string resources.
pub fn build_content(input: &NotificationInput) -> NotificationContent {
    let external = !input.external_name.is_empty();
    let paused_line = VPN_PAUSED;
    let (text, title, stop_label) = if external {
        let from = input.caller_label.as_str();
        let mut t = if from.is_empty() {
            EXT_TEXT.to_string()
        } else {
            format!("{EXT_TEXT_FROM_PREFIX}{from}")
        };
        if input.standby {
            t.push('\n');
            t.push_str(paused_line);
        }
        (
            t,
            format!("{EXT_TITLE_PREFIX}{}", input.external_name),
            EXT_STOP_LABEL.to_string(),
        )
    } else {
        let t = if input.node.is_empty() {
            if input.standby {
                paused_line.to_string()
            } else {
                VPN_TEXT.to_string()
            }
        } else {
            let mut s = format!("{NODE_PREFIX}{}", input.node);
            if input.standby {
                s.push('\n');
                s.push_str(paused_line);
            }
            s
        };
        let title = if input.standby {
            TITLE_PAUSED.to_string()
        } else {
            TITLE_ON.to_string()
        };
        (t, title, STOP_LABEL.to_string())
    };

    let mut collapsed = text.replace('\n', " ");
    let mut big_text = text.clone();
    let traffic = input.traffic_enabled && input.meter_running && !input.speed.is_empty();
    if traffic {
        collapsed = format!("{}  ·  {}", input.speed, collapsed);
        big_text = format!("{}\n{}\n{}", input.speed, input.totals, text);
    }
    NotificationContent {
        title,
        content_text: collapsed,
        big_text,
        stop_label,
        external,
        paused: input.standby,
        traffic,
    }
}

/// Extra fields for the Android builder: channel / id / action and the
/// big-text content.
pub fn content_json(input: &NotificationInput) -> Value {
    let c = build_content(input);
    json!({
        "title": c.title,
        "contentText": c.content_text,
        "bigText": c.big_text,
        "stopLabel": c.stop_label,
        "external": c.external,
        "paused": c.paused,
        "traffic": c.traffic,
        "channel": CHANNEL,
        "channelName": CHANNEL_NAME,
        "notifId": NOTIF_ID,
        "actionStop": ACTION_STOP,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_sanitising_matches_proxy_notifier() {
        assert_eq!(sanitize_node(None), "");
        assert_eq!(sanitize_node(Some("")), "");
        assert_eq!(sanitize_node(Some("  Node A  ")), "Node A");
        assert_eq!(sanitize_node(Some("A\r\n\nB\nC")), "A B C");
        assert_eq!(sanitize_node(Some("\n\n x \n")), "x");
        assert_eq!(sanitize_node(Some("a\tb")), "a\tb"); // only CR/LF collapse
        let long = "x".repeat(200);
        let out = sanitize_node(Some(&long));
        assert_eq!(out.chars().count(), MAX_NAME + 1);
        assert!(out.ends_with('…'));
        assert!(out.starts_with(&"x".repeat(MAX_NAME)));
        let exact = "y".repeat(MAX_NAME);
        assert_eq!(sanitize_node(Some(&exact)), exact);
    }

    #[test]
    fn content_without_node_or_external_session() {
        let c = build_content(&NotificationInput::default());
        assert_eq!(c.title, "Proxy is active");
        assert_eq!(c.content_text, "Xray is running (VpnService)");
        assert_eq!(c.big_text, "Xray is running (VpnService)");
        assert_eq!(c.stop_label, "Turn off proxy");
        assert!(!c.external);
        assert!(!c.traffic);

        let standby = NotificationInput {
            standby: true,
            ..Default::default()
        };
        let c = build_content(&standby);
        assert_eq!(c.title, "Proxy paused");
        assert_eq!(
            c.content_text,
            "VPN connected, proxy paused on this network"
        );
        assert_eq!(c.big_text, c.content_text);
        assert!(c.paused);
    }

    #[test]
    fn content_with_node_and_standby_lines() {
        let input = NotificationInput {
            node: "HK 01".into(),
            ..Default::default()
        };
        let c = build_content(&input);
        assert_eq!(c.title, "Proxy is active");
        assert_eq!(c.content_text, "Node: HK 01");
        assert_eq!(c.big_text, "Node: HK 01");
        assert_eq!(c.stop_label, "Turn off proxy");

        let standby = NotificationInput {
            node: "HK 01".into(),
            standby: true,
            ..Default::default()
        };
        let c = build_content(&standby);
        assert_eq!(c.title, "Proxy paused");
        assert_eq!(
            c.content_text,
            "Node: HK 01 VPN connected, proxy paused on this network"
        );
        assert_eq!(
            c.big_text,
            "Node: HK 01\nVPN connected, proxy paused on this network"
        );
    }

    #[test]
    fn content_external_session() {
        let input = NotificationInput {
            external_name: "Session A".into(),
            caller_label: "Browser".into(),
            node: "ignored".into(),
            ..Default::default()
        };
        let c = build_content(&input);
        assert_eq!(c.title, "RUNNING - Session A");
        assert_eq!(c.content_text, "Requested by Browser");
        assert_eq!(c.stop_label, "Disconnect");
        assert!(c.external);
        assert!(!c.paused);

        let mut no_caller = input.clone();
        no_caller.caller_label.clear();
        no_caller.standby = true;
        let c = build_content(&no_caller);
        assert_eq!(
            c.content_text,
            "Connected by an external app VPN connected, proxy paused on this network"
        );
        assert_eq!(
            c.big_text,
            "Connected by an external app\nVPN connected, proxy paused on this network"
        );
    }

    #[test]
    fn traffic_lines_require_enabled_running_and_speed() {
        let base = NotificationInput {
            node: "N".into(),
            traffic_enabled: true,
            meter_running: true,
            speed: "↑ 1.00 KB/s   ↓ 2.00 KB/s".into(),
            totals: "Σ ↑ 1.00 KB   ↓ 2.00 KB".into(),
            ..Default::default()
        };
        let c = build_content(&base);
        assert!(c.traffic);
        assert_eq!(c.content_text, "↑ 1.00 KB/s   ↓ 2.00 KB/s  ·  Node: N");
        assert_eq!(
            c.big_text,
            "↑ 1.00 KB/s   ↓ 2.00 KB/s\nΣ ↑ 1.00 KB   ↓ 2.00 KB\nNode: N"
        );
        let v = content_json(&base);
        assert_eq!(v["channel"], "mv_vpn");
        assert_eq!(v["notifId"], 1);
        assert_eq!(v["actionStop"], "com.huskydg.magicv2ray.STOP_PROXY");
        assert_eq!(v["bigText"], c.big_text);

        // Disabled or not running or empty speed -> no traffic lines.
        let mut off = base.clone();
        off.traffic_enabled = false;
        assert!(!build_content(&off).traffic);
        let mut not_running = base.clone();
        not_running.meter_running = false;
        assert!(!build_content(&not_running).traffic);
        let mut empty = base;
        empty.speed.clear();
        assert!(!build_content(&empty).traffic);
    }
}
