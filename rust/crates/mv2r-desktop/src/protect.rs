//! Keeps incoming connections (SSH, this panel) off the TUN (`protect_linux.go`
//! / `protect_other.go`): replies from the machine's own addresses are routed
//! by a copy of the physical default route, not by Xray's /1 routes.
//!
//! On Linux this installs `ip rule` / `ip route` entries before Xray starts
//! and refreshes them every 5 seconds while it runs. Everywhere else (and in
//! tests of the pure plan builder) the OS integration is a no-op.

use serde_json::{Map, Value};
use std::collections::HashMap;

pub const PREF_LOCAL: &str = "8970";
pub const PREF_DEFAULT: &str = "8971";
pub const PREF_FWD_LAN: &str = "8972";
pub const PREF_FWD: &str = "8973";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpRoute {
    pub dev: String,
    pub gateway: String,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpAddrInfo {
    pub local: String,
    pub scope: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpLink {
    pub ifindex: i64,
    pub ifname: String,
    pub addr_info: Vec<IpAddrInfo>,
}

fn field<'a>(m: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    m.get(name).or_else(|| {
        m.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    })
}

fn unmarshal_type(kind: &str, typ: &str) -> String {
    format!("json: cannot unmarshal {kind} into Go value of type {typ}")
}

fn str_field(m: &Map<String, Value>, name: &str, typ: &str) -> Result<String, String> {
    match field(m, name) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(other) => Err(unmarshal_type(&kind_of(other), typ)),
    }
}

fn str_array_field(m: &Map<String, Value>, name: &str, typ: &str) -> Result<Vec<String>, String> {
    match field(m, name) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Null => out.push(String::new()),
                    Value::String(s) => out.push(s.clone()),
                    other => return Err(unmarshal_type(&kind_of(other), typ)),
                }
            }
            Ok(out)
        }
        Some(other) => Err(unmarshal_type(&kind_of(other), typ)),
    }
}

fn kind_of(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(_) => "bool".into(),
        Value::Number(_) => "number".into(),
        Value::String(_) => "string".into(),
        Value::Array(_) => "array".into(),
        Value::Object(_) => "object".into(),
    }
}

/// Parses `ip -j -4/-6 route show default table main` JSON output.
pub fn parse_routes(b: &[u8]) -> Result<Vec<IpRoute>, String> {
    let v: Value = serde_json::from_slice(b).map_err(|e| e.to_string())?;
    match v {
        Value::Null => Ok(Vec::new()),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Value::Object(m) = item else {
                    return Err(unmarshal_type(&kind_of(&item), "main.ipRoute"));
                };
                out.push(IpRoute {
                    dev: str_field(&m, "dev", "string")?,
                    gateway: str_field(&m, "gateway", "string")?,
                    flags: str_array_field(&m, "flags", "string")?,
                });
            }
            Ok(out)
        }
        other => Err(unmarshal_type(&kind_of(&other), "[]main.ipRoute")),
    }
}

/// Parses `ip -j -4/-6 addr show` JSON output.
pub fn parse_links(b: &[u8]) -> Result<Vec<IpLink>, String> {
    let v: Value = serde_json::from_slice(b).map_err(|e| e.to_string())?;
    match v {
        Value::Null => Ok(Vec::new()),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Value::Object(m) = item else {
                    return Err(unmarshal_type(&kind_of(&item), "main.ipLink"));
                };
                let ifindex = match field(&m, "ifindex") {
                    None | Some(Value::Null) => 0,
                    Some(Value::Number(n)) => {
                        n.as_i64().ok_or_else(|| unmarshal_type("number", "int"))?
                    }
                    Some(other) => return Err(unmarshal_type(&kind_of(other), "int")),
                };
                let ifname = str_field(&m, "ifname", "string")?;
                let mut addr_info = Vec::new();
                match field(&m, "addr_info") {
                    None | Some(Value::Null) => {}
                    Some(Value::Array(addrs)) => {
                        for a in addrs {
                            let Value::Object(am) = a else {
                                return Err(unmarshal_type(
                                    &kind_of(a),
                                    "struct { Local string; Scope string }",
                                ));
                            };
                            addr_info.push(IpAddrInfo {
                                local: str_field(am, "local", "string")?,
                                scope: str_field(am, "scope", "string")?,
                            });
                        }
                    }
                    Some(other) => {
                        return Err(unmarshal_type(
                            &kind_of(other),
                            "[]struct { Local string; Scope string }",
                        ))
                    }
                }
                out.push(IpLink {
                    ifindex,
                    ifname,
                    addr_info,
                });
            }
            Ok(out)
        }
        other => Err(unmarshal_type(&kind_of(&other), "[]main.ipLink")),
    }
}

/// `forwardBypass`: keeps traffic this machine only routes (hotspot clients,
/// containers, VMs) off the TUN: connected and specific routes first, then the
/// physical default route.
pub fn forward_bypass(fam: &str, table: &str) -> Vec<Vec<String>> {
    vec![
        vec![
            fam.into(),
            "rule".into(),
            "add".into(),
            "not".into(),
            "iif".into(),
            "lo".into(),
            "lookup".into(),
            "main".into(),
            "suppress_prefixlength".into(),
            "1".into(),
            "pref".into(),
            PREF_FWD_LAN.into(),
        ],
        vec![
            fam.into(),
            "rule".into(),
            "add".into(),
            "not".into(),
            "iif".into(),
            "lo".into(),
            "lookup".into(),
            table.into(),
            "pref".into(),
            PREF_FWD.into(),
        ],
    ]
}

/// Builds the ip commands needed for the current addresses and default routes
/// for each address family (`build_plan` is the pure core of `plan`).
pub fn build_plan(
    allow_tether: bool,
    tun_name: &str,
    families: &[(&str, &[IpRoute], &[IpLink])],
) -> Vec<Vec<String>> {
    let mut cmds: Vec<Vec<String>> = Vec::new();
    for (fam, routes, links) in families {
        let mut index: HashMap<String, i64> = HashMap::new();
        for l in links.iter() {
            index.insert(l.ifname.clone(), l.ifindex);
        }
        let mut tables: HashMap<String, String> = HashMap::new(); // device -> table, first (best metric) route wins
        let mut first = String::new();
        for r in routes.iter() {
            if r.dev == tun_name || tables.contains_key(&r.dev) {
                continue;
            }
            let idx = index.get(&r.dev).copied().unwrap_or(0);
            let t = (8970 + idx).to_string();
            let mut c = vec![
                (*fam).to_string(),
                "route".into(),
                "replace".into(),
                "default".into(),
            ];
            if !r.gateway.is_empty() {
                c.push("via".into());
                c.push(r.gateway.clone());
            }
            c.push("dev".into());
            c.push(r.dev.clone());
            c.push("table".into());
            c.push(t.clone());
            if r.flags.iter().any(|f| f == "onlink") {
                c.push("onlink".into());
            }
            cmds.push(c);
            tables.insert(r.dev.clone(), t.clone());
            if first.is_empty() {
                first = t;
            }
        }
        if !allow_tether && !first.is_empty() {
            cmds.extend(forward_bypass(fam, &first));
        }
        for l in links.iter() {
            for a in l.addr_info.iter() {
                let t = tables
                    .get(&l.ifname)
                    .cloned()
                    .unwrap_or_else(|| first.clone());
                if l.ifname == tun_name || a.scope != "global" || t.is_empty() {
                    continue;
                }
                cmds.push(vec![
                    (*fam).to_string(),
                    "rule".into(),
                    "add".into(),
                    "from".into(),
                    a.local.clone(),
                    "lookup".into(),
                    "main".into(),
                    "suppress_prefixlength".into(),
                    "1".into(),
                    "pref".into(),
                    PREF_LOCAL.into(),
                ]);
                cmds.push(vec![
                    (*fam).to_string(),
                    "rule".into(),
                    "add".into(),
                    "from".into(),
                    a.local.clone(),
                    "lookup".into(),
                    t.clone(),
                    "pref".into(),
                    PREF_DEFAULT.into(),
                ]);
            }
        }
    }
    cmds
}

/// Go's `fmt.Sprint([][]string)` used as the plan signature.
pub fn plan_signature(cmds: &[Vec<String>]) -> String {
    let mut s = String::from("[");
    for (i, c) in cmds.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push('[');
        s.push_str(&c.join(" "));
        s.push(']');
    }
    s.push(']');
    s
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use crate::engine::read_settings;
    use crate::net::TUN_NAME;
    use crate::paths::Paths;
    use std::process::Command;
    use std::sync::mpsc::{self, RecvTimeoutError, Sender};
    use std::sync::{LazyLock, Mutex};
    use std::time::Duration;

    #[derive(Default)]
    struct ProtState {
        sig: String,
        stop: Option<Sender<()>>,
    }

    static PROT: LazyLock<Mutex<ProtState>> = LazyLock::new(|| Mutex::new(ProtState::default()));

    fn ip_json(args: &[&str]) -> Result<Vec<u8>, String> {
        let wrap = |e: String| format!("ip [{}]: {e}", args.join(" "));
        let out = Command::new("ip")
            .arg("-j")
            .args(args)
            .output()
            .map_err(|e| wrap(e.to_string()))?;
        if !out.status.success() {
            return Err(wrap(format!(
                "exit status {}",
                out.status.code().unwrap_or(-1)
            )));
        }
        Ok(out.stdout)
    }

    fn ip_run(args: &[String]) -> Result<(), String> {
        match Command::new("ip").args(args).output() {
            Ok(out) if out.status.success() => Ok(()),
            Ok(out) => {
                let mut combined = out.stdout;
                combined.extend_from_slice(&out.stderr);
                Err(format!(
                    "ip [{}]: {}",
                    args.join(" "),
                    String::from_utf8_lossy(&combined)
                ))
            }
            Err(_) => Err(format!("ip [{}]: ", args.join(" "))),
        }
    }

    fn plan(allow_tether: bool) -> Result<Vec<Vec<String>>, String> {
        let mut data: Vec<(String, Vec<IpRoute>, Vec<IpLink>)> = Vec::new();
        for fam in ["-4", "-6"] {
            let rb = ip_json(&[fam, "route", "show", "default", "table", "main"])?;
            let routes = parse_routes(&rb)?;
            let lb = ip_json(&[fam, "addr", "show"])?;
            let links = parse_links(&lb)?;
            data.push((fam.to_string(), routes, links));
        }
        let refs: Vec<(&str, &[IpRoute], &[IpLink])> = data
            .iter()
            .map(|(f, r, l)| (f.as_str(), r.as_slice(), l.as_slice()))
            .collect();
        Ok(build_plan(allow_tether, TUN_NAME, &refs))
    }

    fn clear_rules() {
        for fam in ["-4", "-6"] {
            for pref in [PREF_LOCAL, PREF_DEFAULT, PREF_FWD_LAN, PREF_FWD] {
                let mut i = 0;
                while i < 256 {
                    let args: Vec<String> = vec![
                        fam.into(),
                        "rule".into(),
                        "del".into(),
                        "pref".into(),
                        pref.into(),
                    ];
                    if ip_run(&args).is_err() {
                        break;
                    }
                    i += 1;
                }
            }
        }
    }

    fn apply_rules(paths: &Paths) -> Result<(), String> {
        let mut st = PROT.lock().unwrap_or_else(|e| e.into_inner());
        let settings = read_settings(paths);
        let allow = match settings.get("allowTether") {
            Some(Value::Bool(b)) => *b,
            _ => false,
        };
        let set = matches!(settings.get("allowTether"), Some(Value::Bool(_)));
        let cmds = plan(allow || !set)?; // on by default
        let sig = plan_signature(&cmds);
        if sig != st.sig {
            clear_rules();
            for c in &cmds {
                ip_run(c)?;
            }
            st.sig = sig;
        }
        Ok(())
    }

    /// `protectOn` must succeed before Xray takes the default route.
    pub fn protect_on(paths: &Paths) -> Result<(), String> {
        protect_off();
        if let Err(e) = apply_rules(paths) {
            protect_off();
            return Err(format!("cannot protect incoming connections: {e}"));
        }
        let (tx, rx) = mpsc::channel::<()>();
        PROT.lock().unwrap_or_else(|e| e.into_inner()).stop = Some(tx);
        let paths = paths.clone();
        std::thread::spawn(move || loop {
            // Addresses and gateways change (DHCP, reconnect).
            match rx.recv_timeout(Duration::from_secs(5)) {
                Err(RecvTimeoutError::Timeout) => {
                    let _ = apply_rules(&paths);
                }
                _ => break,
            }
        });
        Ok(())
    }

    pub fn protect_off() {
        let mut st = PROT.lock().unwrap_or_else(|e| e.into_inner());
        st.stop.take();
        clear_rules();
        st.sig.clear();
    }
}

#[cfg(target_os = "linux")]
pub use platform::{protect_off, protect_on};

#[cfg(not(target_os = "linux"))]
pub fn protect_on(_paths: &crate::paths::Paths) -> Result<(), String> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn protect_off() {}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_routes_and_links_json() {
        let routes = parse_routes(
            br#"[{"dst":"default","gateway":"192.168.1.1","dev":"eth0","protocol":"dhcp","metric":100,"flags":[]},
                 {"dst":"default","dev":"wlan0","flags":["onlink","linkdown"]}]"#,
        )
        .unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].dev, "eth0");
        assert_eq!(routes[0].gateway, "192.168.1.1");
        assert!(routes[0].flags.is_empty());
        assert_eq!(routes[1].gateway, "");
        assert_eq!(routes[1].flags, vec!["onlink", "linkdown"]);
        assert_eq!(parse_routes(b"null").unwrap(), Vec::new());
        assert!(parse_routes(b"{}").is_err());
        assert!(parse_routes(b"not json").is_err());

        let links = parse_links(
            br#"[{"ifindex":2,"ifname":"eth0","flags":["BROADCAST"]},
                 {"ifindex":3,"ifname":"lo","addr_info":[{"family":"inet","local":"127.0.0.1","scope":"host"}]}]"#,
        )
        .unwrap();
        assert_eq!(links[0].ifindex, 2);
        assert_eq!(links[0].ifname, "eth0");
        assert!(links[0].addr_info.is_empty());
        assert_eq!(links[1].addr_info[0].local, "127.0.0.1");
        assert_eq!(links[1].addr_info[0].scope, "host");
        assert!(parse_links(b"[]").is_ok());
    }

    #[test]
    fn plan_routes_rules_and_tether_bypass() {
        let routes4 = vec![
            IpRoute {
                dev: "xraytun0".into(),
                gateway: "198.18.0.1".into(),
                flags: vec![],
            },
            IpRoute {
                dev: "eth0".into(),
                gateway: "192.168.1.1".into(),
                flags: vec![],
            },
            IpRoute {
                dev: "eth0".into(),
                gateway: "10.9.9.9".into(),
                flags: vec![],
            },
            IpRoute {
                dev: "wlan0".into(),
                gateway: String::new(),
                flags: vec!["onlink".into()],
            },
        ];
        let links4 = vec![
            IpLink {
                ifindex: 2,
                ifname: "eth0".into(),
                addr_info: vec![
                    IpAddrInfo {
                        local: "192.168.1.5".into(),
                        scope: "global".into(),
                    },
                    IpAddrInfo {
                        local: "169.254.1.2".into(),
                        scope: "link".into(),
                    },
                ],
            },
            IpLink {
                ifindex: 3,
                ifname: "wlan0".into(),
                addr_info: vec![IpAddrInfo {
                    local: "10.0.0.5".into(),
                    scope: "global".into(),
                }],
            },
            IpLink {
                ifindex: 4,
                ifname: "xraytun0".into(),
                addr_info: vec![IpAddrInfo {
                    local: "198.18.0.1".into(),
                    scope: "global".into(),
                }],
            },
        ];
        let fams = [("-4", routes4.as_slice(), links4.as_slice())];

        let with_tether = build_plan(true, "xraytun0", &fams);
        assert_eq!(
            with_tether,
            vec![
                cmd(&[
                    "-4",
                    "route",
                    "replace",
                    "default",
                    "via",
                    "192.168.1.1",
                    "dev",
                    "eth0",
                    "table",
                    "8972"
                ]),
                cmd(&[
                    "-4", "route", "replace", "default", "dev", "wlan0", "table", "8973", "onlink"
                ]),
                cmd(&[
                    "-4",
                    "rule",
                    "add",
                    "from",
                    "192.168.1.5",
                    "lookup",
                    "main",
                    "suppress_prefixlength",
                    "1",
                    "pref",
                    "8970"
                ]),
                cmd(&[
                    "-4",
                    "rule",
                    "add",
                    "from",
                    "192.168.1.5",
                    "lookup",
                    "8972",
                    "pref",
                    "8971"
                ]),
                cmd(&[
                    "-4",
                    "rule",
                    "add",
                    "from",
                    "10.0.0.5",
                    "lookup",
                    "main",
                    "suppress_prefixlength",
                    "1",
                    "pref",
                    "8970"
                ]),
                cmd(&["-4", "rule", "add", "from", "10.0.0.5", "lookup", "8973", "pref", "8971"]),
            ]
        );

        let no_tether = build_plan(false, "xraytun0", &fams);
        assert_eq!(
            &no_tether[2..4],
            &[
                cmd(&[
                    "-4",
                    "rule",
                    "add",
                    "not",
                    "iif",
                    "lo",
                    "lookup",
                    "main",
                    "suppress_prefixlength",
                    "1",
                    "pref",
                    "8972"
                ]),
                cmd(&["-4", "rule", "add", "not", "iif", "lo", "lookup", "8972", "pref", "8973"]),
            ]
        );
        assert_eq!(no_tether.len(), with_tether.len() + 2);

        // Only the TUN route: nothing to do, even with global addresses.
        let tun_only_routes = vec![IpRoute {
            dev: "xraytun0".into(),
            gateway: "198.18.0.1".into(),
            flags: vec![],
        }];
        let tun_only_fams = [("-4", tun_only_routes.as_slice(), links4.as_slice())];
        assert!(build_plan(false, "xraytun0", &tun_only_fams).is_empty());

        // An address on a link with no default route table and no `first` is skipped.
        let no_routes: &[IpRoute] = &[];
        let bare_fams = [("-6", no_routes, links4.as_slice())];
        assert!(build_plan(false, "xraytun0", &bare_fams).is_empty());
    }

    #[test]
    fn plan_signature_matches_go_sprint() {
        let cmds = vec![cmd(&["-4", "rule", "add"]), cmd(&["-6", "rule", "del"])];
        assert_eq!(plan_signature(&cmds), "[[-4 rule add] [-6 rule del]]");
        assert_eq!(plan_signature(&[]), "[]");
    }
}
