//! Command line parsing compatible with Go's `flag` package (single and
//! double dash forms, `-flag=value`, boolean flags without a value, stopping
//! at the first positional argument, `-h`/`-help`, exit codes 0/2) plus an
//! explicit `-version` flag.

use crate::json::go_quote;
use crate::paths;
use std::path::PathBuf;

/// Version reported by `/api/info` and by `-version` (module.prop version,
/// injected into the Go build with `-X main.version`).
pub const VERSION: &str = "v8.1.3";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub webroot: PathBuf,
    pub data_dir: PathBuf,
    pub xray_bin: PathBuf,
    pub port: i64,
    /// True when `-port` appeared on the command line (explicitly selecting
    /// the loopback WebUI host on Windows, see `ui::select_mode`).
    pub port_explicit: bool,
    /// WebUI listen address (`-listen`, default `127.0.0.1`).
    pub listen: String,
    /// TLS certificate file (`-cert`); plain HTTP unless both `-cert` and
    /// `-key` are set.
    pub cert: String,
    /// TLS key file (`-key`).
    pub key: String,
    /// `-set-password <user>`: set the login user, read the password from
    /// stdin, and exit.
    pub set_password: String,
    pub no_browser: bool,
    pub tray: bool,
    pub version: bool,
    pub help: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Defaults {
    pub webroot: PathBuf,
    pub data_dir: PathBuf,
    pub xray_bin: PathBuf,
    pub port: i64,
}

impl Defaults {
    pub fn from_env() -> Self {
        Self {
            webroot: paths::default_webroot(),
            data_dir: paths::default_data_dir(),
            xray_bin: paths::default_xray_bin(),
            port: 8970,
        }
    }
}

impl Options {
    pub fn from_defaults(d: &Defaults) -> Self {
        Self {
            webroot: d.webroot.clone(),
            data_dir: d.data_dir.clone(),
            xray_bin: d.xray_bin.clone(),
            port: d.port,
            port_explicit: false,
            listen: "127.0.0.1".to_string(),
            cert: String::new(),
            key: String::new(),
            set_password: String::new(),
            no_browser: false,
            tray: false,
            version: false,
            help: false,
        }
    }

    /// `net.JoinHostPort(listen, port)`.
    pub fn host_port(&self) -> String {
        crate::net::join_host_port(&self.listen, &self.port.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    /// Print to stderr and exit 0 (Go's `flag.ErrHelp` path).
    Help(String),
    /// Print to stdout and exit 0.
    Version(String),
    /// Print to stderr and exit 2.
    Error(String),
}

pub fn version_line() -> String {
    format!("magicv2ray-pc {VERSION}")
}

pub fn usage(prog: &str, defaults: &Defaults) -> String {
    let mut out = String::new();
    out.push_str(&format!("Usage of {prog}:\n"));
    out.push_str(
        "  -cert string\n    \tTLS certificate file (plain HTTP without -cert and -key)\n",
    );
    out.push_str(&format!(
        "  -data string\n    \tdata directory (default {})\n",
        go_quote(&defaults.data_dir.to_string_lossy())
    ));
    out.push_str("  -key string\n    \tTLS key file\n");
    out.push_str(
        "  -listen string\n    \tWebUI address; anything but loopback needs a password (default \"127.0.0.1\")\n",
    );
    out.push_str("  -no-browser\n    \tdo not open the browser\n");
    out.push_str(&format!(
        "  -port int\n    \tWebUI port (default {})\n",
        defaults.port
    ));
    out.push_str(
        "  -set-password user\n    \tset the login user, read the password from stdin, and exit\n",
    );
    out.push_str("  -tray\n    \tstart hidden in the tray and reconnect\n");
    out.push_str("  -v\n    \tprint version and exit\n");
    out.push_str("  -version\n    \tprint version and exit\n");
    out.push_str(&format!(
        "  -webroot string\n    \tWebUI directory (default {})\n",
        go_quote(&defaults.webroot.to_string_lossy())
    ));
    out.push_str(&format!(
        "  -xray string\n    \tXray binary (wintun.dll next to it on Windows) (default {})\n",
        go_quote(&defaults.xray_bin.to_string_lossy())
    ));
    out
}

/// Parse arguments (without argv[0]) the way Go's `flag.Parse` does.
pub fn parse(args: &[String], defaults: &Defaults, prog: &str) -> Result<Options, CliAction> {
    let mut opts = Options::from_defaults(defaults);
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg.len() < 2 || !arg.starts_with('-') {
            // Not a flag (including a lone "-"): Go's flag package stops here.
            break;
        }
        let num_minuses = if arg.starts_with("--") { 2 } else { 1 };
        let body = &arg[num_minuses..];
        if body.is_empty() {
            // "--" terminates flag parsing.
            break;
        }
        let (name, inline_value) = match body.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (body, None),
        };
        if name.is_empty() || name.starts_with('-') || name.starts_with('=') {
            // Arguments like "-=x" or "---x" are reported as bad flags.
            return Err(CliAction::Error(format!(
                "bad flag syntax: {arg}\n{}",
                usage(prog, defaults)
            )));
        }
        match name {
            "h" | "help" => return Err(CliAction::Help(usage(prog, defaults))),
            "version" | "v" | "V" => {
                if let Some(v) = inline_value {
                    match parse_go_bool(&v) {
                        Some(b) => opts.version = b,
                        None => {
                            return Err(CliAction::Error(format!(
                                "invalid boolean value {v:?} for -{name}: parse error\n{}",
                                usage(prog, defaults)
                            )));
                        }
                    }
                } else {
                    opts.version = true;
                }
            }
            "no-browser" | "tray" => {
                let value = match inline_value {
                    Some(v) => match parse_go_bool(&v) {
                        Some(b) => b,
                        None => {
                            return Err(CliAction::Error(format!(
                                "invalid boolean value {v:?} for -{name}: parse error\n{}",
                                usage(prog, defaults)
                            )));
                        }
                    },
                    None => true,
                };
                if name == "no-browser" {
                    opts.no_browser = value;
                } else {
                    opts.tray = value;
                }
            }
            "webroot" | "data" | "xray" | "port" | "listen" | "cert" | "key" | "set-password" => {
                let value = match inline_value {
                    Some(v) => v,
                    None => {
                        i += 1;
                        if i >= args.len() {
                            return Err(CliAction::Error(format!(
                                "flag needs an argument: -{name}\n{}",
                                usage(prog, defaults)
                            )));
                        }
                        args[i].clone()
                    }
                };
                match name {
                    "port" => match parse_go_int_base0(&value) {
                        Some(v) => {
                            opts.port = v;
                            opts.port_explicit = true;
                        }
                        None => {
                            return Err(CliAction::Error(format!(
                                "invalid value {value:?} for flag -port: parse error\n{}",
                                usage(prog, defaults)
                            )));
                        }
                    },
                    "webroot" => opts.webroot = PathBuf::from(value),
                    "data" => opts.data_dir = PathBuf::from(value),
                    "xray" => opts.xray_bin = PathBuf::from(value),
                    "listen" => opts.listen = value,
                    "cert" => opts.cert = value,
                    "key" => opts.key = value,
                    _ => opts.set_password = value,
                }
            }
            _ => {
                return Err(CliAction::Error(format!(
                    "flag provided but not defined: -{name}\n{}",
                    usage(prog, defaults)
                )));
            }
        }
        i += 1;
    }
    Ok(opts)
}

/// Go's `strconv.ParseBool`.
pub fn parse_go_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

/// Go's `strconv.ParseInt(s, 0, 64)` as used by `flag.Int`.
pub fn parse_go_int_base0(s: &str) -> Option<i64> {
    let (negative, digits) = if let Some(rest) = s.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = s.strip_prefix('+') {
        (false, rest)
    } else {
        (false, s)
    };
    if digits.is_empty() {
        return None;
    }
    let (radix, digits) = if let Some(rest) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        (16, rest)
    } else if let Some(rest) = digits
        .strip_prefix("0b")
        .or_else(|| digits.strip_prefix("0B"))
    {
        (2, rest)
    } else if let Some(rest) = digits
        .strip_prefix("0o")
        .or_else(|| digits.strip_prefix("0O"))
    {
        (8, rest)
    } else if digits.len() > 1 && digits.starts_with('0') {
        (8, &digits[1..])
    } else {
        (10, digits)
    };
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') {
        return None;
    }
    let cleaned: String = digits.chars().filter(|&c| c != '_').collect();
    if cleaned.is_empty() || digits.contains("__") {
        return None;
    }
    let value = i128::from_str_radix(&cleaned, radix).ok()?;
    let signed = if negative { -value } else { value };
    i64::try_from(signed).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defaults() -> Defaults {
        Defaults {
            webroot: PathBuf::from("/opt/mv/webroot"),
            data_dir: PathBuf::from("/home/u/.config/magic_v2ray"),
            xray_bin: PathBuf::from("/opt/mv/xray-rs"),
            port: 8970,
        }
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn defaults_apply_without_arguments() {
        let o = parse(&[], &defaults(), "prog").unwrap();
        assert_eq!(o.webroot, PathBuf::from("/opt/mv/webroot"));
        assert_eq!(o.data_dir, PathBuf::from("/home/u/.config/magic_v2ray"));
        assert_eq!(o.xray_bin, PathBuf::from("/opt/mv/xray-rs"));
        assert_eq!(o.port, 8970);
        assert!(!o.port_explicit);
        assert_eq!(o.listen, "127.0.0.1");
        assert_eq!(o.cert, "");
        assert_eq!(o.key, "");
        assert_eq!(o.set_password, "");
        assert!(!o.no_browser);
        assert!(!o.tray);
        assert_eq!(o.host_port(), "127.0.0.1:8970");
    }

    #[test]
    fn server_flags_and_ipv6_host_port() {
        let o = parse(
            &args(&[
                "-listen",
                "::1",
                "--cert=/c.pem",
                "-key",
                "/k.pem",
                "-set-password",
                "alice",
                "-port",
                "9443",
            ]),
            &defaults(),
            "prog",
        )
        .unwrap();
        assert_eq!(o.listen, "::1");
        assert_eq!(o.cert, "/c.pem");
        assert_eq!(o.key, "/k.pem");
        assert_eq!(o.set_password, "alice");
        assert_eq!(o.port, 9443);
        assert_eq!(o.host_port(), "[::1]:9443");
        let text = usage("prog", &defaults());
        for needle in [
            "  -cert string\n    \tTLS certificate file (plain HTTP without -cert and -key)\n",
            "  -key string\n    \tTLS key file\n",
            "  -listen string\n    \tWebUI address; anything but loopback needs a password (default \"127.0.0.1\")\n",
            "  -port int\n    \tWebUI port (default 8970)\n",
            "  -set-password user\n    \tset the login user, read the password from stdin, and exit\n",
        ] {
            assert!(text.contains(needle), "missing {needle:?} in:\n{text}");
        }
        assert!(!text.contains("WebUI port on 127.0.0.1"));
    }

    #[test]
    fn single_and_double_dash_forms_and_equals() {
        let o = parse(
            &args(&[
                "-webroot",
                "/w",
                "--data=/d",
                "-xray",
                "/x",
                "--port=9001",
                "-no-browser",
                "--tray",
            ]),
            &defaults(),
            "prog",
        )
        .unwrap();
        assert_eq!(o.webroot, PathBuf::from("/w"));
        assert_eq!(o.data_dir, PathBuf::from("/d"));
        assert_eq!(o.xray_bin, PathBuf::from("/x"));
        assert_eq!(o.port, 9001);
        assert!(o.port_explicit);
        assert!(o.no_browser);
        assert!(o.tray);
    }

    #[test]
    fn boolean_explicit_values_and_stop_at_positional() {
        let o = parse(
            &args(&["-no-browser=false", "--tray=1", "pos", "-port", "1234"]),
            &defaults(),
            "prog",
        )
        .unwrap();
        assert!(!o.no_browser);
        assert!(o.tray);
        assert!(!o.port_explicit);
        assert_eq!(
            o.port, 8970,
            "flags after first positional argument are ignored"
        );
        let o = parse(&args(&["--", "-port", "1234"]), &defaults(), "prog").unwrap();
        assert_eq!(o.port, 8970);
    }

    #[test]
    fn negative_and_prefixed_ports_parse_like_go() {
        assert_eq!(
            parse(&args(&["-port", "-5"]), &defaults(), "p")
                .unwrap()
                .port,
            -5
        );
        assert_eq!(
            parse(&args(&["-port=0x10"]), &defaults(), "p")
                .unwrap()
                .port,
            16
        );
        assert_eq!(
            parse(&args(&["-port=010"]), &defaults(), "p").unwrap().port,
            8
        );
        assert_eq!(
            parse(&args(&["-port=0b101"]), &defaults(), "p")
                .unwrap()
                .port,
            5
        );
        assert_eq!(
            parse(&args(&["-port=1_000"]), &defaults(), "p")
                .unwrap()
                .port,
            1000
        );
    }

    #[test]
    fn help_flags_produce_usage_exit_zero() {
        for flag in ["-h", "--help", "-help", "--h"] {
            match parse(&args(&[flag]), &defaults(), "prog") {
                Err(CliAction::Help(text)) => {
                    assert!(text.starts_with("Usage of prog:\n"));
                    assert!(text.contains("-webroot string"));
                    assert!(text.contains("-xray string"));
                }
                other => panic!("unexpected {other:?} for {flag}"),
            }
        }
    }

    #[test]
    fn version_flags() {
        for flag in ["-version", "--version", "-v"] {
            let o = parse(&args(&[flag]), &defaults(), "prog").unwrap();
            assert!(o.version, "{flag}");
        }
        assert!(version_line().contains(VERSION));
        assert_eq!(version_line(), "magicv2ray-pc v8.1.3");
    }

    #[test]
    fn errors_match_go_flag_wording() {
        match parse(&args(&["-nope"]), &defaults(), "prog") {
            Err(CliAction::Error(t)) => {
                assert!(t.starts_with("flag provided but not defined: -nope\nUsage of prog:\n"));
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse(&args(&["-port"]), &defaults(), "prog") {
            Err(CliAction::Error(t)) => assert!(t.starts_with("flag needs an argument: -port\n")),
            other => panic!("unexpected {other:?}"),
        }
        match parse(&args(&["-port", "abc"]), &defaults(), "prog") {
            Err(CliAction::Error(t)) => {
                assert!(t.starts_with("invalid value \"abc\" for flag -port: parse error\n"));
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse(&args(&["--tray=maybe"]), &defaults(), "prog") {
            Err(CliAction::Error(t)) => {
                assert!(t.starts_with("invalid boolean value \"maybe\" for -tray: parse error\n"));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn options_after_missing_string_value() {
        let o = parse(&args(&["-webroot", "-x"]), &defaults(), "p").unwrap();
        assert_eq!(o.webroot, PathBuf::from("-x"));
    }
}
