//! Placeholder entry point for the `xhuskydg_helper` multi-call binary.
//!
//! INCOMPLETE: only the xtables engine library is ported so far. The real
//! applets (`service`, `proxy_control`, `openxtun`, `vpnrun`, `dnsjson`,
//! `tcping`, `obsprobe`, `runas`, `get_randport`) and the daemon modules are
//! scheduled for later units (see `rust/MAP.md`).

const APPLETS: &[&str] = &[
    "service",
    "proxy_control",
    "openxtun",
    "vpnrun",
    "dnsjson",
    "tcping",
    "obsprobe",
    "runas",
    "get_randport",
];

fn usage(program: &str) -> String {
    let mut out = format!(
        "{program}: Magic V2Rust native helper (incomplete placeholder)\n\
         The xtables engine is available as the mv2r-helper library; the daemon and applets are not ported yet.\n\
         Applets planned for this binary:\n"
    );
    for applet in APPLETS {
        out.push_str("  ");
        out.push_str(applet);
        out.push('\n');
    }
    out
}

fn main() {
    let mut args = std::env::args();
    let program = args.next().unwrap_or_else(|| "xhuskydg_helper".to_string());
    match args.next().as_deref() {
        None | Some("-h") | Some("--help") | Some("help") => print!("{}", usage(&program)),
        Some(applet) => {
            eprintln!("{program}: applet '{applet}' is not implemented yet");
            eprint!("{}", usage(&program));
            std::process::exit(1);
        }
    }
}
