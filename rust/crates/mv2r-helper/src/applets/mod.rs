//! Multi-call applets of `xhuskydg_helper`, ported from `native/jni/*.cpp`
//! and `native/jni/main.cpp`.
//!
//! Every applet keeps the original stdout/stderr text, exit codes and
//! argument semantics.  Platform side effects go through small backend
//! traits so the logic is host-testable on Windows with fakes; the real
//! Linux/Android implementations live behind `#[cfg(any(target_os = "linux", target_os = "android"))]`.

pub mod curl;
pub mod dnsjson;
pub mod module;
pub mod obsprobe;
pub mod openxtun;
pub mod proxy_control;
pub mod randport;
pub mod runas;
pub mod tcping;
pub mod vpnrun;

/// Captured stdout/stderr bytes of an applet run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Output {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Output {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends raw bytes to stdout.
    pub fn out_bytes(&mut self, bytes: &[u8]) {
        self.stdout.extend_from_slice(bytes);
    }

    /// Appends raw bytes to stderr.
    pub fn err_bytes(&mut self, bytes: &[u8]) {
        self.stderr.extend_from_slice(bytes);
    }

    /// Appends a string to stdout.
    pub fn out(&mut self, s: &str) {
        self.stdout.extend_from_slice(s.as_bytes());
    }

    /// Appends a string to stderr.
    pub fn err(&mut self, s: &str) {
        self.stderr.extend_from_slice(s.as_bytes());
    }

    /// Appends a line (`text\n`) to stdout.
    pub fn out_line(&mut self, s: &str) {
        self.out(s);
        self.stdout.push(b'\n');
    }

    /// Appends a line (`text\n`) to stderr.
    pub fn err_line(&mut self, s: &str) {
        self.err(s);
        self.stderr.push(b'\n');
    }

    pub fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    pub fn stderr_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

const APPLET_NAMES: &[&str] = &[
    "curl",
    "tcping",
    "dnsjson",
    "obsprobe",
    "vpnrun",
    "openxtun",
    "proxy_control",
    "service",
    "get_randport",
    "module",
];

/// `is_applet_name` from `main.cpp`: applets reachable through a symlink
/// named after them (note `runas` is intentionally not in this list, like C).
pub fn is_applet_name(name: &str) -> bool {
    APPLET_NAMES.contains(&name)
}

/// Last path component of `argv[0]` (C `strrchr(argv[0], '/')`).
pub fn argv_basename(argv0: &str) -> &str {
    match argv0.rfind('/') {
        Some(i) => &argv0[i + 1..],
        None => argv0,
    }
}

/// `print_usage` from `main.cpp`.
pub fn print_usage(prog: &str, out: &mut Output) {
    out.err(&format!(
        "Usage: {prog} <service|proxy_control|openxtun|dnsjson|vpnrun|obsprobe|tcping|runas|get_randport|curl> [args...]\n"
    ));
    out.err(&format!("  {prog} service -m <MODDIR> [-f]\n"));
    out.err(&format!(
        "  {prog} proxy_control <start|stop|restart|reload|status|reapply|...>\n"
    ));
    out.err(&format!(
        "  {prog} openxtun [--uid N] [--gid N] <tun_name> <xray_cmd> [args...]\n"
    ));
    out.err(&format!("  {prog} dnsjson <domain> [dns_server_ip]\n"));
    out.err(&format!(
        "  {prog} vpnrun <abstract-socket-name> <program> [args...]\n"
    ));
    out.err(&format!(
        "  {prog} obsprobe <ipv4:port> <timeout_ms> <tag> [<tag>...]\n"
    ));
    out.err(&format!(
        "  {prog} tcping <host[,host...]> <port> [timeout_ms]\n"
    ));
    out.err(&format!(
        "  {prog} get_randport   (prints an unbound A:B, A in 127.16.0.0/12, B in 1024-65535)\n"
    ));
    out.err(&format!(
        "  {prog} curl [curl args...]   (full curl tool: HTTP/1-3, TLS via BoringSSL)\n"
    ));
    out.err(&format!(
        "  {prog} module <install|action|uninstall|restore> [options]   (module scripts logic)\n"
    ));
}

/// Multi-call dispatch (`main.cpp`): rebuilds argv for symlink invocation and
/// routes to the applet with `argv[0]` equal to the applet name.
pub fn dispatch(argv: &[String], out: &mut Output) -> i32 {
    let program = argv
        .first()
        .cloned()
        .unwrap_or_else(|| "xhuskydg_helper".to_string());
    let mut args: Vec<String> = argv.to_vec();
    let applet = argv_basename(&program).to_string();
    if is_applet_name(&applet) {
        let mut rebuilt = Vec::with_capacity(args.len() + 1);
        rebuilt.push(program.clone());
        rebuilt.push(applet);
        rebuilt.extend_from_slice(&args[1..]);
        args = rebuilt;
    }
    if args.len() < 2 {
        print_usage(&program, out);
        return 1;
    }
    let subcmd = args[1].clone();
    let mut sub_args = Vec::with_capacity(args.len() - 1);
    sub_args.push(subcmd.clone());
    sub_args.extend_from_slice(&args[2..]);
    match subcmd.as_str() {
        "openxtun" => openxtun::run_real(&sub_args, out),
        "dnsjson" => dnsjson::run_real(&sub_args, out),
        "vpnrun" => vpnrun::run_real(&sub_args, out),
        "obsprobe" => obsprobe::run_real(&sub_args, out),
        "runas" => runas::run_real(&sub_args, out),
        "tcping" => tcping::run_real(&sub_args, out),
        "get_randport" => randport::run_real(&sub_args, out),
        "proxy_control" => proxy_control::run_real(&sub_args, out),
        "service" => crate::service::daemon::run_service_real(&sub_args, out),
        "curl" => curl::run_real(&sub_args, out),
        "module" => module::run_real(&sub_args, out),
        _ => {
            out.err(&format!("Unknown subcommand: {subcmd}\n"));
            print_usage(&program, out);
            1
        }
    }
}
