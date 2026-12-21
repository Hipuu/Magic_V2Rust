//! Table-driven integration tests for the multi-call dispatch (`main.cpp`):
//! usage families, symlink invocation, exit codes and applet option errors.

use mv2r_helper::applets::{argv_basename, dispatch, is_applet_name, print_usage, Output};

fn argv(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn run(v: &[&str]) -> (i32, Output) {
    let mut out = Output::new();
    let rc = dispatch(&argv(v), &mut out);
    (rc, out)
}

#[test]
fn no_args_prints_usage_to_stderr_and_exits_1() {
    let (rc, out) = run(&["xhuskydg_helper"]);
    assert_eq!(rc, 1);
    assert!(out.stdout.is_empty());
    let stderr = out.stderr_lossy();
    assert!(stderr.starts_with(
        "Usage: xhuskydg_helper <service|proxy_control|openxtun|dnsjson|vpnrun|obsprobe|tcping|runas|get_randport|curl> [args...]\n"
    ));
    for needle in [
        "  xhuskydg_helper service -m <MODDIR> [-f]\n",
        "  xhuskydg_helper proxy_control <start|stop|restart|reload|status|reapply|...>\n",
        "  xhuskydg_helper openxtun [--uid N] [--gid N] <tun_name> <xray_cmd> [args...]\n",
        "  xhuskydg_helper dnsjson <domain> [dns_server_ip]\n",
        "  xhuskydg_helper vpnrun <abstract-socket-name> <program> [args...]\n",
        "  xhuskydg_helper obsprobe <ipv4:port> <timeout_ms> <tag> [<tag>...]\n",
        "  xhuskydg_helper tcping <host[,host...]> <port> [timeout_ms]\n",
        "  xhuskydg_helper get_randport   (prints an unbound A:B, A in 127.16.0.0/12, B in 1024-65535)\n",
        "  xhuskydg_helper curl [curl args...]   (full curl tool: HTTP/1-3, TLS via BoringSSL)\n",
    ] {
        assert!(stderr.contains(needle), "missing: {needle}");
    }
    // print_usage matches dispatch output for the same program name.
    let mut direct = Output::new();
    print_usage("xhuskydg_helper", &mut direct);
    assert_eq!(direct.stderr, out.stderr);
}

#[test]
fn unknown_subcommand_prints_error_then_usage() {
    for bad in ["-h", "--help", "help", "frobnicate"] {
        let (rc, out) = run(&["prog", bad]);
        assert_eq!(rc, 1, "{bad}");
        assert!(out.stdout.is_empty());
        let stderr = out.stderr_lossy();
        assert!(
            stderr.starts_with(&format!("Unknown subcommand: {bad}\nUsage: prog ")),
            "{bad}: {stderr}"
        );
    }
}

#[test]
fn applet_name_helpers_match_main_cpp() {
    for name in [
        "curl",
        "tcping",
        "dnsjson",
        "obsprobe",
        "vpnrun",
        "openxtun",
        "proxy_control",
        "service",
        "get_randport",
    ] {
        assert!(is_applet_name(name), "{name}");
    }
    // C list does not include runas.
    assert!(!is_applet_name("runas"));
    assert!(!is_applet_name("xhuskydg_helper"));
    assert_eq!(argv_basename("/a/b/tcping"), "tcping");
    assert_eq!(argv_basename("tcping"), "tcping");
    // Like C's strrchr(argv[0], '/'), only '/' separates path components.
    assert_eq!(argv_basename(r"C:\bin\vpnrun"), r"C:\bin\vpnrun");
    assert_eq!(argv_basename("/a/b/"), "");
}

#[test]
fn symlink_invocation_rebuilds_argv_and_runs_applet() {
    // Symlinked as tcping: every argument belongs to tcping.
    let (rc, out) = run(&["/data/adb/modules/magic_v2ray/bin/tcping"]);
    assert_eq!(rc, 2);
    assert_eq!(
        out.stderr_lossy(),
        "Usage: tcping <ip[,ip...]> <port> [timeout_ms]\n"
    );
    assert!(out.stdout.is_empty());

    // Symlinked as get_randport with extra arg -> its own usage/exit 2.
    let (rc, out) = run(&["/somewhere/get_randport", "x"]);
    assert_eq!(rc, 2);
    assert_eq!(out.stderr_lossy(), "usage: get_randport\n");

    // Symlinked as dnsjson with no domain -> error JSON, exit 1.
    let (rc, out) = run(&["/somewhere/dnsjson"]);
    assert_eq!(rc, 1);
    assert_eq!(
        out.stdout_lossy(),
        "{\n  \"error\": true,\n  \"ipv4\": [],\n  \"ipv6\": []\n}\n"
    );

    // Symlinked as vpnrun -> usage.
    let (rc, out) = run(&["/somewhere/vpnrun"]);
    assert_eq!(rc, 2);
    assert_eq!(
        out.stderr_lossy(),
        "usage: vpnrun <abstract-socket-name> <program> [args...]\n"
    );

    // Symlinked as obsprobe with too few args -> usage, exit 1.
    let (rc, out) = run(&["/somewhere/obsprobe", "1.2.3.4:5", "500"]);
    assert_eq!(rc, 1);
    assert_eq!(
        out.stderr_lossy(),
        "Usage: obsprobe <ipv4:port> <timeout_ms> <tag> [<tag>...]\n"
    );

    // Symlinked as openxtun -> usage, exit 1.
    let (rc, out) = run(&["/somewhere/openxtun"]);
    assert_eq!(rc, 1);
    assert_eq!(
        out.stderr_lossy(),
        "Usage: openxtun [--uid N] [--gid N] <tun_name> <xray_cmd> [args...]\n"
    );

    // Symlinked as curl -> the curl applet handles its own options.
    let (rc, out) = run(&["/somewhere/curl", "--version"]);
    assert_eq!(rc, 0);
    assert!(out.stderr.is_empty());
    assert!(out.stdout_lossy().starts_with("curl "));

    // runas is not in the symlink list: argv[1] is treated as a subcommand.
    let (rc, out) = run(&["/somewhere/runas", "echo"]);
    assert_eq!(rc, 1);
    assert!(out.stderr_lossy().starts_with("Unknown subcommand: echo\n"));
}

#[test]
fn usage_errors_for_each_applet_via_dispatch() {
    // runas without a command: doubled "runas" in usage (C quirk).
    let (rc, out) = run(&["xhuskydg_helper", "runas"]);
    assert_eq!(rc, 2);
    assert_eq!(
        out.stderr_lossy(),
        "Usage: runas runas [--uid N] <cmd> [args...]\n"
    );

    // tcping missing args.
    let (rc, out) = run(&["xhuskydg_helper", "tcping", "1.2.3.4"]);
    assert_eq!(rc, 2);
    assert_eq!(
        out.stderr_lossy(),
        "Usage: tcping <ip[,ip...]> <port> [timeout_ms]\n"
    );

    // tcping bad port (no network touched).
    for bad in ["0", "65536", "abc", "-1", "80x"] {
        let (rc, out) = run(&["xhuskydg_helper", "tcping", "1.2.3.4", bad]);
        assert_eq!(rc, 2, "{bad}");
        assert_eq!(out.stderr_lossy(), "bad port\n");
        assert!(out.stdout.is_empty());
    }

    // openxtun option errors.
    let (rc, out) = run(&["xhuskydg_helper", "openxtun", "--uid", "abc", "t0", "xray"]);
    assert_eq!(rc, 1);
    assert_eq!(
        out.stderr_lossy(),
        "[opentun] invalid value for --uid: abc\n"
    );
    let (rc, out) = run(&["xhuskydg_helper", "openxtun", "--wat", "t0", "xray"]);
    assert_eq!(rc, 1);
    assert_eq!(out.stderr_lossy(), "[opentun] unknown option: --wat\n");

    // vpnrun bad socket name happens after xray verification would fail
    // without a compiled digest; the host test binary has no MV_XRAY_SHA256
    // so verify fails with exit 126 for any program.
    let (rc, out) = run(&["xhuskydg_helper", "vpnrun", "sock", "/bin/true"]);
    assert_eq!(rc, 126);
    assert_eq!(
        out.stderr_lossy(),
        "vpnrun: this helper was built without an xray-core checksum, refusing to run xray\n"
    );

    // obsprobe bad address.
    let (rc, out) = run(&["xhuskydg_helper", "obsprobe", "nope", "500", "tag"]);
    assert_eq!(rc, 1);
    assert_eq!(
        out.stderr_lossy(),
        "obsprobe: bad address 'nope' (want ipv4:port)\n"
    );
    // obsprobe bad address after verifying connect? No: parse error only.

    // dnsjson missing domain -> JSON error.
    let (rc, out) = run(&["xhuskydg_helper", "dnsjson"]);
    assert_eq!(rc, 1);
    assert_eq!(
        out.stdout_lossy(),
        "{\n  \"error\": true,\n  \"ipv4\": [],\n  \"ipv6\": []\n}\n"
    );

    // get_randport usage.
    let (rc, out) = run(&["xhuskydg_helper", "get_randport", "arg"]);
    assert_eq!(rc, 2);
    assert_eq!(out.stderr_lossy(), "usage: get_randport\n");

    // proxy_control bad verb / missing verb -> usage + exit 2.
    for args in [
        vec!["xhuskydg_helper", "proxy_control"],
        vec!["xhuskydg_helper", "proxy_control", "not_a_verb"],
    ] {
        let (rc, out) = run(&args);
        assert_eq!(rc, 2);
        assert!(out.stdout.is_empty());
        let err = out.stderr_lossy();
        assert!(err.starts_with("Usage: proxy_control {start|stop|restart|reload|status|reapply|"));
        assert!(err.ends_with("}\n"));
    }
    // proxy_control log_read usage error.
    let (rc, out) = run(&["xhuskydg_helper", "proxy_control", "log_read", "abc"]);
    assert_eq!(rc, 2);
    assert_eq!(
        out.stderr_lossy(),
        "Usage: proxy_control log_read <lines> [-o <file>]\n"
    );

    // service argument errors -> service-specific usage, exit 2.
    for args in [
        vec!["xhuskydg_helper", "service", "-m"],
        vec!["xhuskydg_helper", "service", "--bogus"],
    ] {
        let (rc, out) = run(&args);
        assert_eq!(rc, 2);
        assert!(out.stdout.is_empty());
        assert!(out.stderr_lossy().starts_with(
            "usage: xhuskydg_helper service [-m MODDIR] [-f] [-p] [--netinfo] [--stop]\n"
        ));
    }
    // `service -f -m <dir>` in this test is not run further (it would try to
    // become the daemon); `-p` is safe? probe touches host kernel tables, so
    // only parse-level usage paths are exercised here.
}

#[test]
fn curl_subcommand_rejects_unknown_options_like_curl() {
    let (rc, out) = run(&["xhuskydg_helper", "curl", "--bogus-option"]);
    assert_eq!(rc, 2);
    assert!(out.stdout.is_empty());
    assert_eq!(
        out.stderr_lossy(),
        "curl: option --bogus-option: is unknown\ncurl: try 'curl --help' for more information\n"
    );

    // No URL is a usage error too.
    let (rc, out) = run(&["xhuskydg_helper", "curl", "-s"]);
    assert_eq!(rc, 2);
    assert!(out.stdout.is_empty());
    assert_eq!(
        out.stderr_lossy(),
        "curl: no URL specified\ncurl: try 'curl --help' for more information\n"
    );
}

#[test]
fn proxy_control_status_without_service_prints_stopped() {
    // On a host without /mnt/runtime/magicv2ray/run/control.pipe the client
    // cannot open the service FIFO: `status` must print exactly "stopped"
    // with exit code 1 and nothing on stderr.
    if std::path::Path::new("/mnt/runtime/magicv2ray/run/control.pipe").exists() {
        return;
    }
    let (rc, out) = run(&["xhuskydg_helper", "proxy_control", "status"]);
    assert_eq!(rc, 1);
    assert_eq!(out.stdout_lossy(), "stopped\n");
    assert!(out.stderr.is_empty());
}
