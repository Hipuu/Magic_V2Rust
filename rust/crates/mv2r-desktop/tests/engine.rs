mod common;

use common::*;
use mv2r_desktop::engine::{start_by_user, stop_by_user, Engine, EngineOptions, State};
use mv2r_desktop::paths::Paths;
use mv2r_desktop::util::write_file_mode;
use serde_json::json;
use std::path::Path;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::process::Command;

fn mode_options(mode: Arc<AtomicU8>) -> EngineOptions {
    EngineOptions {
        command_builder: Some(Arc::new(move |_cfg| match mode.load(Ordering::SeqCst) {
            0 => long_running_command(),
            1 => early_exit_command(),
            _ => timed_command(),
        })),
        iface_provider: Some(Arc::new(|| "eth9".to_string())),
        protect_on: Some(Arc::new(|| Ok(()))),
        protect_off: Some(Arc::new(|| {})),
    }
}

fn timed_command() -> Command {
    #[cfg(windows)]
    {
        let mut c = Command::new("ping");
        c.args(["-n", "3", "127.0.0.1"]);
        c
    }
    #[cfg(not(windows))]
    {
        let mut c = Command::new("sh");
        c.args(["-c", "sleep 2"]);
        c
    }
}

#[tokio::test]
async fn engine_supervisor_state_transitions_with_stub_child() {
    let mode = Arc::new(AtomicU8::new(0));
    let env = TestEnv::with_options(Some(mode_options(mode.clone())));
    std::fs::write(env.paths.config_v3(), valid_tun_config()).unwrap();
    let engine = &env.state.engine;
    let paths = &env.paths;

    assert_eq!(engine.status(), State::Stopped);
    assert_eq!(engine.status_str(), "stopped");
    assert_eq!(engine.physical(), "");

    engine.start().await.unwrap();
    assert_eq!(engine.status(), State::Running);
    assert_eq!(engine.status_str(), "running");
    assert_eq!(engine.physical(), "eth9");
    assert!(env.paths.config_run().exists());

    // Starting again while running is a no-op returning Ok.
    engine.start().await.unwrap();
    assert_eq!(engine.status(), State::Running);

    // startByUser / stopByUser manage the autoconnect marker.
    start_by_user(engine, paths).await.unwrap();
    assert!(paths.marker().exists());
    assert_eq!(engine.status(), State::Running);
    stop_by_user(engine, paths).await;
    assert!(!paths.marker().exists());
    assert_eq!(engine.status(), State::Stopped);
    // The last physical interface is kept after stop, like Go.
    assert_eq!(engine.physical(), "eth9");
    stop_by_user(engine, paths).await;
    assert_eq!(engine.status(), State::Stopped);

    start_by_user(engine, paths).await.unwrap();
    assert!(paths.marker().exists());
    stop_by_user(engine, paths).await;
    assert!(!paths.marker().exists());

    // Early exit is reported with the Go error string, marks the engine
    // crashed, and the child's stdout/stderr are captured in the ring.
    mode.store(1, Ordering::SeqCst);
    let err = engine.start().await.unwrap_err();
    assert_eq!(err, "xray exited, see the Xray log");
    assert_eq!(engine.status(), State::Crashed);
    assert_eq!(engine.status_str(), "crashed");
    assert_eq!(engine.status().status_code(), 2);
    let log = engine.ring().tail(100);
    assert!(log.contains("stub-out"), "log was {log:?}");
    assert!(log.contains("stub-err"), "log was {log:?}");

    // A config error while crashed leaves the state crashed (Go does not
    // reset the state before buildRunConfig).
    std::fs::remove_file(paths.config_v3()).unwrap();
    let err = engine.start().await.unwrap_err();
    assert_eq!(err, "no config yet: select a node first");
    assert_eq!(engine.status(), State::Crashed);
    std::fs::write(paths.config_v3(), valid_tun_config()).unwrap();

    // stop() from crashed resets to stopped.
    engine.stop().await;
    assert_eq!(engine.status(), State::Stopped);

    // A fresh start works again after stopping.
    mode.store(0, Ordering::SeqCst);
    engine.start().await.unwrap();
    assert_eq!(engine.status(), State::Running);
    engine.stop().await;
    assert_eq!(engine.status(), State::Stopped);
}

#[tokio::test]
async fn engine_spawn_failure_keeps_state_and_updates_iface() {
    let options = EngineOptions {
        command_builder: Some(Arc::new(|_| Command::new("mv2r-missing-xray-binary-xyz"))),
        iface_provider: Some(Arc::new(|| "eth7".to_string())),
        protect_on: Some(Arc::new(|| Ok(()))),
        protect_off: Some(Arc::new(|| {})),
    };
    let env = TestEnv::with_options(Some(options));
    let engine = &env.state.engine;

    // No config: buildRunConfig error, no iface change.
    assert_eq!(
        engine.start().await.unwrap_err(),
        "no config yet: select a node first"
    );
    assert_eq!(engine.status(), State::Stopped);
    assert_eq!(engine.physical(), "");

    std::fs::write(env.paths.config_v3(), valid_tun_config()).unwrap();
    let err = engine.start().await.unwrap_err();
    assert!(err.contains("cannot start engine"), "{err}");
    assert!(err.contains("xray-rs"), "{err}");
    assert!(err.contains("xtask"), "{err}");
    // State stays stopped when spawn fails, but iface was already noted.
    assert_eq!(engine.status(), State::Stopped);
    assert_eq!(engine.physical(), "eth7");
    assert!(env.paths.config_run().exists());

    // Invalid config (no tun inbound) keeps state stopped.
    std::fs::write(env.paths.config_v3(), "{\"inbounds\":[]}").unwrap();
    assert_eq!(
        engine.start().await.unwrap_err(),
        "the config has no tun inbound"
    );
    assert_eq!(engine.status(), State::Stopped);
    assert_eq!(engine.physical(), "eth7");
}

#[tokio::test]
async fn engine_reports_crash_when_child_exits_after_start_window() {
    let mode = Arc::new(AtomicU8::new(2));
    let env = TestEnv::with_options(Some(mode_options(mode)));
    std::fs::write(env.paths.config_v3(), valid_tun_config()).unwrap();
    let engine = &env.state.engine;
    engine.start().await.unwrap();
    assert_eq!(engine.status(), State::Running);
    let mut saw_crash = false;
    for _ in 0..80 {
        if engine.status() == State::Crashed {
            saw_crash = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        saw_crash,
        "engine did not transition to crashed, state={:?}",
        engine.status()
    );
    assert_eq!(engine.status().status_code(), 2);
    engine.stop().await;
    assert_eq!(engine.status(), State::Stopped);
}

#[tokio::test]
async fn proxy_routes_drive_engine_supervisor() {
    let mode = Arc::new(AtomicU8::new(0));
    let env = TestEnv::with_options(Some(mode_options(mode.clone())));
    std::fs::write(env.paths.config_v3(), valid_tun_config()).unwrap();
    let router = env.app_router();

    let r = send(&router, request("GET", "/api/proxy/status")).await;
    assert_eq!(
        r.text,
        "{\"code\":1,\"err\":\"\",\"ok\":false,\"out\":\"stopped\\n\",\"state\":\"stopped\"}\n"
    );

    let r = send(&router, request("POST", "/api/proxy/start")).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.text,
        "{\"code\":0,\"err\":\"\",\"ok\":true,\"out\":\"running\\n\",\"state\":\"running\"}\n"
    );
    assert!(env.paths.marker().exists());
    let r = send(&router, request("GET", "/api/proxy/status")).await;
    assert_eq!(
        r.text,
        "{\"code\":0,\"err\":\"\",\"ok\":true,\"out\":\"running\\n\",\"state\":\"running\"}\n"
    );

    // reapply restarts a running engine but does not write the marker.
    std::fs::remove_file(env.paths.marker()).unwrap();
    let r = send(&router, request("POST", "/api/proxy/reapply")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["state"], "running");
    assert_eq!(r.json["ok"], true);
    assert!(!env.paths.marker().exists());

    // restart uses startByUser and writes the marker again.
    let r = send(&router, request("POST", "/api/proxy/restart")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["state"], "running");
    assert!(env.paths.marker().exists());

    let r = send(&router, request("POST", "/api/proxy/stop")).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.text,
        "{\"code\":0,\"err\":\"\",\"ok\":true,\"out\":\"stopped\\n\",\"state\":\"stopped\"}\n"
    );
    assert!(!env.paths.marker().exists());

    // Crash through the API: error logged with the magicv2ray prefix.
    mode.store(1, Ordering::SeqCst);
    let r = send(&router, request("POST", "/api/proxy/start")).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.text,
        "{\"code\":1,\"err\":\"xray exited, see the Xray log\",\"ok\":false,\"out\":\"crashed\\n\",\"state\":\"crashed\"}\n"
    );
    let r = send(&router, request("GET", "/api/proxy/status")).await;
    assert_eq!(
        r.text,
        "{\"code\":2,\"err\":\"\",\"ok\":false,\"out\":\"crashed\\n\",\"state\":\"crashed\"}\n"
    );
    let r = send(&router, request("GET", "/api/log?lines=200")).await;
    let log = r.json["text"].as_str().unwrap();
    assert!(
        log.contains("[magicv2ray] xray exited, see the Xray log\n"),
        "{log:?}"
    );
    assert!(log.contains("stub-out"), "{log:?}");
    assert!(log.contains("stub-err"), "{log:?}");

    let r = send(&router, request("POST", "/api/proxy/stop")).await;
    assert_eq!(r.json["state"], "stopped");
    assert_eq!(r.json["ok"], true);
}

#[tokio::test]
async fn probe_start_binds_outbounds_when_engine_is_running() {
    let options = EngineOptions {
        command_builder: Some(Arc::new(|cfg: &Path| {
            let name = cfg.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name.starts_with("probe-") || name.starts_with("obs-") {
                exit_zero_command()
            } else {
                long_running_command()
            }
        })),
        iface_provider: Some(Arc::new(|| "eth9".to_string())),
        protect_on: Some(Arc::new(|| Ok(()))),
        protect_off: Some(Arc::new(|| {})),
    };
    let env = TestEnv::with_options(Some(options));
    std::fs::write(env.paths.config_v3(), valid_tun_config()).unwrap();
    let router = env.app_router();
    let r = send(&router, request("POST", "/api/proxy/start")).await;
    assert_eq!(r.json["state"], "running");

    let probe_cfg = serde_json::json!({
        "outbounds": [
            {"protocol": "vless"},
            {"protocol": "blackhole"},
            {"protocol": "vless", "streamSettings": {"sockopt": {"dialerProxy": "x"}}}
        ]
    });
    let encoded = b64_encode(probe_cfg.to_string().as_bytes());
    let r = send(
        &router,
        request_body(
            "POST",
            "/api/probe/start",
            json_body(serde_json::json!({"slot": 7, "config": encoded})),
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text, "{\"handle\":\"p7\",\"ok\":true}\n");
    let written: serde_json::Value =
        serde_json::from_slice(&std::fs::read(env.data_dir().join("probe-p7.json")).unwrap())
            .unwrap();
    assert_eq!(
        written["outbounds"][0]["streamSettings"]["sockopt"]["interface"],
        "eth9"
    );
    assert!(written["outbounds"][1].get("streamSettings").is_none());
    assert!(written["outbounds"][2]["streamSettings"]["sockopt"]
        .get("interface")
        .is_none());

    stop_by_user(&env.state.engine, &env.paths).await;
}

fn b64_encode(data: &[u8]) -> String {
    mv2r_desktop::util::b64_std_encode(data)
}

#[tokio::test]
async fn protect_on_failure_aborts_start_before_spawn() {
    let spawned = Arc::new(AtomicUsize::new(0));
    let spawned2 = spawned.clone();
    let off_calls = Arc::new(AtomicUsize::new(0));
    let off2 = off_calls.clone();
    let options = EngineOptions {
        command_builder: Some(Arc::new(move |_| {
            spawned2.fetch_add(1, Ordering::SeqCst);
            exit_zero_command()
        })),
        iface_provider: Some(Arc::new(|| "eth9".to_string())),
        protect_on: Some(Arc::new(|| {
            Err("cannot protect incoming connections: boom".to_string())
        })),
        protect_off: Some(Arc::new(move || {
            off2.fetch_add(1, Ordering::SeqCst);
        })),
    };
    let env = TestEnv::with_options(Some(options));
    std::fs::write(env.paths.config_v3(), valid_tun_config()).unwrap();
    let engine = &env.state.engine;
    assert_eq!(
        engine.start().await.unwrap_err(),
        "cannot protect incoming connections: boom"
    );
    assert_eq!(engine.status(), State::Stopped);
    assert_eq!(spawned.load(Ordering::SeqCst), 0);
    // Config and interface were noted before protectOn, like Go.
    assert!(env.paths.config_run().exists());
    assert_eq!(engine.physical(), "eth9");
    // protectOff is only called by stop() when a child had been started.
    engine.stop().await;
    assert_eq!(off_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn protect_and_upstream_iface_used_by_engine() {
    let events = Arc::new(Mutex::new(Vec::<String>::new()));
    let ev_on = events.clone();
    let ev_off = events.clone();
    let options = EngineOptions {
        command_builder: Some(Arc::new(|_| long_running_command())),
        iface_provider: Some(Arc::new(|| "physical0".to_string())),
        protect_on: Some(Arc::new(move || {
            ev_on.lock().unwrap().push("on".to_string());
            Ok(())
        })),
        protect_off: Some(Arc::new(move || {
            ev_off.lock().unwrap().push("off".to_string());
        })),
    };
    let env = TestEnv::with_options(Some(options));
    std::fs::write(env.paths.config_v3(), valid_tun_config()).unwrap();
    let real_iface = mv2r_desktop::net::iface_names().into_iter().next();
    let settings = match &real_iface {
        Some(name) => json!({"upstreamIface": name, "enableIPv6": true}),
        None => json!({"upstreamIface": "missing-iface-xyz", "enableIPv6": true}),
    };
    write_file_mode(
        &env.paths.settings_file(),
        b64_encode(settings.to_string().as_bytes()).as_bytes(),
        0o600,
    )
    .unwrap();
    let expected_iface = real_iface
        .clone()
        .unwrap_or_else(|| "physical0".to_string());
    let expected_out_iface = real_iface.clone().unwrap_or_else(|| "auto".to_string());
    let engine = &env.state.engine;
    engine.start().await.unwrap();
    assert_eq!(engine.physical(), expected_iface);
    assert_eq!(*events.lock().unwrap(), vec!["on".to_string()]);
    let run: serde_json::Value =
        serde_json::from_slice(&std::fs::read(env.paths.config_run()).unwrap()).unwrap();
    assert_eq!(
        run["inbounds"][0]["settings"]["autoOutboundsInterface"],
        expected_out_iface
    );
    engine.stop().await;
    assert_eq!(
        *events.lock().unwrap(),
        vec!["on".to_string(), "off".to_string()]
    );
    // A second stop has no process to stop and does not call protectOff again.
    engine.stop().await;
    assert_eq!(events.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn default_command_builder_invokes_xray_rs_run_c_with_asset_env() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let out_file = dir.path().join("invocation.txt");
    let out_str = out_file.to_string_lossy().into_owned();
    let xray_bin = if cfg!(windows) {
        let p = dir.path().join("xray-rs.cmd");
        let script = format!(
            "@echo off\r\necho %* > \"{out_str}\"\r\necho %XRAY_LOCATION_ASSET%>> \"{out_str}\"\r\nexit /b 0\r\n"
        );
        std::fs::write(&p, script).unwrap();
        p
    } else {
        let p = dir.path().join("xray-rs");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" > '{out_str}'\nprintf '%s\\n' \"$XRAY_LOCATION_ASSET\" >> '{out_str}'\nexit 0\n"
        );
        std::fs::write(&p, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        p
    };
    let paths = Paths::new(dir.path().join("webroot"), data, xray_bin);
    std::fs::write(paths.config_v3(), valid_tun_config()).unwrap();
    let engine = Engine::with_options(
        paths.clone(),
        EngineOptions {
            command_builder: None,
            iface_provider: Some(Arc::new(|| "eth0".to_string())),
            protect_on: Some(Arc::new(|| Ok(()))),
            protect_off: Some(Arc::new(|| {})),
        },
    );
    // The script exits immediately, so start reports the early exit error.
    let err = engine.start().await.unwrap_err();
    assert_eq!(err, "xray exited, see the Xray log");
    let invoked = std::fs::read_to_string(&out_file).unwrap();
    let mut lines = invoked.lines();
    let args_line = lines.next().unwrap_or("").trim();
    let env_line = lines.next().unwrap_or("").trim();
    assert!(args_line.contains("run"), "args line: {args_line:?}");
    assert!(args_line.contains("-c"), "args line: {args_line:?}");
    assert!(
        args_line.contains("config.run.json"),
        "args line: {args_line:?}"
    );
    assert_eq!(env_line, paths.geo_dir().to_string_lossy());
    assert!(paths.config_run().exists());
}
