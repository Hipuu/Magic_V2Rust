//! Supervisor of the remote WebUI ("Expose WebUI", root mode), ported from
//! `native/jni/service/webui.c`.

use std::sync::Arc;

use crate::service::exclude::{webui_port_text, webui_wanted_text};
use crate::service::runtime::Daemon;
use crate::service::worker::Worker;

pub const WEBUI_LOG_MAX: u64 = 256 * 1024;
pub const WEBUI_POLL_MS: u64 = 3000;
pub const WEBUI_MAIN: &str = "com.huskydg.magicv2ray.RemoteWebMain";

impl Daemon {
    fn webui_config_path(&self) -> String {
        self.data_path("webui_remote.json")
    }

    fn webui_log_path(&self) -> String {
        self.data_path("webui.log")
    }

    fn webui_read_config(&self) -> Option<String> {
        let b = self.host.read_file(&self.webui_config_path(), 16385)?;
        if b.is_empty() || b.len() > 16384 {
            return None;
        }
        Some(String::from_utf8_lossy(&b).into_owned())
    }

    /// `webui_wanted`: switched on AND credentials present.
    pub fn webui_wanted(&self) -> bool {
        self.webui_read_config()
            .map(|t| webui_wanted_text(&t))
            .unwrap_or(false)
    }

    /// `webui_port`: TCP port of the switched-on WebUI, 0 when off.
    pub fn webui_port(&self) -> i32 {
        self.webui_read_config()
            .map(|t| webui_port_text(&t))
            .unwrap_or(0)
    }

    fn webui_spawn(&self) -> i32 {
        let Some(apk) = self.host.find_apk(&self.paths.moddir) else {
            self.log_msg("webui: cannot find the app's APK");
            return -1;
        };
        let argv_tail = vec![
            "--nice-name=mv2r_webui".to_string(),
            WEBUI_MAIN.to_string(),
            self.paths.moddir.clone(),
            self.paths.data_dir.clone(),
            self.paths.run_dir(),
        ];
        let pid = self.host.start_java(
            &apk,
            &argv_tail,
            Some(&self.webui_log_path()),
            Some(WEBUI_LOG_MAX),
        );
        if pid < 0 {
            self.log_msg("webui: fork: Input/output error");
            return -1;
        }
        pid
    }

    fn webui_kill_child(&self) {
        let pid = self.state.lock().unwrap().webui_child;
        if pid <= 0 {
            return;
        }
        self.host.kill_group(pid, 15);
        self.host.kill(pid, 15);
        for _ in 0..20 {
            if self.host.poll_child(pid).is_some() {
                self.state.lock().unwrap().webui_child = 0;
                return;
            }
            self.host.sleep_ms(100);
        }
        self.host.kill_group(pid, 9);
        self.host.kill(pid, 9);
        let _ = self.host.wait_child(pid, 5000);
        self.state.lock().unwrap().webui_child = 0;
    }

    fn webui_loop(self: Arc<Self>, stop: Arc<crate::service::worker::StopToken>) {
        let mut next_spawn: i64 = 0;
        let mut backoff: i64 = 5000;
        let mut started: i64 = 0;
        let mut synced_port: i32 = -1;
        loop {
            if stop.wait(WEBUI_POLL_MS) {
                break;
            }
            let now = self.host.mono_ms();
            let child = self.state.lock().unwrap().webui_child;
            if child > 0 {
                if let Some(code) = self.host.poll_child(child) {
                    self.log_msg(&format!("webui: process {child} ended ({code})"));
                    self.state.lock().unwrap().webui_child = 0;
                    if code == 0 {
                        backoff = 5000;
                        next_spawn = now;
                    } else {
                        backoff = if now - started < 10000 && backoff < 60000 {
                            backoff * 2
                        } else {
                            5000
                        };
                        next_spawn = now + backoff;
                    }
                }
            }
            let want = self.webui_wanted();
            let port = if want { self.webui_port() } else { 0 };
            if port != synced_port {
                synced_port = port;
                self.state.lock().unwrap().webui_synced_port = port;
                self.submit_control("webui_rules");
            }
            let child = self.state.lock().unwrap().webui_child;
            if !want && child > 0 {
                self.log_msg("webui: switched off, stopping");
                self.webui_kill_child();
            }
            let child = self.state.lock().unwrap().webui_child;
            if want && child <= 0 && now >= next_spawn {
                let pid = self.webui_spawn();
                started = now;
                if pid > 0 {
                    let mut st = self.state.lock().unwrap();
                    st.webui_child = pid;
                    st.webui_child_started_at = now;
                    st.webui_next_spawn = next_spawn;
                    st.webui_backoff = backoff;
                    drop(st);
                    self.log_msg(&format!("webui: started process {pid}"));
                } else {
                    self.state.lock().unwrap().webui_child = 0;
                    next_spawn = now + backoff;
                    self.log_msg(&format!("webui: process -1 ended ({})", "unavailable"));
                }
            }
        }
        self.webui_kill_child();
    }

    /// `webui_start`: starts the supervisor worker.
    pub fn webui_start(self: &Arc<Self>) {
        let mut w = Worker::new();
        let me = self.clone();
        let _ = w.start("webui", move |stop| {
            me.webui_loop(stop);
        });
        self.workers.lock().unwrap().webui = Some(w);
    }

    /// `webui_stop`: stops the supervisor worker (which also kills the child).
    pub fn webui_stop(&self) {
        if let Some(mut w) = self.workers.lock().unwrap().webui.take() {
            w.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::FakeNetlink;
    use crate::service::iface::tests::test_daemon_with;
    use crate::service::runtime::FakeHost;
    use crate::xtables::FakeKernel;

    #[test]
    fn webui_port_reads_remote_config() {
        let root = std::env::temp_dir().join(format!("mv2r_webui_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let net = Arc::new(FakeNetlink::new());
        let kernel = Arc::new(FakeKernel::new());
        let host = Arc::new(FakeHost::new());
        let (d, _sink) = test_daemon_with(&r, net, kernel, host);
        assert!(!d.webui_wanted());
        assert_eq!(d.webui_port(), 0);
        host_test_write(
            &d,
            r#"{"enabled": true, "user":"admin", "hash":"h", "salt":"s", "port": 8443}"#,
        );
        assert!(d.webui_wanted());
        assert_eq!(d.webui_port(), 8443);
        host_test_write(
            &d,
            r#"{"enabled": true, "user":"admin", "hash":"h", "salt":"s", "port": 70000}"#,
        );
        assert_eq!(d.webui_port(), 0);
        host_test_write(&d, r#"{"enabled": false, "port": 8443}"#);
        assert!(!d.webui_wanted());
        let _ = std::fs::remove_dir_all(&root);
    }

    fn host_test_write(d: &Arc<Daemon>, text: &str) {
        d.host
            .write_file(&d.data_path("webui_remote.json"), text.as_bytes());
    }
}
