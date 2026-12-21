//! Dynamic system DNS bridge for xray's `localdns`, ported from
//! `native/jni/service/sysdns.c`: `MV_DNS_SYSTEM_FD` protocol
//! (`get <id>\n` -> `<id> <ip1,ip2>\n`) backed by a persistent
//! `SystemDnsMain` app_process helper.

use std::sync::Arc;

use crate::service::runtime::{AppProc, Daemon};
use crate::service::worker::Worker;

pub const SYSDNS_MAIN: &str = "com.huskydg.magicv2ray.SystemDnsMain";
pub const SYSDNS_QUERY_TIMEOUT: i32 = 3000;
pub const SYSDNS_SPAWN_TIMEOUT: i32 = 6000;
pub const SYSDNS_RESPAWN_GUARD: i64 = 2000;

/// `extract_seq`: sequence id from a request line (`get <id>` or `<id>`),
/// defaulting to `"0"`, capped to 31 chars.
pub fn extract_seq(req: &str) -> String {
    let b = req.as_bytes();
    let mut p = 0usize;
    if b.len() >= 3
        && b[0].eq_ignore_ascii_case(&b'g')
        && b[1].eq_ignore_ascii_case(&b'e')
        && b[2].eq_ignore_ascii_case(&b't')
        && (b.len() == 3 || b[3] == b' ' || b[3] == b'\t')
    {
        p = 3;
        while p < b.len() && (b[p] == b' ' || b[p] == b'\t') {
            p += 1;
        }
    }
    let mut seq = String::new();
    while p < b.len() && b[p] != b' ' && b[p] != b'\t' && seq.len() + 1 < 32 {
        seq.push(b[p] as char);
        p += 1;
    }
    if seq.is_empty() {
        "0".to_string()
    } else {
        seq
    }
}

/// Reply on the xray socket (`"<reply>\n"`).
pub fn format_reply(reply: &str) -> String {
    format!("{reply}\n")
}

/// Request line sent to the helper (`"<req>\n"`), `None` when empty/too long.
pub fn format_query_line(req: &str) -> Option<String> {
    if req.is_empty() || req.len() >= 299 {
        return None;
    }
    Some(format!("{req}\n"))
}

impl Daemon {
    fn stop_app_process(&self) {
        let app = self.workers.lock().unwrap().sysdns_app.take();
        let Some(app) = app else {
            return;
        };
        self.host.fd_write(app.stdin_fd, b"quit\n");
        self.host.fd_close(app.stdin_fd);
        self.host.fd_close(app.stdout_fd);
        if app.pid > 1 {
            let mut reaped = false;
            for _ in 0..10 {
                if self.host.poll_child(app.pid).is_some() {
                    reaped = true;
                    break;
                }
                self.host.sleep_ms(50);
            }
            if !reaped {
                self.host.kill_group(app.pid, 9);
                self.host.kill(app.pid, 9);
                let _ = self.host.wait_child(app.pid, 2000);
            }
        }
    }

    fn ensure_app_process(&self, fresh: &mut bool) -> bool {
        *fresh = false;
        {
            let cur = self.workers.lock().unwrap().sysdns_app;
            if let Some(app) = cur {
                if app.pid > 1 {
                    if self.host.poll_child(app.pid).is_none() {
                        return true;
                    }
                    let mut w = self.workers.lock().unwrap();
                    if let Some(a) = w.sysdns_app.take() {
                        self.host.fd_close(a.stdin_fd);
                        self.host.fd_close(a.stdout_fd);
                    }
                }
            }
        }
        let now = self.host.mono_ms();
        {
            let mut w = self.workers.lock().unwrap();
            if w.sysdns_last_spawn > 0 && now - w.sysdns_last_spawn < SYSDNS_RESPAWN_GUARD {
                return false;
            }
            w.sysdns_last_spawn = now;
        }
        let Some(apk) = self.host.find_apk(&self.paths.moddir) else {
            self.log_msg("sysdns: cannot find the app's APK");
            return false;
        };
        let tail = vec![
            "--nice-name=mv2r_sysdns".to_string(),
            SYSDNS_MAIN.to_string(),
        ];
        match self.host.spawn_app_process_stdio(&apk, &tail, None) {
            Ok(p) => {
                self.workers.lock().unwrap().sysdns_app = Some(p);
                *fresh = true;
                self.log_debug(&format!("sysdns: started app_process helper pid {}", p.pid));
                true
            }
            Err(_) => {
                self.log_msg("sysdns: fork failed: Input/output error");
                false
            }
        }
    }

    fn write_all(
        &self,
        fd: i32,
        buf: &[u8],
        stop: &Arc<crate::service::worker::StopToken>,
        timeout_ms: i64,
    ) -> bool {
        let mut off = 0usize;
        let end = self.host.mono_ms() + timeout_ms;
        while off < buf.len() {
            let n = self.host.fd_write(fd, &buf[off..]);
            if n > 0 {
                off += n as usize;
                continue;
            }
            if n == -4 {
                continue;
            }
            if n == -11 {
                let left = end - self.host.mono_ms();
                if left <= 0 {
                    return false;
                }
                let mut waited = 0i64;
                while waited < left {
                    if stop.is_stopped() {
                        return false;
                    }
                    self.host.sleep_ms(20);
                    waited += 20;
                }
                continue;
            }
            return false;
        }
        let _ = stop;
        true
    }

    fn read_line_poll(
        &self,
        fd: i32,
        stop: &Arc<crate::service::worker::StopToken>,
        timeout_ms: i32,
        cap: usize,
    ) -> Option<String> {
        let mut out = String::new();
        let end = self.host.mono_ms() + timeout_ms as i64;
        while out.len() + 1 < cap {
            let left = end - self.host.mono_ms();
            if left <= 0 {
                return None;
            }
            if stop.is_stopped() {
                return None;
            }
            let slice = left.min(100) as i32;
            if !self.host.fd_readable(fd, slice) {
                continue;
            }
            let mut ch = [0u8; 1];
            let n = self.host.fd_read(fd, &mut ch);
            if n == -4 {
                continue;
            }
            if n <= 0 {
                return None;
            }
            if ch[0] == b'\r' {
                continue;
            }
            if ch[0] == b'\n' {
                return Some(out);
            }
            out.push(ch[0] as char);
        }
        Some(out)
    }

    fn query_app_process(
        &self,
        stop: &Arc<crate::service::worker::StopToken>,
        req: &str,
    ) -> Option<String> {
        let line = format_query_line(req)?;
        for attempt in 0..2 {
            let mut fresh = false;
            if !self.ensure_app_process(&mut fresh) {
                return None;
            }
            let timeout = if fresh {
                SYSDNS_SPAWN_TIMEOUT
            } else {
                SYSDNS_QUERY_TIMEOUT
            };
            let app = self.workers.lock().unwrap().sysdns_app?;
            if self.write_all(app.stdin_fd, line.as_bytes(), stop, 1000) {
                if let Some(reply) = self.read_line_poll(app.stdout_fd, stop, timeout, 1024) {
                    return Some(reply);
                }
            }
            if stop.is_stopped() {
                return None;
            }
            self.log_msg("sysdns: app_process helper did not answer, restarting");
            self.stop_app_process();
            if attempt == 0 {
                self.workers.lock().unwrap().sysdns_last_spawn = 0;
            }
        }
        None
    }

    fn sysdns_loop(self: Arc<Self>, stop: Arc<crate::service::worker::StopToken>, xray_fd: i32) {
        let mut fresh = false;
        let _ = self.ensure_app_process(&mut fresh);
        let mut req = [0u8; 256];
        let mut rlen = 0usize;
        while !stop.is_stopped() {
            if !self.host.fd_readable(xray_fd, 100) {
                continue;
            }
            let mut buf = [0u8; 256];
            let n = self.host.fd_read(xray_fd, &mut buf);
            if n == -4 {
                continue;
            }
            if n <= 0 {
                break;
            }
            let mut out_broken = false;
            for &ch in &buf[..n as usize] {
                if ch == b'\r' {
                    continue;
                }
                if ch == b'\n' {
                    let line = String::from_utf8_lossy(&req[..rlen]).into_owned();
                    rlen = 0;
                    let t = crate::service::util::trim_c(&line).to_string();
                    if t.is_empty() {
                        continue;
                    }
                    let reply = match self.query_app_process(&stop, &t) {
                        Some(r) => r,
                        None => format!("{} err sysdns unavailable", extract_seq(&t)),
                    };
                    let msg = format_reply(&reply);
                    if !self.write_all(xray_fd, msg.as_bytes(), &stop, 2000) {
                        out_broken = true;
                        break;
                    }
                } else if rlen + 1 < req.len() {
                    req[rlen] = ch;
                    rlen += 1;
                }
            }
            if out_broken {
                break;
            }
        }
        self.host.fd_close(xray_fd);
    }

    /// `sysdns_attach`: starts the bridge for xray's DNS socket fd.
    pub fn sysdns_attach(self: &Arc<Self>, xray_fd: i32) {
        self.sysdns_detach(false);
        if xray_fd < 0 {
            return;
        }
        self.workers.lock().unwrap().sysdns_xray_fd = Some(xray_fd);
        let mut w = Worker::new();
        let me = self.clone();
        let ok = w.start("sysdns", move |stop| {
            let fd = me.workers.lock().unwrap().sysdns_xray_fd.take();
            if let Some(fd) = fd {
                me.sysdns_loop(stop, fd);
            }
        });
        if !ok {
            self.log_msg("sysdns: pthread_create failed: Resource temporarily unavailable");
            self.host.fd_close(xray_fd);
            self.workers.lock().unwrap().sysdns_xray_fd = None;
            return;
        }
        self.workers.lock().unwrap().sysdns = Some(w);
    }

    /// `sysdns_detach`: stops the bridge thread; `stop_app` also ends the
    /// app_process helper.
    pub fn sysdns_detach(&self, stop_app: bool) {
        // Drop the workers lock before joining: the sysdns worker starts by
        // taking `sysdns_xray_fd` under the same lock, so holding it across
        // `w.stop()` deadlocks whenever the worker has not run yet.
        let worker = self.workers.lock().unwrap().sysdns.take();
        if let Some(mut w) = worker {
            w.stop();
        }
        if let Some(fd) = self.workers.lock().unwrap().sysdns_xray_fd.take() {
            self.host.fd_shutdown(fd);
            self.host.fd_close(fd);
        }
        if stop_app {
            self.workers.lock().unwrap().sysdns_last_spawn = 0;
            self.stop_app_process();
        }
    }

    pub(crate) fn _sysdns_unused(&self) -> Option<AppProc> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_seq_matches_c_rules() {
        assert_eq!(extract_seq("get 42"), "42");
        assert_eq!(extract_seq("GET\t  abc def"), "abc");
        assert_eq!(extract_seq("get"), "0");
        assert_eq!(extract_seq("get   "), "0");
        assert_eq!(extract_seq("42 extra"), "42");
        assert_eq!(extract_seq(""), "0");
        assert_eq!(extract_seq("  leading"), "0");
        assert_eq!(
            extract_seq("get 012345678901234567890123456789012345"),
            "0123456789012345678901234567890"
        );
    }

    #[test]
    fn framing_helpers() {
        assert_eq!(format_reply("5 1.1.1.1,8.8.8.8"), "5 1.1.1.1,8.8.8.8\n");
        assert_eq!(format_query_line("get 1").as_deref(), Some("get 1\n"));
        assert_eq!(format_query_line(""), None);
        assert_eq!(format_query_line(&"x".repeat(300)), None);
    }
}
