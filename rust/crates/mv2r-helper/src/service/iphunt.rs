//! Mobile IP hunter, ported from `native/jni/service/iphunt.c`.

use crate::service::runtime::Daemon;
use crate::service::util;

/// `MAX_ATTEMPTS`.
pub const MAX_ATTEMPTS: i32 = 10;

fn is_mobile(i: &str) -> bool {
    i.starts_with("rmnet")
        || i.starts_with("ccmni")
        || i.starts_with("pdp")
        || i.starts_with("wwan")
}

impl Daemon {
    /// `ip_hunt_reset`.
    pub fn ip_hunt_reset(&self) {
        let mut st = self.state.lock().unwrap();
        st.iphunt_attempts = 0;
        st.iphunt_next_allowed = 0;
    }

    /// `network_reset`: kills com.android.phone (uid 1001, exact cmdline).
    pub fn network_reset(&self) {
        self.log_msg("resetting the mobile data stack");
        for name in self.host.list_dir("/proc") {
            if !name
                .bytes()
                .next()
                .map(|b| b.is_ascii_digit())
                .unwrap_or(false)
            {
                continue;
            }
            let Ok(pid) = name.parse::<i32>() else {
                continue;
            };
            if self.host.proc_uid(pid) != Some(1001) {
                continue;
            }
            let Some(mut cmd) = self.host.proc_cmdline(pid) else {
                continue;
            };
            if cmd.is_empty() {
                continue;
            }
            for c in cmd.iter_mut() {
                if *c == 0 {
                    *c = b' ';
                }
            }
            let want = b"com.android.phone";
            if cmd.starts_with(want) && (cmd.len() == want.len() || cmd[want.len()] == b' ') {
                self.log_msg(&format!("killing com.android.phone (pid {name})"));
                self.host.kill(pid, 9);
            }
        }
    }

    /// `check_ip_hunter`: returns 0 matched / not applicable, 1 action taken.
    pub fn check_ip_hunter(&self, iface: &str) -> i32 {
        if !is_mobile(iface) {
            return 0;
        }
        let path = self.paths.ip_hunt_file();
        let Some(raw) = self.host.read_file(&path, 2048) else {
            return 0;
        };
        let mut list = String::from_utf8_lossy(&raw).replace('\r', "");
        list = util::trim_c(&list).to_string();
        if list.is_empty() {
            return 0;
        }
        let Some(ip) = self.net.addr_first_v4(iface) else {
            return 0;
        };
        let cur = format!("{ip}.");
        for tok in list.split(';') {
            let mut t: String = tok.chars().take(79).collect();
            if t.is_empty() {
                continue;
            }
            if !t.ends_with('.') && t.len() + 1 < 80 {
                t.push('.');
            }
            if cur.starts_with(&t) {
                self.log_msg(&format!("IP hunter: matched {ip}"));
                self.ip_hunt_reset();
                return 0;
            }
        }
        let now = self.host.now_s();
        let (attempts, next_allowed) = {
            let st = self.state.lock().unwrap();
            (st.iphunt_attempts, st.iphunt_next_allowed)
        };
        if attempts >= MAX_ATTEMPTS {
            self.log_msg(&format!(
                "IP hunter: giving up after {attempts} attempts (got {ip}); disabling"
            ));
            self.host.remove_file(&path);
            self.ip_hunt_reset();
            return 1;
        }
        if now < next_allowed {
            self.log_msg(&format!(
                "IP hunter: backing off, next attempt in {}s",
                next_allowed - now
            ));
            return 1;
        }
        let new_attempts = attempts + 1;
        let mut backoff = 3i64 * (1i64 << (new_attempts - 1).min(30));
        if backoff > 300 {
            backoff = 300;
        }
        {
            let mut st = self.state.lock().unwrap();
            st.iphunt_attempts = new_attempts;
            st.iphunt_next_allowed = now + backoff;
        }
        self.log_msg(&format!(
            "IP hunter: {ip} does not match (attempt {new_attempts}/{MAX_ATTEMPTS}), retry in {backoff}s"
        ));
        self.network_reset();
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{FakeNetlink, NetlinkBackend};
    use crate::service::iface::tests::test_daemon_with;
    use crate::service::runtime::FakeHost;
    use crate::xtables::FakeKernel;
    use std::sync::Arc;

    #[test]
    fn ip_hunter_match_backoff_give_up_and_phone_kill() {
        let root = std::env::temp_dir().join(format!("mv2r_iphunt_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let net = Arc::new(FakeNetlink::new());
        net.add_link("rmnet0", 5, true);
        net.addr_add(
            crate::netlink::AF_INET,
            "rmnet0",
            "10.1.2.3".parse().unwrap(),
            32,
            0,
            true,
        );
        let kernel = Arc::new(FakeKernel::new());
        let host = Arc::new(FakeHost::new());
        let (d, sink) = test_daemon_with(&r, net.clone(), kernel, host.clone());
        let f = d.paths.ip_hunt_file();
        // match on prefix, CR stripped
        util::write_file(&f, b"10.2.0.;10.1.\r\n").unwrap();
        assert_eq!(d.check_ip_hunter("rmnet0"), 0);
        assert!(sink.text().contains("IP hunter: matched 10.1.2.3"));
        // non-mobile does nothing
        assert_eq!(d.check_ip_hunter("wlan0"), 0);
        // mismatch: backoff, network_reset kills com.android.phone
        util::write_file(&f, b"10.9.9.;").unwrap();
        host.with_state(|s| {
            s.dirs
                .insert("/proc".into(), vec!["100".into(), "1".into()]);
            s.files.insert(
                "/proc/100/status".into(),
                b"Name:\tcom.android.phone\nUid:\t1001\t1001\t1001\t1001\n".to_vec(),
            );
            s.files.insert(
                "/proc/100/cmdline".into(),
                b"com.android.phone\0foo\0".to_vec(),
            );
        });
        assert_eq!(d.check_ip_hunter("rmnet0"), 1);
        assert!(sink
            .text()
            .contains("IP hunter: 10.1.2.3 does not match (attempt 1/10), retry in 3s"));
        assert!(sink.text().contains("resetting the mobile data stack"));
        assert!(sink.text().contains("killing com.android.phone (pid 100)"));
        assert!(host
            .state
            .lock()
            .unwrap()
            .killed
            .iter()
            .any(|(p, s)| *p == 100 && *s == 9));
        // immediate retry backs off
        assert_eq!(d.check_ip_hunter("rmnet0"), 1);
        assert!(sink
            .text()
            .contains("IP hunter: backing off, next attempt in 3s"));
        // exhaust attempts -> disable deletes file
        d.state.lock().unwrap().iphunt_attempts = 10;
        assert_eq!(d.check_ip_hunter("rmnet0"), 1);
        assert!(sink
            .text()
            .contains("giving up after 10 attempts (got 10.1.2.3); disabling"));
        assert!(!util::exists(&f));
        let _ = std::fs::remove_dir_all(&root);
    }
}
