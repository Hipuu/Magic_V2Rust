//! DNS pin refresh before xray starts (`dnsrefresh.c`): `find_apk` and the
//! one-shot `app_process` Java helper runner.

use crate::paths::CONFIG_NAME;
use crate::service::runtime::Daemon;
use crate::service::util;

pub const APP_PACKAGE: &str = "com.huskydg.magicv2ray";
pub const REFRESH_TIMEOUT_MS: i32 = 20000;
pub const DNS_REFRESH_MAIN: &str = "com.huskydg.magicv2ray.DnsRefreshMain";

impl Daemon {
    /// `find_apk`: `<moddir>/app.apk`, copied from `pm path` when missing.
    pub fn find_apk(&self) -> Option<String> {
        let path = format!("{}/app.apk", self.paths.moddir);
        let existed = self.host.stat_uid(&path).map(|(d, _)| !d).unwrap_or(false);
        let got = self.host.find_apk(&self.paths.moddir)?;
        if !existed {
            self.log_msg(&format!("dns refresh: copied the app's APK to {got}"));
        }
        Some(got)
    }

    /// `run_app_main`: runs a one-shot Java helper and returns its first
    /// stdout line (trimmed by callers), `None` on spawn failure/timeout.
    pub fn run_app_main(
        &self,
        apk: &str,
        class: &str,
        arg1: Option<&str>,
        arg2: Option<&str>,
        timeout_ms: i32,
    ) -> Option<String> {
        self.host
            .run_app_main(apk, class, arg1, arg2, timeout_ms)
            .map(|s| s.chars().take(255).collect())
    }

    fn run_java(&self, apk: &str, cfg: &str, helper: &str) -> Option<String> {
        self.run_app_main(
            apk,
            DNS_REFRESH_MAIN,
            Some(cfg),
            Some(helper),
            REFRESH_TIMEOUT_MS,
        )
    }

    /// `dns_refresh_prepare`: refresh pinned DNS entries before xray starts.
    pub fn dns_refresh_prepare(&self) {
        let cfg = self.ov_path(CONFIG_NAME, &self.paths.config_file());
        let helper = format!("{}/bin/xhuskydg_helper", self.paths.moddir);
        let Some(apk) = self.find_apk() else {
            self.log_msg("dns refresh before start: cannot find the app's APK");
            return;
        };
        let Some(mut res) = self.run_java(&apk, &cfg, &helper) else {
            self.log_msg("dns refresh before start: helper failed or timed out");
            return;
        };
        res = util::trim_c(&res).to_string();
        self.log_msg(&format!(
            "dns refresh before start: {}",
            if res.is_empty() { "no output" } else { &res }
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::FakeNetlink;
    use crate::service::iface::tests::test_daemon_with;
    use crate::service::runtime::FakeHost;
    use crate::xtables::FakeKernel;
    use std::sync::Arc;

    #[test]
    fn dns_refresh_prepare_invokes_java_helper_and_logs_result() {
        let root = std::env::temp_dir().join(format!("mv2r_dnsr_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let net = Arc::new(FakeNetlink::new());
        let kernel = Arc::new(FakeKernel::new());
        let host = Arc::new(FakeHost::new());
        let (d, sink) = test_daemon_with(&r, net, kernel, host.clone());
        host.with_state(|s| {
            s.stat_uids
                .insert("/fake/module/app.apk".into(), (false, 0));
            s.app_main.push_back((true, "changed\n".into()));
        });
        d.dns_refresh_prepare();
        assert!(sink.text().contains("dns refresh before start: changed"));
        let calls = host.state.lock().unwrap().app_main_calls.clone();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, DNS_REFRESH_MAIN);
        assert_eq!(calls[0].2.as_deref(), Some(d.paths.config_file().as_str()));
        assert_eq!(
            calls[0].3.as_deref(),
            Some(format!("{}/bin/xhuskydg_helper", d.paths.moddir).as_str())
        );
        // timeout -> helper failed message
        host.with_state(|s| {
            s.app_main.push_back((false, String::new()));
        });
        d.dns_refresh_prepare();
        assert!(sink
            .text()
            .contains("dns refresh before start: helper failed or timed out"));
        // missing apk
        host.with_state(|s| s.apk = None);
        d.dns_refresh_prepare();
        assert!(sink
            .text()
            .contains("dns refresh before start: cannot find the app's APK"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
