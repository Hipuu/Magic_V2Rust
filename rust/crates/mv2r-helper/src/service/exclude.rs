//! Exclude Apps chain + apps monitor, ported from `native/jni/service/exclude.c`.

use std::sync::Arc;

use crate::paths::{APP_DATA_DIR, CONFIG_NAME};
use crate::service::runtime::Daemon;
use crate::service::util;
use crate::service::worker::Worker;
use crate::xtables::{Family, IptSpec, IptTx, Target};

pub const CHAIN: &str = "XRAY_EXCLUDE_APP";
pub const TUN_CHAIN: &str = "XRAY_EXCLUDE_TUN";
pub const SELF_PKG: &str = "com.huskydg.magicv2ray";
const USER_DIR: &str = "/data/user";
const USER_DE_DIR: &str = "/data/user_de";
const PKG_LIST: &str = "/data/system/packages.list";
#[cfg(any(target_os = "linux", target_os = "android"))]
const MAX_USERS: usize = 32;

/// `sscanf(line, "%255s %lu", name, &base) == 2` prefix of one packages.list line.
fn parse_pkg_list_line(line: &str) -> Option<(String, u64)> {
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    if start >= b.len() {
        return None;
    }
    let max = (start + 255).min(b.len());
    let mut j = start;
    while j < max && !b[j].is_ascii_whitespace() {
        j += 1;
    }
    let name = String::from_utf8_lossy(&b[start..j]).into_owned();
    let mut k = j;
    while k < b.len() && b[k].is_ascii_whitespace() {
        k += 1;
    }
    let rest = &line[k..];
    let rb = rest.as_bytes();
    let mut p = 0usize;
    let mut neg = false;
    if p < rb.len() && (rb[p] == b'+' || rb[p] == b'-') {
        neg = rb[p] == b'-';
        p += 1;
    }
    let ds = p;
    let mut acc: u128 = 0;
    let mut overflow = false;
    while p < rb.len() && rb[p].is_ascii_digit() {
        acc = acc * 10 + u128::from(rb[p] - b'0');
        if acc > u128::from(u64::MAX) {
            overflow = true;
            acc = u128::from(u64::MAX);
        }
        p += 1;
    }
    if p == ds {
        return None;
    }
    let v = if overflow {
        u64::MAX
    } else if neg {
        0u64.wrapping_sub(acc as u64)
    } else {
        acc as u64
    };
    Some((name, v))
}

/// `valid_pkg`: non-empty, no leading dot, no `..`, `[A-Za-z0-9_.]` only.
pub fn valid_pkg(s: &str) -> bool {
    if s.is_empty() || s.starts_with('.') || s.contains("..") {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

/// `parse_entry`: `"<pkg>"` or `"<pkg>@<user>"` (user 1..99999, leading digit).
pub fn parse_entry(e: &str) -> Option<(String, i32)> {
    let (pkg, rest) = match e.split_once('@') {
        Some((p, r)) => (p, Some(r)),
        None => (e, None),
    };
    if pkg.is_empty() || pkg.len() >= 300 || !valid_pkg(pkg) {
        return None;
    }
    let user = match rest {
        None => 0,
        Some(r) => {
            if !r
                .as_bytes()
                .first()
                .map(|b| b.is_ascii_digit())
                .unwrap_or(false)
            {
                return None;
            }
            let id = util::c_strtol_full(r)?;
            if id <= 0 || id > 99999 {
                return None;
            }
            id as i32
        }
    };
    Some((pkg.to_string(), user))
}

/// Parses one exclude list file: strips `#` comments, trims lines.
pub fn parse_list_file(bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = Vec::new();
    for line in text.split('\n') {
        let line = match line.find('#') {
            Some(i) => &line[..i],
            None => line,
        };
        let t = util::trim_c(line);
        if !t.is_empty() {
            out.push(t.to_string());
        }
    }
    out
}

/// Extracts key from `"key"` JSON-ish config (webui.c style `json_value`).
pub fn json_value<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut pos = s.find(&needle)? + needle.len();
    let rest = &s[pos..];
    let trimmed = rest.trim_start_matches([' ', '\t']);
    pos += rest.len() - trimmed.len();
    if !s[pos..].starts_with(':') {
        return None;
    }
    let after = &s[pos + 1..];
    Some(after.trim_start_matches([' ', '\t']))
}

fn non_empty_string(s: &str, key: &str) -> bool {
    match json_value(s, key) {
        Some(v) => {
            let b = v.as_bytes();
            b.first() == Some(&b'"') && b.len() >= 2 && b.get(1) != Some(&b'"')
        }
        None => false,
    }
}

/// `webui_wanted`: config file enabled+credentials check (webui.c).
pub fn webui_wanted_text(text: &str) -> bool {
    let Some(en) = json_value(text, "enabled") else {
        return false;
    };
    en.starts_with("true")
        && non_empty_string(text, "user")
        && non_empty_string(text, "hash")
        && non_empty_string(text, "salt")
}

/// `webui_port` parsed from config text.
pub fn webui_port_text(text: &str) -> i32 {
    if !webui_wanted_text(text) {
        return 0;
    }
    let p = json_value(text, "port").map(util::c_atoi).unwrap_or(0);
    if (1..=65535).contains(&p) {
        p
    } else {
        0
    }
}

struct ExTx {
    m4: Option<IptTx>,
    m6: Option<IptTx>,
    f4: Option<IptTx>,
    f6: Option<IptTx>,
}

impl Daemon {
    fn exclude_settings_on(&self) -> bool {
        self.settings_true("excludeApps")
    }

    fn session_has_apps(&self) -> bool {
        match self
            .host
            .read_file(&self.paths.exclude_session_file(), 4096)
        {
            Some(b) => b
                .iter()
                .any(|&c| c != b' ' && c != b'\t' && c != b'\r' && c != b'\n'),
            None => false,
        }
    }

    /// `exclude_on`.
    pub fn exclude_on(&self) -> bool {
        self.exclude_settings_on() || self.session_has_apps()
    }

    fn read_file_into(&self, path: &str, v: &mut Vec<String>, is_self: &mut bool) {
        if let Some(b) = self.host.read_file(path, 1 << 20) {
            for l in parse_list_file(&b) {
                if l == SELF_PKG {
                    *is_self = true;
                }
                v.push(l);
            }
        }
    }

    /// `read_list`: user's list (when `with_user_list`) + session list +
    /// SELF_PKG.
    pub fn read_exclude_list(&self, with_user_list: bool) -> Vec<String> {
        let mut v = Vec::new();
        let mut is_self = false;
        if with_user_list {
            let path = self.ov_path("excludelist.txt", &self.paths.exclude_list_file());
            self.read_file_into(&path, &mut v, &mut is_self);
        }
        let sess = self.paths.exclude_session_file();
        self.read_file_into(&sess, &mut v, &mut is_self);
        if !is_self {
            v.push(SELF_PKG.to_string());
        }
        v
    }

    fn list_has(&self, pkg: &str, user: i32) -> bool {
        let list = self.read_exclude_list(self.exclude_settings_on());
        list.iter().any(|e| {
            parse_entry(e)
                .map(|(p, u)| u == user && p == pkg)
                .unwrap_or(false)
        })
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn list_users(&self) -> Vec<i32> {
        let mut ids = vec![0i32];
        for name in self.host.list_dir(USER_DIR) {
            if ids.len() >= MAX_USERS {
                break;
            }
            if !name
                .as_bytes()
                .first()
                .map(|b| b.is_ascii_digit())
                .unwrap_or(false)
            {
                continue;
            }
            if let Some(id) = util::c_strtol_full(&name) {
                if id > 0 && id <= 99999 {
                    ids.push(id as i32);
                }
            }
        }
        ids
    }

    fn inst_dir(pkg: &str, user: i32) -> String {
        if user == 0 {
            format!("{APP_DATA_DIR}/{pkg}")
        } else {
            format!("{USER_DIR}/{user}/{pkg}")
        }
    }

    fn inst_de_dir(pkg: &str, user: i32) -> String {
        format!("{USER_DE_DIR}/{user}/{pkg}")
    }

    fn inst_key(pkg: &str, user: i32) -> String {
        if user == 0 {
            pkg.to_string()
        } else {
            format!("{pkg}@{user}")
        }
    }

    /// Fallback for Direct Boot / unmounted CE storage: read base appId from
    /// `/data/system/packages.list`.
    fn pkg_list_uid(&self, pkg: &str, user: i32) -> i64 {
        let Some(b) = self.host.read_file(PKG_LIST, 4 << 20) else {
            return -1;
        };
        let text = String::from_utf8_lossy(&b);
        for line in text.split('\n') {
            if let Some((name, base)) = parse_pkg_list_line(line) {
                if name == pkg && (1000..100000).contains(&base) {
                    return i64::from(user) * 100000 + base as i64;
                }
            }
        }
        -1
    }

    /// `inst_uid`: dir owner uid >= 1000, polling up to `tries`.
    pub fn inst_uid(&self, pkg: &str, user: i32, tries: i32) -> Option<u32> {
        let p_ce = Self::inst_dir(pkg, user);
        let p_de = Self::inst_de_dir(pkg, user);
        let mut n = 0;
        loop {
            // DE storage is mounted before first screen unlock (Direct Boot);
            // CE follows after unlock.
            if let Some((_, uid)) = self.host.stat_uid(&p_de) {
                if uid >= 1000 {
                    return Some(uid);
                }
            }
            if let Some((_, uid)) = self.host.stat_uid(&p_ce) {
                if uid >= 1000 {
                    return Some(uid);
                }
            }
            if user == 0
                || self.host.stat_uid(&p_de).is_some()
                || self.host.stat_uid(&p_ce).is_some()
            {
                let u = self.pkg_list_uid(pkg, user);
                if u >= 1000 {
                    return Some(u as u32);
                }
            }
            n += 1;
            if n >= tries {
                return None;
            }
            self.host.sleep_ms(200);
        }
    }

    /// `self_app_uid`.
    pub fn self_app_uid(&self, tries: i32) -> Option<u32> {
        self.inst_uid(SELF_PKG, 0, tries)
    }

    /// `exclude_uids`: uids named by the exclude list right now.
    pub fn exclude_uids(&self, max: usize) -> Vec<u32> {
        if !self.exclude_on() {
            return Vec::new();
        }
        let list = self.read_exclude_list(self.exclude_settings_on());
        let mut out = Vec::new();
        for e in list {
            if out.len() >= max {
                break;
            }
            if let Some((pkg, user)) = parse_entry(&e) {
                if let Some(uid) = self.inst_uid(&pkg, user, 1) {
                    out.push(uid);
                }
            }
        }
        out
    }

    fn record_path(&self, key: &str) -> String {
        format!("{}/{key}", self.paths.exclude_map_dir())
    }

    fn record_get(&self, key: &str) -> Option<i64> {
        let b = self.host.read_file(&self.record_path(key), 32)?;
        if b.is_empty() {
            return None;
        }
        Some(util::c_atol(&String::from_utf8_lossy(&b)))
    }

    fn record_set(&self, key: &str, uid: Option<i64>) {
        let p = self.record_path(key);
        match uid {
            Some(u) => {
                self.host.write_file(&p, format!("{u}\n").as_bytes());
            }
            None => self.host.remove_file(&p),
        }
    }

    fn held_by_other(&self, key: &str, uid: i64) -> bool {
        for e in self.host.list_dir(&self.paths.exclude_map_dir()) {
            if e.starts_with('.') || e == key {
                continue;
            }
            if self.record_get(&e) == Some(uid) {
                return true;
            }
        }
        false
    }

    fn family_txs(&self) -> ExTx {
        let k = self.kernel.as_ref();
        ExTx {
            m4: IptTx::begin(k, Family::V4, "mangle").ok(),
            m6: IptTx::begin(k, Family::V6, "mangle").ok(),
            f4: IptTx::begin(k, Family::V4, "filter").ok(),
            f6: IptTx::begin(k, Family::V6, "filter").ok(),
        }
    }

    fn commit_tx(&self, tx: &mut ExTx) {
        let k = self.kernel.as_ref();
        for opt in [tx.m4.take(), tx.m6.take(), tx.f4.take(), tx.f6.take()]
            .into_iter()
            .flatten()
        {
            let _ = opt.commit(k);
        }
    }

    fn uid_rule(&self, uid: u32, add: bool, tx: Option<&mut ExTx>) {
        let acc = IptSpec {
            owner: true,
            uid_lo: uid,
            uid_hi: uid,
            target: Target::Accept,
            ..IptSpec::default()
        };
        let blk = IptSpec {
            owner: true,
            uid_lo: uid,
            uid_hi: uid,
            target: Target::Drop,
            ..IptSpec::default()
        };
        if let Some(x) = tx {
            if let Some(m) = x.m4.as_mut() {
                if add {
                    m.append(CHAIN, &acc);
                } else {
                    m.delete(CHAIN, &acc);
                }
            }
            if let Some(m) = x.m6.as_mut() {
                if add {
                    m.append(CHAIN, &acc);
                } else {
                    m.delete(CHAIN, &acc);
                }
            }
            if let Some(f) = x.f4.as_mut() {
                if add {
                    f.append(TUN_CHAIN, &blk);
                } else {
                    f.delete(TUN_CHAIN, &blk);
                }
            }
            if let Some(f) = x.f6.as_mut() {
                if add {
                    f.append(TUN_CHAIN, &blk);
                } else {
                    f.delete(TUN_CHAIN, &blk);
                }
            }
            return;
        }
        let k = self.kernel.as_ref();
        for fam in [Family::V4, Family::V6] {
            if let Ok(mut m) = IptTx::begin(k, fam, "mangle") {
                if add {
                    m.append(CHAIN, &acc);
                } else {
                    m.delete(CHAIN, &acc);
                }
                let _ = m.commit(k);
            }
            if let Ok(mut f) = IptTx::begin(k, fam, "filter") {
                if add {
                    f.append(TUN_CHAIN, &blk);
                } else {
                    f.delete(TUN_CHAIN, &blk);
                }
                let _ = f.commit(k);
            }
        }
    }

    fn inst_add(&self, pkg: &str, user: i32, tries: i32, mut tx: Option<&mut ExTx>) -> i32 {
        if !valid_pkg(pkg) {
            return -1;
        }
        let Some(uid) = self.inst_uid(pkg, user, tries) else {
            return -1;
        };
        let key = Self::inst_key(pkg, user);
        let old = self.record_get(&key);
        if old == Some(uid as i64) {
            return 0;
        }
        if let Some(old) = old.filter(|&o| o >= 0) {
            self.record_set(&key, None);
            if !self.held_by_other(&key, old) {
                self.uid_rule(old as u32, false, tx.as_deref_mut());
            }
        }
        self.record_set(&key, Some(uid as i64));
        if !self.held_by_other(&key, uid as i64) {
            self.uid_rule(uid, true, tx);
        }
        self.log_msg(&format!(
            "exclude apps: {pkg} (user {user}, uid {uid}) excluded"
        ));
        0
    }

    fn inst_remove(&self, pkg: &str, user: i32, tx: Option<&mut ExTx>) -> i32 {
        if !valid_pkg(pkg) {
            return -1;
        }
        let key = Self::inst_key(pkg, user);
        let Some(uid) = self.record_get(&key).filter(|&u| u >= 0) else {
            return 0;
        };
        self.record_set(&key, None);
        if !self.held_by_other(&key, uid) {
            self.uid_rule(uid as u32, false, tx);
        }
        self.log_msg(&format!(
            "exclude apps: {pkg} (user {user}, uid {uid}) no longer excluded"
        ));
        0
    }

    fn reconcile(&self, mut tx: Option<&mut ExTx>) {
        let list = self.read_exclude_list(self.exclude_settings_on());
        for e in list {
            let Some((pkg, user)) = parse_entry(&e) else {
                continue;
            };
            let p_ce = Self::inst_dir(&pkg, user);
            let p_de = Self::inst_de_dir(&pkg, user);
            let present = self.host.stat_uid(&p_de).map(|(d, _)| d).unwrap_or(false)
                || self.host.stat_uid(&p_ce).map(|(d, _)| d).unwrap_or(false)
                || (user == 0 && self.pkg_list_uid(&pkg, 0) >= 1000);
            if present {
                self.inst_add(&pkg, user, 1, tx.as_deref_mut());
            } else {
                self.inst_remove(&pkg, user, tx.as_deref_mut());
            }
        }
    }

    /// `ensure_exclude_app_chain`: creates the mangle + filter chains.
    pub fn ensure_exclude_app_chain(&self) {
        let k = self.kernel.as_ref();
        for fam in [Family::V4, Family::V6] {
            if let Ok(mut t) = IptTx::begin(k, fam, "mangle") {
                t.new_chain(CHAIN);
                let _ = t.commit(k);
            }
            if let Ok(mut t) = IptTx::begin(k, fam, "filter") {
                t.new_chain(TUN_CHAIN);
                let _ = t.commit(k);
            }
        }
    }

    /// `sync_exclude_apps`: full reset + rebuild of the exclude chains.
    pub fn sync_exclude_apps(&self) {
        let on = self.exclude_on();
        let mut x = self.family_txs();
        for (tx, chain) in [
            (&mut x.m4, CHAIN),
            (&mut x.m6, CHAIN),
            (&mut x.f4, TUN_CHAIN),
            (&mut x.f6, TUN_CHAIN),
        ] {
            if let Some(t) = tx.as_mut() {
                t.new_chain(chain);
                t.flush_chain(chain);
            }
        }
        let mapdir = self.paths.exclude_map_dir();
        for name in self.host.list_dir(&mapdir) {
            if !name.starts_with('.') {
                self.host.remove_file(&format!("{mapdir}/{name}"));
            }
        }
        let _ = util::mkdir_p(&mapdir, 0o700);
        if !on {
            self.log_msg("exclude apps: disabled");
        } else {
            self.reconcile(Some(&mut x));
        }
        self.commit_tx(&mut x);
        if on {
            let cnt = self
                .host
                .list_dir(&mapdir)
                .iter()
                .filter(|n| !n.starts_with('.'))
                .count();
            self.log_msg(&format!("exclude apps: {cnt} app(s) in {CHAIN}"));
        }
    }

    /// Handles one apps-monitor inotify event for a package directory.
    pub fn apps_event(&self, user: i32, name: &str, create: bool, delete: bool) {
        if !valid_pkg(name) {
            return;
        }
        if user == 0 && name == SELF_PKG {
            self.proxy_allow_self(delete);
        }
        if create {
            if self.exclude_on()
                && self.list_has(name, user)
                && self.inst_add(name, user, 15, None) < 0
            {
                self.log_msg(&format!(
                    "apps monitor: could not read uid of {name} (user {user})"
                ));
            }
        } else if delete {
            self.inst_remove(name, user, None);
        }
    }

    fn apps_monitor_main(self: Arc<Self>, stop: Arc<crate::service::worker::StopToken>) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let in_fd = real_inotify_init();
            if in_fd < 0 {
                self.log_msg(&format!(
                    "apps monitor: cannot watch {APP_DATA_DIR} ({})",
                    util::strerror(std::io::Error::last_os_error().raw_os_error().unwrap_or(5))
                ));
                return;
            }
            let wd0 = real_inotify_add(in_fd, APP_DATA_DIR);
            if wd0 < 0 {
                self.log_msg(&format!(
                    "apps monitor: cannot watch {APP_DATA_DIR} ({})",
                    util::strerror(std::io::Error::last_os_error().raw_os_error().unwrap_or(5))
                ));
                self.host.fd_close(in_fd);
                return;
            }
            let mut watches: Vec<(i32, i32)> = vec![(wd0, 0)];
            for u in self.list_users().into_iter().skip(1) {
                add_user_watch(in_fd, &mut watches, u);
            }
            let udir_wd = real_inotify_add(in_fd, USER_DIR);
            if stop.wait(300) {
                self.host.fd_close(in_fd);
                return;
            }
            if self.exclude_on() {
                self.reconcile(None);
            }
            self.proxy_allow_self(false);
            self.log_msg(&format!(
                "apps monitor: watching {APP_DATA_DIR} and {} other user(s)",
                watches.len().saturating_sub(1)
            ));
            loop {
                if stop.is_stopped() {
                    break;
                }
                let mut p = libc::pollfd {
                    fd: in_fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let r = unsafe { libc::poll(&mut p, 1, 200) };
                if r < 0 {
                    let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    if e == libc::EINTR {
                        continue;
                    }
                    break;
                }
                if r == 0 || (p.revents & libc::POLLIN) == 0 {
                    continue;
                }
                let mut buf = [0u8; 4096];
                let n = unsafe { libc::read(in_fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n <= 0 {
                    continue;
                }
                let mut off = 0usize;
                let n = n as usize;
                while off + 16 <= n {
                    let wd = i32::from_ne_bytes(buf[off..off + 4].try_into().unwrap());
                    let mask = u32::from_ne_bytes(buf[off + 4..off + 8].try_into().unwrap());
                    let len =
                        u32::from_ne_bytes(buf[off + 12..off + 16].try_into().unwrap()) as usize;
                    let name_bytes = &buf[off + 16..(off + 16 + len).min(n)];
                    off += 16 + len;
                    if name_bytes.is_empty() {
                        continue;
                    }
                    let end = name_bytes
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(name_bytes.len());
                    let name = String::from_utf8_lossy(&name_bytes[..end]).into_owned();
                    if wd == udir_wd {
                        if let Some(id) = util::c_strtol_full(&name) {
                            if (1..=99999).contains(&id) && (mask & LIB_IN_CREATE) != 0 {
                                util::sleep_ms(500);
                                add_user_watch(in_fd, &mut watches, id as i32);
                                self.log_msg(&format!("apps monitor: user {id} appeared"));
                                if self.exclude_on() {
                                    self.reconcile(None);
                                }
                            }
                        }
                        continue;
                    }
                    let user = watches
                        .iter()
                        .find(|(w, _)| *w == wd)
                        .map(|(_, u)| *u)
                        .unwrap_or(-1);
                    if user < 0 || !valid_pkg(&name) {
                        continue;
                    }
                    let create = (mask & LIB_IN_CREATE) != 0;
                    let delete = (mask & LIB_IN_DELETE) != 0;
                    self.apps_event(user, &name, create, delete);
                }
            }
            self.host.fd_close(in_fd);
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (&self, &stop);
        }
        self.log_msg("apps monitor exiting");
    }

    /// `apps_monitor_start`.
    pub fn apps_monitor_start(self: &Arc<Self>) {
        self.apps_monitor_stop_only();
        let mut w = Worker::new();
        let me = self.clone();
        if w.start("monitor_apps", move |stop| {
            me.apps_monitor_main(stop);
        }) {
            self.log_msg("apps monitor running");
            self.workers.lock().unwrap().apps_mon = Some(w);
        }
    }

    fn apps_monitor_stop_only(&self) {
        if let Some(mut w) = self.workers.lock().unwrap().apps_mon.take() {
            w.stop();
        }
    }

    /// `apps_monitor_stop`.
    pub fn apps_monitor_stop(&self) {
        self.apps_monitor_stop_only();
    }

    pub(crate) fn _unused_config_name(&self) -> &'static str {
        CONFIG_NAME
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
const LIB_IN_CREATE: u32 = 0x100;
#[cfg(any(target_os = "linux", target_os = "android"))]
const LIB_IN_DELETE: u32 = 0x200;

#[cfg(any(target_os = "linux", target_os = "android"))]
fn real_inotify_init() -> i32 {
    // SAFETY: inotify_init1(2) with scalar flags.
    unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn add_user_watch(in_fd: i32, watches: &mut Vec<(i32, i32)>, user: i32) -> i32 {
    if watches.iter().any(|(_, u)| *u == user) {
        return 0;
    }
    if watches.len() > MAX_USERS {
        return -1;
    }
    let dir = if user == 0 {
        APP_DATA_DIR.to_string()
    } else {
        format!("{USER_DIR}/{user}")
    };
    let wd = real_inotify_add(in_fd, &dir);
    if wd < 0 {
        return -1;
    }
    watches.push((wd, user));
    0
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn real_inotify_add(fd: i32, path: &str) -> i32 {
    use std::ffi::CString;
    let Ok(c) = CString::new(path) else {
        return -1;
    };
    // SAFETY: fd is the inotify fd; c is valid NUL-terminated path.
    unsafe { libc::inotify_add_watch(fd, c.as_ptr(), 0x300) }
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
    fn entry_and_list_parsing() {
        assert!(valid_pkg("com.example.app_1"));
        assert!(!valid_pkg(""));
        assert!(!valid_pkg(".hidden"));
        assert!(!valid_pkg("a..b"));
        assert!(!valid_pkg("a/b"));
        assert_eq!(parse_entry("com.a"), Some(("com.a".into(), 0)));
        assert_eq!(parse_entry("com.a@10"), Some(("com.a".into(), 10)));
        assert_eq!(parse_entry("com.a@0"), None);
        assert_eq!(parse_entry("com.a@x"), None);
        assert_eq!(parse_entry("com.a@99999"), Some(("com.a".into(), 99999)));
        assert_eq!(parse_entry("com.a@100000"), None);
        assert_eq!(parse_entry("com.a@10x"), None);
        let lines = parse_list_file(b"com.a # comment\n\n  com.b@10 \r\n#com.c\n");
        assert_eq!(lines, vec!["com.a".to_string(), "com.b@10".to_string()]);
        let cfg = r#"{"enabled": true, "user":"admin", "hash":"x", "salt":"y", "port":8080}"#;
        assert!(webui_wanted_text(cfg));
        assert_eq!(webui_port_text(cfg), 8080);
        assert_eq!(json_value(cfg, "port"), Some("8080}"));
        assert!(!webui_wanted_text(
            r#"{"enabled":false,"user":"a","hash":"x","salt":"y"}"#
        ));
        assert!(!webui_wanted_text(
            r#"{"enabled":true,"user":"","hash":"x","salt":"y"}"#
        ));
    }

    #[test]
    fn exclude_list_and_uids() {
        let root = std::env::temp_dir().join(format!("mv2r_ex_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let net = Arc::new(FakeNetlink::new());
        let kernel = Arc::new(FakeKernel::new());
        let host = Arc::new(FakeHost::new());
        let (d, _sink) = test_daemon_with(&r, net, kernel, host.clone());
        // settings: excludeApps true
        util::write_file(
            &d.paths.settings_file(),
            crate::service::iface::tests::base64(br#"{"excludeApps":true}"#).as_bytes(),
        )
        .unwrap();
        util::write_file(&d.paths.exclude_list_file(), b"com.a\ncom.b@10\n").unwrap();
        let list = d.read_exclude_list(true);
        assert_eq!(list, vec!["com.a", "com.b@10", SELF_PKG]);
        host.with_state(|s| {
            s.stat_uids.insert("/data/data/com.a".into(), (true, 10050));
            s.stat_uids
                .insert("/data/data/com.huskydg.magicv2ray".into(), (true, 10060));
            s.stat_uids
                .insert("/data/user/10/com.b".into(), (true, 1010051));
        });
        assert_eq!(d.exclude_uids(10), vec![10050, 1010051, 10060]);
        assert_eq!(d.self_app_uid(1), Some(10060));
        // session apps turn exclusion on even without settings
        util::write_file(&d.paths.settings_file(), b"").unwrap();
        assert!(!d.exclude_on());
        util::write_file(&d.paths.exclude_session_file(), b"  \n\t").unwrap();
        assert!(!d.exclude_on());
        util::write_file(&d.paths.exclude_session_file(), b"com.a\n").unwrap();
        assert!(d.exclude_on());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn direct_boot_user_de_and_packages_list_fallback() {
        use crate::service::runtime::seed_kernel;
        use crate::xtables::{Family, IptSpec, IptTx, Target};
        let root = std::env::temp_dir().join(format!("mv2r_ex_db_{}", std::process::id()));
        let r = root.to_string_lossy().into_owned();
        let _ = std::fs::remove_dir_all(&root);
        let net = Arc::new(FakeNetlink::new());
        let kernel = Arc::new(FakeKernel::new());
        seed_kernel(&kernel);
        let host = Arc::new(FakeHost::new());
        let (d, _sink) = test_daemon_with(&r, net, kernel.clone(), host.clone());
        host.with_state(|s| {
            s.files.insert(
                "/data/system/packages.list".into(),
                b"# comment\ncom.a 10050 0 /data/user/0/com.a\ncom.low 999 0 x\ncom.high 100000 0 x\ncom.b 10051 10\nno_uid\ncom.x abc\ncom.pad\t10052\t0 extra\n".to_vec(),
            );
            s.stat_uids
                .insert("/data/user_de/0/com.c".into(), (true, 10070));
            s.stat_uids
                .insert("/data/data/com.c".into(), (true, 10099));
        });
        // packages.list fallback for user 0 without any data dir.
        assert_eq!(d.inst_uid("com.a", 0, 1), Some(10050));
        assert_eq!(d.inst_uid("com.pad", 0, 1), Some(10052));
        // base range / token checks from sscanf("%255s %lu").
        assert_eq!(d.inst_uid("com.low", 0, 1), None);
        assert_eq!(d.inst_uid("com.high", 0, 1), None);
        assert_eq!(d.inst_uid("no_uid", 0, 1), None);
        assert_eq!(d.inst_uid("com.x", 0, 1), None);
        // Secondary users only fall back when user_de or CE dir exists.
        assert_eq!(d.inst_uid("com.b", 10, 1), None);
        // DE storage is checked before CE storage.
        assert_eq!(d.inst_uid("com.c", 0, 1), Some(10070));
        // user_de dir present (uid 0) => packages.list fallback with user offset.
        host.with_state(|s| {
            s.stat_uids
                .insert("/data/user_de/10/com.b".into(), (true, 0));
        });
        assert_eq!(d.inst_uid("com.b", 10, 1), Some(1010051));
        // CE dir still resolves as before.
        host.with_state(|s| {
            s.stat_uids
                .insert("/data/user/10/com.ce".into(), (true, 1010060));
        });
        assert_eq!(d.inst_uid("com.ce", 10, 1), Some(1010060));

        // reconcile(): user 0 packages.list entry counts as present; secondary
        // user needs a user_de/ce directory.
        util::write_file(
            &d.paths.settings_file(),
            crate::service::iface::tests::base64(br#"{"excludeApps":true}"#).as_bytes(),
        )
        .unwrap();
        util::write_file(&d.paths.exclude_list_file(), b"com.a\ncom.b@10\n").unwrap();
        d.sync_exclude_apps();
        let mapdir = d.paths.exclude_map_dir();
        host.with_state(|s| {
            assert_eq!(
                s.files
                    .get(&format!("{mapdir}/com.a"))
                    .map(|b| String::from_utf8_lossy(b).into_owned()),
                Some("10050\n".to_string())
            );
            assert_eq!(
                s.files
                    .get(&format!("{mapdir}/com.b@10"))
                    .map(|b| String::from_utf8_lossy(b).into_owned()),
                Some("1010051\n".to_string())
            );
        });
        let tx = IptTx::begin(kernel.as_ref(), Family::V4, "mangle").unwrap();
        for uid in [10050u32, 1_010_051] {
            assert_eq!(
                tx.check(
                    "XRAY_EXCLUDE_APP",
                    &IptSpec {
                        owner: true,
                        uid_lo: uid,
                        uid_hi: uid,
                        target: Target::Accept,
                        ..IptSpec::default()
                    }
                ),
                0,
                "uid {uid} rule missing"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
