//! Port of `RemoteAuth.java`: login, sessions and brute-force protection of
//! the remote WebUI.
//!
//! * A session is a random 256-bit token (64 hex chars) sent in an HttpOnly,
//!   SameSite=Strict cookie. It ends after [`IDLE_MS`] without a request or
//!   [`MAX_AGE_MS`] in total.
//! * Every session has its own CSRF token; state-changing requests must send
//!   it in the `X-MV-CSRF` header.
//! * Failed logins back off per client address (and, more loosely, globally):
//!   5 failures lock the address for 30 s, doubling up to 15 minutes. A
//!   locked address is refused before the password is even hashed.
//!
//! The Java methods are `synchronized`; the Rust struct is a plain state
//! machine (wrap it in a `Mutex` at the server). All methods take `now` in
//! milliseconds, like the Java code.

use std::collections::HashMap;

pub const IDLE_MS: i64 = 30 * 60_000;
pub const MAX_AGE_MS: i64 = 12 * 3_600_000;
pub const MAX_SESSIONS: usize = 16;
const FREE_FAILURES: u32 = 5;
const BASE_LOCK_MS: i64 = 30_000;
const MAX_LOCK_MS: i64 = 15 * 60_000;
const GLOBAL_FAILURES_PER_MIN: u64 = 60;
const MAX_FAIL_ENTRIES: usize = 4096;

/// An active remote WebUI session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub token: String,
    pub csrf: String,
    pub created: i64,
    pub last_seen: i64,
}

#[derive(Debug, Clone, Copy, Default)]
struct Fail {
    count: u32,
    locked_until: i64,
    last: i64,
}

/// Random source: fills `buf` with bytes. Injectable for deterministic tests.
pub type RngFn = fn(&mut [u8]);

fn default_rng(buf: &mut [u8]) {
    // getrandom's failure mode (no OS entropy) would be fatal for tokens;
    // match the JVM's SecureRandom intent by panicking rather than issuing
    // predictable tokens.
    getrandom::fill(buf).expect("OS random source unavailable");
}

fn random_token(rng: RngFn) -> String {
    let mut b = [0u8; 32];
    rng(&mut b);
    let mut out = String::with_capacity(64);
    for x in b {
        out.push(char::from_digit((x >> 4) as u32, 16).unwrap_or('0'));
        out.push(char::from_digit((x & 15) as u32, 16).unwrap_or('0'));
    }
    out
}

pub struct RemoteAuth {
    sessions: HashMap<String, Session>,
    fails: HashMap<String, Fail>,
    global_window_start: i64,
    global_count: u64,
    rng: RngFn,
}

impl Default for RemoteAuth {
    fn default() -> Self {
        Self::new()
    }
}

impl RemoteAuth {
    pub fn new() -> Self {
        Self::with_rng(default_rng)
    }

    pub fn with_rng(rng: RngFn) -> Self {
        Self {
            sessions: HashMap::new(),
            fails: HashMap::new(),
            global_window_start: 0,
            global_count: 0,
            rng,
        }
    }

    /// Seconds the client has to wait, 0 = may try.
    pub fn retry_after(&self, ip: &str, now: i64) -> i64 {
        let mut w: i64 = match self.fails.get(ip) {
            Some(f) if f.locked_until > now => (f.locked_until - now + 999) / 1000,
            _ => 0,
        };
        if now - self.global_window_start < 60_000 && self.global_count >= GLOBAL_FAILURES_PER_MIN {
            let global = (self.global_window_start + 60_000 - now + 999) / 1000;
            if global > w {
                w = global;
            }
        }
        w
    }

    /// Records a failed login for `ip`.
    pub fn failed(&mut self, ip: &str, now: i64) {
        if now - self.global_window_start >= 60_000 {
            self.global_window_start = now;
            self.global_count = 0;
        }
        self.global_count += 1;
        if !self.fails.contains_key(ip) && self.fails.len() > MAX_FAIL_ENTRIES {
            self.prune(now);
        }
        let f = self.fails.entry(ip.to_string()).or_default();
        f.count += 1;
        f.last = now;
        if f.count >= FREE_FAILURES {
            let step = (f.count - FREE_FAILURES).min(10);
            let lock = (BASE_LOCK_MS << step).min(MAX_LOCK_MS);
            f.locked_until = now + lock;
        }
    }

    fn prune(&mut self, now: i64) {
        self.fails
            .retain(|_, f| !(f.locked_until < now && now - f.last > 3_600_000));
        if self.fails.len() > MAX_FAIL_ENTRIES {
            self.fails.clear();
        }
    }

    /// Successful login: clears the address's failure record, expires old
    /// sessions, makes room by dropping the least-recently-seen session, then
    /// creates a fresh session.
    pub fn login(&mut self, ip: &str, now: i64) -> Session {
        self.fails.remove(ip);
        self.expire(now);
        if self.sessions.len() >= MAX_SESSIONS {
            let oldest = self
                .sessions
                .values()
                .min_by_key(|s| s.last_seen)
                .map(|s| s.token.clone());
            if let Some(token) = oldest {
                self.sessions.remove(&token);
            }
        }
        let rng = self.rng;
        let s = Session {
            token: random_token(rng),
            csrf: random_token(rng),
            created: now,
            last_seen: now,
        };
        self.sessions.insert(s.token.clone(), s.clone());
        s
    }

    /// Looks up a session by cookie token; a 64-char token is required and a
    /// hit refreshes `last_seen`.
    pub fn get(&mut self, token: Option<&str>, now: i64) -> Option<Session> {
        let token = token?;
        if token.len() != 64 {
            return None;
        }
        self.expire(now);
        let s = self.sessions.get_mut(token)?;
        s.last_seen = now;
        Some(s.clone())
    }

    pub fn logout(&mut self, token: Option<&str>) {
        if let Some(t) = token {
            self.sessions.remove(t);
        }
    }

    /// Ends every session (credentials changed, or the server restarts).
    pub fn clear(&mut self) {
        self.sessions.clear();
    }

    fn expire(&mut self, now: i64) {
        self.sessions
            .retain(|_, s| !(now - s.last_seen > IDLE_MS || now - s.created > MAX_AGE_MS));
    }

    #[cfg(test)]
    fn session_count(&self) -> usize {
        self.sessions.len()
    }
}

/// Constant-time byte comparison (`MessageDigest.isEqual`): `None` (Java
/// null) is never equal; different lengths are unequal (length is not secret
/// for hex tokens); equal lengths compare every byte without early exit.
pub fn const_eq(a: Option<&[u8]>, b: Option<&[u8]>) -> bool {
    let (Some(a), Some(b)) = (a, b) else {
        return false;
    };
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic RNG: byte i = (counter + i) & 0xff.
    fn seq_rng(buf: &mut [u8]) {
        use std::sync::atomic::{AtomicU8, Ordering};
        static CTR: AtomicU8 = AtomicU8::new(0);
        let base = CTR.fetch_add(1, Ordering::Relaxed);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = base.wrapping_add(i as u8);
        }
    }

    #[test]
    fn session_tokens_are_64_hex_and_csrf_differs() {
        let mut auth = RemoteAuth::with_rng(seq_rng);
        let s = auth.login("1.2.3.4", 1_000_000);
        assert_eq!(s.token.len(), 64);
        assert_eq!(s.csrf.len(), 64);
        assert!(s
            .token
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_ne!(s.token, s.csrf);
        assert_eq!(s.created, 1_000_000);
        assert_eq!(s.last_seen, 1_000_000);
    }

    #[test]
    fn get_requires_64_char_token_and_refreshes_last_seen() {
        let mut auth = RemoteAuth::with_rng(seq_rng);
        let s = auth.login("ip", 10_000);
        assert!(auth.get(Some(&s.token[..63]), 10_001).is_none());
        assert!(auth.get(None, 10_001).is_none());
        assert!(auth.get(Some("zzzz"), 10_001).is_none());
        let got = auth.get(Some(&s.token), 20_000).unwrap();
        assert_eq!(got.last_seen, 20_000);
        assert_eq!(got.created, 10_000);
        // idle expiry is measured from the refreshed lastSeen: exactly
        // IDLE_MS later still alive (and refreshes), a fresh session untouched
        // for IDLE_MS + 1 ms is gone.
        let just_alive = auth.get(Some(&s.token), 20_000 + IDLE_MS).unwrap();
        assert_eq!(just_alive.last_seen, 20_000 + IDLE_MS);
        let s2 = auth.login("ip2", 100_000);
        assert!(auth.get(Some(&s2.token), 100_000 + IDLE_MS + 1).is_none());
        assert!(auth.get(Some(&s.token), 20_000 + IDLE_MS + 1).is_some());
    }

    #[test]
    fn sessions_expire_on_idle_and_absolute_age() {
        let mut auth = RemoteAuth::with_rng(seq_rng);
        let s = auth.login("ip", 0);
        // keep touching it so idle never expires, but hit MAX_AGE eventually
        let mut now = 0;
        while now + IDLE_MS <= MAX_AGE_MS {
            now += IDLE_MS;
            if auth.get(Some(&s.token), now).is_none() {
                break;
            }
        }
        assert!(auth.get(Some(&s.token), MAX_AGE_MS + 1).is_none());
        assert_eq!(auth.session_count(), 0);
        auth.logout(Some(&s.token)); // no-op
        auth.logout(None);
        auth.clear();
    }

    #[test]
    fn login_drops_least_recently_seen_when_full() {
        let mut auth = RemoteAuth::with_rng(seq_rng);
        let mut sessions = Vec::new();
        for i in 0..MAX_SESSIONS {
            let s = auth.login("ip", 1000 + i as i64);
            sessions.push(s);
        }
        // refresh the first one, making the second the oldest
        auth.get(Some(&sessions[0].token), 5000).unwrap();
        let extra = auth.login("ip", 6000);
        assert_eq!(auth.session_count(), MAX_SESSIONS);
        assert!(auth.get(Some(&sessions[1].token), 6001).is_none());
        assert!(auth.get(Some(&sessions[0].token), 6001).is_some());
        assert!(auth.get(Some(&sessions[2].token), 6001).is_some());
        assert!(auth.get(Some(&extra.token), 6001).is_some());
    }

    #[test]
    fn failed_logins_lock_with_exponential_backoff() {
        let mut auth = RemoteAuth::new();
        let t0 = 1_000_000;
        for i in 1..=4u32 {
            auth.failed("a", t0);
            assert_eq!(auth.retry_after("a", t0), 0, "after {i} failures");
        }
        // 5th failure: 30 s lock
        auth.failed("a", t0);
        assert_eq!(auth.retry_after("a", t0), 30);
        assert_eq!(auth.retry_after("a", t0 + 29_000), 1);
        assert_eq!(auth.retry_after("a", t0 + 30_000), 0);
        // 6th failure: 60 s, 7th: 120 s ... capped at 15 min
        auth.failed("a", t0 + 30_001);
        assert_eq!(auth.retry_after("a", t0 + 30_001), 60);
        for _ in 0..12 {
            auth.failed("a", t0 + 30_001);
        }
        assert_eq!(auth.retry_after("a", t0 + 30_001), 900);
        // other addresses unaffected
        assert_eq!(auth.retry_after("b", t0 + 30_001), 0);
        // login clears the address record
        let _ = auth.login("a", t0 + 30_002);
        assert_eq!(auth.retry_after("a", t0 + 30_002), 0);
    }

    #[test]
    fn global_failure_rate_limit_kicks_in() {
        let mut auth = RemoteAuth::new();
        let t0 = 5_000_000;
        for i in 0..(GLOBAL_FAILURES_PER_MIN - 1) {
            auth.failed(&format!("ip{}", i), t0 + i as i64);
            assert_eq!(auth.retry_after("fresh", t0 + i as i64), 0);
        }
        // 60th failure within the window: any client waits until the window ends
        auth.failed("ip59", t0 + 59);
        assert_eq!(auth.retry_after("fresh", t0 + 59), 60);
        assert_eq!(auth.retry_after("fresh", t0 + 30_000), 30);
        assert_eq!(auth.retry_after("fresh", t0 + 59_999), 1);
        assert_eq!(auth.retry_after("fresh", t0 + 60_000), 0);
        // next window resets the counter
        auth.failed("fresh", t0 + 60_000);
        assert_eq!(auth.retry_after("fresh", t0 + 60_000), 0);
    }

    #[test]
    fn const_eq_is_null_safe_and_exact() {
        assert!(!const_eq(None, Some(b"a")));
        assert!(!const_eq(Some(b"a"), None));
        assert!(!const_eq(None, None));
        assert!(const_eq(Some(b"abc"), Some(b"abc")));
        assert!(!const_eq(Some(b"abc"), Some(b"abd")));
        assert!(!const_eq(Some(b"abc"), Some(b"abcd")));
        assert!(const_eq(Some(b""), Some(b"")));
    }
}
