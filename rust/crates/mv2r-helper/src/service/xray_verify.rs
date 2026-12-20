//! Build-time Xray binary checksum verification, ported from
//! `native/jni/service/xray_verify.c`.
//!
//! The expected SHA-256 is compiled in via the `MV_XRAY_SHA256` environment
//! variable at build time (`option_env!`).  A helper built without it fails
//! closed with the same message as the C version.

use std::fs::File;
use std::io::Read;

use crate::service::util;

/// Build-time SHA-256 of the xray-core binary this helper belongs to.
///
/// Set `MV_XRAY_SHA256=<64 lowercase hex chars>` when building.  Empty when
/// unset: verification then refuses to run anything.
pub const EXPECTED_SHA256: &str = match option_env!("MV_XRAY_SHA256") {
    Some(v) => v,
    None => "",
};

/// `mv_xray_expected_sha256()`.
pub fn expected_sha256() -> &'static str {
    EXPECTED_SHA256
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

struct Sha256 {
    h: [u32; 8],
    len: u64,
    buf: [u8; 64],
    n: usize,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            h: IV,
            len: 0,
            buf: [0; 64],
            n: 0,
        }
    }

    fn block(&mut self, p: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([p[4 * i], p[4 * i + 1], p[4 * i + 2], p[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for i in 0..64 {
            let t1 = h
                .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
                .wrapping_add((a & b) ^ (a & c) ^ (b & c));
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(h);
    }

    fn update(&mut self, mut p: &[u8]) {
        self.len = self.len.wrapping_add(p.len() as u64);
        while !p.is_empty() {
            let k = (64 - self.n).min(p.len());
            self.buf[self.n..self.n + k].copy_from_slice(&p[..k]);
            self.n += k;
            p = &p[k..];
            if self.n == 64 {
                let block = self.buf;
                self.block(&block);
                self.n = 0;
            }
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bits = self.len.wrapping_mul(8);
        self.update(&[0x80]);
        let zeros = [0u8; 64];
        while self.n != 56 {
            let k = if self.n < 56 {
                56 - self.n
            } else {
                64 - self.n
            };
            self.update(&zeros[..k]);
        }
        self.update(&bits.to_be_bytes());
        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Computes the lowercase hex SHA-256 digest of `data`.
pub fn sha256_bytes(data: &[u8]) -> String {
    let mut ctx = Sha256::new();
    ctx.update(data);
    hex(&ctx.finalize())
}

fn hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in digest {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// `mv_sha256_file`: SHA-256 of a regular file, 64 lowercase hex chars.
/// Returns `Err(errno)` on failure (non-regular files yield `EINVAL` = 22).
pub fn sha256_file(path: &str) -> Result<String, i32> {
    let mut file = File::open(path).map_err(util::errno_of)?;
    let meta = file.metadata().map_err(util::errno_of)?;
    if !meta.file_type().is_file() {
        return Err(22); // EINVAL
    }
    let mut ctx = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => ctx.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(util::errno_of(e)),
        }
    }
    Ok(hex(&ctx.finalize()))
}

fn is_executable_regular(path: &str) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Ok(c) = std::ffi::CString::new(path) {
            // SAFETY: c is a valid NUL-terminated path string.
            return unsafe { libc::access(c.as_ptr(), libc::X_OK) == 0 };
        }
        false
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        true
    }
}

/// Resolves `cmd` like `execvp()` would: used verbatim with a `/`, otherwise
/// the first executable regular file in `$PATH` (default
/// `/system/bin:/system/xbin` when unset or empty).
pub fn resolve_cmd(cmd: Option<&str>, path_env: Option<&str>) -> Option<String> {
    let cmd = cmd?;
    if cmd.is_empty() {
        return None;
    }
    if cmd.contains('/')
        || (!cfg!(any(target_os = "linux", target_os = "android")) && cmd.contains('\\'))
    {
        return Some(cmd.to_string());
    }
    let mut path = match path_env {
        Some(p) if !p.is_empty() => p,
        _ => "/system/bin:/system/xbin",
    };
    while !path.is_empty() {
        let (dl, rest) = match path.find(':') {
            Some(i) => (i, Some(&path[i + 1..])),
            None => (path.len(), None),
        };
        let candidate = if dl > 0 {
            format!("{}/{}", &path[..dl], cmd)
        } else {
            cmd.to_string()
        };
        if is_executable_regular(&candidate) {
            return Some(candidate);
        }
        match rest {
            Some(r) => path = r,
            None => break,
        }
    }
    None
}

/// `mv_xray_verify` with an explicit expected digest and `$PATH` value.
///
/// `Ok(resolved)` is the path to execute; `Err(msg)` is the non-empty reason.
pub fn verify_with(
    cmd: Option<&str>,
    expected: &str,
    path_env: Option<&str>,
) -> Result<String, String> {
    if expected.len() != 64 {
        return Err(
            "this helper was built without an xray-core checksum, refusing to run xray".to_string(),
        );
    }
    let resolved = match resolve_cmd(cmd, path_env) {
        Some(r) => r,
        None => return Err(format!("cannot locate {}", cmd.unwrap_or("(null)"))),
    };
    let got = match sha256_file(&resolved) {
        Ok(g) => g,
        Err(e) => {
            return Err(format!(
                "cannot read {} to verify it: {}",
                resolved,
                util::strerror(e)
            ))
        }
    };
    if got != expected {
        return Err(format!(
            "refusing to run {}: sha256 {} differs from the xray-core this helper was built with ({})",
            resolved, got, expected
        ));
    }
    Ok(resolved)
}

/// `mv_xray_verify` using the digest compiled into this helper.
pub fn mv_xray_verify(cmd: Option<&str>) -> Result<String, String> {
    let path_env = std::env::var("PATH").ok();
    verify_with(cmd, EXPECTED_SHA256, path_env.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU32, Ordering};

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let p = std::env::temp_dir().join(format!(
                "mv2r_verify_{}_{}_{}",
                tag,
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn join(&self, name: &str) -> String {
            self.0.join(name).to_string_lossy().into_owned()
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_file(path: &str, data: &[u8]) {
        fs::write(path, data).unwrap();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
        }
    }

    #[test]
    fn fips_sha256_vectors_and_streaming() {
        assert_eq!(
            sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_bytes(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // Multi-block update split at every byte boundary still matches.
        let data: Vec<u8> = (0..200u32).map(|i| (i % 251) as u8).collect();
        let whole = sha256_bytes(&data);
        let mut ctx = Sha256::new();
        for chunk in data.chunks(7) {
            ctx.update(chunk);
        }
        assert_eq!(hex(&ctx.finalize()), whole);
        // 1,000,000 'a' vector.
        let million = vec![b'a'; 1_000_000];
        assert_eq!(
            sha256_bytes(&million),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn sha256_file_regular_and_errors() {
        let dir = TempDir::new("sha");
        let other = dir.join("x");
        write_file(&other, b"abc");
        assert_eq!(
            sha256_file(&other).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        write_file(&other, b"");
        assert_eq!(
            sha256_file(&other).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // One flipped byte at the very end of a large file.
        let n = 3 * 64 * 1024 + 17;
        let mut big = vec![b'x'; n];
        write_file(&other, &big);
        let hex1 = sha256_file(&other).unwrap();
        big[n - 1] ^= 1;
        write_file(&other, &big);
        let hex2 = sha256_file(&other).unwrap();
        assert_ne!(hex1, hex2);
        // Missing file and directory.
        assert!(sha256_file("/nonexistent/xray").is_err());
        assert!(sha256_file(&dir.0.to_string_lossy()).is_err());
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert_eq!(sha256_file(&dir.0.to_string_lossy()).unwrap_err(), 22);
    }

    #[test]
    fn verify_accepts_only_matching_content() {
        let dir = TempDir::new("verify");
        let good = dir.join("xray");
        write_file(&good, b"pretend xray-core binary\n");
        let want = sha256_file(&good).unwrap();
        assert_eq!(verify_with(Some(&good), &want, None).unwrap(), good);
        // Any other content is rejected and the message names both digests.
        let other = dir.join("other");
        write_file(&other, b"not the xray you built");
        let err = verify_with(Some(&other), &want, None).unwrap_err();
        assert!(err.contains("refusing to run"));
        assert!(err.contains(&want));
        assert!(err.contains(&sha256_file(&other).unwrap()));
        // Missing file: path contains '/' so resolve succeeds, read fails.
        let err = verify_with(Some("/nonexistent/xray"), &want, None).unwrap_err();
        assert!(err.starts_with("cannot read /nonexistent/xray to verify it: "));
        // Directory fails verification.
        assert!(verify_with(Some(&dir.0.to_string_lossy()), &want, None).is_err());
        // Empty command.
        let err = verify_with(Some(""), &want, None).unwrap_err();
        assert_eq!(err, "cannot locate ");
        let err = verify_with(None, &want, None).unwrap_err();
        assert_eq!(err, "cannot locate (null)");
    }

    #[test]
    fn verify_no_digest_fails_closed() {
        let dir = TempDir::new("nodigest");
        let good = dir.join("xray");
        write_file(&good, b"pretend xray-core binary\n");
        let err = verify_with(Some(&good), "", None).unwrap_err();
        assert!(err.contains("without an xray-core checksum"));
        // Also for a short/bogus digest.
        let err = verify_with(Some(&good), "abc", None).unwrap_err();
        assert!(err.contains("without an xray-core checksum"));
        // The compiled-in default in host test builds has no digest unless
        // MV_XRAY_SHA256 was set at build time.
        assert!(expected_sha256().is_empty() || expected_sha256().len() == 64);
    }

    #[test]
    fn bare_name_is_looked_up_in_path() {
        let dir = TempDir::new("path");
        let good = dir.join("xray");
        write_file(&good, b"pretend xray-core binary\n");
        let want = sha256_file(&good).unwrap();
        let path_env = dir.0.to_string_lossy().into_owned();
        let resolved = verify_with(Some("xray"), &want, Some(&path_env)).unwrap();
        assert_eq!(
            std::fs::canonicalize(&resolved).unwrap(),
            std::fs::canonicalize(&good).unwrap()
        );
        // Not on PATH.
        let empty_dir = TempDir::new("empty");
        let err =
            verify_with(Some("xray"), &want, Some(&empty_dir.0.to_string_lossy())).unwrap_err();
        assert_eq!(err, "cannot locate xray");
        // Multiple PATH entries: first non-executable/missing skipped.
        let multi = format!(
            "{}:{}",
            empty_dir.0.to_string_lossy(),
            dir.0.to_string_lossy()
        );
        assert!(verify_with(Some("xray"), &want, Some(&multi)).is_ok());
        // A directory named like the command is not an executable file.
        let fake = TempDir::new("fake");
        fs::create_dir(fake.0.join("xray")).unwrap();
        assert!(verify_with(Some("xray"), &want, Some(&fake.0.to_string_lossy())).is_err());
        // Default PATH when unset does not contain the temp dir.
        assert_eq!(
            verify_with(Some("xray"), &want, None).unwrap_err(),
            "cannot locate xray"
        );
    }

    #[test]
    fn resolve_cmd_defaults_to_android_paths() {
        // With a bogus PATH env, slash commands are used verbatim without stat.
        assert_eq!(
            resolve_cmd(Some("/does/not/exist/xray"), Some("/nowhere")),
            Some("/does/not/exist/xray".to_string())
        );
        assert_eq!(resolve_cmd(Some(""), Some("/bin")), None);
        assert_eq!(resolve_cmd(None, Some("/bin")), None);
    }
}
