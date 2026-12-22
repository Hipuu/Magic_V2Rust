//! Pure logic of `SubUpdater.java`: one round of the non-root subscription
//! auto-update.
//!
//!   in : `autocheck_sublist.txt`   `<url>#<category>` per line (written by the WebUI)
//!   out: `pending_sublist.txt`     `<category>:<base64 of the node uris>` per line
//! The `sublist_cache/<md5 of the entry>.{sum,line,dirty}` files are the same
//! as in root mode (`native/jni/service/subupdate.c`). Downloading and the
//! hourly job schedule stay in the platform glue.

use base64::alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::GeneralPurpose;
use base64::engine::GeneralPurposeConfig;
use base64::Engine as _;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_LIST: u64 = 1 << 20;

fn is_uri_line(line: &str) -> bool {
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len()
        && (b[i].is_ascii_alphanumeric() || b[i] == b'+' || b[i] == b'.' || b[i] == b'-')
    {
        i += 1;
    }
    (2..=16).contains(&i) && i + 2 < b.len() && b[i] == b':' && b[i + 1] == b'/' && b[i + 2] == b'/'
}

/// Base64 decode with the leniency of `java.util.Base64.getDecoder()`: the
/// input has already been reduced to alphabet characters, and a final 2 or 3
/// character unit is accepted without padding.
fn decode_java_base64(clean: &str) -> Result<Vec<u8>, String> {
    let config = GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone);
    let engine = GeneralPurpose::new(&alphabet::STANDARD, config);
    engine
        .decode(clean.as_bytes())
        .map_err(|error| format!("Illegal base64 data: {error}"))
}

/// `SubUpdater.nodes`: the node uris of a subscription body (plain or
/// base64), one per line, each terminated by `\n`; empty when there is none.
pub fn nodes(body: &str) -> Result<String, String> {
    let scheme = body
        .find("://")
        .map(|byte| body[..byte].encode_utf16().count());
    let text = match scheme {
        Some(scheme) if scheme < 512 => body.to_string(),
        _ => {
            let mut clean = String::new();
            for ch in body.chars() {
                if ch == '=' {
                    break;
                }
                let ch = match ch {
                    '_' => '/',
                    '-' => '+',
                    other => other,
                };
                if ch.is_ascii_alphanumeric() || ch == '+' || ch == '/' {
                    clean.push(ch);
                }
            }
            if clean.len() % 4 == 1 {
                clean.pop();
            }
            let bytes = decode_java_base64(&clean)?;
            String::from_utf8_lossy(&bytes).into_owned()
        }
    };
    let mut out = String::new();
    for line in text.replace('\r', "").split('\n') {
        if is_uri_line(line) {
            out.push_str(line);
            out.push('\n');
        }
    }
    Ok(out)
}

fn dirty(cache: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(cache) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().ends_with(".dirty"))
                .unwrap_or(false)
        })
        .collect();
    files.sort_by(|a, b| a.to_string_lossy().cmp(&b.to_string_lossy()));
    files
}

fn read_text(path: &Path) -> Result<String, String> {
    let bytes =
        fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// `SubUpdater.updateAll`: fetch every registered subscription, leave
/// changed categories in `pending_sublist.txt` for the WebUI to import.
/// `fetcher` returns the body or `None` when the download failed.
pub fn update_all(
    data: &Path,
    fetcher: &mut dyn FnMut(&str) -> Option<String>,
    stopped: &dyn Fn() -> bool,
) -> Result<(), String> {
    let list = data.join("autocheck_sublist.txt");
    let list_len = match fs::metadata(&list) {
        Ok(meta) if meta.is_file() => meta.len(),
        _ => return Ok(()),
    };
    if list_len == 0 || list_len > MAX_LIST {
        return Ok(());
    }
    let cache = data.join("sublist_cache");
    if !cache.is_dir() {
        fs::create_dir_all(&cache)
            .map_err(|error| format!("cannot create {}: {error}", cache.display()))?;
    }
    let pending = data.join("pending_sublist.txt");
    // No pending file => the WebUI took the previous one, nothing is waiting any more.
    if !pending.exists() {
        for file in dirty(&cache) {
            let _ = fs::remove_file(file);
        }
    }

    let list_text = read_text(&list)?;
    for raw in list_text.split('\n') {
        if stopped() {
            break;
        }
        let entry = raw.trim_end_matches('\r');
        let Some(hash) = entry.rfind('#') else {
            continue;
        };
        if entry.starts_with('#') {
            continue;
        }
        let url = &entry[..hash];
        let cat = &entry[hash + 1..];
        if !url.starts_with("http") || cat.is_empty() || cat.contains(':') {
            continue;
        }
        let Some(body) = fetcher(url) else {
            continue;
        };
        let uris = nodes(&body)?;
        if uris.is_empty() {
            continue;
        }
        let key = md5_hex(entry.as_bytes());
        let sum = md5_hex(uris.as_bytes());
        let sum_file = cache.join(format!("{key}.sum"));
        if sum_file.is_file() && read_text(&sum_file)? == sum {
            continue;
        }
        let line = format!(
            "{cat}:{}\n",
            base64::engine::general_purpose::STANDARD.encode(uris.as_bytes())
        );
        fs::write(cache.join(format!("{key}.line")), line)
            .map_err(|error| format!("cannot write {key}.line: {error}"))?;
        fs::write(&sum_file, &sum).map_err(|error| format!("cannot write {key}.sum: {error}"))?;
        fs::write(cache.join(format!("{key}.dirty")), "")
            .map_err(|error| format!("cannot write {key}.dirty: {error}"))?;
    }

    // Rebuild pending from every dirty entry (also the ones the WebUI has not taken yet).
    let dirty_files = dirty(&cache);
    if dirty_files.is_empty() {
        return Ok(());
    }
    let mut out = String::new();
    for file in &dirty_files {
        let name = file
            .file_name()
            .map(|name| name.to_string_lossy().replace(".dirty", ".line"))
            .unwrap_or_default();
        let line = cache.join(name);
        if line.is_file() {
            out.push_str(&read_text(&line)?);
        }
    }
    let tmp = data.join(".sublist.tmp.pending");
    fs::write(&tmp, out).map_err(|error| format!("cannot write {}: {error}", tmp.display()))?;
    if fs::rename(&tmp, &pending).is_err() {
        return Err(format!("cannot write {}", pending.display()));
    }
    Ok(())
}

// ------------------------------------------------------------------ md5

const K5: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];
const R5: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

struct Md5 {
    s: [u32; 4],
    len: u64,
    buf: [u8; 64],
    n: usize,
}

impl Md5 {
    fn new() -> Self {
        Self {
            s: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476],
            len: 0,
            buf: [0; 64],
            n: 0,
        }
    }
    fn block(&mut self, p: &[u8]) {
        let mut w = [0u32; 16];
        for i in 0..16 {
            w[i] = u32::from_le_bytes([p[i * 4], p[i * 4 + 1], p[i * 4 + 2], p[i * 4 + 3]]);
        }
        let (mut a, mut b, mut cc, mut d) = (self.s[0], self.s[1], self.s[2], self.s[3]);
        for i in 0..64 {
            let (f, g) = if i < 16 {
                ((b & cc) | (!b & d), i)
            } else if i < 32 {
                ((d & b) | (!d & cc), (5 * i + 1) & 15)
            } else if i < 48 {
                (b ^ cc ^ d, (3 * i + 5) & 15)
            } else {
                (cc ^ (b | !d), (7 * i) & 15)
            };
            let t = d;
            d = cc;
            cc = b;
            let x = a.wrapping_add(f).wrapping_add(K5[i]).wrapping_add(w[g]);
            b = b.wrapping_add(x.rotate_left(R5[i]));
            a = t;
        }
        self.s[0] = self.s[0].wrapping_add(a);
        self.s[1] = self.s[1].wrapping_add(b);
        self.s[2] = self.s[2].wrapping_add(cc);
        self.s[3] = self.s[3].wrapping_add(d);
    }
    fn update(&mut self, mut p: &[u8]) {
        self.len += p.len() as u64;
        while !p.is_empty() {
            let k = (64 - self.n).min(p.len());
            self.buf[self.n..self.n + k].copy_from_slice(&p[..k]);
            self.n += k;
            p = &p[k..];
            if self.n == 64 {
                let b = self.buf;
                self.block(&b);
                self.n = 0;
            }
        }
    }
    fn hex(mut self) -> String {
        let bits = self.len * 8;
        self.update(&[0x80]);
        while self.n != 56 {
            self.update(&[0]);
        }
        self.update(&bits.to_le_bytes());
        let mut out = String::with_capacity(32);
        for w in &self.s {
            for j in 0..4 {
                out.push_str(&format!("{:02x}", (w >> (8 * j)) & 0xff));
            }
        }
        out
    }
}

pub fn md5_hex(data: &[u8]) -> String {
    let mut c = Md5::new();
    c.update(data);
    c.hex()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(s: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
    }

    #[test]
    fn md5_matches_known_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn nodes_plain_and_base64() {
        let plain = "vless://a@b:1#x\r\njunk\nss://y\n";
        let want = "vless://a@b:1#x\nss://y\n";
        assert_eq!(nodes(plain).unwrap(), want);
        assert_eq!(nodes(&b64(plain)).unwrap(), want);
        // url-safe, unpadded, with ignored whitespace
        let enc = b64(plain)
            .replace('+', "-")
            .replace('/', "_")
            .replace('=', "");
        let noisy: String = enc
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i % 3 == 0 {
                    format!("{c} ")
                } else {
                    c.to_string()
                }
            })
            .collect();
        assert_eq!(nodes(&noisy).unwrap(), want);
        // scheme / line predicate needs 2..=16 scheme characters
        assert_eq!(nodes("a://b").unwrap(), "");
        assert_eq!(nodes("ab://b").unwrap(), "ab://b\n");
        let lines = "a://x\nab://ok\nhttp://h\nabcdefghijklmnop://yes\nabcdefghijklmnopq://no\n";
        assert_eq!(
            nodes(lines).unwrap(),
            "ab://ok\nhttp://h\nabcdefghijklmnop://yes\n"
        );
    }

    #[test]
    fn nodes_errors_and_empty_body() {
        assert_eq!(nodes("not valid base64!!").unwrap(), "");
        assert_eq!(nodes("A").unwrap(), "");
        assert_eq!(nodes("just some text\nwithout links\n").unwrap(), "");
        assert_eq!(nodes("").unwrap(), "");
    }

    #[test]
    fn update_all_writes_cache_and_pending_then_skips_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        fs::write(
            data.join("autocheck_sublist.txt"),
            "https://example.test/sub#Cat\r\n# comment\nnothttp://x#Cat\n",
        )
        .unwrap();
        let body = b64("vless://a@b:1#n1\nss://c@d:2#n2\n");
        let mut calls = Vec::new();
        let mut fetch = |url: &str| {
            calls.push(url.to_string());
            Some(body.clone())
        };
        update_all(data, &mut fetch, &|| false).unwrap();
        assert_eq!(calls, vec!["https://example.test/sub"]);
        let entry = "https://example.test/sub#Cat";
        let key = md5_hex(entry.as_bytes());
        let uris = "vless://a@b:1#n1\nss://c@d:2#n2\n";
        assert_eq!(
            fs::read_to_string(data.join("sublist_cache").join(format!("{key}.sum"))).unwrap(),
            md5_hex(uris.as_bytes())
        );
        assert!(data
            .join("sublist_cache")
            .join(format!("{key}.dirty"))
            .is_file());
        let pending = fs::read_to_string(data.join("pending_sublist.txt")).unwrap();
        assert_eq!(pending, format!("Cat:{}\n", b64(uris)));

        // Second run while pending still exists: same body keeps the files.
        let mut fetch = |_: &str| Some(body.clone());
        update_all(data, &mut fetch, &|| false).unwrap();
        assert_eq!(
            fs::read_to_string(data.join("pending_sublist.txt")).unwrap(),
            format!("Cat:{}\n", b64(uris))
        );

        // WebUI took pending (deleted it): dirty is cleared, unchanged body pushes nothing.
        fs::remove_file(data.join("pending_sublist.txt")).unwrap();
        let mut fetch = |_: &str| Some(body.clone());
        update_all(data, &mut fetch, &|| false).unwrap();
        assert!(!data.join("pending_sublist.txt").exists());
        assert!(!data
            .join("sublist_cache")
            .join(format!("{key}.dirty"))
            .exists());

        // Changed body creates a fresh pending line.
        let changed = b64("trojan://x@y:443#n3\n");
        let mut fetch = |_: &str| Some(changed.clone());
        update_all(data, &mut fetch, &|| false).unwrap();
        assert_eq!(
            fs::read_to_string(data.join("pending_sublist.txt")).unwrap(),
            format!("Cat:{}\n", b64("trojan://x@y:443#n3\n"))
        );
    }

    #[test]
    fn update_all_skips_empty_list_and_failed_fetches() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        let mut fetch = |_: &str| Some(String::new());
        update_all(data, &mut fetch, &|| false).unwrap();
        assert!(!data.join("sublist_cache").exists());

        fs::write(data.join("autocheck_sublist.txt"), "https://x/sub#Cat\n").unwrap();
        let mut fetch = |_: &str| None;
        update_all(data, &mut fetch, &|| false).unwrap();
        assert!(!data.join("pending_sublist.txt").exists());

        // body without node uris is skipped too
        let mut fetch = |_: &str| Some("no links here".to_string());
        update_all(data, &mut fetch, &|| false).unwrap();
        assert!(!data.join("pending_sublist.txt").exists());
    }

    #[test]
    fn update_all_stops_but_rebuilds_existing_dirty() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        fs::write(
            data.join("autocheck_sublist.txt"),
            "https://x/a#A\nhttps://x/b#B\n",
        )
        .unwrap();
        fs::write(data.join("pending_sublist.txt"), "old\n").unwrap();
        let cache = data.join("sublist_cache");
        fs::create_dir_all(&cache).unwrap();
        let key = md5_hex(b"https://x/a#A");
        fs::write(cache.join(format!("{key}.line")), "A:b2xk\n").unwrap();
        fs::write(cache.join(format!("{key}.dirty")), "").unwrap();
        let mut calls = 0;
        let mut fetch = |_: &str| {
            calls += 1;
            Some(b64("vless://new@h:1\n"))
        };
        update_all(data, &mut fetch, &|| true).unwrap();
        assert_eq!(calls, 0);
        assert_eq!(
            fs::read_to_string(data.join("pending_sublist.txt")).unwrap(),
            "A:b2xk\n"
        );
    }
}
