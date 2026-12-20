//! Subscription auto-update (`subupdate.go`): decode share links from a plain
//! or base64 body, fetch every registered subscription (direct, then through
//! the local SOCKS inbound) and leave changed categories in
//! `pending_sublist.txt` for the WebUI to import.

use crate::json::go_quote;
use crate::ring::Ring;
use crate::util::{b64_raw_std_decode, b64_std_encode, ensure_tls_provider, write_file_mode};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// The config's local SOCKS inbound.
pub const SOCKS_ADDR: &str = "127.17.1.3:808";

/// `subNodes`: returns the share links of a subscription body (plain or
/// base64), one per line.
pub fn sub_nodes(body: &str) -> String {
    let decoded;
    let mut text = body;
    if !body.contains("://") {
        let mut mapped = String::with_capacity(body.len());
        for ch in body.chars() {
            match ch {
                '\r' | '\n' | ' ' | '\t' | '=' => {}
                '-' => mapped.push('+'),
                '_' => mapped.push('/'),
                c => mapped.push(c),
            }
        }
        let Ok(bytes) = b64_raw_std_decode(&mapped) else {
            return String::new();
        };
        decoded = String::from_utf8_lossy(&bytes).into_owned();
        text = &decoded;
    }
    let mut out = String::new();
    for line in text.split('\n') {
        let l = line.trim();
        if l.contains("://") {
            out.push_str(l);
            out.push('\n');
        }
    }
    out
}

/// Lowercase hex MD5 of a string (`sumHex`).
pub fn sum_hex(s: &str) -> String {
    use md5::{Digest, Md5};
    let mut h = Md5::new();
    h.update(s.as_bytes());
    let digest = h.finalize();
    let mut out = String::with_capacity(32);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

async fn read_limited(res: &mut reqwest::Response, limit: usize) -> Result<Vec<u8>, String> {
    let mut b = Vec::new();
    while b.len() < limit {
        match res.chunk().await {
            Ok(Some(chunk)) => {
                let take = chunk.len().min(limit - b.len());
                b.extend_from_slice(&chunk[..take]);
            }
            Ok(None) => break,
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(b)
}

/// `fetchSub` with an injectable SOCKS address (production passes
/// [`SOCKS_ADDR`]). Tries direct first, then `socks5h://<socks_addr>`.
pub async fn fetch_sub_with(u: &str, socks_addr: &str) -> Result<String, String> {
    ensure_tls_provider();
    let mut last: Option<String> = None;
    for proxy in [None, Some(socks_addr)] {
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(40));
        if let Some(socks) = proxy {
            match reqwest::Proxy::all(format!("socks5h://{socks}")) {
                Ok(p) => builder = builder.proxy(p),
                Err(e) => {
                    last = Some(e.to_string());
                    continue;
                }
            }
        }
        let client = match builder.build() {
            Ok(c) => c,
            Err(e) => {
                last = Some(e.to_string());
                continue;
            }
        };
        let req = client.get(u).header("User-Agent", "v2rayNG/2.2.3");
        let mut res = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                last = Some(e.to_string());
                continue;
            }
        };
        let status = res.status().as_u16();
        let read = read_limited(&mut res, 16 << 20).await;
        drop(res);
        match read {
            Ok(bytes) if status == 200 => {
                return Ok(String::from_utf8_lossy(&bytes).into_owned());
            }
            Ok(_) => {
                last = Some(format!("HTTP {status} <nil>"));
            }
            Err(e) => {
                last = Some(format!("HTTP {status} {e}"));
            }
        }
    }
    Err(last.unwrap_or_default())
}

pub async fn fetch_sub(u: &str) -> Result<String, String> {
    fetch_sub_with(u, SOCKS_ADDR).await
}

fn list_line_files(cache: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(cache) {
        for e in rd.flatten() {
            let name = e.file_name();
            if name.to_string_lossy().ends_with(".line") {
                out.push(e.path());
            }
        }
    }
    out.sort();
    out
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

/// `updateSubs` with an injectable SOCKS address for tests.
pub async fn update_subs_with(data_dir: &Path, log: &Ring, socks_addr: &str) {
    let Ok(list) = std::fs::read(data_dir.join("autocheck_sublist.txt")) else {
        return;
    };
    let cache = data_dir.join("sublist_cache");
    create_dir_private(&cache);
    let pending = data_dir.join("pending_sublist.txt");
    if std::fs::metadata(&pending).is_err() {
        // The WebUI took the last one.
        for p in list_line_files(&cache) {
            let _ = std::fs::remove_file(p);
        }
    }
    let list_text = String::from_utf8_lossy(&list);
    for raw_entry in list_text.split('\n') {
        let entry = raw_entry.trim();
        let Some(i) = entry.rfind('#') else {
            continue;
        };
        if !entry.starts_with("http") {
            continue;
        }
        let link = &entry[..i];
        let cat = &entry[i + 1..];
        if cat.is_empty() || cat.contains(':') {
            continue;
        }
        let fetched = fetch_sub_with(link, socks_addr).await;
        let failed = fetched.is_err();
        let nodes = match &fetched {
            Ok(body) => sub_nodes(body),
            Err(_) => String::new(),
        };
        if failed || nodes.is_empty() {
            eprintln!("subscription {}: no nodes ({failed})", go_quote(cat));
            log.write(format!("[magicv2ray] subscription update failed: {cat}\n").as_bytes());
            continue;
        }
        let key = cache.join(sum_hex(entry));
        let sum_path = with_suffix(&key, ".sum");
        let line_path = with_suffix(&key, ".line");
        let new_sum = sum_hex(&nodes);
        if let Ok(old) = std::fs::read(&sum_path) {
            if old == new_sum.as_bytes() {
                continue;
            }
        }
        let line = format!("{cat}:{}\n", b64_std_encode(nodes.as_bytes()));
        if write_file_mode(&line_path, line.as_bytes(), 0o600).is_ok() {
            let _ = write_file_mode(&sum_path, new_sum.as_bytes(), 0o600);
        }
    }
    let mut all = String::new();
    for p in list_line_files(&cache) {
        if let Ok(b) = std::fs::read(&p) {
            all.push_str(&String::from_utf8_lossy(&b));
        }
    }
    if !all.is_empty() {
        let _ = write_file_mode(&pending, all.as_bytes(), 0o600);
    }
}

pub async fn update_subs(data_dir: &Path, log: &Ring) {
    update_subs_with(data_dir, log, SOCKS_ADDR).await
}

pub fn create_dir_private(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let _ = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir);
    }
    #[cfg(not(unix))]
    {
        let _ = std::fs::create_dir_all(dir);
    }
}

/// `subLoop`: wait 90 s, update, then update every hour.
pub async fn sub_loop(
    data_dir: PathBuf,
    log: Arc<Ring>,
    initial_delay: Duration,
    interval: Duration,
) {
    tokio::time::sleep(initial_delay).await;
    loop {
        update_subs(&data_dir, &log).await;
        tokio::time::sleep(interval).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sub_nodes_ports_go_feature_test() {
        let plain = "vless://a@b:1#x\r\njunk\nss://y\n";
        let want = "vless://a@b:1#x\nss://y\n";
        assert_eq!(sub_nodes(plain), want);
        assert_eq!(sub_nodes(&b64_std_encode(plain.as_bytes())), want);
    }

    #[test]
    fn sub_nodes_accepts_url_safe_unpadded_and_strips_whitespace() {
        let plain = "vless://a@b:1#x\n";
        let enc = b64_std_encode(plain.as_bytes());
        // URL-safe / unpadded variant with inserted whitespace and padding removed.
        let noisy = enc
            .replace('+', "-")
            .replace('/', "_")
            .replace('=', "")
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i % 3 == 0 {
                    format!("{c} ")
                } else {
                    c.to_string()
                }
            })
            .collect::<String>();
        assert_eq!(sub_nodes(&noisy), plain);
        // Body with :// is used as-is even if it looks base64-ish.
        assert_eq!(sub_nodes("a://b"), "a://b\n");
    }

    #[test]
    fn sub_nodes_returns_empty_for_bad_base64_or_no_links() {
        assert_eq!(sub_nodes("not valid base64!!"), "");
        assert_eq!(sub_nodes("just some text\nwithout links\n"), "");
        assert_eq!(sub_nodes(&b64_std_encode(b"nothing here\n")), "");
        assert_eq!(sub_nodes(""), "");
    }

    #[test]
    fn sub_nodes_trims_each_line_and_keeps_duplicates_in_order() {
        let body = "  vless://a  \n\n ss://b\r\nvless://a\n";
        assert_eq!(sub_nodes(body), "vless://a\nss://b\nvless://a\n");
    }

    #[test]
    fn sum_hex_matches_known_md5_vectors() {
        assert_eq!(sum_hex(""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(sum_hex("abc"), "900150983cd24fb0d6963f7d28e17f72");
    }
}
