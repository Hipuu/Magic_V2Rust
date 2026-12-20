//! Geo database helpers (`geo.go`): seeding, listing, delete/rename/install
//! and downloading into the staging folder.

use crate::paths::{rand_hex, Paths};
use crate::util::{ensure_tls_provider, write_file_mode};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const GEO_MAX_BYTES: u64 = 256 << 20;

/// `^[A-Za-z0-9][A-Za-z0-9._-]{0,60}\.dat$`
pub fn geo_name_ok(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() < 5 || bytes.len() > 65 || !name.ends_with(".dat") {
        return false;
    }
    let prefix = &bytes[..bytes.len() - 4];
    if prefix.is_empty() || prefix.len() > 61 {
        return false;
    }
    let first = prefix[0];
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    prefix[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// Copies the databases shipped next to the engine binary into the user's
/// folder when they are missing (`seedGeo`).
pub fn seed_geo(paths: &Paths) {
    for n in ["geoip.dat", "geosite.dat"] {
        let dst = paths.geo_dir().join(n);
        if std::fs::metadata(&dst).is_ok() {
            continue;
        }
        if let Ok(b) = std::fs::read(paths.geo_source_dir().join(n)) {
            let _ = write_file_mode(&dst, &b, 0o600);
        }
    }
}

/// Lines for `GET /api/geo`: `name|size|mtimeUnix|sameAsShipped\n`, sorted by
/// file name like Go's `os.ReadDir`.
pub fn geo_list_text(paths: &Paths) -> String {
    let dir = paths.geo_dir();
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return String::new();
    };
    let mut entries: Vec<(String, std::path::PathBuf)> = Vec::new();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        entries.push((name, e.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut text = String::new();
    for (name, path) in entries {
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if meta.is_dir() || !geo_name_ok(&name) {
            continue;
        }
        let mut same = 0;
        let a = std::fs::read(&path).unwrap_or_default();
        if let Ok(b) = std::fs::read(paths.geo_source_dir().join(&name)) {
            if a == b {
                same = 1;
            }
        }
        let mtime = unix_seconds(meta.modified().ok());
        text.push_str(&format!("{}|{}|{}|{}\n", name, meta.len(), mtime, same));
    }
    text
}

fn unix_seconds(t: Option<SystemTime>) -> i64 {
    match t {
        None => 0,
        Some(t) => match t.duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_secs() as i64,
            Err(e) => {
                -(e.duration().as_secs() as i64)
                    - if e.duration().subsec_nanos() > 0 {
                        1
                    } else {
                        0
                    }
            }
        },
    }
}

/// `POST /api/geo/delete`: returns "OK" or "FAIL".
pub fn geo_delete(paths: &Paths, name: &str) -> &'static str {
    if !geo_name_ok(name) {
        return "FAIL";
    }
    let p = paths.geo_dir().join(name);
    if std::fs::remove_file(&p).is_err() {
        let _ = std::fs::remove_dir(&p);
    }
    seed_geo(paths);
    "OK"
}

/// `POST /api/geo/rename`: returns "OK", "EXISTS" or "FAIL".
pub fn geo_rename(paths: &Paths, from: &str, to: &str) -> &'static str {
    if !geo_name_ok(from) || !geo_name_ok(to) {
        return "FAIL";
    }
    let to_path = paths.geo_dir().join(to);
    if from != to && std::fs::metadata(&to_path).is_ok() {
        return "EXISTS";
    }
    if std::fs::rename(paths.geo_dir().join(from), &to_path).is_err() {
        return "FAIL";
    }
    seed_geo(paths);
    "OK"
}

/// `POST /api/geo/install`: move a staged `.part` download into place.
/// Returns "OK" or "FAIL_DL".
pub fn geo_install(paths: &Paths, src: &str, name: &str) -> &'static str {
    let stage = paths.geo_stage_dir();
    let stage_clean = go_clean_path(&stage.to_string_lossy());
    if !geo_name_ok(name)
        || go_dir_path(&go_clean_path(src)) != stage_clean
        || !src.ends_with(".part")
    {
        return "FAIL_DL";
    }
    if std::fs::rename(src, paths.geo_dir().join(name)).is_err() {
        return "FAIL_DL";
    }
    "OK"
}

/// `download`: saves a geo database (at most 256 MB) into the staging folder.
pub async fn download_geo(paths: &Paths, url: &str) -> Result<String, String> {
    ensure_tls_provider();
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(600))
        .build()
        .map_err(|e| e.to_string())?;
    let mut res = client.get(url).send().await.map_err(|e| e.to_string())?;
    let status = res.status().as_u16();
    if status != 200 {
        return Err(format!("HTTP {status}"));
    }
    let stage = paths.geo_stage_dir();
    let _ = std::fs::create_dir_all(&stage);
    let hex = rand_hex()?;
    let p = stage.join(format!("dl_{}.part", &hex[..16]));
    let mut f = std::fs::File::create(&p).map_err(|e| e.to_string())?;
    use std::io::Write as _;
    let limit = GEO_MAX_BYTES + 1;
    let mut n: u64 = 0;
    let mut read_err: Option<String> = None;
    while n < limit {
        match res.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = (limit - n) as usize;
                let take = chunk.len().min(remaining);
                if let Err(e) = f.write_all(&chunk[..take]) {
                    read_err = Some(e.to_string());
                    break;
                }
                n += take as u64;
            }
            Ok(None) => break,
            Err(e) => {
                read_err = Some(e.to_string());
                break;
            }
        }
    }
    drop(f);
    let err = if let Some(e) = read_err {
        Some(e)
    } else if n == 0 || n > GEO_MAX_BYTES {
        Some("bad file size".to_string())
    } else {
        None
    };
    if let Some(e) = err {
        let _ = std::fs::remove_file(&p);
        return Err(e);
    }
    Ok(p.to_string_lossy().into_owned())
}

/// Our port of Go's `filepath.Clean` for the host platform, enough for the
/// install path confinement check.
pub fn go_clean_path(path: &str) -> String {
    #[cfg(windows)]
    {
        clean_windows(path)
    }
    #[cfg(not(windows))]
    {
        clean_posix(path)
    }
}

/// Our port of Go's `filepath.Dir` for the host platform.
pub fn go_dir_path(path: &str) -> String {
    #[cfg(windows)]
    {
        dir_windows(&clean_windows(path))
    }
    #[cfg(not(windows))]
    {
        dir_posix(&clean_posix(path))
    }
}

#[cfg(not(windows))]
fn clean_posix(p: &str) -> String {
    if p.is_empty() {
        return ".".to_string();
    }
    let rooted = p.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if let Some(last) = parts.last() {
                    if *last != ".." {
                        parts.pop();
                    } else if !rooted {
                        parts.push("..");
                    }
                } else if !rooted {
                    parts.push("..");
                }
            }
            x => parts.push(x),
        }
    }
    let joined = parts.join("/");
    if rooted {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}

#[cfg(not(windows))]
fn dir_posix(clean: &str) -> String {
    match clean.rfind('/') {
        None => ".".to_string(),
        Some(0) => "/".to_string(),
        Some(i) => clean[..i].to_string(),
    }
}

#[cfg(windows)]
fn split_windows_volume(p: &str) -> (&str, &str) {
    let bytes = p.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return (&p[..2], &p[2..]);
    }
    if let Some(rest) = p.strip_prefix(r"\\") {
        // UNC volume: \\host\share
        let mut end = 0;
        let mut slashes = 0;
        for (idx, ch) in rest.char_indices() {
            if ch == '\\' {
                slashes += 1;
                if slashes == 2 {
                    end = idx;
                    break;
                }
            }
        }
        if slashes == 2 {
            let vol_end = 2 + end;
            return (&p[..vol_end], &p[vol_end..]);
        }
        return (p, "");
    }
    ("", p)
}

#[cfg(windows)]
fn clean_windows(path: &str) -> String {
    let p = path.replace('/', "\\");
    if p.is_empty() {
        return ".".to_string();
    }
    let (volume, rest) = split_windows_volume(&p);
    if rest.is_empty() {
        if volume.is_empty() {
            return ".".to_string();
        }
        return format!("{volume}.");
    }
    let rooted = rest.starts_with('\\');
    let mut parts: Vec<&str> = Vec::new();
    for part in rest.split('\\') {
        match part {
            "" | "." => {}
            ".." => {
                if let Some(last) = parts.last() {
                    if *last != ".." {
                        parts.pop();
                    } else if !rooted {
                        parts.push("..");
                    }
                } else if !rooted {
                    parts.push("..");
                }
            }
            x => parts.push(x),
        }
    }
    let joined = parts.join("\\");
    if rooted {
        format!("{volume}\\{joined}")
    } else if joined.is_empty() {
        if volume.is_empty() {
            ".".to_string()
        } else {
            format!("{volume}.")
        }
    } else if volume.is_empty() {
        joined
    } else {
        format!("{volume}{joined}")
    }
}

#[cfg(windows)]
fn dir_windows(clean: &str) -> String {
    let (volume, rest) = split_windows_volume(clean);
    if rest.is_empty() {
        if volume.is_empty() {
            return ".".to_string();
        }
        return format!("{volume}.");
    }
    match rest.rfind('\\') {
        Some(0) => {
            if rest.starts_with(r"\\") {
                // UNC path root handling
                let idx = clean.rfind('\\').unwrap_or(0);
                clean[..=idx].to_string()
            } else {
                format!("{volume}\\")
            }
        }
        Some(i) => {
            if volume.is_empty() {
                rest[..i].to_string()
            } else {
                format!("{volume}{}", &rest[..i])
            }
        }
        None => {
            if volume.is_empty() {
                ".".to_string()
            } else {
                format!("{volume}.")
            }
        }
    }
}

/// Path safety helper used by tests and the download route checks.
pub fn is_abs_stage_path(paths: &Paths, src: &str) -> bool {
    let stage = go_clean_path(&paths.geo_stage_dir().to_string_lossy());
    go_dir_path(&go_clean_path(src)) == stage && Path::new(src).is_absolute()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn geo_name_regex_boundaries() {
        assert!(geo_name_ok("geoip.dat"));
        assert!(geo_name_ok("a.dat"));
        assert!(geo_name_ok("A0._-z.dat"));
        assert!(!geo_name_ok(".dat"));
        assert!(!geo_name_ok("-a.dat"));
        assert!(!geo_name_ok("a/b.dat"));
        assert!(!geo_name_ok("a\\b.dat"));
        assert!(!geo_name_ok("a.dat "));
        assert!(!geo_name_ok("geoip.DAT"));
        assert!(!geo_name_ok("a.txt"));
        let max_name = format!("{}.dat", "a".repeat(61));
        assert_eq!(max_name.len(), 65);
        assert!(geo_name_ok(&max_name));
        let too_long = format!("{}.dat", "a".repeat(62));
        assert!(!geo_name_ok(&too_long));
    }

    #[test]
    fn seed_geo_copies_only_missing_files() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("bin");
        let data = dir.path().join("data");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(data.join("location_assets")).unwrap();
        std::fs::write(bin.join("geoip.dat"), b"new-ip").unwrap();
        std::fs::write(bin.join("geosite.dat"), b"new-site").unwrap();
        std::fs::create_dir_all(bin.join("location_assets")).ok();
        let paths = Paths::new(dir.path().join("w"), data.clone(), bin.join("xray-rs"));
        // Existing geoip.dat must not be overwritten.
        std::fs::write(paths.geo_dir().join("geoip.dat"), b"old-ip").unwrap();
        seed_geo(&paths);
        assert_eq!(
            std::fs::read(paths.geo_dir().join("geoip.dat")).unwrap(),
            b"old-ip"
        );
        assert_eq!(
            std::fs::read(paths.geo_dir().join("geosite.dat")).unwrap(),
            b"new-site"
        );
    }

    #[test]
    fn geo_list_sorts_and_marks_same_as_shipped() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("bin");
        let data = dir.path().join("data");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(data.join("location_assets")).unwrap();
        let paths = Paths::new(dir.path().join("w"), data.clone(), bin.join("xray-rs"));
        std::fs::write(bin.join("geoip.dat"), b"same").unwrap();
        std::fs::write(paths.geo_dir().join("geoip.dat"), b"same").unwrap();
        std::fs::write(paths.geo_dir().join("zeta.dat"), b"12345").unwrap();
        std::fs::write(paths.geo_dir().join("bad name.dat"), b"x").unwrap();
        std::fs::write(paths.geo_dir().join("notes.txt"), b"x").unwrap();
        std::fs::create_dir_all(paths.geo_dir().join("dir.dat")).unwrap();
        let text = geo_list_text(&paths);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        let geoip: Vec<&str> = lines[0].split('|').collect();
        assert_eq!(geoip[0], "geoip.dat");
        assert_eq!(geoip[1], "4");
        assert_eq!(geoip[3], "1");
        let zeta: Vec<&str> = lines[1].split('|').collect();
        assert_eq!(zeta[0], "zeta.dat");
        assert_eq!(zeta[1], "5");
        assert_eq!(zeta[3], "0");
    }

    #[test]
    fn geo_delete_rename_and_seed_behaviour() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("bin");
        let data = dir.path().join("data");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(data.join("location_assets")).unwrap();
        std::fs::write(bin.join("geoip.dat"), b"shipped").unwrap();
        let paths = Paths::new(dir.path().join("w"), data.clone(), bin.join("xray-rs"));
        std::fs::write(paths.geo_dir().join("geoip.dat"), b"local").unwrap();

        assert_eq!(geo_delete(&paths, "../geoip.dat"), "FAIL");
        assert_eq!(geo_delete(&paths, "geoip.dat"), "OK");
        // delete re-seeds from next to the binary
        assert_eq!(
            std::fs::read(paths.geo_dir().join("geoip.dat")).unwrap(),
            b"shipped"
        );

        assert_eq!(geo_rename(&paths, "geoip.dat", "geoip.dat"), "OK");
        std::fs::write(paths.geo_dir().join("other.dat"), b"other").unwrap();
        assert_eq!(geo_rename(&paths, "geoip.dat", "other.dat"), "EXISTS");
        assert_eq!(geo_rename(&paths, "missing.dat", "new.dat"), "FAIL");
        assert_eq!(geo_rename(&paths, "other.dat", "renamed.dat"), "OK");
        assert!(paths.geo_dir().join("renamed.dat").exists());
        assert!(!paths.geo_dir().join("other.dat").exists());
        assert_eq!(geo_rename(&paths, "bad", "renamed.dat"), "FAIL");
    }

    #[test]
    fn geo_install_checks_stage_dir_and_suffix() {
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(data.join("location_assets")).unwrap();
        let stage = data.join("geo_stage");
        std::fs::create_dir_all(&stage).unwrap();
        let paths = Paths::new(
            dir.path().join("w"),
            data.clone(),
            dir.path().join("bin/xray-rs"),
        );
        let good = stage.join("dl_abc.part");
        std::fs::write(&good, b"data").unwrap();
        let good_str = good.to_string_lossy().into_owned();

        assert_eq!(geo_install(&paths, &good_str, "bad name"), "FAIL_DL");
        assert_eq!(geo_install(&paths, &good_str, "geoip.dat"), "OK");
        assert_eq!(
            std::fs::read(paths.geo_dir().join("geoip.dat")).unwrap(),
            b"data"
        );

        std::fs::write(&good, b"data2").unwrap();
        let wrong_suffix = stage.join("dl_abc.bin");
        std::fs::write(&wrong_suffix, b"x").unwrap();
        assert_eq!(
            geo_install(&paths, &wrong_suffix.to_string_lossy(), "other.dat"),
            "FAIL_DL"
        );
        let outside = data.join("outside.part");
        std::fs::write(&outside, b"x").unwrap();
        assert_eq!(
            geo_install(&paths, &outside.to_string_lossy(), "other.dat"),
            "FAIL_DL"
        );
        std::fs::remove_file(&good).unwrap();
        assert_eq!(geo_install(&paths, &good_str, "missing.dat"), "FAIL_DL");
    }

    #[test]
    fn path_clean_and_dir_follow_host_platform() {
        #[cfg(not(windows))]
        {
            assert_eq!(go_clean_path("/a/b/../c//d/"), "/a/c/d");
            assert_eq!(go_clean_path(""), ".");
            assert_eq!(go_dir_path("/a/b/c"), "/a/b");
            assert_eq!(go_dir_path("/a"), "/");
            assert_eq!(go_dir_path("a"), ".");
            assert_eq!(
                go_clean_path("/a/b/../geo_stage/dl.part"),
                "/a/geo_stage/dl.part"
            );
        }
        #[cfg(windows)]
        {
            assert_eq!(go_clean_path(r"C:\a\b\..\c"), r"C:\a\c");
            assert_eq!(go_clean_path("C:/a//b/"), r"C:\a\b");
            assert_eq!(go_clean_path(r"C:\a\..\..\b"), r"C:\b");
            assert_eq!(
                go_dir_path(r"C:\data\geo_stage\dl.part"),
                r"C:\data\geo_stage"
            );
            assert_eq!(go_dir_path(r"C:\data\geo_stage"), r"C:\data");
        }
    }
}
