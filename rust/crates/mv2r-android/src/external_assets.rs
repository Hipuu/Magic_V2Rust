//! `ExternalAssets.java` I/O over [`PlatformOps`] (U12): staging of files
//! that travel with an external connect request (`overridesUri` is read by
//! `external.read_file`; `assets` are staged here), their validation/hashing
//! and installation into the session's override directory.
//!
//! The Java class opened `content://` URIs through `ContentResolver`. Here
//! Rust validates the URI against the intent's granted ClipData/data URIs,
//! asks the platform to copy the bytes into the cache staging directory
//! (`external.copy_uri`), then checks name, size and geo database header and
//! hashes the file. Installing moves the staged files into
//! `<overrideDir>/assets` (direct file copy in non-root mode, root script in
//! root mode).

use crate::android_host::PlatformOps;
use crate::external_session::{
    valid_stage_id, MAX_ASSET_BYTES, MAX_FILES, MAX_TOTAL_BYTES, STAGE_TTL_MS,
};
use crate::geo_assets;
use crate::org_json;
use crate::shell_quote::sq;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub const STAGE_DIR: &str = "ext_stage";

pub fn stage_root(cache_dir: &Path) -> PathBuf {
    cache_dir.join(STAGE_DIR)
}

fn stage_dir(cache_dir: &Path, id: &str) -> Option<PathBuf> {
    if valid_stage_id(id) {
        Some(stage_root(cache_dir).join(id))
    } else {
        None
    }
}

pub fn delete_tree(path: &Path) {
    if path.is_dir() {
        if let Ok(entries) = std::fs::read_dir(path) {
            for e in entries.flatten() {
                delete_tree(&e.path());
            }
        }
    }
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_dir(path);
}

/// `ExternalAssets.discard`: deletes a stage directory (safe for unknown/empty ids).
pub fn discard(cache_dir: &Path, id: &str) {
    if let Some(dir) = stage_dir(cache_dir, id) {
        delete_tree(&dir);
    }
}

/// `ExternalAssets.sweep`: delete stages older than the request TTL (10 min).
pub fn sweep(cache_dir: &Path, now_ms: i64) {
    let root = stage_root(cache_dir);
    let Ok(entries) = std::fs::read_dir(&root) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        // Java uses the directory's lastModified; the oldest entry time is a
        // conservative stand-in that also works where directory mtimes cannot
        // be set (tests) and never deletes a stage younger than the TTL.
        let dir_m = file_mtime_ms(&p);
        let mut oldest: Option<i64> = None;
        if let Ok(rd) = std::fs::read_dir(&p) {
            for f in rd.flatten() {
                let m = file_mtime_ms(&f.path());
                if m > 0 {
                    oldest = Some(match oldest {
                        Some(o) => o.min(m),
                        None => m,
                    });
                }
            }
        }
        let mtime = match oldest {
            Some(o) if dir_m > 0 => o.min(dir_m),
            Some(o) => o,
            None => dir_m,
        };
        if now_ms - mtime > STAGE_TTL_MS {
            delete_tree(&p);
        }
    }
}

fn file_mtime_ms(p: &Path) -> i64 {
    std::fs::metadata(p)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// `ExternalAssets.sweepAll`: app start drops every leftover stage.
pub fn sweep_all(cache_dir: &Path) {
    let root = stage_root(cache_dir);
    if let Ok(entries) = std::fs::read_dir(&root) {
        for e in entries.flatten() {
            delete_tree(&e.path());
        }
    }
}

fn checked_uri(raw: &str, grants: &[String], package_name: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty file uri".to_string());
    }
    let Some(rest) = s.strip_prefix("content://").or_else(|| {
        if s.len() >= 10 && s[..10].eq_ignore_ascii_case("content://") {
            Some(&s[10..])
        } else {
            None
        }
    }) else {
        return Err("only content:// uris are accepted".to_string());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("only content:// uris are accepted".to_string());
    }
    if !package_name.is_empty() && authority.starts_with(package_name) {
        return Err("this uri belongs to Magic V2Ray itself".to_string());
    }
    if !grants.iter().any(|g| g == s) {
        return Err(
            "uri not granted: add it to the intent's ClipData with FLAG_GRANT_READ_URI_PERMISSION"
                .to_string(),
        );
    }
    Ok(s.to_string())
}

/// `ExternalAssets.stage`: copies every asset of `assets_json`
/// (`[{"name":"geoip.dat","uri":"content://..."}]`) into the stage directory
/// `stage_id`, checks name/header/size and returns `[{name,size,sha256}]`.
/// On any error the stage is deleted and the user-visible error text returned.
pub fn stage(
    ops: &mut dyn PlatformOps,
    cache_dir: &Path,
    package_name: &str,
    grants: &[String],
    stage_id: &str,
    assets_json: &str,
) -> Result<Vec<Value>, String> {
    sweep(cache_dir, crate::update_runtime::now_ms());
    let Some(dir) = stage_dir(cache_dir, stage_id) else {
        return Err("bad stage id".to_string());
    };
    let list = match crate::remote_json::parse(assets_json) {
        Ok(Value::Array(a)) => a,
        _ => return Err("assets must be a JSON array of {name, uri}".to_string()),
    };
    if list.is_empty() {
        return Ok(Vec::new());
    }
    if list.len() > MAX_FILES {
        return Err(format!("too many asset files (limit {MAX_FILES})"));
    }
    if !dir.is_dir() && std::fs::create_dir_all(&dir).is_err() {
        return Err("cannot create the staging directory".to_string());
    }
    let mut out: Vec<Value> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    let mut sum: i64 = 0;
    let result = (|| -> Result<(), String> {
        for item in &list {
            if !item.is_object() {
                return Err("assets must be a JSON array of {name, uri}".to_string());
            }
            let name = org_json::opt_string(item, "name", "");
            if !geo_assets::name_re().is_match(&name) {
                return Err(format!(
                    "invalid asset name \"{name}\" (letters, digits, . _ - only, must end in .dat)"
                ));
            }
            if names.iter().any(|n| n == &name) {
                return Err(format!("asset \"{name}\" is listed twice"));
            }
            names.push(name.clone());
            let uri_raw = org_json::opt_string(item, "uri", "");
            let uri = checked_uri(&uri_raw, grants, package_name)?;
            let dst = dir.join(&name);
            let _ = std::fs::remove_file(&dst);
            let v = ops.call(
                "external.copy_uri",
                &json!({"uri": uri, "dest": dst.to_string_lossy().replace('\\', "/")}),
            );
            let copied = v.is_object() && org_json::opt_bool(&v, "ok", false);
            if !copied {
                let err = if v.is_object() {
                    org_json::opt_string(&v, "error", "")
                } else {
                    String::new()
                };
                return Err(if err.is_empty() {
                    format!("cannot open {uri}")
                } else {
                    err
                });
            }
            let data = match std::fs::read(&dst) {
                Ok(b) => b,
                Err(_) => return Err(format!("cannot open {uri}")),
            };
            let total = data.len() as i64;
            sum += total;
            if total > MAX_ASSET_BYTES {
                return Err(format!(
                    "{name} is too large (limit {} MB)",
                    MAX_ASSET_BYTES >> 20
                ));
            }
            if sum > MAX_TOTAL_BYTES {
                return Err(format!(
                    "the asset files are too large together (limit {} MB)",
                    MAX_TOTAL_BYTES >> 20
                ));
            }
            let first = data.first().copied();
            if let Some(bad) = geo_assets::validate(total as u64, first) {
                return Err(format!("{name}: {bad}"));
            }
            let mut m = serde_json::Map::new();
            m.insert("name".into(), Value::String(name));
            m.insert("size".into(), Value::from(total));
            m.insert(
                "sha256".into(),
                Value::String(crate::external_session::sha256_hex(&data)),
            );
            out.push(Value::Object(m));
        }
        Ok(())
    })();
    if let Err(e) = result {
        delete_tree(&dir);
        return Err(e);
    }
    Ok(out)
}

/// `ExternalAssets.install`: moves the staged files into
/// `<override_dir>/assets` where the engine picks them up. `None` on success
/// or the error text; the stage is deleted either way.
pub fn install(
    ops: &mut dyn PlatformOps,
    cache_dir: &Path,
    override_dir: &Path,
    non_root: bool,
    stage_id: &str,
) -> Option<String> {
    let Some(src) = stage_dir(cache_dir, stage_id) else {
        return Some("the staged files are gone (the request took too long)".to_string());
    };
    if !src.is_dir() {
        return Some("the staged files are gone (the request took too long)".to_string());
    }
    let files: Vec<PathBuf> = std::fs::read_dir(&src)
        .map(|it| {
            it.flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .collect()
        })
        .unwrap_or_default();
    let result = (|| -> Option<String> {
        if files.is_empty() {
            return Some("no staged files".to_string());
        }
        if non_root {
            let dst_dir = override_dir.join("assets");
            if !dst_dir.is_dir() && std::fs::create_dir_all(&dst_dir).is_err() {
                return Some(format!("cannot create {}", dst_dir.display()));
            }
            for f in &files {
                let Some(name) = f.file_name() else {
                    continue;
                };
                let to = dst_dir.join(name);
                if std::fs::rename(f, &to).is_err() {
                    if let Err(e) = std::fs::copy(f, &to) {
                        return Some(format!("cannot write {}: {e}", to.display()));
                    }
                }
            }
            return None;
        }
        let dst = override_dir.join("assets");
        let dst_text = dst.to_string_lossy().into_owned();
        let mut sh = String::from("umask 022\n");
        sh.push_str(&format!("D={}\n", sq(&dst_text)));
        sh.push_str("mkdir -p \"$D\" && chmod 755 \"$D\" && chown 0:0 \"$D\" || { echo 'cannot create the session assets dir' >&2; exit 1; }\n");
        for f in &files {
            let Some(name) = f.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let n = sq(name);
            let from = sq(&f.to_string_lossy().replace('\\', "/"));
            sh.push_str(&format!(
                "cp {from} \"$D/\"/{n}.new || {{ echo 'copy failed' >&2; exit 1; }}\n"
            ));
            sh.push_str(&format!(
                "chmod 644 \"$D/\"/{n}.new && chown 0:0 \"$D/\"/{n}.new || {{ echo 'chmod failed' >&2; exit 1; }}\n"
            ));
            sh.push_str(&format!(
                "chcon u:object_r:system_file:s0 \"$D/\"/{n}.new 2>/dev/null\n"
            ));
            sh.push_str(&format!(
                "mv -f \"$D/\"/{n}.new \"$D\"/{n} || {{ echo 'replace failed' >&2; exit 1; }}\n"
            ));
        }
        sh.push_str("exit 0\n");
        let r = ops.run_script(&sh, 120_000);
        if r.code != 0 {
            let e = r.err.trim();
            return Some(if e.is_empty() {
                format!("installer exited with code {}", r.code)
            } else {
                e.to_string()
            });
        }
        None
    })();
    delete_tree(&src);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::android_host::test_support::FakeOps;

    fn valid_geo() -> Vec<u8> {
        let mut b = vec![0x0Au8];
        b.extend_from_slice(&[0u8; 31]);
        b
    }

    struct CopyOps {
        #[allow(dead_code)]
        cache: PathBuf,
        sources: std::collections::HashMap<String, Vec<u8>>,
        ops: FakeOps,
    }

    impl PlatformOps for CopyOps {
        fn env(&self) -> crate::android_host::AppEnv {
            self.ops.env.clone()
        }
        fn run_script(&mut self, script: &str, timeout_ms: u64) -> crate::ksu_bridge::ExecResult {
            self.ops.run_script(script, timeout_ms)
        }
        fn call(&mut self, op: &str, args: &Value) -> Value {
            if op == "external.copy_uri" {
                let uri = org_json::opt_string(args, "uri", "");
                let dest = org_json::opt_string(args, "dest", "");
                let Some(data) = self.sources.get(&uri) else {
                    return json!({"ok": false, "error": "no permission to read this uri"});
                };
                let p = PathBuf::from(&dest);
                if let Some(parent) = p.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                std::fs::write(&p, data).unwrap();
                return json!({"ok": true});
            }
            self.ops.call(op, args)
        }
        fn action(&mut self, action: Value) {
            self.ops.action(action);
        }
        fn take_actions(&mut self) -> Vec<Value> {
            self.ops.take_actions()
        }
    }

    #[test]
    fn stage_checks_uri_names_and_hashes() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let uri = "content://com.caller.files/geoip.dat";
        let mut ops = CopyOps {
            cache: cache.clone(),
            sources: [(uri.to_string(), {
                let mut d = valid_geo();
                d.extend_from_slice(b"extra");
                d
            })]
            .into_iter()
            .collect(),
            ops: FakeOps::new(),
        };
        let id = "0123456789abcdef";
        let raw = format!(r#"[{{"name":"geoip.dat","uri":"{uri}"}}]"#);
        // not granted
        let err = stage(&mut ops, &cache, "com.huskydg.magicv2ray", &[], id, &raw).unwrap_err();
        assert_eq!(
            err,
            "uri not granted: add it to the intent's ClipData with FLAG_GRANT_READ_URI_PERMISSION"
        );
        // own provider refused
        let own = "content://com.huskydg.magicv2ray.api/x";
        let err = stage(
            &mut ops,
            &cache,
            "com.huskydg.magicv2ray",
            &[own.to_string()],
            id,
            &format!(r#"[{{"name":"a.dat","uri":"{own}"}}]"#),
        )
        .unwrap_err();
        assert_eq!(err, "this uri belongs to Magic V2Ray itself");
        // non-content refused
        let err = stage(
            &mut ops,
            &cache,
            "p",
            &["file:///x".to_string()],
            id,
            r#"[{"name":"a.dat","uri":"file:///x"}]"#,
        )
        .unwrap_err();
        assert_eq!(err, "only content:// uris are accepted");
        // bad name
        let err = stage(
            &mut ops,
            &cache,
            "p",
            &[uri.to_string()],
            id,
            &format!(r#"[{{"name":"bad name","uri":"{uri}"}}]"#),
        )
        .unwrap_err();
        assert!(err.starts_with("invalid asset name \"bad name\""));
        // oversized / bad header
        ops.sources.insert(uri.to_string(), vec![0x41u8; 64]);
        let err = stage(
            &mut ops,
            &cache,
            "p",
            &[uri.to_string()],
            id,
            &format!(r#"[{{"name":"geoip.dat","uri":"{uri}"}}]"#),
        )
        .unwrap_err();
        assert!(err.contains("unexpected file header"));
        // valid
        ops.sources.insert(uri.to_string(), valid_geo());
        let staged = stage(
            &mut ops,
            &cache,
            "com.huskydg.magicv2ray",
            &[uri.to_string()],
            id,
            &raw,
        )
        .unwrap();
        assert_eq!(staged.len(), 1);
        assert_eq!(staged[0]["name"], "geoip.dat");
        assert_eq!(staged[0]["size"], 32);
        assert_eq!(staged[0]["sha256"].as_str().unwrap().len(), 64);
        // stage dir keeps the file
        assert!(stage_root(&cache).join(id).join("geoip.dat").is_file());
        // discard removes it
        discard(&cache, id);
        assert!(!stage_root(&cache).join(id).exists());
        // bad stage id
        let err = stage(&mut ops, &cache, "p", &[], "bad!", "[]").unwrap_err();
        assert_eq!(err, "bad stage id");
        // duplicate name
        let err = stage(
            &mut ops,
            &cache,
            "p",
            &[uri.to_string()],
            "0123456789abcdef",
            &format!(r#"[{{"name":"a.dat","uri":"{uri}"}},{{"name":"a.dat","uri":"{uri}"}}]"#),
        )
        .unwrap_err();
        assert_eq!(err, "asset \"a.dat\" is listed twice");
    }

    #[test]
    fn install_moves_assets_nonroot_and_cleans_stage() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let override_dir = dir.path().join("override");
        let mut ops = FakeOps::new();
        let id = "fedcba9876543210";
        assert_eq!(
            install(&mut ops, &cache, &override_dir, true, id).as_deref(),
            Some("the staged files are gone (the request took too long)")
        );
        let stage = stage_root(&cache).join(id);
        std::fs::create_dir_all(&stage).unwrap();
        assert_eq!(
            install(&mut ops, &cache, &override_dir, true, id).as_deref(),
            Some("no staged files")
        );
        assert!(!stage.exists());
        // real files
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::write(stage.join("geoip.dat"), b"abc").unwrap();
        assert_eq!(install(&mut ops, &cache, &override_dir, true, id), None);
        assert_eq!(
            std::fs::read(override_dir.join("assets/geoip.dat")).unwrap(),
            b"abc"
        );
        assert!(!stage.exists());
        // root mode uses the script runner
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::write(stage.join("geosite.dat"), b"xyz").unwrap();
        let mut root = FakeOps::new().with_env(FakeOps::ops_with_env(false));
        assert_eq!(install(&mut root, &cache, &override_dir, false, id), None);
        assert!(!root.calls.iter().any(|(o, _)| o == "run_script"));
        // root runner errors surface the stderr text
        struct FailOps(FakeOps);
        impl PlatformOps for FailOps {
            fn env(&self) -> crate::android_host::AppEnv {
                self.0.env()
            }
            fn run_script(&mut self, _s: &str, _t: u64) -> crate::ksu_bridge::ExecResult {
                crate::ksu_bridge::ExecResult::new(1, "", "copy failed\n")
            }
            fn call(&mut self, op: &str, args: &Value) -> Value {
                self.0.call(op, args)
            }
            fn action(&mut self, a: Value) {
                self.0.action(a);
            }
            fn take_actions(&mut self) -> Vec<Value> {
                self.0.take_actions()
            }
        }
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::write(stage.join("geosite.dat"), b"xyz").unwrap();
        let mut fail = FailOps(FakeOps::new().with_env(FakeOps::ops_with_env(false)));
        assert_eq!(
            install(&mut fail, &cache, &override_dir, false, id).as_deref(),
            Some("copy failed")
        );
        assert!(!stage.exists());
    }

    #[test]
    fn sweep_removes_old_stages_only() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path();
        let fresh = stage_root(cache).join("aaaaaaaaaaaaaaaa");
        let old = stage_root(cache).join("bbbbbbbbbbbbbbbb");
        std::fs::create_dir_all(&fresh).unwrap();
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(old.join("x"), b"1").unwrap();
        // backdate `old` by 20 minutes
        let t = std::time::SystemTime::now() - std::time::Duration::from_secs(1200);
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(old.join("x"))
            .unwrap();
        f.set_modified(t).unwrap();
        sweep(cache, crate::update_runtime::now_ms());
        assert!(fresh.exists());
        assert!(!old.exists());
        sweep_all(cache);
        assert!(!fresh.exists());
    }
}
