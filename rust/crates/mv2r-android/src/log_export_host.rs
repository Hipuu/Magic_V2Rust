//! Android/PlatformOps glue for `LogExporter.java` ("Export app logs"):
//! gathers the device info, logcat, logs, session info, config and network
//! dump through [`PlatformOps`], renders/masks the entries with [`log_export`]
//! and writes the ZIP into `<cacheDir>/export/`.
//!
//! The generated `MainActivity.exportLogsAction` worker thread calls the
//! `logsBuildZip` JNI entry point (which lands here) and then saves the ZIP to
//! Downloads (MediaStore) or the SAF picker as before.

use crate::android_host::{AndroidSessionHost, PlatformOps};
use crate::external_session::ExternalSession;
use crate::log_export::{self, ExportInputs};
use crate::org_json;
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::Path;

fn call_str(ops: &mut dyn PlatformOps, op: &str, args: Value) -> String {
    match ops.call(op, &args) {
        Value::Null => String::new(),
        Value::String(s) => s,
        other => org_json::java_to_string(&other),
    }
}

fn run_script_text(ops: &mut dyn PlatformOps, script: &str, timeout_ms: u64) -> String {
    ops.run_script(script, timeout_ms).out
}

/// `appLog()`: platform `log.logcat` (ProcessBuilder in the shim), falling
/// back to `sh -c logcat ...` when the callback is unavailable (host tests).
fn collect_app_log(ops: &mut dyn PlatformOps) -> String {
    let mut text = call_str(ops, "log.logcat", Value::Object(Default::default()));
    if text.is_empty() {
        // `LogExporter.appLog` itself reads at most MAX_TEXT_CHARS.
        let script = "logcat -d -v threadtime -t 6000 2>&1";
        text = run_script_text(ops, script, 10_000);
    }
    let mut sb = log_export::app_log_header();
    let limit = log_export::MAX_TEXT_CHARS;
    let mut count = sb.chars().count();
    if count < limit {
        for line in text.lines() {
            let line_len = line.chars().count() + 1;
            if count + line_len >= limit {
                break;
            }
            sb.push_str(line);
            sb.push('\n');
            count += line_len;
        }
    }
    sb
}

/// `tailFile(path)`: the tail script runs through PlatformOps (root shell in
/// root mode, app shell otherwise).
fn tail_file(ops: &mut dyn PlatformOps, path: &str) -> String {
    let script = log_export::tail_file_script(path);
    let out = run_script_text(ops, &script, log_export::TAIL_FILE_TIMEOUT_MS);
    if out.trim().is_empty() {
        log_export::empty_file_note(path)
    } else {
        out
    }
}

/// `device.info` callback payload fields with safe defaults.
fn device_field_str(device: &Value, key: &str, default: &str) -> String {
    if device.get(key).is_none() {
        default.to_string()
    } else {
        org_json::opt_string(device, key, default)
    }
}

/// Gathers everything `LogExporter.build` puts into the ZIP (unmasked values
/// through [`log_export::build_entries`] / [`log_export::render_entries`]).
pub fn collect_entries(
    ops: &mut dyn PlatformOps,
    session: &mut ExternalSession,
    files_json: Option<&str>,
) -> Result<Vec<(String, String)>, String> {
    let env = ops.env();
    let non_root = env.non_root;
    let datadir = env.datadir();
    let stubdir = env.stubdir();
    let moddir = env.moddir();

    let device = {
        let v = ops.call("device.info", &serde_json::json!({}));
        if v.is_object() {
            v
        } else {
            Value::Object(Default::default())
        }
    };
    let tz_offset = org_json::opt_long(&device, "tzOffsetMinutes", 0) as i32;
    let tz_id = device_field_str(&device, "timeZone", "UTC");
    let now = crate::update_runtime::now_ms();

    // deviceinfo.txt
    let getprop = run_script_text(ops, "getprop 2>&1", 10_000);
    let props = log_export::filter_props(&getprop);
    let runtime_script = log_export::device_info_script(non_root, &datadir, &moddir);
    let runtime_out = run_script_text(
        ops,
        &runtime_script,
        log_export::DEVICE_INFO_SCRIPT_TIMEOUT_MS,
    );
    let device_info = log_export::device_info_text(
        &device,
        &props,
        &runtime_out,
        now,
        tz_offset,
        &tz_id,
        non_root,
    );

    let app_log = collect_app_log(ops);

    // xray.log and backend logs
    let xray_log_file = if non_root {
        tail_file(ops, &format!("{stubdir}/logs/xray.log"))
    } else {
        String::new()
    };
    let xray_log_service = if non_root {
        String::new()
    } else {
        let script = log_export::xray_log_from_service_script(&moddir, &stubdir);
        let out = run_script_text(ops, &script, log_export::XRAY_LOG_TIMEOUT_MS);
        if out.trim().is_empty() {
            "(empty: log_read gave no output)\n".to_string()
        } else {
            out
        }
    };
    let (xray_datadir_log, service_log, proxy_control_log) = if non_root {
        (String::new(), String::new(), String::new())
    } else {
        (
            tail_file(ops, &format!("{datadir}/xray.log")),
            tail_file(ops, &format!("{datadir}/service.log")),
            tail_file(ops, &format!("{datadir}/proxy_control.log")),
        )
    };
    let hotspot_log = if non_root {
        tail_file(ops, &format!("{stubdir}/logs/hotspot.log"))
    } else {
        String::new()
    };

    // session info and config
    let (session_active, session_info, session_dir) = {
        let mut sh = AndroidSessionHost { ops: &mut *ops };
        let active = session.is_active(&mut sh);
        if active {
            let state = session.state(&mut sh);
            let dir = session.override_dir(&mut sh);
            let ls = ops.run_script(
                &log_export::session_ls_script(&dir),
                log_export::SESSION_LS_TIMEOUT_MS,
            );
            let info = log_export::session_info_text(&state, &dir, &ls.out);
            (true, info, dir)
        } else {
            (false, String::new(), datadir.clone())
        }
    };
    let cfg_dir = if session_active {
        session_dir.as_str()
    } else {
        datadir.as_str()
    };
    let cfg_path = format!("{cfg_dir}/config.v3.json");
    let config_script = log_export::config_json_cat_script(&cfg_path);
    let config_raw = run_script_text(ops, &config_script, log_export::TAIL_FILE_TIMEOUT_MS);

    // network.txt
    let network_script = log_export::network_info_script(non_root, &stubdir);
    let network_info = run_script_text(ops, &network_script, log_export::NETWORK_INFO_TIMEOUT_MS);

    let inputs = ExportInputs {
        non_root,
        device_info,
        app_log,
        xray_log_service,
        xray_log_file,
        xray_datadir_log,
        service_log,
        proxy_control_log,
        hotspot_log,
        session_active,
        session_info,
        config_raw,
        network_info,
    };
    let entries = log_export::build_entries(files_json, &inputs);
    Ok(log_export::render_entries(&entries))
}

/// `LogExporter.build`: collects the entries and writes
/// `<cacheDir>/export/MagicV2Ray_logs_<stamp>.zip` (removing older files in
/// the export directory first). Returns the ZIP path.
pub fn build_zip(
    ops: &mut dyn PlatformOps,
    session: &mut ExternalSession,
    files_json: Option<&str>,
) -> Result<String, String> {
    let env = ops.env();
    let device = {
        let v = ops.call("device.info", &serde_json::json!({}));
        if v.is_object() {
            v
        } else {
            Value::Object(Default::default())
        }
    };
    let tz_offset = org_json::opt_long(&device, "tzOffsetMinutes", 0) as i32;
    let entries = collect_entries(ops, session, files_json)?;
    let dir = Path::new(&env.cache_dir).join("export");
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    if let Ok(old) = fs::read_dir(&dir) {
        for entry in old.flatten() {
            let p = entry.path();
            if p.is_file() {
                let _ = fs::remove_file(p);
            }
        }
    }
    let now = crate::update_runtime::now_ms();
    let stamp = log_export::stamp(now, tz_offset);
    let zip_name = log_export::zip_file_name(&stamp);
    let zip_path = dir.join(&zip_name);
    write_zip(&zip_path, &entries)?;
    Ok(zip_path.to_string_lossy().replace('\\', "/"))
}

/// Writes the rendered entries as a deflated ZIP (Java `ZipOutputStream`
/// defaults to deflate, entry names in `LinkedHashMap` order).
pub fn write_zip(path: &Path, entries: &[(String, String)]) -> Result<(), String> {
    let file =
        fs::File::create(path).map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    let mut zip = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (name, text) in entries {
        zip.start_file(name.as_str(), options)
            .map_err(|e| format!("zip entry {name}: {e}"))?;
        zip.write_all(text.as_bytes())
            .map_err(|e| format!("zip write {name}: {e}"))?;
    }
    zip.finish()
        .map_err(|e| format!("cannot finish zip: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::android_host::{AppEnv, PlatformOps};
    use crate::ksu_bridge::ExecResult;
    use serde_json::json;
    use std::collections::HashMap;

    struct FakeOps {
        env: AppEnv,
        responses: HashMap<String, Value>,
        calls: Vec<(String, Value)>,
        scripts: Vec<String>,
    }

    impl FakeOps {
        fn new(env: AppEnv) -> Self {
            Self {
                env,
                responses: HashMap::new(),
                calls: Vec::new(),
                scripts: Vec::new(),
            }
        }
        fn respond(mut self, op: &str, v: Value) -> Self {
            self.responses.insert(op.to_string(), v);
            self
        }
    }

    impl PlatformOps for FakeOps {
        fn env(&self) -> AppEnv {
            self.env.clone()
        }
        fn run_script(&mut self, script: &str, _timeout_ms: u64) -> ExecResult {
            self.scripts.push(script.to_string());
            let out = if script == "getprop 2>&1" {
                "[ro.product.model]: [TestModel]\n[ro.build.version.release]: [14]\n[other]: [x]\n"
                    .to_string()
            } else if script.contains("### ip addr") {
                "### ip addr\n".to_string()
            } else if script.contains("== Runtime ==") {
                "== Runtime ==\nid: uid=10000\n".to_string()
            } else if script.contains("config.v3.json'") && script.contains("cat ") {
                r#"{"outbounds":[{"settings":{"vnext":[{"users":[{"id":"11111111-2222-3333-4444-555555555555"}]}]}}]}"#.to_string()
            } else if script.contains("tail -c 2097152") && script.contains("logs/xray.log") {
                "xray line 11111111-2222-3333-4444-555555555555\n".to_string()
            } else if script.contains("tail -c 2097152") && script.contains("logs/hotspot.log") {
                "hotspot line\n".to_string()
            } else if script.contains("ls -la") {
                "total 0\n".to_string()
            } else {
                "(file not found: x)".to_string()
            };
            ExecResult::new(0, out, "")
        }
        fn call(&mut self, op: &str, args: &Value) -> Value {
            self.calls.push((op.to_string(), args.clone()));
            self.responses.get(op).cloned().unwrap_or(Value::Null)
        }
        fn action(&mut self, _action: Value) {}
        fn take_actions(&mut self) -> Vec<Value> {
            Vec::new()
        }
    }

    fn env_with(tmp: &Path) -> AppEnv {
        AppEnv {
            package_name: "com.huskydg.magicv2ray".into(),
            files_dir: tmp.join("files").to_string_lossy().replace('\\', "/"),
            cache_dir: tmp.join("cache").to_string_lossy().replace('\\', "/"),
            native_lib_dir: String::new(),
            sdk: 34,
            non_root: true,
            version_name: "v7".into(),
            version_code: 1,
        }
    }

    #[test]
    fn collects_full_entries_masks_and_writes_zip() {
        let tmp = tempfile::tempdir().unwrap();
        let env = env_with(tmp.path());
        // Layout for the fake ops: non-root uses files/data etc.
        let mut ops = FakeOps::new(env.clone())
            .respond(
                "device.info",
                json!({
                    "manufacturer": "Google", "model": "TestModel", "brand": "google",
                    "device": "dev", "product": "prod", "hardware": "hw", "board": "brd",
                    "supportedAbis": ["x86_64"], "hasRam": false, "screen": "1x1 @1dpi",
                    "locale": "en-US", "timeZone": "UTC", "tzOffsetMinutes": 0,
                    "sdkInt": 34, "release": "14", "codename": "REL",
                    "securityPatch": "2024-01-01", "buildId": "B", "display": "B.1",
                    "incremental": "1", "fingerprint": "fp", "buildType": "user",
                    "tags": "release-keys", "kernelVersion": "5.15",
                    "packageName": "com.huskydg.magicv2ray", "hasPackageInfo": true,
                    "versionName": "v7", "versionCode": 1, "installer": "null",
                    "webview": ""
                }),
            )
            .respond("log.logcat", json!("I/mv2r: hello\nW/mv2r: warn\n"));
        let mut session = ExternalSession::new();
        let entries =
            collect_entries(&mut ops, &mut session, Some(r#"{"settings.txt":"a=1"}"#)).unwrap();
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "settings.txt",
                "deviceinfo.txt",
                "app.log",
                "xray.log",
                "hotspot.log",
                "config.json",
                "network.txt"
            ]
        );
        let map: HashMap<&str, &str> = entries
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(map["settings.txt"], "a=1");
        assert!(map["deviceinfo.txt"].contains("Device (full name):    Google TestModel"));
        assert!(map["deviceinfo.txt"].contains("TestModel"));
        assert!(map["deviceinfo.txt"].contains("Non-root (VpnService)"));
        assert!(map["deviceinfo.txt"].contains("[ro.build.version.release]: [14]"));
        assert!(map["app.log"].starts_with("# app.log - logcat of this app (last 6000 lines;"));
        assert!(map["app.log"].contains("I/mv2r: hello"));
        // UUID masked in xray.log and config.json; config.json secrets masked.
        assert_eq!(map["xray.log"], "xray line xxxxx\n");
        assert!(map["hotspot.log"].contains("hotspot line"));
        assert!(map["config.json"].contains("\"id\": \"xxxxx\""));
        assert!(map["config.json"].contains("\n  \"outbounds\": ["));
        assert!(map["network.txt"].contains("### ip addr"));
        // No root-only entries in non-root mode.
        assert!(!names.contains(&"service.log"));
        assert!(!names.contains(&"xray-datadir.log"));
        assert!(!names.contains(&"session.txt"));
        // device.info / log.logcat were requested through PlatformOps.
        assert!(ops.calls.iter().any(|(o, _)| o == "device.info"));
        assert!(ops.calls.iter().any(|(o, _)| o == "log.logcat"));

        // build_zip writes the archive under cache/export with the mask applied.
        let zip_path = build_zip(&mut ops, &mut session, Some(r#"{"a.txt":"b"}"#)).unwrap();
        assert!(zip_path.starts_with(&format!("{}/export/MagicV2Ray_logs_", env.cache_dir)));
        assert!(zip_path.ends_with(".zip"));
        let file = fs::File::open(&zip_path).unwrap();
        let mut archive = zip::ZipArchive::new(file).unwrap();
        let mut names: Vec<String> = (0..archive.len())
            .map(|i| archive.by_index(i).unwrap().name().to_string())
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                "a.txt",
                "app.log",
                "config.json",
                "deviceinfo.txt",
                "hotspot.log",
                "network.txt",
                "xray.log"
            ]
        );
        let mut cfg = String::new();
        std::io::Read::read_to_string(&mut archive.by_name("config.json").unwrap(), &mut cfg)
            .unwrap();
        assert!(cfg.contains("\"id\": \"xxxxx\""));

        // A second build removes the old export file.
        let zip2 = build_zip(&mut ops, &mut session, Some("{}")).unwrap();
        let files: Vec<_> = fs::read_dir(Path::new(&env.cache_dir).join("export"))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(files.len(), 1);
        assert!(zip2.ends_with(".zip"));
    }
}
