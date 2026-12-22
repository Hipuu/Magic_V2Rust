//! `cargo xtask upstream ...` — keep the fork synced with upstream
//! `vincentng295/Magic_V2Ray` branch `alpha`.
//!
//! The upstream baseline is pinned in `rust/upstream.lock`; every upstream
//! path is mapped to its Rust target in `rust/upstream-map.json`. See
//! `rust/UPSTREAM.md` for the workflow.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::workspace_root;

const USAGE: &str = "\
usage: cargo xtask upstream <command> [options]

Keeps this fork in sync with upstream (rust/upstream.lock + rust/upstream-map.json).

commands:
  status [--fetch] [--ref <rev>] [--json]
        Show upstream commits and changed files since the pinned commit,
        grouped by area with the Rust module each file maps to.
        --fetch fetches the upstream branch first.
  refs [--rev <rev> | --latest]
        Copy upstream's webroot JS/HTML/CSS reference files at <rev> (default:
        the pinned commit; --latest: the upstream branch head) into
        rust/references/webroot. Then regenerate data/fixtures and port until
        the oracle tests pass (commands are printed).
  pin [--rev <rev>]
        Update rust/upstream.lock to <rev> (default: upstream branch head):
        commit, module version/versionCode and the Go engine submodule commit.
  check
        Exit nonzero when the upstream branch head differs from the lock
        (for CI); does not fetch.
";

struct Lock {
    path: PathBuf,
    doc: Value,
}

impl Lock {
    fn load(repo: &Path) -> Result<Self, String> {
        let path = repo.join("rust").join("upstream.lock");
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let doc: Value = serde_json::from_str(&text)
            .map_err(|e| format!("cannot parse {}: {e}", path.display()))?;
        Ok(Self { path, doc })
    }

    fn branch(&self) -> &str {
        self.doc["branch"].as_str().unwrap_or("alpha")
    }

    fn commit(&self) -> &str {
        self.doc["commit"].as_str().unwrap_or("")
    }

    fn version(&self) -> &str {
        self.doc["version"].as_str().unwrap_or("")
    }

    fn version_code(&self) -> u64 {
        self.doc["version_code"].as_u64().unwrap_or(0)
    }

    fn reference_webroot(&self) -> &str {
        self.doc["reference_webroot"]
            .as_str()
            .unwrap_or("rust/references/webroot")
    }

    fn upstream_ref(&self) -> String {
        format!("upstream/{}", self.branch())
    }
}

#[derive(Clone)]
struct MapEntry {
    pattern: String,
    area: String,
    unit: String,
    rust: Vec<String>,
    how: String,
}

impl MapEntry {
    fn rust_text(&self) -> String {
        self.rust.join(", ")
    }
}

fn load_map(repo: &Path) -> Result<Vec<MapEntry>, String> {
    let path = repo.join("rust").join("upstream-map.json");
    let text =
        fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let raw: Vec<Value> =
        serde_json::from_str(&text).map_err(|e| format!("cannot parse {}: {e}", path.display()))?;
    let mut out = Vec::with_capacity(raw.len());
    for (index, item) in raw.iter().enumerate() {
        let field = |name: &str| -> Result<&str, String> {
            item.get(name)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("upstream-map.json[{index}]: missing string `{name}`"))
        };
        let rust = item
            .get("rust")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        out.push(MapEntry {
            pattern: field("pattern")?.to_owned(),
            area: field("area")?.to_owned(),
            unit: field("unit")?.to_owned(),
            rust,
            how: field("how")?.to_owned(),
        });
    }
    Ok(out)
}

/// Matches a repository-relative path against a glob where `*` matches any
/// run of characters except `/` and `**` matches across `/`.
fn glob_match(pattern: &str, path: &str) -> bool {
    fn go(p: &[u8], s: &[u8]) -> bool {
        if p.is_empty() {
            return s.is_empty();
        }
        if p.starts_with(b"**") {
            let mut rest = &p[2..];
            // `**/` also matches zero directories.
            if rest.starts_with(b"/") {
                rest = &rest[1..];
                if go(rest, s) {
                    return true;
                }
            }
            return (0..=s.len()).any(|i| go(rest, &s[i..]));
        }
        if p[0] == b'*' {
            let rest = &p[1..];
            for i in 0..=s.len() {
                if i > 0 && s[i - 1] == b'/' {
                    break;
                }
                if go(rest, &s[i..]) {
                    return true;
                }
            }
            return false;
        }
        if s.is_empty() || p[0] != s[0] {
            return false;
        }
        go(&p[1..], &s[1..])
    }
    go(pattern.as_bytes(), path.as_bytes())
}

fn map_file<'a>(map: &'a [MapEntry], path: &str) -> Option<&'a MapEntry> {
    map.iter().find(|entry| glob_match(&entry.pattern, path))
}

fn git(repo: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run git {}: {e}", args.join(" ")))?;
    if !output.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn git_ok(repo: &Path, args: &[&str]) -> bool {
    git(repo, args).is_ok()
}

fn rev_parse(repo: &Path, rev: &str) -> Result<String, String> {
    let spec = format!("{rev}^{{commit}}");
    let out = git(repo, &["rev-parse", "--verify", &spec])?;
    Ok(out.trim().to_string())
}

fn short(sha: &str) -> &str {
    &sha[..sha.len().min(9)]
}

fn today_utc() -> String {
    let days = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() / 86_400)
        .unwrap_or(0) as i64;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

fn parse_prop(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let line = line.trim();
        line.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
            .map(|value| value.trim().to_string())
    })
}

/// `git diff --name-status` line -> (status, path).
fn parse_name_status(line: &str) -> Option<(String, String)> {
    let mut parts = line.split('\t');
    let status = parts.next()?.trim().to_string();
    let first = parts.next()?.trim().to_string();
    if status.starts_with('R') || status.starts_with('C') {
        let second = parts.next().unwrap_or("").trim().to_string();
        return Some((format!("{status} {first} ->"), second));
    }
    Some((status, first))
}

pub(crate) fn cmd_upstream(args: &[String]) -> Result<(), String> {
    let Some((sub, rest)) = args.split_first() else {
        print!("{USAGE}");
        return Ok(());
    };
    let repo = workspace_root()?
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "cannot locate repository root".to_string())?;
    let lock = Lock::load(&repo)?;
    match sub.as_str() {
        "status" => status(&repo, &lock, rest),
        "check" => check(&repo, &lock, rest),
        "refs" => refs(&repo, &lock, rest),
        "pin" => pin(&repo, &lock, rest),
        "help" | "--help" | "-h" => {
            print!("{USAGE}");
            Ok(())
        }
        other => Err(format!("upstream: unknown command `{other}`\n\n{USAGE}")),
    }
}

struct StatusOptions {
    fetch: bool,
    json: bool,
    rev: Option<String>,
}

fn parse_status_options(args: &[String]) -> Result<StatusOptions, String> {
    let mut options = StatusOptions {
        fetch: false,
        json: false,
        rev: None,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--fetch" => options.fetch = true,
            "--json" => options.json = true,
            "--ref" => {
                i += 1;
                options.rev = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "upstream: `--ref` needs a value".to_string())?,
                );
            }
            other if other.starts_with("--ref=") => options.rev = Some(other[6..].to_string()),
            other => {
                return Err(format!(
                    "upstream status: unknown option `{other}`\n\n{USAGE}"
                ))
            }
        }
        i += 1;
    }
    Ok(options)
}

fn status(repo: &Path, lock: &Lock, args: &[String]) -> Result<(), String> {
    let options = parse_status_options(args)?;
    if options.fetch {
        let branch = lock.branch().to_string();
        git(repo, &["fetch", "upstream", &branch]).map_err(|e| {
            format!("upstream fetch failed (is remote `upstream` configured?): {e}")
        })?;
    }
    let reference = options.rev.unwrap_or_else(|| lock.upstream_ref());
    let upstream_sha = rev_parse(repo, &reference)?;
    let pinned_sha = lock.commit().to_string();
    let up_to_date = upstream_sha == pinned_sha;
    let map = load_map(repo)?;

    let mut commits: Vec<String> = Vec::new();
    let mut files: Vec<Value> = Vec::new();
    if !up_to_date
        && git_ok(
            repo,
            &["cat-file", "-e", &format!("{pinned_sha}^{{commit}}")],
        )
    {
        let log = git(
            repo,
            &[
                "log",
                "--no-decorate",
                "--format=%h %s",
                &format!("{pinned_sha}..{upstream_sha}"),
            ],
        )?;
        commits = log.lines().map(ToOwned::to_owned).collect();
        let diff = git(repo, &["diff", "--name-status", &pinned_sha, &upstream_sha])?;
        for line in diff.lines().filter(|line| !line.trim().is_empty()) {
            let Some((file_status, path)) = parse_name_status(line) else {
                continue;
            };
            let entry = map_file(&map, &path);
            files.push(json!({
                "status": file_status,
                "path": path,
                "area": entry.map(|e| e.area.as_str()).unwrap_or("unmapped"),
                "unit": entry.map(|e| e.unit.as_str()).unwrap_or("?"),
                "rust": entry.map(|e| e.rust_text()).unwrap_or_default(),
                "how": entry.map(|e| e.how.as_str()).unwrap_or(""),
            }));
        }
    }

    if options.json {
        let doc = json!({
            "pinned": {
                "commit": pinned_sha,
                "version": lock.version(),
                "version_code": lock.version_code(),
            },
            "upstream": {
                "ref": reference,
                "commit": upstream_sha,
            },
            "up_to_date": up_to_date,
            "commits": commits,
            "files": files,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    println!(
        "pinned:   {}  ({} / {})",
        short(&pinned_sha),
        lock.version(),
        lock.version_code()
    );
    println!("upstream: {}  ({reference})", short(&upstream_sha));
    if up_to_date {
        println!("up to date: no upstream changes since the pinned commit");
        return Ok(());
    }
    println!("\nnew upstream commits ({}):", commits.len());
    for commit in &commits {
        println!("  {commit}");
    }
    println!("\nchanged files ({}):", files.len());
    let mut by_area: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    for file in &files {
        by_area
            .entry(file["area"].as_str().unwrap_or("unmapped").to_string())
            .or_default()
            .push(file);
    }
    for (area, entries) in &by_area {
        let first = entries[0];
        println!(
            "\n[{area}]  unit {}  ->  {}",
            first["unit"].as_str().unwrap_or("?"),
            first["rust"].as_str().unwrap_or("")
        );
        for file in entries {
            println!(
                "  {:<4} {}",
                file["status"].as_str().unwrap_or("?"),
                file["path"].as_str().unwrap_or("?")
            );
        }
        if let Some(how) = first["how"].as_str().filter(|how| !how.is_empty()) {
            println!("  how: {how}");
        }
    }
    println!(
        "\nnext: `cargo run -p xtask -- upstream refs` (if webroot JS changed), regenerate data/fixtures, port, then `cargo run -p xtask -- upstream pin`."
    );
    Ok(())
}

fn check(repo: &Path, lock: &Lock, args: &[String]) -> Result<(), String> {
    for arg in args {
        match arg.as_str() {
            "--quiet" | "-q" => {}
            other => {
                return Err(format!(
                    "upstream check: unknown option `{other}`\n\n{USAGE}"
                ))
            }
        }
    }
    let upstream_sha = rev_parse(repo, &lock.upstream_ref())?;
    if upstream_sha == lock.commit() {
        println!(
            "upstream check: ok ({} {} at {})",
            lock.branch(),
            short(&upstream_sha),
            lock.version()
        );
        Ok(())
    } else {
        Err(format!(
            "upstream check: {} is at {} but rust/upstream.lock pins {}; run `cargo run -p xtask -- upstream status --fetch`",
            lock.upstream_ref(),
            short(&upstream_sha),
            short(lock.commit())
        ))
    }
}

fn refs(repo: &Path, lock: &Lock, args: &[String]) -> Result<(), String> {
    let mut rev: Option<String> = None;
    let mut latest = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--latest" => latest = true,
            "--rev" => {
                i += 1;
                rev = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "upstream refs: `--rev` needs a value".to_string())?,
                );
            }
            other if other.starts_with("--rev=") => rev = Some(other[6..].to_string()),
            other => {
                return Err(format!(
                    "upstream refs: unknown option `{other}`\n\n{USAGE}"
                ))
            }
        }
        i += 1;
    }
    if latest && rev.is_some() {
        return Err("upstream refs: pass either --rev or --latest".to_string());
    }
    let reference = if latest {
        lock.upstream_ref()
    } else {
        rev.unwrap_or_else(|| lock.commit().to_string())
    };
    let sha = rev_parse(repo, &reference)?;

    let prefix = "app/src/main/assets/webroot/";
    let listing = git(repo, &["ls-tree", "-r", "--name-only", &sha, "--", prefix])?;
    let mut wanted: Vec<(String, String)> = Vec::new();
    for path in listing.lines() {
        let ext = Path::new(path)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");
        if !matches!(ext, "js" | "html" | "css") {
            continue;
        }
        if let Some(name) = path.strip_prefix(prefix) {
            if name.contains('/') {
                continue;
            }
            wanted.push((name.to_string(), path.to_string()));
        }
    }
    wanted.sort();

    let dest = repo.join(lock.reference_webroot());
    fs::create_dir_all(&dest).map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
    let mut written = 0usize;
    for (name, path) in &wanted {
        let bytes = git_bytes(repo, &["show", &format!("{sha}:{path}")])?;
        let target = dest.join(name);
        let unchanged = fs::read(&target).map(|old| old == bytes).unwrap_or(false);
        if !unchanged {
            fs::write(&target, &bytes)
                .map_err(|e| format!("cannot write {}: {e}", target.display()))?;
            written += 1;
        }
    }
    // Remove reference files of these extensions that upstream no longer has.
    let mut removed = 0usize;
    if let Ok(entries) = fs::read_dir(&dest) {
        for entry in entries.flatten() {
            let path = entry.path();
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_string();
            if !matches!(ext.as_str(), "js" | "html" | "css") {
                continue;
            }
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !wanted.iter().any(|(wanted_name, _)| wanted_name == name) {
                fs::remove_file(&path)
                    .map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
                removed += 1;
            }
        }
    }

    println!(
        "upstream refs: {reference} ({}) -> {}",
        short(&sha),
        dest.display()
    );
    println!(
        "  {} reference file(s): {written} updated, {removed} removed, {} unchanged",
        wanted.len(),
        wanted.len() - written
    );
    if latest && sha != lock.commit() {
        println!(
            "  note: {reference} is ahead of the pinned commit {}; pass --rev <pinned> to refresh from the pin instead",
            short(lock.commit())
        );
    }
    println!("\nnext:");
    println!("  node rust/tools/dump-defaults.mjs");
    println!("  node rust/tools/dump-i18n.mjs");
    println!("  node rust/tools/helper-oracle.mjs");
    println!("  node rust/tools/main-logic-oracle.mjs");
    println!("  node rust/tools/webui-oracle.mjs");
    println!("  cargo test -p mv2r-core -p mv2r-webui   # port until green");
    Ok(())
}

fn git_bytes(repo: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let output = Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run git {}: {e}", args.join(" ")))?;
    if !output.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(output.stdout)
}

fn pin(repo: &Path, lock: &Lock, args: &[String]) -> Result<(), String> {
    let mut rev: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--rev" => {
                i += 1;
                rev = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "upstream pin: `--rev` needs a value".to_string())?,
                );
            }
            other if other.starts_with("--rev=") => rev = Some(other[6..].to_string()),
            other => return Err(format!("upstream pin: unknown option `{other}`\n\n{USAGE}")),
        }
        i += 1;
    }
    let reference = rev.unwrap_or_else(|| lock.upstream_ref());
    let sha = rev_parse(repo, &reference)?;
    let prop = git(repo, &["show", &format!("{sha}:module/module.prop")])?;
    let version = parse_prop(&prop, "version").unwrap_or_default();
    let version_code: u64 = parse_prop(&prop, "versionCode")
        .and_then(|text| text.parse().ok())
        .unwrap_or(0);
    let engine_line = git(repo, &["ls-tree", &sha, "core/xray-core"])?;
    let engine_commit = engine_line
        .split_whitespace()
        .nth(2)
        .unwrap_or("")
        .to_string();

    let mut doc = lock.doc.clone();
    doc["commit"] = json!(sha);
    doc["version"] = json!(version);
    doc["version_code"] = json!(version_code);
    doc["synced_at"] = json!(today_utc());
    if !engine_commit.is_empty() {
        doc["engine"]["commit"] = json!(engine_commit);
    }
    let mut text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    text.push('\n');
    fs::write(&lock.path, text)
        .map_err(|e| format!("cannot write {}: {e}", lock.path.display()))?;
    println!(
        "upstream pin: {} -> {} ({} / {}, engine {})",
        short(lock.commit()),
        short(&sha),
        version,
        version_code,
        short(&engine_commit)
    );
    println!("  wrote {}", lock.path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_star_does_not_cross_slash_but_double_star_does() {
        assert!(glob_match(
            "app/src/main/assets/webroot/*.js",
            "app/src/main/assets/webroot/main.js"
        ));
        assert!(!glob_match(
            "app/src/main/assets/webroot/*.js",
            "app/src/main/assets/webroot/flag/a.js"
        ));
        assert!(glob_match(
            "app/src/main/assets/webroot/flag/**",
            "app/src/main/assets/webroot/flag/a/b.png"
        ));
        assert!(glob_match("**", "anything/at/all"));
        assert!(glob_match("*.md", "README.md"));
        assert!(!glob_match("*.md", "docs/README.md"));
        assert!(glob_match("**/README.md", "docs/README.md"));
    }

    #[test]
    fn repo_map_assigns_every_changed_alpha_file_to_a_known_area() {
        let repo = workspace_root().unwrap().parent().unwrap().to_path_buf();
        let map = load_map(&repo).unwrap();
        let samples = [
            "app/src/main/assets/webroot/helper.js",
            "app/src/main/assets/webroot/index.html",
            "app/src/main/java/com/huskydg/magicv2ray/SubUpdater.java",
            "app/src/main/AndroidManifest.xml",
            "native/jni/service/tproxy.c",
            "native/jni/service/ipt.c",
            "native/tests/test_ipt.c",
            "core/xray-core",
            "module/module.prop",
            "module/uninstall.sh",
            "desktop/app.ico",
            "docs/API.md",
            ".github/workflows/ci.yml",
        ];
        for sample in samples {
            let entry =
                map_file(&map, sample).unwrap_or_else(|| panic!("{sample} has no mapping entry"));
            assert_ne!(
                entry.area, "unmapped",
                "{sample} fell through to the catch-all"
            );
        }
    }

    #[test]
    fn lock_parses_and_pins_alpha() {
        let repo = workspace_root().unwrap().parent().unwrap().to_path_buf();
        let lock = Lock::load(&repo).unwrap();
        assert_eq!(lock.branch(), "alpha");
        assert_eq!(lock.commit().len(), 40);
        assert!(!lock.version().is_empty());
        assert!(lock.version_code() > 0);
        assert_eq!(lock.upstream_ref(), "upstream/alpha");
    }

    #[test]
    fn name_status_handles_modify_add_delete_and_rename() {
        assert_eq!(
            parse_name_status("M\tapp/x.java"),
            Some(("M".into(), "app/x.java".into()))
        );
        assert_eq!(
            parse_name_status("R100\ta\tb"),
            Some(("R100 a ->".into(), "b".into()))
        );
        assert_eq!(
            parse_name_status("A\tnew"),
            Some(("A".into(), "new".into()))
        );
    }
}
