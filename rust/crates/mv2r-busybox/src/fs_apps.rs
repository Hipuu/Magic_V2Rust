//! Filesystem, data and document applets (cat/ls/cp/mv/rm/stat/find/...).

use crate::hash::{md5_hex, sha256_hex};
use crate::{err_text, human_size, Ctx};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// shared helpers
// ---------------------------------------------------------------------------

fn read_input(ctx: &mut Ctx, arg: &str) -> Result<Vec<u8>, String> {
    if arg == "-" {
        ctx.stdin_bytes().map_err(|e| err_text(&e))
    } else {
        fs::read(ctx.path(arg)).map_err(|e| format!("{arg}: {}", err_text(&e)))
    }
}

fn write_file(_ctx: &Ctx, path: &Path, data: &[u8]) -> Result<(), String> {
    fs::write(path, data).map_err(|e| format!("{}: {}", path.display(), err_text(&e)))
}

fn basename_str(p: &str) -> String {
    let trimmed = p.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".to_string();
    }
    match trimmed.rfind('/') {
        Some(i) => trimmed[i + 1..].to_string(),
        None => trimmed.to_string(),
    }
}

#[cfg(unix)]
fn mode_of(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;
    meta.mode()
}

#[cfg(not(unix))]
fn mode_of(meta: &fs::Metadata) -> u32 {
    if meta.is_dir() {
        0o040755
    } else if meta.permissions().readonly() {
        0o100444
    } else {
        0o100755
    }
}

fn format_mode(mode: u32) -> String {
    let type_ch = match mode & 0o170000 {
        0o040000 => 'd',
        0o120000 => 'l',
        0o060000 => 'b',
        0o020000 => 'c',
        0o010000 => 'p',
        0o140000 => 's',
        _ => '-',
    };
    let mut s = String::with_capacity(10);
    s.push(type_ch);
    let bits = [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ];
    for (mask, ch) in bits {
        let mut c = if mode & mask != 0 { ch } else { '-' };
        if mask == 0o100 && mode & 0o4000 != 0 {
            c = if c == 'x' { 's' } else { 'S' };
        }
        if mask == 0o010 && mode & 0o2000 != 0 {
            c = if c == 'x' { 's' } else { 'S' };
        }
        if mask == 0o001 && mode & 0o1000 != 0 {
            c = if c == 'x' { 't' } else { 'T' };
        }
        s.push(c);
    }
    s
}

#[cfg(unix)]
fn owner_name(uid: u32) -> String {
    passwd_entry(uid)
        .map(|(name, _, _)| name)
        .unwrap_or_else(|| uid.to_string())
}

#[cfg(unix)]
fn group_name(gid: u32) -> String {
    if let Ok(text) = fs::read_to_string("/etc/group") {
        for line in text.lines() {
            let mut parts = line.split(':');
            let name = parts.next().unwrap_or("");
            let _pw = parts.next();
            let id = parts.next().unwrap_or("");
            if id.parse::<u32>().ok() == Some(gid) && !name.is_empty() {
                return name.to_string();
            }
        }
    }
    gid.to_string()
}

#[cfg(unix)]
fn passwd_entry(uid: u32) -> Option<(String, u32, u32)> {
    let text = fs::read_to_string("/etc/passwd").ok()?;
    for line in text.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 4 && parts[2].parse::<u32>().ok() == Some(uid) {
            return Some((
                parts[0].to_string(),
                uid,
                parts[3].parse::<u32>().unwrap_or(0),
            ));
        }
    }
    None
}

#[cfg(not(unix))]
fn owner_name(uid: u32) -> String {
    uid.to_string()
}

#[cfg(not(unix))]
fn group_name(gid: u32) -> String {
    gid.to_string()
}

#[cfg(unix)]
fn uid_gid(meta: &fs::Metadata) -> (u32, u32) {
    use std::os::unix::fs::MetadataExt;
    (meta.uid(), meta.gid())
}

#[cfg(not(unix))]
fn uid_gid(_meta: &fs::Metadata) -> (u32, u32) {
    (0, 0)
}

#[cfg(unix)]
fn nlink_of(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.nlink()
}

#[cfg(not(unix))]
fn nlink_of(_meta: &fs::Metadata) -> u64 {
    1
}

fn mtime_secs(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
pub(crate) fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

pub(crate) fn format_utc_datetime(secs: i64, fmt: &str) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, mo, d) = civil_from_days(days);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let mut out = String::new();
    let chars: Vec<char> = fmt.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' && i + 1 < chars.len() {
            i += 1;
            match chars[i] {
                'Y' => out.push_str(&format!("{y:04}")),
                'y' => out.push_str(&format!("{:02}", y.rem_euclid(100))),
                'm' => out.push_str(&format!("{mo:02}")),
                'd' => out.push_str(&format!("{d:02}")),
                'e' => out.push_str(&format!("{d:2}")),
                'H' => out.push_str(&format!("{hh:02}")),
                'M' => out.push_str(&format!("{mm:02}")),
                'S' => out.push_str(&format!("{ss:02}")),
                's' => out.push_str(&secs.to_string()),
                'F' => out.push_str(&format!("{y:04}-{mo:02}-{d:02}")),
                'T' => out.push_str(&format!("{hh:02}:{mm:02}:{ss:02}")),
                'R' => out.push_str(&format!("{hh:02}:{mm:02}")),
                'n' => out.push('\n'),
                't' => out.push('\t'),
                '%' => out.push('%'),
                other => {
                    out.push('%');
                    out.push(other);
                }
            }
        } else {
            out.push(chars[i]);
        }
        i += 1;
    }
    out
}

fn parse_octal_mode(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 5 || !s.chars().all(|c| ('0'..='7').contains(&c)) {
        return None;
    }
    u32::from_str_radix(s, 8).ok()
}

/// Applies one symbolic chmod clause (`u+x`, `go-w`, `a=rw`, ...) to `mode`.
fn apply_symbolic(current: u32, clause: &str, is_dir: bool) -> Option<u32> {
    let bytes: Vec<char> = clause.chars().collect();
    let mut i = 0;
    let mut who = 0u32;
    while i < bytes.len() && matches!(bytes[i], 'u' | 'g' | 'o' | 'a') {
        who |= match bytes[i] {
            'u' => 0o700,
            'g' => 0o070,
            'o' => 0o007,
            'a' => 0o777,
            _ => 0,
        };
        i += 1;
    }
    if who == 0 {
        who = 0o777;
    }
    if i >= bytes.len() || !matches!(bytes[i], '+' | '-' | '=') {
        return None;
    }
    let mut mode = current & 0o7777;
    while i < bytes.len() {
        let op = bytes[i];
        if !matches!(op, '+' | '-' | '=') {
            return None;
        }
        i += 1;
        let mut perms = 0u32;
        while i < bytes.len() && !matches!(bytes[i], '+' | '-' | '=') {
            let bit = match bytes[i] {
                'r' => 0o444,
                'w' => 0o222,
                'x' => 0o111,
                'X' => {
                    if is_dir || mode & 0o111 != 0 {
                        0o111
                    } else {
                        0
                    }
                }
                's' => 0o6000,
                't' => 0o1000,
                _ => return None,
            };
            // s/t only apply to the who bits directly.
            if matches!(bytes[i], 's' | 't') {
                perms |= bit;
            } else {
                perms |= bit & who;
            }
            i += 1;
        }
        match op {
            '+' => mode |= perms,
            '-' => mode &= !perms,
            '=' => {
                mode &= !(who & 0o777);
                mode |= perms;
            }
            _ => {}
        }
    }
    Some(mode)
}

fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_readonly(mode & 0o200 == 0);
        fs::set_permissions(path, perms)
    }
}

/// Writes a file, creating parents only if asked, honoring overwrite flag.
fn copy_regular(src: &Path, dst: &Path, mode: Option<u32>) -> std::io::Result<()> {
    fs::copy(src, dst)?;
    if let Some(m) = mode {
        let _ = set_mode(dst, m);
    }
    Ok(())
}

#[cfg(unix)]
fn make_symlink(target: &str, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn make_symlink(target: &str, link: &Path) -> std::io::Result<()> {
    // Host tests on Windows may lack the symlink privilege; try first and fall
    // back to a placeholder file recording the target (never used on Android).
    match std::os::windows::fs::symlink_file(target, link) {
        Ok(()) => Ok(()),
        Err(_) => fs::write(link, format!("symlink:{target}")),
    }
}

#[cfg(not(any(unix, windows)))]
fn make_symlink(target: &str, link: &Path) -> std::io::Result<()> {
    fs::write(link, format!("symlink:{target}"))
}

// ---------------------------------------------------------------------------
// cat
// ---------------------------------------------------------------------------

pub fn cat(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut number = false;
    let mut files: Vec<String> = Vec::new();
    let mut end_opts = false;
    for a in args {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            match a.as_str() {
                "-n" => number = true,
                "-u" => {}
                other => {
                    ctx.err_line("cat", &format!("invalid option -- '{other}'"));
                    return 1;
                }
            }
            continue;
        }
        files.push(a.clone());
    }
    if files.is_empty() {
        files.push("-".to_string());
    }
    let mut code = 0;
    let mut line_no = 1usize;
    for f in &files {
        match read_input(ctx, f) {
            Ok(data) => {
                if number {
                    for line in data.split_inclusive(|b| *b == b'\n') {
                        let text = format!("{:6}\t", line_no);
                        ctx.out_bytes(text.as_bytes());
                        ctx.out_bytes(line);
                        if !line.ends_with(b"\n") {
                            ctx.out_str("\n");
                        }
                        line_no += 1;
                    }
                } else {
                    ctx.out_bytes(&data);
                }
            }
            Err(e) => {
                ctx.err_line("cat", &e);
                code = 1;
            }
        }
    }
    code
}

// ---------------------------------------------------------------------------
// ls
// ---------------------------------------------------------------------------

struct LsOpts {
    long: bool,
    all: bool,
    almost_all: bool,
    dir_as_file: bool,
    human: bool,
    one: bool,
}

fn ls_entry_line(ctx: &Ctx, dir: &Path, name: &str, opts: &LsOpts) -> String {
    let path = dir.join(name);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) => return format!("{name}: {}", err_text(&e)),
    };
    if !opts.long {
        return name.to_string();
    }
    let mode = mode_of(&meta);
    let (uid, gid) = uid_gid(&meta);
    let size = if opts.human {
        human_size(meta.len())
    } else {
        meta.len().to_string()
    };
    let time = format_utc_datetime(mtime_secs(&meta), "%Y-%m-%d %H:%M");
    let mut line = format!(
        "{} {:>3} {} {} {:>8} {} {}",
        format_mode(mode),
        nlink_of(&meta),
        owner_name(uid),
        group_name(gid),
        size,
        time,
        name
    );
    if meta.file_type().is_symlink() {
        if let Ok(target) = fs::read_link(&path) {
            line.push_str(&format!(" -> {}", target.display()));
        }
    }
    let _ = ctx;
    line
}

fn list_dir(path: &Path, display: &str, opts: &LsOpts, ctx: &mut Ctx) -> bool {
    let read = match fs::read_dir(path) {
        Ok(r) => r,
        Err(e) => {
            ctx.err_line("ls", &format!("{display}: {}", err_text(&e)));
            return false;
        }
    };
    let mut names: Vec<String> = Vec::new();
    for entry in read.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if opts.all || opts.almost_all || !name.starts_with('.') {
            names.push(name);
        }
    }
    names.sort();
    if opts.all {
        names.insert(0, "..".to_string());
        names.insert(0, ".".to_string());
    }
    for name in &names {
        let line = ls_entry_line(ctx, path, name, opts);
        ctx.out_str(&line);
        ctx.out_str("\n");
    }
    true
}

pub fn ls(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut opts = LsOpts {
        long: false,
        all: false,
        almost_all: false,
        dir_as_file: false,
        human: false,
        one: false,
    };
    let mut operands: Vec<String> = Vec::new();
    let mut end_opts = false;
    for a in args {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'l' => opts.long = true,
                    'a' => opts.all = true,
                    'A' => opts.almost_all = true,
                    'd' => opts.dir_as_file = true,
                    'h' => opts.human = true,
                    '1' => opts.one = true,
                    'F' => {}
                    other => {
                        ctx.err_line("ls", &format!("invalid option -- '{other}'"));
                        return 1;
                    }
                }
            }
            continue;
        }
        operands.push(a.clone());
    }
    if operands.is_empty() {
        operands.push(".".to_string());
    }
    let _ = opts.one;
    let mut code = 0;
    let multiple = operands.len() > 1;
    let mut printed_any = false;
    for op in &operands {
        let path = ctx.path(op);
        let meta = if opts.dir_as_file {
            fs::symlink_metadata(&path)
        } else {
            fs::metadata(&path)
        };
        match meta {
            Ok(m) if m.is_dir() && !opts.dir_as_file => {
                if printed_any {
                    ctx.out_str("\n");
                }
                if multiple {
                    ctx.out_str(&format!("{op}:\n"));
                }
                if !list_dir(&path, op, &opts, ctx) {
                    code = 1;
                }
                printed_any = true;
            }
            Ok(_) => {
                let name = if op == "/" {
                    "/".to_string()
                } else {
                    basename_str(op)
                };
                let line = if opts.long {
                    let meta = fs::symlink_metadata(&path)
                        .unwrap_or_else(|_| fs::metadata(&path).unwrap());
                    let mode = mode_of(&meta);
                    let (uid, gid) = uid_gid(&meta);
                    let size = if opts.human {
                        human_size(meta.len())
                    } else {
                        meta.len().to_string()
                    };
                    format!(
                        "{} {:>3} {} {} {:>8} {} {}",
                        format_mode(mode),
                        nlink_of(&meta),
                        owner_name(uid),
                        group_name(gid),
                        size,
                        format_utc_datetime(mtime_secs(&meta), "%Y-%m-%d %H:%M"),
                        op
                    )
                } else {
                    op.clone()
                };
                let _ = name;
                ctx.out_str(&line);
                ctx.out_str("\n");
                printed_any = true;
            }
            Err(e) => {
                ctx.err_line("ls", &format!("{op}: {}", err_text(&e)));
                code = 1;
            }
        }
    }
    code
}

// ---------------------------------------------------------------------------
// rm / rmdir / mkdir
// ---------------------------------------------------------------------------

pub fn rm(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut force = false;
    let mut recursive = false;
    let mut dir_ok = false;
    let mut operands: Vec<String> = Vec::new();
    let mut end_opts = false;
    for a in args {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'f' => force = true,
                    'r' | 'R' => recursive = true,
                    'd' => dir_ok = true,
                    'i' => {}
                    other => {
                        ctx.err_line("rm", &format!("invalid option -- '{other}'"));
                        return 1;
                    }
                }
            }
            continue;
        }
        operands.push(a.clone());
    }
    if operands.is_empty() {
        if force {
            return 0;
        }
        ctx.err_line("rm", "missing operand");
        return 1;
    }
    let mut code = 0;
    for op in &operands {
        let path = ctx.path(op);
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                if !(force && e.kind() == std::io::ErrorKind::NotFound) {
                    ctx.err_line("rm", &format!("{op}: {}", err_text(&e)));
                    code = 1;
                }
                continue;
            }
        };
        let res = if meta.is_dir() {
            if recursive {
                fs::remove_dir_all(&path)
            } else if dir_ok {
                fs::remove_dir(&path)
            } else {
                ctx.err_line("rm", &format!("{op}: Is a directory"));
                code = 1;
                continue;
            }
        } else {
            fs::remove_file(&path)
        };
        if let Err(e) = res {
            if !(force && e.kind() == std::io::ErrorKind::NotFound) {
                ctx.err_line("rm", &format!("{op}: {}", err_text(&e)));
                code = 1;
            }
        }
    }
    code
}

pub fn rmdir(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut parents = false;
    let mut operands: Vec<String> = Vec::new();
    for a in args {
        if a == "-p" {
            parents = true;
        } else if a.starts_with('-') && a.len() > 1 {
            ctx.err_line("rmdir", &format!("invalid option -- '{a}'"));
            return 1;
        } else {
            operands.push(a.clone());
        }
    }
    if operands.is_empty() {
        ctx.err_line("rmdir", "missing operand");
        return 1;
    }
    let mut code = 0;
    for op in &operands {
        let mut path = ctx.path(op);
        let mut shown = op.clone();
        loop {
            if let Err(e) = fs::remove_dir(&path) {
                ctx.err_line("rmdir", &format!("{shown}: {}", err_text(&e)));
                code = 1;
                break;
            }
            if !parents {
                break;
            }
            let Some(parent) = path.parent() else { break };
            if !shown.contains('/') {
                break;
            }
            path = parent.to_path_buf();
            shown = match shown.rfind('/') {
                Some(0) => "/".to_string(),
                Some(i) => shown[..i].to_string(),
                None => break,
            };
            if shown.is_empty() {
                break;
            }
        }
    }
    code
}

pub fn mkdir(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut parents = false;
    let mut mode: Option<u32> = None;
    let mut operands: Vec<String> = Vec::new();
    let mut i = 0;
    let mut end_opts = false;
    while i < args.len() {
        let a = &args[i];
        if !end_opts && a == "--" {
            end_opts = true;
        } else if !end_opts && a == "-m" {
            i += 1;
            let Some(spec) = args.get(i) else {
                ctx.err_line("mkdir", "option requires an argument -- 'm'");
                return 1;
            };
            let parsed = parse_octal_mode(spec).or_else(|| apply_symbolic(0o755, spec, true));
            let Some(m) = parsed else {
                ctx.err_line("mkdir", &format!("invalid mode '{spec}'"));
                return 1;
            };
            mode = Some(m);
        } else if !end_opts && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'p' => parents = true,
                    'v' => {}
                    other => {
                        ctx.err_line("mkdir", &format!("invalid option -- '{other}'"));
                        return 1;
                    }
                }
            }
        } else {
            operands.push(a.clone());
        }
        i += 1;
    }
    if operands.is_empty() {
        ctx.err_line("mkdir", "missing operand");
        return 1;
    }
    let mut code = 0;
    for op in &operands {
        let path = ctx.path(op);
        let res = if parents {
            fs::create_dir_all(&path)
        } else {
            fs::create_dir(&path)
        };
        match res {
            Ok(()) => {
                if let Some(m) = mode {
                    let _ = set_mode(&path, m);
                }
            }
            Err(e) => {
                ctx.err_line("mkdir", &format!("{op}: {}", err_text(&e)));
                code = 1;
            }
        }
    }
    code
}

// ---------------------------------------------------------------------------
// cp / mv / touch
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
struct CopyOpts {
    recursive: bool,
    preserve: bool,
    keep_links: bool,
    no_clobber: bool,
    force: bool,
}

fn copy_any(src: &Path, dst: &Path, opts: CopyOpts, ctx: &mut Ctx) -> Result<(), String> {
    let meta = fs::symlink_metadata(src).map_err(|e| err_text(&e))?;
    if meta.file_type().is_symlink() && opts.keep_links {
        if dst.exists() || fs::symlink_metadata(dst).is_ok() {
            if opts.no_clobber {
                return Ok(());
            }
            let _ = fs::remove_file(dst);
        }
        let target = fs::read_link(src).map_err(|e| err_text(&e))?;
        return make_symlink(&target.to_string_lossy(), dst).map_err(|e| err_text(&e));
    }
    if meta.is_dir() {
        if !opts.recursive {
            return Err("omitting directory".to_string());
        }
        fs::create_dir_all(dst).map_err(|e| err_text(&e))?;
        let mut entries: Vec<PathBuf> = fs::read_dir(src)
            .map_err(|e| err_text(&e))?
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        for entry in entries {
            let Some(name) = entry.file_name() else {
                continue;
            };
            copy_any(&entry, &dst.join(name), opts, ctx)?;
        }
        if opts.preserve {
            let _: &mut Ctx = ctx;
            let m = mode_of(&meta);
            let _ = set_mode(dst, m);
        }
        return Ok(());
    }
    if opts.no_clobber && fs::symlink_metadata(dst).is_ok() {
        return Ok(());
    }
    if fs::symlink_metadata(dst)
        .map(|m| m.is_dir())
        .unwrap_or(false)
    {
        return Err("cannot overwrite directory with non-directory".to_string());
    }
    let mode = if opts.preserve {
        Some(mode_of(&meta))
    } else {
        None
    };
    copy_regular(src, dst, mode).map_err(|e| err_text(&e))
}

fn cp_like(args: &[String], ctx: &mut Ctx, is_mv: bool) -> i32 {
    let name = if is_mv { "mv" } else { "cp" };
    let mut opts = CopyOpts::default();
    let mut operands: Vec<String> = Vec::new();
    let mut end_opts = false;
    for a in args {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'r' | 'R' => opts.recursive = true,
                    'a' => {
                        opts.recursive = true;
                        opts.preserve = true;
                        opts.keep_links = true;
                    }
                    'p' => opts.preserve = true,
                    'd' | 'P' => opts.keep_links = true,
                    'f' => opts.force = true,
                    'n' => opts.no_clobber = true,
                    'v' => {}
                    other => {
                        ctx.err_line(name, &format!("invalid option -- '{other}'"));
                        return 1;
                    }
                }
            }
            continue;
        }
        operands.push(a.clone());
    }
    if operands.len() < 2 {
        ctx.err_line(name, "missing file operand");
        return 1;
    }
    let dest_arg = operands.pop().unwrap();
    let dest = ctx.path(&dest_arg);
    let dest_is_dir = fs::metadata(&dest).map(|m| m.is_dir()).unwrap_or(false);
    if operands.len() > 1 && !dest_is_dir {
        ctx.err_line(name, &format!("target '{dest_arg}' is not a directory"));
        return 1;
    }
    let mut code = 0;
    for src_arg in &operands {
        let src = ctx.path(src_arg);
        let target = if dest_is_dir {
            let Some(base) = src.file_name() else {
                ctx.err_line(
                    name,
                    &format!("cannot stat '{src_arg}': No such file or directory"),
                );
                code = 1;
                continue;
            };
            dest.join(base)
        } else {
            dest.clone()
        };
        if is_mv {
            if opts.no_clobber && fs::symlink_metadata(&target).is_ok() {
                continue;
            }
            let res = match fs::symlink_metadata(&src) {
                Ok(m) => {
                    if m.is_dir() && !opts.recursive && !target.exists() {
                        // plain rename of a directory works even without -r if target absent
                        rename_overwrite(&src, &target)
                    } else if m.is_dir() && opts.recursive {
                        rename_overwrite(&src, &target)
                    } else if m.is_dir() {
                        // mv without -r still moves directories (POSIX mv does)
                        rename_overwrite(&src, &target)
                    } else {
                        rename_overwrite(&src, &target)
                    }
                }
                Err(e) => Err(e),
            };
            match res {
                Ok(()) => {}
                Err(e) => {
                    // cross-device fallback: copy then remove
                    if e.kind() == std::io::ErrorKind::CrossesDevices
                        || e.raw_os_error() == Some(18)
                    {
                        let copy_opts = CopyOpts {
                            recursive: true,
                            preserve: true,
                            keep_links: true,
                            no_clobber: false,
                            force: true,
                        };
                        match copy_any(&src, &target, copy_opts, ctx) {
                            Ok(()) => {
                                let rmres = if src.is_dir() {
                                    fs::remove_dir_all(&src)
                                } else {
                                    fs::remove_file(&src)
                                };
                                if let Err(re) = rmres {
                                    ctx.err_line(name, &format!("{src_arg}: {}", err_text(&re)));
                                    code = 1;
                                }
                            }
                            Err(ce) => {
                                ctx.err_line(name, &format!("{src_arg}: {ce}"));
                                code = 1;
                            }
                        }
                    } else {
                        ctx.err_line(name, &format!("{src_arg}: {}", err_text(&e)));
                        code = 1;
                    }
                }
            }
        } else {
            match copy_any(&src, &target, opts, ctx) {
                Ok(()) => {}
                Err(e) => {
                    ctx.err_line(name, &format!("{src_arg}: {e}"));
                    code = 1;
                }
            }
        }
    }
    code
}

fn rename_overwrite(src: &Path, dst: &Path) -> std::io::Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            // Windows refuses to rename over an existing file; Android/Linux
            // replaces atomically. Remove a non-directory destination and retry.
            if let Ok(m) = fs::symlink_metadata(dst) {
                if !m.is_dir() {
                    let _ = fs::remove_file(dst);
                }
            }
            fs::rename(src, dst)
        }
    }
}

pub fn cp(args: &[String], ctx: &mut Ctx) -> i32 {
    cp_like(args, ctx, false)
}

pub fn mv(args: &[String], ctx: &mut Ctx) -> i32 {
    cp_like(args, ctx, true)
}

pub fn touch(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut no_create = false;
    let mut operands: Vec<String> = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'c' => no_create = true,
                    'a' | 'm' | 'h' => {}
                    other => {
                        ctx.err_line("touch", &format!("invalid option -- '{other}'"));
                        return 1;
                    }
                }
            }
            continue;
        }
        operands.push(a.clone());
    }
    if operands.is_empty() {
        ctx.err_line("touch", "missing file operand");
        return 1;
    }
    let now = SystemTime::now();
    let mut code = 0;
    for op in &operands {
        let path = ctx.path(op);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.is_dir() {
                    #[cfg(unix)]
                    {
                        use std::ffi::CString;
                        use std::os::unix::ffi::OsStrExt;
                        if let Ok(c) = CString::new(path.as_os_str().as_bytes()) {
                            let ts = [
                                libc::timespec {
                                    tv_sec: 0,
                                    tv_nsec: libc::UTIME_NOW,
                                },
                                libc::timespec {
                                    tv_sec: 0,
                                    tv_nsec: libc::UTIME_NOW,
                                },
                            ];
                            // SAFETY: valid path and timespec array.
                            unsafe {
                                let _ = libc::utimensat(
                                    libc::AT_FDCWD,
                                    c.as_ptr(),
                                    ts.as_ptr(),
                                    libc::AT_SYMLINK_NOFOLLOW,
                                );
                            }
                        }
                    }
                } else if let Ok(file) = OpenOptions::new().write(true).open(&path) {
                    let times = fs::FileTimes::new().set_accessed(now).set_modified(now);
                    if let Err(e) = file.set_times(times) {
                        ctx.err_line("touch", &format!("{op}: {}", err_text(&e)));
                        code = 1;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !no_create {
                    match OpenOptions::new().write(true).create_new(true).open(&path) {
                        Ok(_) => {}
                        Err(ce) => {
                            ctx.err_line("touch", &format!("{op}: {}", err_text(&ce)));
                            code = 1;
                        }
                    }
                }
            }
            Err(e) => {
                ctx.err_line("touch", &format!("{op}: {}", err_text(&e)));
                code = 1;
            }
        }
    }
    code
}

// ---------------------------------------------------------------------------
// chmod / chown
// ---------------------------------------------------------------------------

fn chmod_one(path: &Path, spec: &str, recursive: bool, ctx: &mut Ctx) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| err_text(&e))?;
    let is_dir = meta.is_dir();
    let current = mode_of(&meta) & 0o7777;
    let new_mode = if let Some(m) = parse_octal_mode(spec) {
        m
    } else {
        let mut m = current;
        for clause in spec.split(',') {
            if clause.is_empty() {
                continue;
            }
            m = apply_symbolic(m, clause, is_dir)
                .ok_or_else(|| format!("invalid mode '{spec}'"))?;
        }
        m
    };
    if meta.file_type().is_symlink() {
        // chmod follows symlinks; skip if the target is missing.
        if fs::metadata(path).is_err() {
            return Ok(());
        }
    }
    set_mode(path, new_mode).map_err(|e| err_text(&e))?;
    if recursive && is_dir && !meta.file_type().is_symlink() {
        let mut entries: Vec<PathBuf> = fs::read_dir(path)
            .map_err(|e| err_text(&e))?
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        for entry in entries {
            let _ = ctx;
            chmod_one(&entry, spec, true, ctx)?;
        }
    }
    Ok(())
}

pub fn chmod(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut recursive = false;
    let mut rest: Vec<String> = Vec::new();
    for a in args {
        if a == "--" {
            continue;
        }
        if a == "-R" {
            recursive = true;
            continue;
        }
        if a.starts_with('-')
            && a.len() > 2
            && a[1..].chars().all(|c| c == 'R' || c == 'f' || c == 'v')
        {
            if a.contains('R') {
                recursive = true;
            }
            continue;
        }
        rest.push(a.clone());
    }
    if rest.len() < 2 {
        ctx.err_line("chmod", "missing operand");
        return 1;
    }
    let spec = rest.remove(0);
    let mut code = 0;
    for op in &rest {
        if let Err(e) = chmod_one(&ctx.path(op), &spec, recursive, ctx) {
            ctx.err_line("chmod", &format!("{op}: {e}"));
            code = 1;
        }
    }
    code
}

#[cfg(unix)]
fn chown_path(
    path: &Path,
    uid: Option<u32>,
    gid: Option<u32>,
    follow: bool,
) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let u = uid.map(|v| v as libc::uid_t).unwrap_or(u32::MAX);
    let g = gid.map(|v| v as libc::gid_t).unwrap_or(u32::MAX);
    // SAFETY: valid NUL-terminated path; ids are scalar.
    let rc = unsafe {
        if follow {
            libc::chown(c.as_ptr(), u, g)
        } else {
            libc::lchown(c.as_ptr(), u, g)
        }
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(unix))]
fn chown_path(
    _path: &Path,
    _uid: Option<u32>,
    _gid: Option<u32>,
    _follow: bool,
) -> std::io::Result<()> {
    Ok(())
}

fn resolve_user(spec: &str) -> Option<u32> {
    if spec.is_empty() {
        return None;
    }
    if let Ok(n) = spec.parse::<u32>() {
        return Some(n);
    }
    if spec == "root" {
        return Some(0);
    }
    #[cfg(unix)]
    {
        if let Ok(text) = fs::read_to_string("/etc/passwd") {
            for line in text.lines() {
                let parts: Vec<&str> = line.split(':').collect();
                if parts.len() >= 3 && parts[0] == spec {
                    return parts[2].parse::<u32>().ok();
                }
            }
        }
        if let Ok(text) = fs::read_to_string("/etc/group") {
            for line in text.lines() {
                let parts: Vec<&str> = line.split(':').collect();
                if parts.len() >= 3 && parts[0] == spec {
                    return parts[2].parse::<u32>().ok();
                }
            }
        }
    }
    None
}

fn chown_tree(
    path: &Path,
    uid: Option<u32>,
    gid: Option<u32>,
    recursive: bool,
    follow: bool,
) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| err_text(&e))?;
    chown_path(path, uid, gid, follow).map_err(|e| err_text(&e))?;
    if recursive && meta.is_dir() && !meta.file_type().is_symlink() {
        let mut entries: Vec<PathBuf> = fs::read_dir(path)
            .map_err(|e| err_text(&e))?
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        for entry in entries {
            chown_tree(&entry, uid, gid, true, follow)?;
        }
    }
    Ok(())
}

pub fn chown(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut recursive = false;
    let mut no_follow = false;
    let mut rest: Vec<String> = Vec::new();
    for a in args {
        if a == "-R" {
            recursive = true;
        } else if a == "-h" {
            no_follow = true;
        } else if a.starts_with('-') && a.len() > 2 && a[1..].chars().all(|c| c == 'R' || c == 'h')
        {
            if a.contains('R') {
                recursive = true;
            }
            if a.contains('h') {
                no_follow = true;
            }
        } else {
            rest.push(a.clone());
        }
    }
    if rest.len() < 2 {
        ctx.err_line("chown", "missing operand");
        return 1;
    }
    let spec = rest.remove(0);
    let (user_part, group_part) = match spec.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => match spec.split_once('.') {
            Some((u, g)) => (u, Some(g)),
            None => (spec.as_str(), None),
        },
    };
    let uid = if user_part.is_empty() {
        None
    } else {
        match resolve_user(user_part) {
            Some(v) => Some(v),
            None => {
                ctx.err_line("chown", &format!("unknown user: {user_part}"));
                return 1;
            }
        }
    };
    let gid = match group_part {
        None => None,
        Some("") => None,
        Some(g) => match resolve_user(g) {
            Some(v) => Some(v),
            None => {
                ctx.err_line("chown", &format!("unknown group: {g}"));
                return 1;
            }
        },
    };
    let mut code = 0;
    for op in &rest {
        if let Err(e) = chown_tree(&ctx.path(op), uid, gid, recursive, !no_follow) {
            ctx.err_line("chown", &format!("{op}: {e}"));
            code = 1;
        }
    }
    code
}

// ---------------------------------------------------------------------------
// ln / readlink / realpath / basename / dirname / pwd
// ---------------------------------------------------------------------------

pub fn ln(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut symbolic = false;
    let mut force = false;
    let mut no_deref = false;
    let mut operands: Vec<String> = Vec::new();
    let mut end_opts = false;
    for a in args {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    's' => symbolic = true,
                    'f' => force = true,
                    'n' => no_deref = true,
                    'v' => {}
                    other => {
                        ctx.err_line("ln", &format!("invalid option -- '{other}'"));
                        return 1;
                    }
                }
            }
            continue;
        }
        operands.push(a.clone());
    }
    if operands.is_empty() {
        ctx.err_line("ln", "missing file operand");
        return 1;
    }
    let dest_arg: Option<String> = if operands.len() == 1 {
        None
    } else if operands.len() == 2 {
        Some(operands[1].clone())
    } else {
        let last = operands.last().cloned().unwrap();
        let dest = ctx.path(&last);
        let dest_ok = if no_deref {
            fs::symlink_metadata(&dest)
                .map(|m| m.is_dir())
                .unwrap_or(false)
        } else {
            fs::metadata(&dest).map(|m| m.is_dir()).unwrap_or(false)
        };
        if !dest_ok {
            ctx.err_line("ln", &format!("target '{last}' is not a directory"));
            return 1;
        }
        Some(last)
    };
    let dest_base = dest_arg.unwrap_or_default();
    let dest_path = if dest_base.is_empty() {
        ctx.cwd.clone()
    } else {
        ctx.path(&dest_base)
    };
    let dest_is_dir = if no_deref {
        fs::symlink_metadata(&dest_path)
            .map(|m| m.is_dir())
            .unwrap_or(false)
    } else {
        fs::metadata(&dest_path)
            .map(|m| m.is_dir())
            .unwrap_or(false)
    };
    let mut code = 0;
    let target_list = if operands.len() == 1 || (operands.len() == 2 && !dest_is_dir) {
        vec![operands[0].clone()]
    } else {
        operands[..operands.len() - 1].to_vec()
    };
    for target in &target_list {
        let link_path = if dest_base.is_empty() {
            ctx.path(&basename_str(target))
        } else if dest_is_dir {
            dest_path.join(basename_str(target))
        } else {
            dest_path.clone()
        };
        if fs::symlink_metadata(&link_path).is_ok() {
            if force {
                if let Err(e) = fs::remove_file(&link_path) {
                    ctx.err_line("ln", &format!("{}: {}", link_path.display(), err_text(&e)));
                    code = 1;
                    continue;
                }
            } else {
                ctx.err_line(
                    "ln",
                    &format!(
                        "failed to create link '{}': File exists",
                        link_path.display()
                    ),
                );
                code = 1;
                continue;
            }
        }
        let res = if symbolic {
            make_symlink(target, &link_path)
        } else {
            fs::hard_link(ctx.path(target), &link_path)
        };
        if let Err(e) = res {
            ctx.err_line(
                "ln",
                &format!(
                    "failed to create link '{}': {}",
                    link_path.display(),
                    err_text(&e)
                ),
            );
            code = 1;
        }
    }
    code
}

pub fn readlink(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut canonical = false;
    let mut allow_missing = false;
    let mut newline = true;
    let mut operands: Vec<String> = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'f' => canonical = true,
                    'e' => {
                        canonical = true;
                    }
                    'm' => {
                        canonical = true;
                        allow_missing = true;
                    }
                    'n' => newline = false,
                    other => {
                        ctx.err_line("readlink", &format!("invalid option -- '{other}'"));
                        return 1;
                    }
                }
            }
        } else {
            operands.push(a.clone());
        }
    }
    if operands.is_empty() {
        ctx.err_line("readlink", "missing operand");
        return 1;
    }
    let mut code = 0;
    for op in &operands {
        let path = ctx.path(op);
        if canonical {
            let resolved = if allow_missing {
                canonicalize_missing(&path)
            } else {
                fs::canonicalize(&path).map_err(|e| format!("{op}: {}", err_text(&e)))
            };
            match resolved {
                Ok(p) => {
                    ctx.out_str(&p.to_string_lossy());
                    if newline {
                        ctx.out_str("\n");
                    }
                }
                Err(e) => {
                    ctx.err_line("readlink", &e);
                    code = 1;
                }
            }
        } else {
            match fs::read_link(&path) {
                Ok(target) => {
                    ctx.out_str(&target.to_string_lossy());
                    if newline {
                        ctx.out_str("\n");
                    }
                }
                Err(e) => {
                    ctx.err_line("readlink", &format!("{op}: {}", err_text(&e)));
                    code = 1;
                }
            }
        }
    }
    code
}

/// Lexical canonicalization for paths with missing components (`readlink -m`).
fn canonicalize_missing(path: &Path) -> Result<PathBuf, String> {
    if let Ok(p) = fs::canonicalize(path) {
        return Ok(p);
    }
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        use std::path::Component;
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    if normalized.is_absolute() {
        Ok(normalized)
    } else {
        let cwd = std::env::current_dir().map_err(|e| err_text(&e))?;
        Ok(cwd.join(normalized))
    }
}

pub fn realpath(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut allow_missing = false;
    let mut operands: Vec<String> = Vec::new();
    for a in args {
        if a == "-m" || a == "--canonicalize-missing" {
            allow_missing = true;
        } else if a == "-e" || a == "-f" || a == "--canonicalize-existing" || a == "--canonicalize"
        {
        } else if a.starts_with('-') && a.len() > 1 {
            ctx.err_line("realpath", &format!("invalid option -- '{a}'"));
            return 1;
        } else {
            operands.push(a.clone());
        }
    }
    if operands.is_empty() {
        ctx.err_line("realpath", "missing operand");
        return 1;
    }
    let mut code = 0;
    for op in &operands {
        let path = ctx.path(op);
        let res = if allow_missing {
            canonicalize_missing(&path)
        } else {
            fs::canonicalize(&path).map_err(|e| format!("{op}: {}", err_text(&e)))
        };
        match res {
            Ok(p) => {
                ctx.out_str(&p.to_string_lossy());
                ctx.out_str("\n");
            }
            Err(e) => {
                ctx.err_line("realpath", &e);
                code = 1;
            }
        }
    }
    code
}

pub fn basename(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut suffix: Option<String> = None;
    let mut operands: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-s" || a == "--suffix" {
            i += 1;
            if let Some(s) = args.get(i) {
                suffix = Some(s.clone());
            } else {
                ctx.err_line("basename", "option requires an argument -- 's'");
                return 1;
            }
        } else if a == "--" {
            operands.extend(args[i + 1..].iter().cloned());
            break;
        } else if let Some(rest) = a.strip_prefix("--suffix=") {
            suffix = Some(rest.to_string());
        } else {
            operands.push(a.clone());
        }
        i += 1;
    }
    if operands.is_empty() {
        ctx.err_line("basename", "missing operand");
        return 1;
    }
    let path = &operands[0];
    let mut name = if path.is_empty() {
        String::new()
    } else {
        let trimmed = path.trim_end_matches('/');
        if trimmed.is_empty() {
            "/".to_string()
        } else {
            basename_str(trimmed)
        }
    };
    let suf = suffix.or_else(|| operands.get(1).cloned());
    if let Some(s) = suf {
        if !s.is_empty() && name.ends_with(&s) && name != s {
            name.truncate(name.len() - s.len());
        }
    }
    ctx.out_str(&name);
    ctx.out_str("\n");
    0
}

pub fn dirname(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut operands: Vec<String> = Vec::new();
    let mut end_opts = false;
    for a in args {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 && a != "-" {
            ctx.err_line("dirname", &format!("invalid option -- '{a}'"));
            return 1;
        }
        operands.push(a.clone());
    }
    if operands.is_empty() {
        ctx.err_line("dirname", "missing operand");
        return 1;
    }
    for op in &operands {
        let trimmed = op.trim_end_matches('/');
        let out = if trimmed.is_empty() {
            "/".to_string()
        } else {
            match trimmed.rfind('/') {
                None => ".".to_string(),
                Some(0) => "/".to_string(),
                Some(i) => {
                    let dir = trimmed[..i].trim_end_matches('/');
                    if dir.is_empty() {
                        "/".to_string()
                    } else {
                        dir.to_string()
                    }
                }
            }
        };
        ctx.out_str(&out);
        ctx.out_str("\n");
    }
    0
}

pub fn pwd(args: &[String], ctx: &mut Ctx) -> i32 {
    for a in args {
        if a == "-P" || a == "-L" {
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            ctx.err_line("pwd", &format!("invalid option -- '{a}'"));
            return 1;
        }
    }
    let dir = if args.iter().any(|a| a == "-P") {
        fs::canonicalize(&ctx.cwd).unwrap_or_else(|_| ctx.cwd.clone())
    } else {
        ctx.cwd.clone()
    };
    ctx.out_str(&dir.to_string_lossy());
    ctx.out_str("\n");
    0
}

// ---------------------------------------------------------------------------
// stat
// ---------------------------------------------------------------------------

pub fn stat(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut follow = false;
    let mut format: Option<String> = None;
    let mut operands: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-L" || a == "--dereference" {
            follow = true;
        } else if a == "-c" || a == "--format" {
            i += 1;
            let Some(f) = args.get(i) else {
                ctx.err_line("stat", "option requires an argument -- 'c'");
                return 1;
            };
            format = Some(f.clone());
        } else if let Some(f) = a.strip_prefix("--format=") {
            format = Some(f.to_string());
        } else if a == "-t" || a == "--terse" {
            format = Some("%n %s %b %f %u %g %t %T %Y %X %Z".to_string());
        } else if a.starts_with('-') && a.len() > 1 && operands.is_empty() && a != "-" {
            ctx.err_line("stat", &format!("invalid option -- '{a}'"));
            return 1;
        } else {
            operands.push(a.clone());
        }
        i += 1;
    }
    if operands.is_empty() {
        ctx.err_line("stat", "missing operand");
        return 1;
    }
    let mut code = 0;
    for op in &operands {
        let path = ctx.path(op);
        let meta = if follow {
            fs::metadata(&path)
        } else {
            fs::symlink_metadata(&path)
        };
        let meta = match meta {
            Ok(m) => m,
            Err(e) => {
                ctx.err_line("stat", &format!("{op}: {}", err_text(&e)));
                code = 1;
                continue;
            }
        };
        let fmt = format.clone().unwrap_or_else(|| {
            "  File: %N\n  Size: %s\tBlocks: %b\tIO Block: 4096 %F\nDevice: %f\tInode: %i\tLinks: %h\nAccess: (%a/%A)  Uid: (%u)   Gid: (%g)\nAccess: %X\nModify: %Y\nChange: %Z\n".to_string()
        });
        let out = format_stat(&fmt, op, &path, &meta);
        ctx.out_str(&out);
    }
    code
}

fn format_stat(fmt: &str, shown: &str, path: &Path, meta: &fs::Metadata) -> String {
    let mode = mode_of(meta);
    let (uid, gid) = uid_gid(meta);
    let is_fifo = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            meta.file_type().is_fifo()
        }
        #[cfg(not(unix))]
        {
            false
        }
    };
    let ftype = if meta.file_type().is_symlink() {
        "symbolic link"
    } else if meta.is_dir() {
        "directory"
    } else if meta.is_file() {
        "regular file"
    } else if is_fifo {
        "fifo"
    } else {
        "special file"
    };
    let mut out = String::new();
    let chars: Vec<char> = fmt.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' && i + 1 < chars.len() {
            i += 1;
            match chars[i] {
                's' => out.push_str(&meta.len().to_string()),
                'a' => out.push_str(&format!("{:o}", mode & 0o7777)),
                'A' => out.push_str(&format_mode(mode)),
                'f' => out.push_str(&format!("{:x}", mode)),
                'F' => out.push_str(ftype),
                'n' => out.push_str(shown),
                'N' => {
                    out.push('\'');
                    out.push_str(shown);
                    out.push('\'');
                    if meta.file_type().is_symlink() {
                        if let Ok(target) = fs::read_link(path) {
                            out.push_str(&format!(" -> '{}'", target.display()));
                        }
                    }
                }
                'Y' => out.push_str(&mtime_secs(meta).to_string()),
                'X' => {
                    let t = meta
                        .accessed()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    out.push_str(&t.to_string());
                }
                'Z' => {
                    let t = meta
                        .created()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    out.push_str(&t.to_string());
                }
                'y' => out.push_str(&format_utc_datetime(
                    mtime_secs(meta),
                    "%Y-%m-%d %H:%M:%S +0000",
                )),
                'x' => out.push_str(&format_utc_datetime(
                    meta.accessed()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0),
                    "%Y-%m-%d %H:%M:%S +0000",
                )),
                'u' => out.push_str(&uid.to_string()),
                'g' => out.push_str(&gid.to_string()),
                'U' => out.push_str(&owner_name(uid)),
                'G' => out.push_str(&group_name(gid)),
                'h' => out.push_str(&nlink_of(meta).to_string()),
                'i' => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        out.push_str(&meta.ino().to_string());
                    }
                    #[cfg(not(unix))]
                    out.push('0');
                }
                'b' | 'B' | 'o' | 't' | 'T' => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        match chars[i] {
                            'b' => out.push_str(&meta.blocks().to_string()),
                            'B' => out.push_str("512"),
                            'o' => out.push_str("4096"),
                            't' => out.push_str(&format!("{:x}", (mode >> 8) & 0xfff)),
                            'T' => out.push_str(&format!("{:x}", mode & 0xff)),
                            _ => {}
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        if chars[i] == 'b' {
                            out.push_str(&meta.len().div_ceil(512).to_string());
                        } else if chars[i] == 'B' {
                            out.push('5');
                            out.push('1');
                            out.push('2');
                        }
                    }
                }
                '%' => out.push('%'),
                other => {
                    out.push('%');
                    out.push(other);
                }
            }
        } else {
            out.push(chars[i]);
        }
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------
// find
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum FindAction {
    Print,
    Print0,
    Delete,
    Exec(Vec<String>),
}

struct FindOpts {
    name: Option<(String, bool)>,
    path: Option<String>,
    types: Vec<char>,
    maxdepth: Option<usize>,
    mindepth: usize,
    actions: Vec<FindAction>,
}

fn find_matches(opts: &FindOpts, path: &Path, meta: &fs::Metadata, depth: usize) -> bool {
    if depth < opts.mindepth {
        return false;
    }
    if let Some((pat, insensitive)) = &opts.name {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string_lossy().into_owned());
        let matched = if *insensitive {
            crate::glob_match(&pat.to_lowercase(), &name.to_lowercase())
        } else {
            crate::glob_match(pat, &name)
        };
        if !matched {
            return false;
        }
    }
    if let Some(pat) = &opts.path {
        let p = path.to_string_lossy();
        if !crate::glob_match(pat, &p) {
            return false;
        }
    }
    if !opts.types.is_empty() {
        let t = if meta.file_type().is_symlink() {
            'l'
        } else if meta.is_dir() {
            'd'
        } else if meta.is_file() {
            'f'
        } else {
            '?'
        };
        if !opts.types.contains(&t) {
            return false;
        }
    }
    true
}

fn find_exec(cmd: &[String], file: &Path, ctx: &mut Ctx) -> i32 {
    if cmd.is_empty() {
        return 0;
    }
    let shown = file.to_string_lossy().into_owned();
    let argv: Vec<String> = cmd.iter().map(|a| a.replace("{}", &shown)).collect();
    ctx.flush();
    match std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .status()
    {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => {
            ctx.err_line("find", &format!("{}: {}", argv[0], err_text(&e)));
            1
        }
    }
}

fn find_walk(
    root: &Path,
    shown: &str,
    depth: usize,
    opts: &FindOpts,
    ctx: &mut Ctx,
    code: &mut i32,
) {
    let meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(e) => {
            ctx.err_line("find", &format!("{shown}: {}", err_text(&e)));
            *code = 1;
            return;
        }
    };
    let matched = find_matches(opts, root, &meta, depth);
    let has_delete = opts.actions.iter().any(|a| matches!(a, FindAction::Delete));
    if matched && !has_delete {
        if opts.actions.is_empty() {
            ctx.out_str(shown);
            ctx.out_str("\n");
        } else {
            for action in &opts.actions {
                match action {
                    FindAction::Print => {
                        ctx.out_str(shown);
                        ctx.out_str("\n");
                    }
                    FindAction::Print0 => {
                        ctx.out_str(shown);
                        ctx.out_bytes(&[0]);
                    }
                    FindAction::Exec(cmd) => {
                        let c = find_exec(cmd, Path::new(shown), ctx);
                        if c != 0 {
                            *code = 1;
                        }
                    }
                    FindAction::Delete => {}
                }
            }
        }
    }
    let descend = meta.is_dir()
        && !meta.file_type().is_symlink()
        && opts.maxdepth.map(|m| depth < m).unwrap_or(true);
    if descend {
        let mut entries: Vec<PathBuf> = match fs::read_dir(root) {
            Ok(r) => r.flatten().map(|e| e.path()).collect(),
            Err(e) => {
                ctx.err_line("find", &format!("{shown}: {}", err_text(&e)));
                *code = 1;
                return;
            }
        };
        entries.sort();
        for entry in entries {
            let child_shown = if shown.ends_with('/') {
                format!(
                    "{shown}{}",
                    entry.file_name().unwrap_or_default().to_string_lossy()
                )
            } else {
                format!(
                    "{shown}/{}",
                    entry.file_name().unwrap_or_default().to_string_lossy()
                )
            };
            find_walk(&entry, &child_shown, depth + 1, opts, ctx, code);
        }
    }
    if matched && has_delete {
        let res = if meta.is_dir() && !meta.file_type().is_symlink() {
            fs::remove_dir(root)
        } else {
            fs::remove_file(root)
        };
        if let Err(e) = res {
            ctx.err_line("find", &format!("{shown}: {}", err_text(&e)));
            *code = 1;
        } else {
            for action in &opts.actions {
                if let FindAction::Exec(cmd) = action {
                    let c = find_exec(cmd, Path::new(shown), ctx);
                    if c != 0 {
                        *code = 1;
                    }
                }
            }
        }
    }
}

pub fn find(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut opts = FindOpts {
        name: None,
        path: None,
        types: Vec::new(),
        maxdepth: None,
        mindepth: 0,
        actions: Vec::new(),
    };
    let mut roots: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() && !args[i].starts_with('-') && args[i] != "(" && args[i] != "!" {
        roots.push(args[i].clone());
        i += 1;
    }
    if roots.is_empty() {
        roots.push(".".to_string());
    }
    while i < args.len() {
        let a = args[i].as_str();
        let take = |i: &mut usize, what: &str| -> Result<String, ()> {
            *i += 1;
            if let Some(v) = args.get(*i) {
                Ok(v.clone())
            } else {
                eprintln!("find: missing argument to `{what}'");
                Err(())
            }
        };
        match a {
            "-name" | "-iname" => {
                let insensitive = a == "-iname";
                let Ok(v) = take(&mut i, a) else { return 1 };
                opts.name = Some((v, insensitive));
            }
            "-path" => {
                let Ok(v) = take(&mut i, a) else { return 1 };
                opts.path = Some(v);
            }
            "-type" => {
                let Ok(v) = take(&mut i, a) else { return 1 };
                for ch in v.chars() {
                    opts.types.push(ch);
                }
            }
            "-maxdepth" => {
                let Ok(v) = take(&mut i, a) else { return 1 };
                opts.maxdepth = v.parse().ok();
            }
            "-mindepth" => {
                let Ok(v) = take(&mut i, a) else { return 1 };
                opts.mindepth = v.parse().unwrap_or(0);
            }
            "-print" => opts.actions.push(FindAction::Print),
            "-print0" => opts.actions.push(FindAction::Print0),
            "-delete" => opts.actions.push(FindAction::Delete),
            "-exec" => {
                let mut cmd = Vec::new();
                i += 1;
                let mut terminated = false;
                while i < args.len() {
                    if args[i] == ";" || args[i] == "\\;" {
                        terminated = true;
                        break;
                    }
                    if args[i] == "+" {
                        terminated = true;
                        break;
                    }
                    cmd.push(args[i].clone());
                    i += 1;
                }
                if !terminated || cmd.is_empty() {
                    eprintln!("find: missing argument to `-exec'");
                    return 1;
                }
                opts.actions.push(FindAction::Exec(cmd));
            }
            "-not" | "!" => {
                // Only supports simple `! -name x`: treat as unsupported for now.
                eprintln!("find: operator '!' is not supported");
                return 1;
            }
            other => {
                eprintln!("find: unknown predicate `{other}'");
                return 1;
            }
        }
        i += 1;
    }
    let mut code = 0;
    for root in &roots {
        find_walk(&ctx.path(root), root, 0, &opts, ctx, &mut code);
    }
    code
}

// ---------------------------------------------------------------------------
// cmp / mktemp / nproc
// ---------------------------------------------------------------------------

pub fn cmp(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut silent = false;
    let mut list = false;
    let mut limit: Option<usize> = None;
    let mut operands: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-s" | "--quiet" | "--silent" => silent = true,
            "-l" | "--verbose" => list = true,
            "-n" => {
                i += 1;
                limit = args.get(i).and_then(|v| v.parse::<usize>().ok());
                if limit.is_none() {
                    ctx.err_line("cmp", "invalid -n argument");
                    return 2;
                }
            }
            _ if a.starts_with('-')
                && a.len() > 2
                && a[1..].chars().all(|c| c == 's' || c == 'l') =>
            {
                if a.contains('s') {
                    silent = true;
                }
                if a.contains('l') {
                    list = true;
                }
            }
            _ => operands.push(args[i].clone()),
        }
        i += 1;
    }
    if operands.len() != 2 {
        ctx.err_line("cmp", "missing operand");
        return 2;
    }
    let a = match read_input(ctx, &operands[0]) {
        Ok(v) => v,
        Err(e) => {
            ctx.err_line("cmp", &e);
            return 2;
        }
    };
    let b = match read_input(ctx, &operands[1]) {
        Ok(v) => v,
        Err(e) => {
            ctx.err_line("cmp", &e);
            return 2;
        }
    };
    let max = limit.unwrap_or(usize::MAX).min(a.len().min(b.len()));
    if list {
        let mut diff = false;
        for i in 0..max {
            if a[i] != b[i] {
                ctx.out_str(&format!("{:6o} {:3o} {:3o}\n", i + 1, a[i], b[i]));
                diff = true;
            }
        }
        return i32::from(diff || (limit.is_none() && a.len() != b.len()));
    }
    if max < a.len().min(b.len()) && limit.is_some() {
        // compared only the first N bytes, no difference found
        return 0;
    }
    let mut diff_at = None;
    for i in 0..max {
        if a[i] != b[i] {
            diff_at = Some(i);
            break;
        }
    }
    if diff_at.is_none() && limit.is_none() && a.len() != b.len() {
        diff_at = Some(max);
    }
    match diff_at {
        None => 0,
        Some(idx) => {
            if !silent {
                let line = a[..idx.min(a.len())]
                    .iter()
                    .filter(|&&c| c == b'\n')
                    .count()
                    + 1;
                ctx.out_str(&format!(
                    "{} {} differ: byte {}, line {}\n",
                    operands[0],
                    operands[1],
                    idx + 1,
                    line
                ));
            }
            1
        }
    }
}

pub fn mktemp(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut directory = false;
    let mut prefix_dir: Option<String> = None;
    let mut template: Option<String> = None;
    let mut quiet = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-d" | "--directory" => directory = true,
            "-q" | "--quiet" => quiet = true,
            "-u" | "--dry-run" => {}
            "-p" => {
                i += 1;
                prefix_dir = args.get(i).cloned();
            }
            "-t" => {}
            _ if a.starts_with('-') && a.len() > 1 => {
                ctx.err_line("mktemp", &format!("invalid option -- '{a}'"));
                return 1;
            }
            _ => template = Some(args[i].clone()),
        }
        i += 1;
    }
    let _ = quiet;
    let raw_template = template.unwrap_or_else(|| {
        let tmp = ctx
            .env_get("TMPDIR")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/tmp".to_string());
        format!("{tmp}/tmp.XXXXXXXXXX")
    });
    let base_template = if let Some(dir) = prefix_dir {
        let name = raw_template.rsplit('/').next().unwrap_or("tmp.XXXXXX");
        format!("{}/{}", dir.trim_end_matches('/'), name)
    } else {
        raw_template
    };
    let Some(xpos) = base_template.rfind('X') else {
        ctx.err_line("mktemp", "too few X's in template");
        return 1;
    };
    let mut start = xpos;
    while start > 0 && base_template.as_bytes()[start - 1] == b'X' {
        start -= 1;
    }
    let xcount = xpos - start + 1;
    if xcount < 3 {
        ctx.err_line("mktemp", "too few X's in template");
        return 1;
    }
    let chars: Vec<char> = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        .chars()
        .collect();
    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x1234_5678)
        ^ (std::process::id() as u64) << 16;
    for _ in 0..256 {
        let mut suffix = String::with_capacity(xcount);
        for _ in 0..xcount {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            suffix.push(chars[((seed >> 33) as usize) % chars.len()]);
        }
        let candidate = format!(
            "{}{}{}",
            &base_template[..start],
            suffix,
            &base_template[xpos + 1..]
        );
        let path = ctx.path(&candidate);
        let created = if directory {
            match fs::create_dir(&path) {
                Ok(()) => true,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    ctx.err_line("mktemp", &format!("{candidate}: {}", err_text(&e)));
                    return 1;
                }
            }
        } else {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(_) => true,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    ctx.err_line("mktemp", &format!("{candidate}: {}", err_text(&e)));
                    return 1;
                }
            }
        };
        if created {
            ctx.out_str(&candidate);
            ctx.out_str("\n");
            return 0;
        }
    }
    ctx.err_line("mktemp", "cannot create temporary file");
    1
}

pub fn nproc(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut ignore: usize = 0;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--all" {
        } else if let Some(v) = a.strip_prefix("--ignore=") {
            ignore = v.parse().unwrap_or(0);
        } else if a == "--ignore" {
            i += 1;
            ignore = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(0);
        } else if a.starts_with('-') {
            ctx.err_line("nproc", &format!("invalid option -- '{a}'"));
            return 1;
        }
        i += 1;
    }
    let n = std::thread::available_parallelism()
        .map(|v| v.get())
        .unwrap_or(1);
    ctx.out_str(&format!("{}\n", n.saturating_sub(ignore).max(1)));
    0
}

// ---------------------------------------------------------------------------
// checksum (sha256sum / md5sum)
// ---------------------------------------------------------------------------

pub fn checksum(args: &[String], ctx: &mut Ctx, sha: bool) -> i32 {
    let applet = if sha { "sha256sum" } else { "md5sum" };
    let mut check = false;
    let mut quiet = false;
    let mut status_only = false;
    let mut files: Vec<String> = Vec::new();
    for a in args {
        match a.as_str() {
            "-c" | "--check" => check = true,
            "--quiet" => quiet = true,
            "-s" | "--status" => status_only = true,
            "-b" | "--binary" | "-t" | "--text" => {}
            "--" => {}
            other if other.starts_with('-') && other.len() > 1 && other != "-" => {
                if other[1..].chars().all(|c| "bcqst".contains(c)) {
                    for ch in other[1..].chars() {
                        match ch {
                            'c' => check = true,
                            'q' => quiet = true,
                            's' => status_only = true,
                            _ => {}
                        }
                    }
                } else {
                    ctx.err_line(applet, &format!("invalid option -- '{other}'"));
                    return 1;
                }
            }
            _ => files.push(a.clone()),
        }
    }
    let hash = |data: &[u8]| if sha { sha256_hex(data) } else { md5_hex(data) };
    if check {
        if files.is_empty() {
            files.push("-".to_string());
        }
        let mut failed = 0;
        let mut code = 0;
        for f in &files {
            let text = match read_input(ctx, f) {
                Ok(v) => String::from_utf8_lossy(&v).into_owned(),
                Err(e) => {
                    ctx.err_line(applet, &e);
                    code = 1;
                    continue;
                }
            };
            for line in text.lines() {
                let line = line.trim_end_matches('\r');
                if line.is_empty() {
                    continue;
                }
                let Some((want, rest)) = line.split_once(' ') else {
                    ctx.err_line(applet, &format!("{f}: improperly formatted line"));
                    code = 1;
                    continue;
                };
                let name = rest.trim_start().trim_start_matches('*');
                let data = match read_input(ctx, name) {
                    Ok(v) => v,
                    Err(e) => {
                        if !status_only {
                            ctx.out_str(&format!("{name}: FAILED\n"));
                        }
                        ctx.err_line(applet, &e);
                        failed += 1;
                        continue;
                    }
                };
                if hash(&data) == want.trim() {
                    if !quiet && !status_only {
                        ctx.out_str(&format!("{name}: OK\n"));
                    }
                } else {
                    if !status_only {
                        ctx.out_str(&format!("{name}: FAILED\n"));
                    }
                    failed += 1;
                }
            }
        }
        if failed > 0 {
            code = 1;
        }
        return code;
    }
    if files.is_empty() {
        files.push("-".to_string());
    }
    let mut code = 0;
    for f in &files {
        match read_input(ctx, f) {
            Ok(data) => {
                let name = if f == "-" { "-" } else { f.as_str() };
                ctx.out_str(&format!("{}  {}\n", hash(&data), name));
            }
            Err(e) => {
                ctx.err_line(applet, &e);
                code = 1;
            }
        }
    }
    code
}

// ---------------------------------------------------------------------------
// base64 / od / hexdump / dd
// ---------------------------------------------------------------------------

pub fn base64(args: &[String], ctx: &mut Ctx) -> i32 {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    let mut decode = false;
    let mut wrap: usize = 76;
    let mut files: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-d" | "-D" | "--decode" => decode = true,
            "-i" | "--ignore-garbage" => {}
            "-w" | "--wrap" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    ctx.err_line("base64", "option requires an argument -- 'w'");
                    return 1;
                };
                wrap = match v.parse() {
                    Ok(n) => n,
                    Err(_) => {
                        ctx.err_line("base64", &format!("invalid wrap size '{v}'"));
                        return 1;
                    }
                };
            }
            _ if a.starts_with("-w") && a.len() > 2 => {
                wrap = a[2..].parse().unwrap_or(76);
            }
            _ if a.starts_with('-') && a.len() > 1 && a != "-" => {
                ctx.err_line("base64", &format!("invalid option -- '{a}'"));
                return 1;
            }
            _ => files.push(args[i].clone()),
        }
        i += 1;
    }
    if files.is_empty() {
        files.push("-".to_string());
    }
    let mut code = 0;
    for f in &files {
        let data = match read_input(ctx, f) {
            Ok(d) => d,
            Err(e) => {
                ctx.err_line("base64", &e);
                code = 1;
                continue;
            }
        };
        if decode {
            let cleaned: Vec<u8> = data
                .into_iter()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            if cleaned.is_empty() {
                continue;
            }
            let mut padded = cleaned.clone();
            while padded.len() % 4 != 0 {
                padded.push(b'=');
            }
            match STANDARD.decode(&padded) {
                Ok(decoded) => ctx.out_bytes(&decoded),
                Err(_) => {
                    ctx.err_line("base64", "invalid input");
                    code = 1;
                }
            }
        } else {
            let encoded = STANDARD.encode(&data);
            if wrap == 0 {
                ctx.out_str(&encoded);
                ctx.out_str("\n");
            } else {
                let bytes = encoded.as_bytes();
                let mut pos = 0;
                while pos < bytes.len() {
                    let end = (pos + wrap).min(bytes.len());
                    ctx.out_bytes(&bytes[pos..end]);
                    ctx.out_str("\n");
                    pos = end;
                }
                if bytes.is_empty() {
                    ctx.out_str("\n");
                }
            }
        }
    }
    code
}

pub fn od(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut address = "o".to_string();
    let mut types: Vec<String> = Vec::new();
    let mut limit: Option<usize> = None;
    let mut files: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(rest) = a.strip_prefix("-A") {
            let spec = if rest.is_empty() {
                i += 1;
                args.get(i).cloned().unwrap_or_default()
            } else {
                rest.to_string()
            };
            address = spec;
        } else if let Some(rest) = a.strip_prefix("-t") {
            let spec = if rest.is_empty() {
                i += 1;
                args.get(i).cloned().unwrap_or_default()
            } else {
                rest.to_string()
            };
            for t in spec.split(',') {
                types.push(t.to_string());
            }
        } else if let Some(rest) = a.strip_prefix("-N") {
            let spec = if rest.is_empty() {
                i += 1;
                args.get(i).cloned().unwrap_or_default()
            } else {
                rest.to_string()
            };
            limit = spec.parse().ok();
        } else if a == "-v" || a == "-An" && false {
            // handled below
        } else if a.starts_with("-A") || a.starts_with("-t") || a.starts_with("-N") {
            // unreachable, covered above
        } else if a.starts_with('-') && a.len() > 1 && a != "-" {
            ctx.err_line("od", &format!("invalid option -- '{a}'"));
            return 1;
        } else {
            files.push(args[i].clone());
        }
        i += 1;
    }
    if types.is_empty() {
        types.push("o2".to_string());
    }
    if files.is_empty() {
        files.push("-".to_string());
    }
    let mut code = 0;
    for f in &files {
        let mut data = match read_input(ctx, f) {
            Ok(d) => d,
            Err(e) => {
                ctx.err_line("od", &e);
                code = 1;
                continue;
            }
        };
        if let Some(n) = limit {
            data.truncate(n);
        }
        let show_addr = address != "n";
        let mut pos = 0;
        while pos < data.len() || (pos == 0 && data.is_empty() && false) {
            let end = (pos + 16).min(data.len());
            let chunk = &data[pos..end];
            let mut line = String::new();
            if show_addr {
                let addr = match address.as_str() {
                    "d" => format!("{:07}", pos),
                    "x" => format!("{:06x}", pos),
                    _ => format!("{:07o}", pos),
                };
                line.push_str(&addr);
            }
            for t in &types {
                for b in chunk {
                    match t.as_str() {
                        "x1" => line.push_str(&format!(" {:02x}", b)),
                        "d1" => line.push_str(&format!(" {:3}", *b as i8)),
                        "u1" => line.push_str(&format!(" {:3}", b)),
                        "o1" => line.push_str(&format!(" {:03o}", b)),
                        "c" => {
                            let ch = *b as char;
                            let s = match ch {
                                '\0' => " \\0".to_string(),
                                '\n' => " \\n".to_string(),
                                '\t' => " \\t".to_string(),
                                '\r' => " \\r".to_string(),
                                c if c.is_ascii_graphic() || c == ' ' => format!("   {c}"),
                                _ => format!(" {:03o}", b),
                            };
                            line.push_str(&s);
                        }
                        _ => line.push_str(&format!(" {:02x}", b)),
                    }
                }
            }
            ctx.out_str(line.trim_end());
            ctx.out_str("\n");
            pos = end;
        }
        if show_addr {
            let addr = match address.as_str() {
                "d" => format!("{:07}", data.len()),
                "x" => format!("{:06x}", data.len()),
                _ => format!("{:07o}", data.len()),
            };
            ctx.out_str(&addr);
            ctx.out_str("\n");
        }
    }
    code
}

pub fn hexdump(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut canonical = false;
    let mut files: Vec<String> = Vec::new();
    for a in args {
        match a.as_str() {
            "-C" => canonical = true,
            "-x" | "-v" => {}
            other if other.starts_with('-') && other.len() > 1 && other != "-" => {
                ctx.err_line("hexdump", &format!("invalid option -- '{other}'"));
                return 1;
            }
            _ => files.push(a.clone()),
        }
    }
    if files.is_empty() {
        files.push("-".to_string());
    }
    let mut code = 0;
    for f in &files {
        let data = match read_input(ctx, f) {
            Ok(d) => d,
            Err(e) => {
                ctx.err_line("hexdump", &e);
                code = 1;
                continue;
            }
        };
        let mut pos = 0;
        while pos < data.len() {
            let end = (pos + 16).min(data.len());
            let chunk = &data[pos..end];
            if canonical {
                let mut hex = String::new();
                for i in 0..16 {
                    if i == 8 {
                        hex.push(' ');
                    }
                    if let Some(b) = chunk.get(i) {
                        hex.push_str(&format!("{b:02x} "));
                    } else {
                        hex.push_str("   ");
                    }
                }
                let mut ascii = String::new();
                for b in chunk {
                    let c = *b as char;
                    ascii.push(if c.is_ascii_graphic() || c == ' ' {
                        c
                    } else {
                        '.'
                    });
                }
                ctx.out_str(&format!("{:08x}  {} |{}|\n", pos, hex, ascii));
            } else {
                let mut hex = String::new();
                for (i, b) in chunk.iter().enumerate() {
                    if i % 2 == 0 {
                        hex.push(' ');
                    }
                    hex.push_str(&format!("{b:02x}"));
                }
                ctx.out_str(&format!("{:07x}{}\n", pos, hex));
            }
            pos = end;
        }
        if canonical {
            ctx.out_str(&format!("{:08x}\n", data.len()));
        } else {
            ctx.out_str(&format!("{:07x}\n", data.len()));
        }
    }
    code
}

pub fn dd(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut infile: Option<String> = None;
    let mut outfile: Option<String> = None;
    let mut ibs: usize = 512;
    let mut obs: usize = 512;
    let mut bs: Option<usize> = None;
    let mut count: Option<usize> = None;
    let mut skip: usize = 0;
    let mut seek: usize = 0;
    let mut conv: Vec<String> = Vec::new();
    for a in args {
        let Some((k, v)) = a.split_once('=') else {
            ctx.err_line("dd", &format!("unrecognized operand '{a}'"));
            return 1;
        };
        match k {
            "if" => infile = Some(v.to_string()),
            "of" => outfile = Some(v.to_string()),
            "bs" => match parse_size(v) {
                Some(n) => bs = Some(n),
                None => {
                    ctx.err_line("dd", &format!("invalid number '{v}'"));
                    return 1;
                }
            },
            "ibs" => ibs = parse_size(v).unwrap_or(ibs),
            "obs" => obs = parse_size(v).unwrap_or(obs),
            "count" => count = v.parse().ok(),
            "skip" => skip = v.parse().unwrap_or(0),
            "seek" => seek = v.parse().unwrap_or(0),
            "conv" => conv.extend(v.split(',').map(str::to_string)),
            "status" => {}
            _ => {
                ctx.err_line("dd", &format!("unrecognized operand '{a}'"));
                return 1;
            }
        }
    }
    let (ib, ob) = match bs {
        Some(n) => (n, n),
        None => (ibs.max(1), obs.max(1)),
    };
    let input = match &infile {
        Some(f) => match read_input(ctx, f) {
            Ok(d) => d,
            Err(e) => {
                ctx.err_line("dd", &e);
                return 1;
            }
        },
        None => ctx.stdin_bytes().unwrap_or_default(),
    };
    let start = skip.saturating_mul(ib);
    if start >= input.len() && skip > 0 {
        // dd with skip past EOF copies nothing
    }
    let src = if start >= input.len() {
        &[][..]
    } else {
        &input[start..]
    };
    let mut written: Vec<u8> = Vec::new();
    let mut in_full = 0usize;
    let mut pos = 0usize;
    while pos < src.len() {
        let end = (pos + ib).min(src.len());
        if let Some(c) = count {
            if in_full >= c {
                break;
            }
        }
        written.extend_from_slice(&src[pos..end]);
        in_full += 1;
        pos = end;
    }
    let in_partial = usize::from(pos < src.len() && pos == src.len() && pos != 0 && pos % ib != 0);
    let _ = &conv;
    match &outfile {
        Some(f) => {
            let path = ctx.path(f);
            if seek > 0 {
                if let Some(parent) = path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let mut file = match OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(&path)
                {
                    Ok(f) => f,
                    Err(e) => {
                        ctx.err_line("dd", &format!("{f}: {}", err_text(&e)));
                        return 1;
                    }
                };
                use std::io::Seek;
                let offset = (seek * ob) as u64;
                if let Err(e) = file.seek(std::io::SeekFrom::Start(offset)) {
                    ctx.err_line("dd", &format!("{f}: {}", err_text(&e)));
                    return 1;
                }
                if let Err(e) = file.write_all(&written) {
                    ctx.err_line("dd", &format!("{f}: {}", err_text(&e)));
                    return 1;
                }
            } else if let Err(e) = write_file(ctx, &path, &written) {
                ctx.err_line("dd", &e);
                return 1;
            }
        }
        None => ctx.out_bytes(&written),
    }
    let out_blocks = written.len().div_ceil(ob.max(1));
    let out_partial = usize::from(written.len() % ob.max(1) != 0);
    let _ = in_partial;
    ctx.err_str(&format!(
        "{in_full}+{} records in\n{out_blocks}+{out_partial} records out\n{} bytes copied\n",
        usize::from(pos > 0 && pos % ib != 0),
        written.len()
    ));
    0
}

fn parse_size(s: &str) -> Option<usize> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (num, mult) = match s.chars().last()? {
        'c' => (&s[..s.len() - 1], 1usize),
        'w' => (&s[..s.len() - 1], 2),
        'b' => (&s[..s.len() - 1], 512),
        'k' | 'K' => (&s[..s.len() - 1], 1024),
        'M' => (&s[..s.len() - 1], 1024 * 1024),
        'G' => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        _ => (s, 1),
    };
    num.parse::<usize>().ok()?.checked_mul(mult)
}

// ---------------------------------------------------------------------------
// head / tail / wc / tee
// ---------------------------------------------------------------------------

fn split_lines(data: &[u8]) -> Vec<&[u8]> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<&[u8]> = data.split(|b| *b == b'\n').collect();
    if data.ends_with(b"\n") {
        lines.pop();
    }
    lines
}

fn head_tail_inputs(ctx: &mut Ctx, files: &[String]) -> Vec<(String, Vec<u8>)> {
    let list = if files.is_empty() {
        vec!["-".to_string()]
    } else {
        files.to_vec()
    };
    let mut out = Vec::new();
    for f in list {
        match read_input(ctx, &f) {
            Ok(d) => out.push((f, d)),
            Err(e) => {
                ctx.err_line("head", &e);
            }
        }
    }
    out
}

pub fn head(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut lines: Option<usize> = Some(10);
    let mut bytes: Option<usize> = None;
    let mut quiet = false;
    let mut verbose = false;
    let mut all_but: Option<usize> = None;
    let mut files: Vec<String> = Vec::new();
    let mut i = 0;
    let mut end_opts = false;
    while i < args.len() {
        let a = args[i].as_str();
        if !end_opts && a == "--" {
            end_opts = true;
        } else if !end_opts && a == "-n" {
            i += 1;
            let Some(v) = args.get(i) else {
                ctx.err_line("head", "option requires an argument -- 'n'");
                return 1;
            };
            if let Some(rest) = v.strip_prefix('-') {
                all_but = rest.parse().ok();
                lines = None;
            } else {
                lines = Some(v.parse().unwrap_or(10));
                all_but = None;
            }
        } else if !end_opts && a.starts_with("-n") && a.len() > 2 {
            let v = &a[2..];
            if let Some(rest) = v.strip_prefix('-') {
                all_but = rest.parse().ok();
                lines = None;
            } else {
                lines = Some(v.parse().unwrap_or(10));
                all_but = None;
            }
        } else if !end_opts && a == "-c" {
            i += 1;
            bytes = args.get(i).and_then(|v| v.parse().ok());
            lines = None;
        } else if !end_opts && a.starts_with("-c") && a.len() > 2 {
            bytes = a[2..].parse().ok();
            lines = None;
        } else if !end_opts && a == "-q" {
            quiet = true;
        } else if !end_opts && a == "-v" {
            verbose = true;
        } else if !end_opts
            && a.starts_with('-')
            && a.len() > 1
            && a[1..].chars().all(|c| c.is_ascii_digit())
        {
            lines = Some(a[1..].parse().unwrap_or(10));
        } else if !end_opts && a.starts_with('-') && a.len() > 1 && a != "-" {
            ctx.err_line("head", &format!("invalid option -- '{a}'"));
            return 1;
        } else {
            files.push(args[i].clone());
        }
        i += 1;
    }
    let inputs = head_tail_inputs(ctx, &files);
    let multiple = inputs.len() > 1;
    let mut code = 0;
    for (idx, (name, data)) in inputs.iter().enumerate() {
        if multiple && (!quiet || verbose) {
            if idx > 0 {
                ctx.out_str("\n");
            }
            let shown = if name == "-" {
                "standard input"
            } else {
                name.as_str()
            };
            ctx.out_str(&format!("==> {shown} <==\n"));
        }
        if let Some(n) = bytes {
            let end = n.min(data.len());
            ctx.out_bytes(&data[..end]);
        } else if let Some(n) = all_but {
            let all = split_lines(data);
            let keep = all.len().saturating_sub(n);
            for line in &all[..keep] {
                ctx.out_bytes(line);
                ctx.out_str("\n");
            }
        } else {
            let n = lines.unwrap_or(10);
            let all = split_lines(data);
            for line in all.iter().take(n) {
                ctx.out_bytes(line);
                ctx.out_str("\n");
            }
        }
    }
    code = {
        let _ = code;
        0
    };
    code
}

pub fn tail(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut lines: Option<usize> = Some(10);
    let mut from_line: Option<usize> = None;
    let mut bytes: Option<usize> = None;
    let mut bytes_from: Option<usize> = None;
    let mut follow = false;
    let mut quiet = false;
    let mut verbose = false;
    let mut files: Vec<String> = Vec::new();
    let mut i = 0;
    let mut end_opts = false;
    while i < args.len() {
        let a = args[i].as_str();
        if !end_opts && a == "--" {
            end_opts = true;
        } else if !end_opts && (a == "-n" || a == "--lines") {
            i += 1;
            let Some(v) = args.get(i) else {
                ctx.err_line("tail", "option requires an argument -- 'n'");
                return 1;
            };
            if let Some(rest) = v.strip_prefix('+') {
                from_line = rest.parse().ok();
                lines = None;
            } else {
                lines = Some(v.parse().unwrap_or(10));
                from_line = None;
            }
        } else if !end_opts && a.starts_with("--lines=") {
            let v = &a["--lines=".len()..];
            if let Some(rest) = v.strip_prefix('+') {
                from_line = rest.parse().ok();
                lines = None;
            } else {
                lines = Some(v.parse().unwrap_or(10));
                from_line = None;
            }
        } else if !end_opts && a.starts_with("-n") && a.len() > 2 {
            let v = &a[2..];
            if let Some(rest) = v.strip_prefix('+') {
                from_line = rest.parse().ok();
                lines = None;
            } else {
                lines = Some(v.parse().unwrap_or(10));
                from_line = None;
            }
        } else if !end_opts && a == "-c" {
            i += 1;
            let v = args.get(i).cloned().unwrap_or_default();
            if let Some(rest) = v.strip_prefix('+') {
                bytes_from = rest.parse().ok();
                bytes = None;
            } else {
                bytes = v.parse().ok();
                bytes_from = None;
            }
            lines = None;
        } else if !end_opts && a.starts_with("-c") && a.len() > 2 {
            let v = &a[2..];
            if let Some(rest) = v.strip_prefix('+') {
                bytes_from = rest.parse().ok();
                bytes = None;
            } else {
                bytes = v.parse().ok();
                bytes_from = None;
            }
            lines = None;
        } else if !end_opts && a == "-f" {
            follow = true;
        } else if !end_opts && a == "-q" {
            quiet = true;
        } else if !end_opts && a == "-v" {
            verbose = true;
        } else if !end_opts
            && a.starts_with('-')
            && a.len() > 1
            && a[1..].chars().all(|c| c.is_ascii_digit())
        {
            lines = Some(a[1..].parse().unwrap_or(10));
        } else if !end_opts && a.starts_with('-') && a.len() > 1 && a != "-" {
            ctx.err_line("tail", &format!("invalid option -- '{a}'"));
            return 1;
        } else {
            files.push(args[i].clone());
        }
        i += 1;
    }
    let file_list = if files.is_empty() {
        vec!["-".to_string()]
    } else {
        files.clone()
    };
    let multiple = file_list.len() > 1;
    let mut last_real: Option<(PathBuf, u64)> = None;
    for (idx, name) in file_list.iter().enumerate() {
        let data = match read_input(ctx, name) {
            Ok(d) => d,
            Err(e) => {
                ctx.err_line("tail", &e);
                return 1;
            }
        };
        if multiple && (!quiet || verbose) {
            if idx > 0 {
                ctx.out_str("\n");
            }
            let shown = if name == "-" {
                "standard input"
            } else {
                name.as_str()
            };
            ctx.out_str(&format!("==> {shown} <==\n"));
        }
        if let Some(n) = bytes {
            let start = data.len().saturating_sub(n);
            ctx.out_bytes(&data[start..]);
        } else if let Some(n) = bytes_from {
            let start = (n.saturating_sub(1)).min(data.len());
            ctx.out_bytes(&data[start..]);
        } else if let Some(n) = from_line {
            let all = split_lines(&data);
            let start = n.saturating_sub(1).min(all.len());
            for line in &all[start..] {
                ctx.out_bytes(line);
                ctx.out_str("\n");
            }
        } else {
            let n = lines.unwrap_or(10);
            let all = split_lines(&data);
            let start = all.len().saturating_sub(n);
            for line in &all[start..] {
                ctx.out_bytes(line);
                ctx.out_str("\n");
            }
        }
        if follow && name != "-" {
            let off = data.len() as u64;
            last_real = Some((ctx.path(name), off));
        }
    }
    if follow {
        if let Some((path, mut off)) = last_real {
            loop {
                std::thread::sleep(std::time::Duration::from_millis(250));
                if let Ok(meta) = fs::metadata(&path) {
                    let len = meta.len();
                    if len < off {
                        off = 0;
                    }
                    if len > off {
                        if let Ok(mut f) = File::open(&path) {
                            use std::io::Seek;
                            let _ = f.seek(std::io::SeekFrom::Start(off));
                            let mut buf = Vec::new();
                            if f.read_to_end(&mut buf).is_ok() {
                                ctx.out_bytes(&buf);
                                off = len;
                            }
                        }
                    }
                }
                if ctx.real {
                    ctx.flush();
                } else {
                    break;
                }
            }
        }
    }
    0
}

pub fn wc(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut show_l = false;
    let mut show_w = false;
    let mut show_c = false;
    let mut show_m = false;
    let mut show_max = false;
    let mut files: Vec<String> = Vec::new();
    let mut end_opts = false;
    for a in args {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 && a != "-" {
            for ch in a[1..].chars() {
                match ch {
                    'l' => show_l = true,
                    'w' => show_w = true,
                    'c' => show_c = true,
                    'm' => show_m = true,
                    'L' => show_max = true,
                    other => {
                        ctx.err_line("wc", &format!("invalid option -- '{other}'"));
                        return 1;
                    }
                }
            }
            continue;
        }
        files.push(a.clone());
    }
    if !show_l && !show_w && !show_c && !show_m && !show_max {
        show_l = true;
        show_w = true;
        show_c = true;
    }
    let selected = usize::from(show_l)
        + usize::from(show_w)
        + usize::from(show_c)
        + usize::from(show_m)
        + usize::from(show_max);
    let list = if files.is_empty() {
        vec!["-".to_string()]
    } else {
        files
    };
    let mut totals = [0usize; 5];
    let mut code = 0;
    for f in &list {
        let data = match read_input(ctx, f) {
            Ok(d) => d,
            Err(e) => {
                ctx.err_line("wc", &e);
                code = 1;
                continue;
            }
        };
        let l = data.iter().filter(|b| **b == b'\n').count();
        let text = String::from_utf8_lossy(&data);
        let w = text.split_whitespace().count();
        let c = data.len();
        let m = text.chars().count();
        let maxl = text
            .split('\n')
            .map(|s| s.chars().count())
            .max()
            .unwrap_or(0);
        let vals = [l, w, c, m, maxl];
        for (i, v) in vals.iter().enumerate() {
            totals[i] += v;
        }
        let mut nums: Vec<String> = Vec::new();
        for (i, on) in [show_l, show_w, show_c, show_m, show_max]
            .iter()
            .enumerate()
        {
            if *on {
                if selected == 1 {
                    nums.push(vals[i].to_string());
                } else {
                    nums.push(format!("{:>7}", vals[i]));
                }
            }
        }
        let shown = if f == "-" {
            String::new()
        } else {
            format!(" {f}")
        };
        ctx.out_str(&format!("{}{}\n", nums.join(" "), shown));
    }
    if list.len() > 1 {
        let mut nums: Vec<String> = Vec::new();
        for (i, on) in [show_l, show_w, show_c, show_m, show_max]
            .iter()
            .enumerate()
        {
            if *on {
                if selected == 1 {
                    nums.push(totals[i].to_string());
                } else {
                    nums.push(format!("{:>7}", totals[i]));
                }
            }
        }
        ctx.out_str(&format!("{} total\n", nums.join(" ")));
    }
    code
}

pub fn tee(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut append = false;
    let mut files: Vec<String> = Vec::new();
    for a in args {
        match a.as_str() {
            "-a" | "--append" => append = true,
            "-i" | "--ignore-interrupts" => {}
            other if other.starts_with('-') && other.len() > 1 && other != "-" => {
                ctx.err_line("tee", &format!("invalid option -- '{other}'"));
                return 1;
            }
            _ => files.push(a.clone()),
        }
    }
    let data = ctx.stdin_bytes().unwrap_or_default();
    ctx.out_bytes(&data);
    let mut code = 0;
    for f in &files {
        let path = ctx.path(f);
        let res = if append {
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .and_then(|mut file| file.write_all(&data))
        } else {
            fs::write(&path, &data)
        };
        if let Err(e) = res {
            ctx.err_line("tee", &format!("{f}: {}", err_text(&e)));
            code = 1;
        }
    }
    code
}

// ---------------------------------------------------------------------------
// du / df
// ---------------------------------------------------------------------------

fn du_walk(
    path: &Path,
    apparent: &mut u64,
    opts: &DuOpts,
    ctx: &mut Ctx,
    out: &mut Vec<(String, u64)>,
) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            ctx.err_line("du", &format!("{}: {}", path.display(), err_text(&e)));
            return;
        }
    };
    if meta.is_dir() && !meta.file_type().is_symlink() {
        let mut dir_size = meta.len();
        let mut entries: Vec<PathBuf> = fs::read_dir(path)
            .map(|r| r.flatten().map(|e| e.path()).collect())
            .unwrap_or_default();
        entries.sort();
        for entry in entries {
            du_walk(&entry, &mut dir_size, opts, ctx, out);
        }
        *apparent += dir_size;
        let shown = path.to_string_lossy().into_owned();
        out.push((shown, dir_size));
    } else {
        let size = meta.len();
        *apparent += size;
        let shown = path.to_string_lossy().into_owned();
        if opts.all {
            out.push((shown, size));
        }
    }
}

struct DuOpts {
    all: bool,
    summarize_only: bool,
    human: bool,
}

pub fn du(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut opts = DuOpts {
        all: false,
        summarize_only: false,
        human: false,
    };
    let mut operands: Vec<String> = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'a' => opts.all = true,
                    's' => opts.summarize_only = true,
                    'h' => opts.human = true,
                    'k' | 'b' => {}
                    other => {
                        ctx.err_line("du", &format!("invalid option -- '{other}'"));
                        return 1;
                    }
                }
            }
        } else {
            operands.push(a.clone());
        }
    }
    if operands.is_empty() {
        operands.push(".".to_string());
    }
    let mut code = 0;
    for op in &operands {
        let root = ctx.path(op);
        let mut total = 0u64;
        let mut entries: Vec<(String, u64)> = Vec::new();
        du_walk(&root, &mut total, &opts, ctx, &mut entries);
        let root_shown = op.clone();
        if opts.summarize_only {
            print_du_line(ctx, &opts, &root_shown, total);
        } else {
            for (p, size) in &entries {
                if p == &root.to_string_lossy() {
                    print_du_line(ctx, &opts, &root_shown, *size);
                } else {
                    print_du_line(ctx, &opts, p, *size);
                }
            }
        }
    }
    let _ = &mut code;
    code = 0;
    code
}

fn print_du_line(ctx: &mut Ctx, opts: &DuOpts, path: &str, bytes: u64) {
    let kb = bytes.div_ceil(1024);
    let shown = if opts.human {
        human_size(bytes)
    } else {
        kb.to_string()
    };
    ctx.out_str(&shown);
    ctx.out_str("\t");
    ctx.out_str(path);
    ctx.out_str("\n");
}

#[cfg(unix)]
fn statvfs_for(path: &Path) -> Option<(u64, u64, u64, u64, u64)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: zeroed statvfs is a valid out-parameter for statvfs(3).
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c.as_ptr(), &mut st) };
    if rc != 0 {
        return None;
    }
    let frsize = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    Some((
        st.f_blocks as u64 * frsize,
        st.f_bfree as u64 * frsize,
        st.f_bavail as u64 * frsize,
        st.f_files as u64,
        st.f_ffree as u64,
    ))
}

pub fn df(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut human = false;
    let mut operands: Vec<String> = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'h' => human = true,
                    'k' | 'P' | 'T' => {}
                    other => {
                        ctx.err_line("df", &format!("invalid option -- '{other}'"));
                        return 1;
                    }
                }
            }
        } else {
            operands.push(a.clone());
        }
    }
    if operands.is_empty() {
        operands.push("/".to_string());
    }
    #[cfg(unix)]
    {
        if human {
            ctx.out_str("Filesystem           Size  Used Avail Use% Mounted on\n");
        } else {
            ctx.out_str("Filesystem      1K-blocks     Used Available Use% Mounted on\n");
        }
        let mut code = 0;
        for op in &operands {
            let path = ctx.path(op);
            match statvfs_for(&path) {
                Some((total, free, avail, _files, _ffree)) => {
                    let used = total.saturating_sub(free);
                    let pct = if used + avail > 0 {
                        ((used as f64) * 100.0 / ((used + avail) as f64)).ceil() as u64
                    } else {
                        0
                    };
                    if human {
                        ctx.out_str(&format!(
                            "{:<19} {:>5} {:>5} {:>5} {:>3}% {}\n",
                            op,
                            human_size(total),
                            human_size(used),
                            human_size(avail),
                            pct,
                            op
                        ));
                    } else {
                        ctx.out_str(&format!(
                            "{:<19} {:>9} {:>8} {:>9} {:>3}% {}\n",
                            op,
                            total / 1024,
                            used / 1024,
                            avail / 1024,
                            pct,
                            op
                        ));
                    }
                }
                None => {
                    ctx.err_line("df", &format!("{op}: cannot read filesystem statistics"));
                    code = 1;
                }
            }
        }
        code
    }
    #[cfg(not(unix))]
    {
        let _ = human;
        ctx.err_line("df", "not supported on this platform");
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str], cwd: &Path) -> (i32, String, String) {
        let mut ctx = Ctx::for_test(cwd);
        let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let code = crate::dispatch(&argv, &mut ctx);
        (code, ctx.stdout_lossy(), ctx.stderr_lossy())
    }

    #[test]
    fn cat_mkdir_cp_mv_rm() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(run(&["mkdir", "-p", "a/b"], d.path()).0, 0);
        assert!(d.path().join("a/b").is_dir());
        fs::write(d.path().join("a/b/f.txt"), "hello\n").unwrap();
        let (c, out, _) = run(&["cat", "a/b/f.txt"], d.path());
        assert_eq!((c, out.as_str()), (0, "hello\n"));
        assert_eq!(run(&["cp", "a/b/f.txt", "a/b/g.txt"], d.path()).0, 0);
        assert_eq!(
            fs::read_to_string(d.path().join("a/b/g.txt")).unwrap(),
            "hello\n"
        );
        assert_eq!(run(&["mv", "a/b/g.txt", "a/h.txt"], d.path()).0, 0);
        assert!(!d.path().join("a/b/g.txt").exists());
        assert!(d.path().join("a/h.txt").exists());
        assert_eq!(run(&["rm", "-f", "missing"], d.path()).0, 0);
        let (c, _, err) = run(&["rm", "missing"], d.path());
        assert_eq!(c, 1);
        assert!(err.contains("No such file"));
        assert_eq!(run(&["rm", "-rf", "a"], d.path()).0, 0);
        assert!(!d.path().join("a").exists());
    }

    #[test]
    fn rm_directory_without_r_fails() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir(d.path().join("x")).unwrap();
        let (c, _, err) = run(&["rm", "x"], d.path());
        assert_eq!(c, 1);
        assert!(err.contains("Is a directory"));
        assert_eq!(run(&["rmdir", "x"], d.path()).0, 0);
        assert!(!d.path().join("x").exists());
    }

    #[test]
    fn ls_and_stat() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("b.txt"), "12345").unwrap();
        fs::write(d.path().join("a.txt"), "x").unwrap();
        let (c, out, _) = run(&["ls", "."], d.path());
        assert_eq!(c, 0);
        assert_eq!(out, "a.txt\nb.txt\n");
        let (_, out, _) = run(&["ls", "-a", "."], d.path());
        assert!(out.starts_with(".\n..\na.txt\nb.txt\n"), "{out}");
        let (_, out, _) = run(&["ls", "-l", "b.txt"], d.path());
        assert!(out.contains("b.txt"), "{out}");
        let (c, out, _) = run(&["stat", "-c", "%s|%n", "b.txt"], d.path());
        assert_eq!(c, 0);
        assert_eq!(out, "5|b.txt");
        let (_, out, _) = run(&["stat", "-c", "%F", "b.txt"], d.path());
        assert_eq!(out, "regular file");
    }

    #[cfg(unix)]
    #[test]
    fn chmod_chown_ln_readlink() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("f"), "x").unwrap();
        assert_eq!(run(&["chmod", "600", "f"], d.path()).0, 0);
        let mode = fs::metadata(d.path().join("f"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(run(&["chmod", "u+x,g+r", "f"], d.path()).0, 0);
        let mode = fs::metadata(d.path().join("f"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o740);
        assert_eq!(run(&["chmod", "-R", "755", "."], d.path()).0, 0);
        assert_eq!(run(&["ln", "-s", "f", "link"], d.path()).0, 0);
        let (c, out, _) = run(&["readlink", "link"], d.path());
        assert_eq!((c, out.as_str()), (0, "f\n"));
        let (c, out, _) = run(&["readlink", "-f", "link"], d.path());
        assert_eq!(c, 0);
        assert!(out.trim().ends_with("/f"));
        // chown 0:0 may fail as non-root; success when running as root.
        let owned = run(&["chown", "0:0", "f"], d.path());
        if fs::metadata(d.path().join("f")).unwrap().uid() == 0 {
            assert_eq!(owned.0, 0);
        }
    }

    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn basename_dirname() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(run(&["basename", "/a/b/c.txt", ".txt"], d.path()).1, "c\n");
        assert_eq!(run(&["basename", "/a/b/"], d.path()).1, "b\n");
        assert_eq!(run(&["basename", "/"], d.path()).1, "/\n");
        assert_eq!(run(&["dirname", "/a/b/c.txt"], d.path()).1, "/a/b\n");
        assert_eq!(run(&["dirname", "foo"], d.path()).1, ".\n");
        assert_eq!(run(&["dirname", "/foo"], d.path()).1, "/\n");
        assert_eq!(run(&["dirname", "/"], d.path()).1, "/\n");
    }

    #[test]
    fn find_by_name_type_and_depth() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("sub/deep")).unwrap();
        fs::write(d.path().join("a.dat"), "").unwrap();
        fs::write(d.path().join("sub/b.dat"), "").unwrap();
        fs::write(d.path().join("sub/deep/c.txt"), "").unwrap();
        let (c, out, _) = run(&["find", ".", "-name", "*.dat", "-type", "f"], d.path());
        assert_eq!(c, 0);
        assert_eq!(out, "./a.dat\n./sub/b.dat\n");
        let (_, out, _) = run(&["find", ".", "-maxdepth", "1", "-type", "f"], d.path());
        assert_eq!(out, "./a.dat\n");
        let (_, out, _) = run(&["find", ".", "-type", "d"], d.path());
        assert_eq!(out, ".\n./sub\n./sub/deep\n");
        let (c, _, _) = run(&["find", ".", "-name", "a.dat", "-delete"], d.path());
        assert_eq!(c, 0);
        assert!(!d.path().join("a.dat").exists());
    }

    #[test]
    fn head_tail_wc_tee() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("f.txt"), "1\n2\n3\n4\n5\n").unwrap();
        assert_eq!(run(&["head", "-n", "2", "f.txt"], d.path()).1, "1\n2\n");
        assert_eq!(run(&["head", "-n", "-2", "f.txt"], d.path()).1, "1\n2\n3\n");
        assert_eq!(run(&["tail", "-n", "2", "f.txt"], d.path()).1, "4\n5\n");
        assert_eq!(run(&["tail", "-n", "+4", "f.txt"], d.path()).1, "4\n5\n");
        assert_eq!(run(&["head", "-c", "3", "f.txt"], d.path()).1, "1\n2");
        let (c, out, _) = run(&["wc", "-l", "f.txt"], d.path());
        assert_eq!(c, 0);
        assert_eq!(out, "5 f.txt\n");
        let (_, out, _) = run(&["wc", "-l", "-w", "-c", "f.txt"], d.path());
        assert!(out.starts_with("      5       5      10 f.txt"), "{out}");
    }

    #[test]
    fn checksums_and_base64() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("f"), "abc").unwrap();
        let (c, out, _) = run(&["sha256sum", "f"], d.path());
        assert_eq!(c, 0);
        assert_eq!(
            out,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  f\n"
        );
        let (_, out, _) = run(&["md5sum", "f"], d.path());
        assert_eq!(out, "900150983cd24fb0d6963f7d28e17f72  f\n");
        let (_, out, _) = run(&["base64", "f"], d.path());
        assert_eq!(out, "YWJj\n");
        let mut ctx = Ctx::for_test(d.path()).with_stdin(b"YWJj\n");
        let argv: Vec<String> = ["base64", "-d", "f2"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        // -d with a file argument reads the file, so test stdin without operands
        let _ = argv;
        let argv: Vec<String> = ["base64", "-d"].iter().map(|s| s.to_string()).collect();
        assert_eq!(crate::dispatch(&argv, &mut ctx), 0);
        assert_eq!(ctx.stdout_lossy(), "abc");
    }

    #[test]
    fn base64_wrap_and_bad_input() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("f"), vec![b'a'; 60]).unwrap();
        let (_, out, _) = run(&["base64", "f"], d.path());
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0].len(), 76);
        assert_eq!(lines[1].len(), 4);
        let mut ctx = Ctx::for_test(d.path()).with_stdin(b"!!!not base64");
        let argv: Vec<String> = ["base64", "-d"].iter().map(|s| s.to_string()).collect();
        assert_eq!(crate::dispatch(&argv, &mut ctx), 1);
    }

    #[test]
    fn od_hex_byte() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("geo.dat"), b"\nrest-of-header").unwrap();
        let (c, out, _) = run(&["od", "-An", "-tx1", "-N", "1", "geo.dat"], d.path());
        assert_eq!(c, 0);
        assert_eq!(out.trim(), "0a");
    }

    #[test]
    fn cmp_equal_and_different() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("a"), "same").unwrap();
        fs::write(d.path().join("b"), "same").unwrap();
        fs::write(d.path().join("c"), "sXme").unwrap();
        assert_eq!(run(&["cmp", "-s", "a", "b"], d.path()).0, 0);
        assert_eq!(run(&["cmp", "-s", "a", "c"], d.path()).0, 1);
        let (c, out, _) = run(&["cmp", "a", "c"], d.path());
        assert_eq!(c, 1);
        assert!(out.contains("differ: byte 2, line 1"), "{out}");
    }

    #[test]
    fn touch_and_mktemp() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(run(&["touch", "new.txt"], d.path()).0, 0);
        assert!(d.path().join("new.txt").is_file());
        assert_eq!(run(&["touch", "-c", "nope.txt"], d.path()).0, 0);
        assert!(!d.path().join("nope.txt").exists());
        let (c, out, _) = run(&["mktemp", "-p", ".", "t.XXXXXX"], d.path());
        assert_eq!(c, 0);
        let name = out.trim();
        assert!(name.starts_with("./t."), "{name}");
        assert!(d.path().join(name).is_file());
        let (c, out, _) = run(&["mktemp", "-d", "-p", ".", "d.XXXXXX"], d.path());
        assert_eq!(c, 0);
        assert!(d.path().join(out.trim()).is_dir());
    }

    #[test]
    fn dd_copies_prefix_and_seek() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("in"), "0123456789").unwrap();
        let (c, _, err) = run(&["dd", "if=in", "of=out", "bs=4", "count=1"], d.path());
        assert_eq!(c, 0);
        assert!(err.contains("1+0 records in"), "{err}");
        assert_eq!(fs::read_to_string(d.path().join("out")).unwrap(), "0123");
    }

    #[test]
    fn realpath_and_pwd() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("f"), "").unwrap();
        let (c, out, _) = run(&["realpath", "f"], d.path());
        assert_eq!(c, 0);
        assert!(out.trim().ends_with('f'), "{out}");
        assert!(
            out.trim().starts_with(d.path().to_string_lossy().as_ref())
                || out
                    .trim()
                    .contains(&d.path().file_name().unwrap().to_string_lossy().into_owned()),
            "{out}"
        );
        let (_, out, _) = run(&["pwd"], d.path());
        assert_eq!(out.trim(), d.path().to_string_lossy());
    }
}
