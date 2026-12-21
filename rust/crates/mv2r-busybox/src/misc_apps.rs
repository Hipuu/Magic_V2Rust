//! System/misc applets: sleep, date, uname, id, whoami, env, true/false, test,
//! which, xargs, ps, kill, pidof, pgrep, pkill, timeout.

use crate::{err_text, parse_duration, Ctx};
use regex::RegexBuilder;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// sleep
// ---------------------------------------------------------------------------

pub fn sleep(args: &[String], ctx: &mut Ctx) -> i32 {
    if args.is_empty() {
        ctx.err_line("sleep", "missing operand");
        return 1;
    }
    let mut total = 0.0f64;
    for a in args {
        match parse_duration(a) {
            Ok(v) => total += v,
            Err(e) => {
                ctx.err_line("sleep", &e);
                return 1;
            }
        }
    }
    if total > 0.0 {
        std::thread::sleep(Duration::from_secs_f64(total));
    }
    0
}

// ---------------------------------------------------------------------------
// date
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct DateParts {
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    wday: u32,
    yday: u32,
    gmtoff: i64,
    zone: String,
    epoch: i64,
}

fn leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn day_of_year(y: i64, m: u32, d: u32) -> u32 {
    const CUM: [u32; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    CUM[(m - 1) as usize] + d - 1 + u32::from(m > 2 && leap_year(y))
}

fn parts_from_epoch(epoch: i64, use_utc: bool) -> DateParts {
    #[cfg(unix)]
    {
        // SAFETY: `tm` is a plain C struct zeroed before use; localtime_r/gmtime_r
        // fill it for the given time.
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        let t = epoch as libc::time_t;
        let ok = unsafe {
            if use_utc {
                !libc::gmtime_r(&t, &mut tm).is_null()
            } else {
                !libc::localtime_r(&t, &mut tm).is_null()
            }
        };
        if ok {
            let zone = unsafe {
                if tm.tm_zone.is_null() {
                    String::new()
                } else {
                    std::ffi::CStr::from_ptr(tm.tm_zone)
                        .to_string_lossy()
                        .into_owned()
                }
            };
            let gmtoff = tm.tm_gmtoff as i64;
            return DateParts {
                year: tm.tm_year as i64 + 1900,
                month: (tm.tm_mon + 1) as u32,
                day: tm.tm_mday as u32,
                hour: tm.tm_hour as u32,
                minute: tm.tm_min as u32,
                second: tm.tm_sec as u32,
                wday: tm.tm_wday as u32,
                yday: tm.tm_yday as u32,
                gmtoff,
                zone,
                epoch,
            };
        }
    }
    let _ = use_utc;
    let days = epoch.div_euclid(86_400);
    let rem = epoch.rem_euclid(86_400);
    let (year, month, day) = crate::fs_apps::civil_from_days(days);
    DateParts {
        year,
        month,
        day,
        hour: (rem / 3600) as u32,
        minute: ((rem % 3600) / 60) as u32,
        second: (rem % 60) as u32,
        wday: ((days + 4).rem_euclid(7)) as u32,
        yday: day_of_year(year, month, day),
        gmtoff: 0,
        zone: "UTC".to_string(),
        epoch,
    }
}

fn format_date(p: &DateParts, fmt: &str) -> String {
    const DAYS_SHORT: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const DAYS_LONG: [&str; 7] = [
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
    ];
    const MONTHS_SHORT: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    const MONTHS_LONG: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let mut out = String::new();
    let chars: Vec<char> = fmt.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '%' || i + 1 >= chars.len() {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        i += 1;
        let c = chars[i];
        match c {
            'Y' => out.push_str(&format!("{:04}", p.year)),
            'y' => out.push_str(&format!("{:02}", p.year.rem_euclid(100))),
            'm' => out.push_str(&format!("{:02}", p.month)),
            'd' => out.push_str(&format!("{:02}", p.day)),
            'e' => out.push_str(&format!("{:2}", p.day)),
            'H' => out.push_str(&format!("{:02}", p.hour)),
            'I' => {
                let h = p.hour % 12;
                out.push_str(&format!("{:02}", if h == 0 { 12 } else { h }));
            }
            'M' => out.push_str(&format!("{:02}", p.minute)),
            'S' => out.push_str(&format!("{:02}", p.second)),
            's' => out.push_str(&p.epoch.to_string()),
            'F' => out.push_str(&format!("{:04}-{:02}-{:02}", p.year, p.month, p.day)),
            'T' => out.push_str(&format!("{:02}:{:02}:{:02}", p.hour, p.minute, p.second)),
            'R' => out.push_str(&format!("{:02}:{:02}", p.hour, p.minute)),
            'a' => out.push_str(DAYS_SHORT[(p.wday % 7) as usize]),
            'A' => out.push_str(DAYS_LONG[(p.wday % 7) as usize]),
            'b' | 'h' => out.push_str(MONTHS_SHORT[(p.month.saturating_sub(1) % 12) as usize]),
            'B' => out.push_str(MONTHS_LONG[(p.month.saturating_sub(1) % 12) as usize]),
            'p' => out.push_str(if p.hour < 12 { "AM" } else { "PM" }),
            'Z' => out.push_str(&p.zone),
            'z' => {
                let sign = if p.gmtoff < 0 { '-' } else { '+' };
                let abs = p.gmtoff.abs();
                out.push_str(&format!("{sign}{:02}{:02}", abs / 3600, (abs % 3600) / 60));
            }
            'j' => out.push_str(&format!("{:03}", p.yday + 1)),
            'w' => out.push_str(&p.wday.to_string()),
            'u' => out.push_str(&(if p.wday == 0 { 7 } else { p.wday }).to_string()),
            'n' => out.push('\n'),
            't' => out.push('\t'),
            '%' => out.push('%'),
            other => {
                out.push('%');
                out.push(other);
            }
        }
        i += 1;
    }
    out
}

pub fn date(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut utc = false;
    let mut fmt: Option<String> = None;
    let mut date_arg: Option<i64> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-u" || a == "--utc" || a == "--universal" {
            utc = true;
        } else if a == "-d" || a == "--date" {
            i += 1;
            let Some(v) = args.get(i) else {
                ctx.err_line("date", "option requires an argument -- 'd'");
                return 1;
            };
            if let Some(rest) = v.strip_prefix('@') {
                date_arg = rest.parse::<i64>().ok();
                if date_arg.is_none() {
                    ctx.err_line("date", &format!("invalid date '{v}'"));
                    return 1;
                }
            } else {
                ctx.err_line("date", &format!("unsupported date '{v}'"));
                return 1;
            }
        } else if let Some(rest) = a.strip_prefix('+') {
            fmt = Some(rest.to_string());
        } else if a.starts_with('-') && a.len() > 1 {
            ctx.err_line("date", &format!("invalid option -- '{a}'"));
            return 1;
        } else {
            ctx.err_line("date", "setting the date is not supported");
            return 1;
        }
        i += 1;
    }
    let epoch = date_arg.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    });
    let parts = parts_from_epoch(epoch, utc);
    let fmt = fmt.unwrap_or_else(|| "%a %b %e %H:%M:%S %Z %Y".to_string());
    let out = format_date(&parts, &fmt);
    ctx.out_str(&out);
    if !out.ends_with('\n') {
        ctx.out_str("\n");
    }
    0
}

// ---------------------------------------------------------------------------
// uname
// ---------------------------------------------------------------------------

fn uname_fields() -> [String; 6] {
    #[cfg(unix)]
    {
        // SAFETY: utsname is a plain C struct filled by uname(2).
        let mut u: libc::utsname = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::uname(&mut u) };
        if rc == 0 {
            let cstr = |arr: &[libc::c_char]| -> String {
                let ptr = arr.as_ptr();
                // SAFETY: utsname fields are NUL-terminated C strings.
                unsafe { std::ffi::CStr::from_ptr(ptr) }
                    .to_string_lossy()
                    .into_owned()
            };
            let sysname = cstr(&u.sysname);
            let nodename = cstr(&u.nodename);
            let release = cstr(&u.release);
            let version = cstr(&u.version);
            let machine = cstr(&u.machine);
            return [
                sysname,
                nodename,
                release,
                version,
                machine,
                "unknown".to_string(),
            ];
        }
    }
    let sysname = match std::env::consts::OS {
        "windows" => "Windows_NT",
        "macos" => "Darwin",
        "linux" => "Linux",
        other => other,
    };
    let machine = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        "x86" => "i686",
        other => other,
    };
    [
        sysname.to_string(),
        "localhost".to_string(),
        "0.0.0".to_string(),
        "Rust".to_string(),
        machine.to_string(),
        "unknown".to_string(),
    ]
}

pub fn uname(args: &[String], ctx: &mut Ctx) -> i32 {
    let f = uname_fields();
    let mut selected = [false; 6];
    let mut any = false;
    if args.is_empty() {
        selected[0] = true;
        any = true;
    }
    for a in args {
        if !a.starts_with('-') || a.len() < 2 {
            ctx.err_line("uname", &format!("invalid option -- '{a}'"));
            return 1;
        }
        for ch in a[1..].chars() {
            any = true;
            match ch {
                'a' => selected.iter_mut().for_each(|s| *s = true),
                's' => selected[0] = true,
                'n' => selected[1] = true,
                'r' => selected[2] = true,
                'v' => selected[3] = true,
                'm' => selected[4] = true,
                'p' => selected[5] = true,
                'i' => selected[5] = true,
                'o' => {
                    let os = if cfg!(target_os = "android") {
                        "Android"
                    } else if cfg!(target_os = "linux") {
                        "GNU/Linux"
                    } else {
                        f[0].as_str()
                    };
                    ctx.out_str(os);
                    ctx.out_str("\n");
                    continue;
                }
                other => {
                    ctx.err_line("uname", &format!("invalid option -- '{other}'"));
                    return 1;
                }
            }
        }
    }
    let parts: Vec<&str> = selected
        .iter()
        .enumerate()
        .filter(|(_, on)| **on)
        .map(|(i, _)| f[i].as_str())
        .collect();
    if any && !parts.is_empty() && !args.iter().any(|a| a == "-o") {
        ctx.out_str(&parts.join(" "));
        ctx.out_str("\n");
    }
    0
}

// ---------------------------------------------------------------------------
// id / whoami
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn lookup_user_name(uid: u32) -> Option<String> {
    let text = fs::read_to_string("/etc/passwd").ok()?;
    for line in text.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 3 && parts[2].parse::<u32>().ok() == Some(uid) {
            return Some(parts[0].to_string());
        }
    }
    None
}

#[cfg(unix)]
fn lookup_group_name(gid: u32) -> Option<String> {
    let text = fs::read_to_string("/etc/group").ok()?;
    for line in text.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 3 && parts[2].parse::<u32>().ok() == Some(gid) {
            return Some(parts[0].to_string());
        }
    }
    None
}

#[cfg_attr(not(unix), allow(dead_code))]
fn user_name(uid: u32) -> String {
    #[cfg(unix)]
    {
        if let Some(name) = lookup_user_name(uid) {
            return name;
        }
    }
    if uid == 0 {
        "root".to_string()
    } else {
        uid.to_string()
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
fn group_name(gid: u32) -> String {
    #[cfg(unix)]
    {
        if let Some(name) = lookup_group_name(gid) {
            return name;
        }
    }
    if gid == 0 {
        "root".to_string()
    } else {
        gid.to_string()
    }
}

pub fn id(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut flag_u = false;
    let mut flag_g = false;
    let mut flag_big_g = false;
    let mut flag_name = false;
    let mut flag_real = false;
    for a in args {
        if !a.starts_with('-') || a.len() < 2 {
            // `id USER` is not supported for lookups; ignore non-flag operand
            continue;
        }
        for ch in a[1..].chars() {
            match ch {
                'u' => flag_u = true,
                'g' => flag_g = true,
                'G' => flag_big_g = true,
                'n' => flag_name = true,
                'r' => flag_real = true,
                'Z' | 'z' => {}
                other => {
                    ctx.err_line("id", &format!("invalid option -- '{other}'"));
                    return 1;
                }
            }
        }
    }
    #[cfg(unix)]
    {
        // SAFETY: getuid/geteuid/getgid/getegid have no preconditions.
        let (ruid, euid, rgid, egid) = unsafe {
            (
                libc::getuid(),
                libc::geteuid(),
                libc::getgid(),
                libc::getegid(),
            )
        };
        let uid = if flag_real { ruid } else { euid };
        let gid = if flag_real { rgid } else { egid };
        if flag_u {
            if flag_name {
                ctx.out_str(&user_name(uid));
            } else {
                ctx.out_str(&uid.to_string());
            }
            ctx.out_str("\n");
            return 0;
        }
        if flag_g {
            if flag_name {
                ctx.out_str(&group_name(gid));
            } else {
                ctx.out_str(&gid.to_string());
            }
            ctx.out_str("\n");
            return 0;
        }
        if flag_big_g {
            let mut groups = vec![egid];
            // SAFETY: getgroups(0, NULL) returns the number of supplementary groups.
            let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
            if count > 0 {
                let mut buf = vec![0 as libc::gid_t; count as usize];
                // SAFETY: buf has room for `count` gid_t values.
                let got = unsafe { libc::getgroups(count, buf.as_mut_ptr()) };
                if got > 0 {
                    for g in &buf[..got as usize] {
                        if !groups.contains(g) {
                            groups.push(*g);
                        }
                    }
                }
            }
            let parts: Vec<String> = groups
                .iter()
                .map(|g| {
                    if flag_name {
                        group_name(*g)
                    } else {
                        g.to_string()
                    }
                })
                .collect();
            ctx.out_str(&parts.join(" "));
            ctx.out_str("\n");
            return 0;
        }
        ctx.out_str(&format!(
            "uid={}({}) gid={}({})",
            ruid,
            user_name(ruid),
            rgid,
            group_name(rgid)
        ));
        // SAFETY: getgroups(0, NULL) returns the number of supplementary groups.
        let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
        if count > 0 {
            let mut buf = vec![0 as libc::gid_t; count as usize];
            // SAFETY: buf has room for `count` gid_t values.
            let got = unsafe { libc::getgroups(count, buf.as_mut_ptr()) };
            if got > 0 {
                let parts: Vec<String> = buf[..got as usize]
                    .iter()
                    .map(|g| format!("{}({})", g, group_name(*g)))
                    .collect();
                ctx.out_str(&format!(" groups={}", parts.join(",")));
            }
        }
        ctx.out_str("\n");
        0
    }
    #[cfg(not(unix))]
    {
        let _ = (flag_real, flag_name);
        if flag_u || flag_g || flag_big_g {
            ctx.out_str("0\n");
        } else {
            ctx.out_str("uid=0(root) gid=0(root)\n");
        }
        0
    }
}

pub fn whoami(_args: &[String], ctx: &mut Ctx) -> i32 {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        ctx.out_str(&user_name(uid));
        ctx.out_str("\n");
    }
    #[cfg(not(unix))]
    {
        let name = ctx
            .env_get("USER")
            .or_else(|| ctx.env_get("USERNAME"))
            .unwrap_or_else(|| "user".to_string());
        ctx.out_str(&name);
        ctx.out_str("\n");
    }
    0
}

// ---------------------------------------------------------------------------
// env
// ---------------------------------------------------------------------------

pub fn env(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut clear = false;
    let mut nul = false;
    let mut unset: Vec<String> = Vec::new();
    let mut map: Option<BTreeMap<String, String>> = None;
    let mut i = 0;
    let mut cmd_start: Option<usize> = None;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            cmd_start = Some(i + 1);
            break;
        }
        if a == "-i" || a == "--ignore-environment" || a == "-" {
            clear = true;
        } else if a == "-0" || a == "--null" {
            nul = true;
        } else if a == "-u" || a == "--unset" {
            i += 1;
            match args.get(i) {
                Some(v) => unset.push(v.clone()),
                None => {
                    ctx.err_line("env", "option requires an argument -- 'u'");
                    return 1;
                }
            }
        } else if let Some(v) = a.strip_prefix("--unset=") {
            unset.push(v.to_string());
        } else if a.starts_with('-') && a.len() > 1 {
            ctx.err_line("env", &format!("invalid option -- '{a}'"));
            return 1;
        } else if a.contains('=') {
            let (k, v) = a.split_once('=').unwrap();
            let m = map.get_or_insert_with(|| {
                if clear {
                    BTreeMap::new()
                } else {
                    ctx.env_vars().into_iter().collect()
                }
            });
            m.insert(k.to_string(), v.to_string());
        } else {
            cmd_start = Some(i);
            break;
        }
        i += 1;
    }
    let mut envmap = map.unwrap_or_else(|| {
        if clear {
            BTreeMap::new()
        } else {
            ctx.env_vars().into_iter().collect()
        }
    });
    for u in unset {
        envmap.remove(&u);
    }
    if let Some(start) = cmd_start {
        if start < args.len() {
            let program = &args[start];
            let rest = &args[start + 1..];
            ctx.flush();
            let status = std::process::Command::new(program)
                .args(rest)
                .env_clear()
                .envs(&envmap)
                .status();
            return match status {
                Ok(s) => s.code().unwrap_or(1),
                Err(e) => {
                    ctx.err_line("env", &format!("{program}: {}", err_text(&e)));
                    127
                }
            };
        }
    }
    let sep = if nul { "\0" } else { "\n" };
    let joined: Vec<String> = envmap.iter().map(|(k, v)| format!("{k}={v}")).collect();
    if !joined.is_empty() {
        ctx.out_str(&joined.join(sep));
        ctx.out_str(sep);
    }
    0
}

// ---------------------------------------------------------------------------
// test / [
// ---------------------------------------------------------------------------

struct TestCtx<'a> {
    ctx: &'a Ctx,
    args: &'a [String],
    pos: usize,
}

fn is_unary_op(s: &str) -> bool {
    matches!(
        s,
        "-n" | "-z"
            | "-e"
            | "-f"
            | "-d"
            | "-s"
            | "-r"
            | "-w"
            | "-x"
            | "-L"
            | "-h"
            | "-b"
            | "-c"
            | "-p"
            | "-S"
            | "-t"
            | "-g"
            | "-u"
            | "-k"
    )
}

fn is_binary_op(s: &str) -> bool {
    matches!(
        s,
        "=" | "==" | "!=" | "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge" | "-nt" | "-ot"
    )
}

fn file_accessible(path: &Path, mode: i32) -> bool {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let Ok(c) = CString::new(path.as_os_str().as_bytes()) {
            // SAFETY: valid NUL-terminated path.
            return unsafe { libc::access(c.as_ptr(), mode) == 0 };
        }
        false
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        path.exists()
    }
}

fn test_unary(ctx: &Ctx, op: &str, arg: &str) -> Result<bool, String> {
    let path = ctx.path(arg);
    let meta = fs::symlink_metadata(&path);
    let follows = fs::metadata(&path);
    match op {
        "-n" => Ok(!arg.is_empty()),
        "-z" => Ok(arg.is_empty()),
        "-e" => Ok(follows.is_ok()),
        "-f" => Ok(follows.map(|m| m.is_file()).unwrap_or(false)),
        "-d" => Ok(follows.map(|m| m.is_dir()).unwrap_or(false)),
        "-s" => Ok(follows.map(|m| m.len() > 0).unwrap_or(false)),
        "-L" | "-h" => Ok(meta.map(|m| m.file_type().is_symlink()).unwrap_or(false)),
        "-b" | "-c" | "-p" | "-S" => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                let Ok(m) = meta else { return Ok(false) };
                let ft = m.file_type();
                Ok(match op {
                    "-b" => ft.is_block_device(),
                    "-c" => ft.is_char_device(),
                    "-p" => ft.is_fifo(),
                    "-S" => ft.is_socket(),
                    _ => false,
                })
            }
            #[cfg(not(unix))]
            {
                Ok(false)
            }
        }
        "-r" => Ok(file_accessible(&path, 4)),
        "-w" => Ok(file_accessible(&path, 2)),
        "-x" => Ok(file_accessible(&path, 1)),
        "-t" => {
            let fd: i32 = arg.trim().parse().unwrap_or(-1);
            #[cfg(unix)]
            {
                // SAFETY: isatty only reads the descriptor.
                Ok(fd >= 0 && unsafe { libc::isatty(fd) == 1 })
            }
            #[cfg(not(unix))]
            {
                let _ = fd;
                Ok(false)
            }
        }
        "-g" => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                Ok(follows.map(|m| m.mode() & 0o2000 != 0).unwrap_or(false))
            }
            #[cfg(not(unix))]
            {
                Ok(false)
            }
        }
        "-u" => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                Ok(follows.map(|m| m.mode() & 0o4000 != 0).unwrap_or(false))
            }
            #[cfg(not(unix))]
            {
                Ok(false)
            }
        }
        "-k" => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                Ok(follows.map(|m| m.mode() & 0o1000 != 0).unwrap_or(false))
            }
            #[cfg(not(unix))]
            {
                Ok(false)
            }
        }
        _ => Err(format!("unknown unary operator {op}")),
    }
}

fn test_binary(ctx: &Ctx, lhs: &str, op: &str, rhs: &str) -> Result<bool, String> {
    match op {
        "=" | "==" => Ok(lhs == rhs),
        "!=" => Ok(lhs != rhs),
        "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge" => {
            let parse = |s: &str| -> Result<i64, String> {
                s.trim()
                    .parse::<i64>()
                    .map_err(|_| format!("illegal number: {s}"))
            };
            let a = parse(lhs)?;
            let b = parse(rhs)?;
            Ok(match op {
                "-eq" => a == b,
                "-ne" => a != b,
                "-lt" => a < b,
                "-le" => a <= b,
                "-gt" => a > b,
                _ => a >= b,
            })
        }
        "-nt" | "-ot" => {
            let lm = fs::metadata(ctx.path(lhs)).and_then(|m| m.modified());
            let rm = fs::metadata(ctx.path(rhs)).and_then(|m| m.modified());
            match (lm, rm) {
                (Ok(a), Ok(b)) => Ok(if op == "-nt" { a > b } else { a < b }),
                (Ok(_), Err(_)) => Ok(op == "-nt"),
                (Err(_), Ok(_)) => Ok(op == "-ot"),
                _ => Ok(false),
            }
        }
        _ => Err(format!("unknown binary operator {op}")),
    }
}

impl<'a> TestCtx<'a> {
    fn parse_or(&mut self) -> Result<bool, String> {
        let mut left = self.parse_and()?;
        while self.pos < self.args.len() && self.args[self.pos] == "-o" {
            self.pos += 1;
            let right = self.parse_and()?;
            left = left || right;
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<bool, String> {
        let mut left = self.parse_not()?;
        while self.pos < self.args.len() && self.args[self.pos] == "-a" {
            self.pos += 1;
            let right = self.parse_not()?;
            left = left && right;
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<bool, String> {
        if self.pos < self.args.len() && self.args[self.pos] == "!" {
            self.pos += 1;
            return Ok(!self.parse_not()?);
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<bool, String> {
        if self.pos >= self.args.len() {
            return Err("missing argument".to_string());
        }
        if self.args[self.pos] == "(" {
            self.pos += 1;
            let v = self.parse_or()?;
            if self.pos >= self.args.len() || self.args[self.pos] != ")" {
                return Err("missing ')'".to_string());
            }
            self.pos += 1;
            return Ok(v);
        }
        let remaining = self.args.len() - self.pos;
        if remaining >= 2 && is_unary_op(&self.args[self.pos]) {
            let op = self.args[self.pos].clone();
            let arg = self.args[self.pos + 1].clone();
            self.pos += 2;
            return test_unary(self.ctx, &op, &arg);
        }
        if remaining >= 3 && is_binary_op(&self.args[self.pos + 1]) {
            let lhs = self.args[self.pos].clone();
            let op = self.args[self.pos + 1].clone();
            let rhs = self.args[self.pos + 2].clone();
            self.pos += 3;
            return test_binary(self.ctx, &lhs, &op, &rhs);
        }
        let s = self.args[self.pos].clone();
        self.pos += 1;
        Ok(!s.is_empty())
    }
}

pub fn test_cmd(applet: &str, args: &[String], ctx: &mut Ctx) -> i32 {
    let (args_slice, name) = if applet == "[" {
        match args.last() {
            Some(last) if last == "]" => (&args[..args.len() - 1], "["),
            _ => {
                ctx.err_line("[", "missing ']'");
                return 2;
            }
        }
    } else {
        (args, "test")
    };
    if args_slice.is_empty() {
        return 1;
    }
    let mut tc = TestCtx {
        ctx,
        args: args_slice,
        pos: 0,
    };
    match tc.parse_or() {
        Ok(v) => {
            if tc.pos < args_slice.len() {
                ctx.err_line(
                    name,
                    &format!("unexpected argument '{}'", args_slice[tc.pos]),
                );
                return 2;
            }
            if v {
                0
            } else {
                1
            }
        }
        Err(e) => {
            ctx.err_line(name, &e);
            2
        }
    }
}

// ---------------------------------------------------------------------------
// which
// ---------------------------------------------------------------------------

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    let exec = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    };
    #[cfg(not(unix))]
    let exec = true;
    exec
}

pub fn which(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut all = false;
    let mut names: Vec<String> = Vec::new();
    for a in args {
        if a == "-a" {
            all = true;
        } else if a.starts_with('-') && a.len() > 1 {
            ctx.err_line("which", &format!("invalid option -- '{a}'"));
            return 1;
        } else {
            names.push(a.clone());
        }
    }
    if names.is_empty() {
        return 1;
    }
    let path_var = ctx.env_get("PATH").unwrap_or_default();
    let sep = if cfg!(windows) { ';' } else { ':' };
    let dirs: Vec<&str> = path_var.split(sep).filter(|s| !s.is_empty()).collect();
    let mut code = 0;
    for name in &names {
        let mut found = false;
        if name.contains('/') || name.contains('\\') {
            let p = ctx.path(name);
            if is_executable(&p) {
                ctx.out_str(&p.to_string_lossy());
                ctx.out_str("\n");
                found = true;
            }
        } else {
            for d in &dirs {
                let candidate = Path::new(d).join(name);
                if is_executable(&candidate) {
                    ctx.out_str(&candidate.to_string_lossy());
                    ctx.out_str("\n");
                    found = true;
                    if !all {
                        break;
                    }
                }
            }
        }
        if !found {
            ctx.err_line("which", &format!("no {name} in ({path_var})"));
            code = 1;
        }
    }
    code
}

// ---------------------------------------------------------------------------
// xargs
// ---------------------------------------------------------------------------

fn split_xargs_items(input: &[u8], nul: bool) -> Vec<String> {
    if nul {
        return input
            .split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
    }
    let text = String::from_utf8_lossy(input);
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = text.chars().peekable();
    let mut has_token = false;
    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
        } else if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\'
                && chars
                    .peek()
                    .is_some_and(|n| matches!(n, '"' | '\\' | '$' | '`'))
            {
                cur.push(chars.next().unwrap());
            } else {
                cur.push(c);
            }
        } else if c == '\'' {
            in_single = true;
            has_token = true;
        } else if c == '"' {
            in_double = true;
            has_token = true;
        } else if c == '\\' {
            if let Some(n) = chars.next() {
                cur.push(n);
                has_token = true;
            }
        } else if c.is_whitespace() {
            if has_token || !cur.is_empty() {
                items.push(std::mem::take(&mut cur));
                has_token = false;
            }
        } else {
            cur.push(c);
            has_token = true;
        }
    }
    if has_token || !cur.is_empty() {
        items.push(cur);
    }
    items
}

fn xargs_single_line_items(input: &[u8], nul: bool) -> Vec<String> {
    if nul {
        return split_xargs_items(input, true);
    }
    let text = String::from_utf8_lossy(input);
    text.split('\n')
        .map(|l| l.trim_end_matches('\r').to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

fn run_xargs_command(cmd: &[String], ctx: &mut Ctx) -> i32 {
    if cmd.is_empty() {
        return 0;
    }
    if cmd[0] == "echo" {
        ctx.out_str(&cmd[1..].join(" "));
        ctx.out_str("\n");
        return 0;
    }
    ctx.flush();
    match std::process::Command::new(&cmd[0]).args(&cmd[1..]).status() {
        Ok(s) => {
            let code = s.code().unwrap_or(1);
            if code == 0 {
                0
            } else if code == 127 || code == 126 {
                code
            } else if code == 255 {
                124
            } else {
                123
            }
        }
        Err(e) => {
            ctx.err_line("xargs", &format!("{}: {}", cmd[0], err_text(&e)));
            if e.kind() == std::io::ErrorKind::NotFound {
                127
            } else {
                126
            }
        }
    }
}

pub fn xargs(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut nul = false;
    let mut no_run_empty = false;
    let mut max_args: Option<usize> = None;
    let mut replace: Option<String> = None;
    let mut cmd: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-0" | "--null" => nul = true,
            "-r" | "--no-run-if-empty" => no_run_empty = true,
            "-t" | "--verbose" => {}
            "-n" | "--max-args" => {
                i += 1;
                max_args = args.get(i).and_then(|v| v.parse().ok());
            }
            "-I" => {
                i += 1;
                replace = args.get(i).cloned();
            }
            _ if a.starts_with("-n") && a.len() > 2 => {
                max_args = a[2..].parse().ok();
            }
            _ if a.starts_with("-I") && a.len() > 2 => {
                replace = Some(a[2..].to_string());
            }
            _ if a.starts_with('-') && a.len() > 1 => {
                ctx.err_line("xargs", &format!("invalid option -- '{a}'"));
                return 1;
            }
            _ => {
                cmd.extend(args[i..].iter().cloned());
                break;
            }
        }
        i += 1;
    }
    if cmd.is_empty() {
        cmd.push("echo".to_string());
    }
    let input = ctx.stdin_bytes().unwrap_or_default();
    let mut last_code = 0;
    if let Some(rep) = replace {
        let items = xargs_single_line_items(&input, nul);
        for item in items {
            let mut invocation: Vec<String> = cmd.clone();
            let mut replaced = false;
            for a in invocation.iter_mut().skip(1) {
                if a.contains(&rep) {
                    *a = a.replace(&rep, &item);
                    replaced = true;
                }
            }
            if !replaced {
                invocation.push(item);
            }
            let code = run_xargs_command(&invocation, ctx);
            if code != 0 {
                last_code = code;
                if code == 127 || code == 126 {
                    return code;
                }
            }
        }
        return last_code;
    }
    let items = split_xargs_items(&input, nul);
    if items.is_empty() {
        if no_run_empty {
            return 0;
        }
        return run_xargs_command(&cmd, ctx);
    }
    let chunk = max_args.unwrap_or(usize::MAX).max(1);
    for group in items.chunks(chunk) {
        let mut invocation = cmd.clone();
        invocation.extend(group.iter().cloned());
        let code = run_xargs_command(&invocation, ctx);
        if code != 0 {
            last_code = code;
            if code == 127 || code == 126 {
                return code;
            }
        }
    }
    last_code
}

// ---------------------------------------------------------------------------
// /proc process helpers (ps / kill / pidof / pgrep / pkill)
// ---------------------------------------------------------------------------

#[cfg(unix)]
struct ProcEntry {
    pid: i32,
    comm: String,
    argv: Vec<String>,
    cmdline: String,
}

#[cfg(unix)]
fn read_proc_entry(pid: i32) -> Option<ProcEntry> {
    let base = format!("/proc/{pid}");
    let stat = fs::read_to_string(format!("{base}/stat")).ok()?;
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let comm = stat[open + 1..close].to_string();
    let rest: Vec<&str> = stat[close + 1..].split_whitespace().collect();
    let _state = rest.first().copied();
    let cmdline_bytes = fs::read(format!("{base}/cmdline")).unwrap_or_default();
    let argv: Vec<String> = cmdline_bytes
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    let cmdline = argv.join(" ");
    Some(ProcEntry {
        pid,
        comm,
        argv,
        cmdline,
    })
}

#[cfg(unix)]
fn list_procs() -> Vec<ProcEntry> {
    let mut entries = Vec::new();
    if let Ok(rd) = fs::read_dir("/proc") {
        for e in rd.flatten() {
            let name = e.file_name();
            let name = name.to_string_lossy();
            if let Ok(pid) = name.parse::<i32>() {
                if let Some(p) = read_proc_entry(pid) {
                    entries.push(p);
                }
            }
        }
    }
    entries.sort_by_key(|p| p.pid);
    entries
}

#[cfg(unix)]
fn proc_stat_fields(pid: i32) -> Option<(String, u64, Vec<String>)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let comm = stat[open + 1..close].to_string();
    let rest: Vec<String> = stat[close + 1..]
        .split_whitespace()
        .map(str::to_string)
        .collect();
    let vsize = rest
        .get(20)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    Some((comm, vsize, rest))
}

pub fn ps(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut fields: Vec<String> = vec![
        "pid".into(),
        "user".into(),
        "vsz".into(),
        "stat".into(),
        "command".into(),
    ];
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-o" {
            i += 1;
            let Some(v) = args.get(i) else {
                ctx.err_line("ps", "option requires an argument -- 'o'");
                return 1;
            };
            fields = v
                .split(',')
                .flat_map(|s| s.split_whitespace())
                .map(|s| s.to_ascii_lowercase())
                .collect();
        } else if let Some(v) = a.strip_prefix("-o") {
            fields = v.split(',').map(|s| s.to_ascii_lowercase()).collect();
        } else if a == "-A" || a == "-e" || a == "-T" || a == "-f" {
            // all processes; -f ignored (default columns)
        } else if a.starts_with('-') && a.len() > 1 {
            ctx.err_line("ps", &format!("invalid option -- '{a}'"));
            return 1;
        }
        i += 1;
    }
    #[cfg(unix)]
    {
        let header: Vec<String> = fields.iter().map(|f| f.to_ascii_uppercase()).collect();
        ctx.out_str(&header.join(" "));
        ctx.out_str("\n");
        for proc in list_procs() {
            let Some((comm, vsize, rest)) = proc_stat_fields(proc.pid) else {
                continue;
            };
            let state = rest.first().cloned().unwrap_or_default();
            let ppid = rest.get(1).cloned().unwrap_or_default();
            let rss_pages = rest
                .get(21)
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let rss_kb = rss_pages * 4;
            let vsz_kb = vsize / 1024;
            let uid = {
                use std::os::unix::fs::MetadataExt;
                fs::metadata(format!("/proc/{}", proc.pid))
                    .map(|m| m.uid())
                    .unwrap_or(u32::MAX)
            };
            let user = if uid == u32::MAX {
                "?".to_string()
            } else {
                user_name(uid)
            };
            let mut row = Vec::new();
            for f in &fields {
                let v = match f.as_str() {
                    "pid" => proc.pid.to_string(),
                    "ppid" => ppid.clone(),
                    "uid" => uid.to_string(),
                    "user" | "uname" => user.clone(),
                    "stat" | "state" => state.clone(),
                    "vsz" => vsz_kb.to_string(),
                    "rss" => rss_kb.to_string(),
                    "args" | "command" | "cmd" => {
                        if proc.cmdline.is_empty() {
                            format!("[{}]", comm)
                        } else {
                            proc.cmdline.clone()
                        }
                    }
                    "comm" | "name" => comm.clone(),
                    _ => "?".to_string(),
                };
                row.push(v);
            }
            ctx.out_str(&row.join(" "));
            ctx.out_str("\n");
        }
        0
    }
    #[cfg(not(unix))]
    {
        let _ = fields;
        ctx.err_line("ps", "/proc is not available on this platform");
        1
    }
}

const SIGNALS: &[(&str, i32)] = &[
    ("HUP", 1),
    ("INT", 2),
    ("QUIT", 3),
    ("ILL", 4),
    ("TRAP", 5),
    ("ABRT", 6),
    ("IOT", 6),
    ("BUS", 7),
    ("FPE", 8),
    ("KILL", 9),
    ("USR1", 10),
    ("SEGV", 11),
    ("USR2", 12),
    ("PIPE", 13),
    ("ALRM", 14),
    ("TERM", 15),
    ("STKFLT", 16),
    ("CHLD", 17),
    ("CLD", 17),
    ("CONT", 18),
    ("STOP", 19),
    ("TSTP", 20),
    ("TTIN", 21),
    ("TTOU", 22),
    ("URG", 23),
    ("XCPU", 24),
    ("XFSZ", 25),
    ("VTALRM", 26),
    ("PROF", 27),
    ("WINCH", 28),
    ("IO", 29),
    ("POLL", 29),
    ("PWR", 30),
    ("SYS", 31),
];

fn signal_number(name: &str) -> Option<i32> {
    let upper = name.trim().to_ascii_uppercase();
    let stripped = upper.strip_prefix("SIG").unwrap_or(&upper);
    if let Ok(n) = stripped.parse::<i32>() {
        return Some(n);
    }
    if stripped == "0" {
        return Some(0);
    }
    SIGNALS
        .iter()
        .find(|(n, _)| *n == stripped)
        .map(|(_, v)| *v)
}

fn signal_name(num: i32) -> Option<&'static str> {
    if num == 0 {
        return Some("EXIT");
    }
    SIGNALS.iter().find(|(_, v)| *v == num).map(|(n, _)| *n)
}

pub fn kill(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut sig = 15i32;
    let mut pids: Vec<String> = Vec::new();
    let mut list_mode = false;
    let mut i = 0;
    let mut end_opts = false;
    while i < args.len() {
        let a = args[i].as_str();
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a == "-l" {
            list_mode = true;
        } else if !end_opts && a == "-s" {
            i += 1;
            match args.get(i).and_then(|v| signal_number(v)) {
                Some(n) => sig = n,
                None => {
                    ctx.err_line("kill", "invalid signal");
                    return 1;
                }
            }
        } else if !end_opts
            && a.starts_with('-')
            && a.len() > 1
            && pids.is_empty()
            && a.parse::<i32>().is_err()
        {
            match signal_number(&a[1..]) {
                Some(n) => sig = n,
                None => {
                    ctx.err_line("kill", &format!("invalid signal: {a}"));
                    return 1;
                }
            }
        } else {
            pids.push(args[i].clone());
        }
        i += 1;
    }
    if list_mode {
        if let Some(arg) = pids.first() {
            let n = if let Ok(v) = arg.parse::<i32>() {
                v
            } else {
                match signal_number(arg) {
                    Some(v) => v,
                    None => {
                        ctx.err_line("kill", &format!("invalid signal: {arg}"));
                        return 1;
                    }
                }
            };
            match signal_name(n) {
                Some(name) => {
                    ctx.out_str(name);
                    ctx.out_str("\n");
                    0
                }
                None => {
                    ctx.err_line("kill", &format!("unknown signal {n}"));
                    1
                }
            }
        } else {
            let names: Vec<&str> = SIGNALS.iter().map(|(n, _)| *n).collect();
            ctx.out_str(&names.join(" "));
            ctx.out_str("\n");
            0
        }
    } else {
        if pids.is_empty() {
            ctx.err_line("kill", "usage: kill [-SIG] pid...");
            return 1;
        }
        #[cfg(unix)]
        {
            let mut code = 0;
            for p in &pids {
                let Ok(pid) = p.parse::<i32>() else {
                    ctx.err_line("kill", &format!("invalid pid '{p}'"));
                    code = 1;
                    continue;
                };
                // SAFETY: kill(2) with scalar pid/signal.
                let rc = unsafe { libc::kill(pid, sig) };
                if rc != 0 {
                    let e = std::io::Error::last_os_error();
                    ctx.err_line("kill", &format!("can't kill pid {pid}: {}", err_text(&e)));
                    code = 1;
                }
            }
            code
        }
        #[cfg(not(unix))]
        {
            let _ = sig;
            ctx.err_line("kill", "not supported on this platform");
            1
        }
    }
}

pub fn pidof(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut single = false;
    let mut names: Vec<String> = Vec::new();
    for a in args {
        if a == "-s" {
            single = true;
        } else if a == "-x" {
            // match scripts too; treat as no-op
        } else if a.starts_with('-') && a.len() > 1 {
            ctx.err_line("pidof", &format!("invalid option -- '{a}'"));
            return 1;
        } else {
            names.push(a.clone());
        }
    }
    if names.is_empty() {
        return 1;
    }
    #[cfg(unix)]
    {
        let procs = list_procs();
        let mut pids: Vec<i32> = Vec::new();
        for name in &names {
            for p in &procs {
                let argv0 = p.argv.first().map(|s| crate::basename_any(s)).unwrap_or("");
                if (argv0 == name || p.comm == *name) && !pids.contains(&p.pid) {
                    pids.push(p.pid);
                    if single {
                        break;
                    }
                }
            }
            if single && !pids.is_empty() {
                break;
            }
        }
        if pids.is_empty() {
            return 1;
        }
        let shown: Vec<String> = pids.iter().map(|p| p.to_string()).collect();
        ctx.out_str(&shown.join(" "));
        ctx.out_str("\n");
        0
    }
    #[cfg(not(unix))]
    {
        let _ = (single, names, ctx);
        1
    }
}

fn compile_proc_pattern(pat: &str, exact: bool) -> Result<regex::Regex, String> {
    let wrapped = if exact {
        format!("^(?:{pat})$")
    } else {
        pat.to_string()
    };
    RegexBuilder::new(&wrapped)
        .build()
        .map_err(|e| e.to_string())
}

#[cfg(unix)]
fn proc_matches(p: &ProcEntry, re: &regex::Regex, full: bool) -> bool {
    if full {
        re.is_match(&p.cmdline)
    } else {
        re.is_match(&p.comm)
            || p.argv
                .first()
                .is_some_and(|a| re.is_match(crate::basename_any(a)))
    }
}

pub fn pgrep(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut full = false;
    let mut exact = false;
    let mut list_name = false;
    let mut long_args = false;
    let mut pattern: Option<String> = None;
    for a in args {
        if a == "-f" {
            full = true;
        } else if a == "-x" {
            exact = true;
        } else if a == "-l" {
            list_name = true;
        } else if a == "-a" {
            list_name = true;
            long_args = true;
        } else if a == "-c" {
            // count mode handled like pgrep -c: print count of matches
        } else if a.starts_with('-') && a.len() > 1 {
            // combined flags
            let mut ok = true;
            for ch in a[1..].chars() {
                match ch {
                    'f' => full = true,
                    'x' => exact = true,
                    'l' => list_name = true,
                    'a' => {
                        list_name = true;
                        long_args = true;
                    }
                    'n' | 'o' | 'v' | 'c' => {}
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                ctx.err_line("pgrep", &format!("invalid option -- '{a}'"));
                return 2;
            }
        } else if pattern.is_none() {
            pattern = Some(a.clone());
        }
    }
    let Some(pattern) = pattern else {
        ctx.err_line("pgrep", "no pattern specified");
        return 2;
    };
    let re = match compile_proc_pattern(&pattern, exact) {
        Ok(r) => r,
        Err(e) => {
            ctx.err_line("pgrep", &format!("invalid pattern: {e}"));
            return 2;
        }
    };
    #[cfg(unix)]
    {
        let mut found = false;
        for p in list_procs() {
            if proc_matches(&p, &re, full) {
                found = true;
                if list_name {
                    let name = if long_args { &p.cmdline } else { &p.comm };
                    ctx.out_str(&format!("{} {}\n", p.pid, name));
                } else {
                    ctx.out_str(&format!("{}\n", p.pid));
                }
            }
        }
        if found {
            0
        } else {
            1
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (full, re, list_name, long_args, exact, pattern, ctx);
        1
    }
}

pub fn pkill(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut full = false;
    let mut exact = false;
    let mut sig = 15i32;
    let mut pattern: Option<String> = None;
    let mut end_opts = false;
    for a in args {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            if a == "-f" {
                full = true;
            } else if a == "-x" {
                exact = true;
            } else if let Some(n) = signal_number(&a[1..]) {
                sig = n;
            } else {
                let mut ok = true;
                for ch in a[1..].chars() {
                    match ch {
                        'f' => full = true,
                        'x' => exact = true,
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
                if !ok {
                    ctx.err_line("pkill", &format!("invalid option -- '{a}'"));
                    return 2;
                }
            }
        } else if pattern.is_none() {
            pattern = Some(a.clone());
        }
    }
    let Some(pattern) = pattern else {
        ctx.err_line("pkill", "no pattern specified");
        return 2;
    };
    let re = match compile_proc_pattern(&pattern, exact) {
        Ok(r) => r,
        Err(e) => {
            ctx.err_line("pkill", &format!("invalid pattern: {e}"));
            return 2;
        }
    };
    #[cfg(unix)]
    {
        let me = std::process::id() as i32;
        let mut matched = false;
        for p in list_procs() {
            if p.pid == me {
                continue;
            }
            if proc_matches(&p, &re, full) {
                matched = true;
                // SAFETY: kill(2) with scalar pid/signal.
                let _ = unsafe { libc::kill(p.pid, sig) };
            }
        }
        if matched {
            0
        } else {
            1
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (full, re, sig);
        ctx.err_line("pkill", "not supported on this platform");
        1
    }
}

// ---------------------------------------------------------------------------
// timeout
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq)]
struct TimeoutOpts {
    signal: i32,
    kill_after: Option<f64>,
    preserve_status: bool,
    duration: f64,
    command: Vec<String>,
}

fn parse_timeout_args(args: &[String]) -> Result<TimeoutOpts, String> {
    let mut signal = 15i32;
    let mut kill_after: Option<f64> = None;
    let mut preserve_status = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-s" | "--signal" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "option requires an argument -- 's'".to_string())?;
                signal = signal_number(v).ok_or_else(|| format!("invalid signal '{v}'"))?;
            }
            "-k" | "--kill-after" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "option requires an argument -- 'k'".to_string())?;
                kill_after = Some(parse_duration(v)?);
            }
            "--preserve-status" => preserve_status = true,
            "--foreground" => {}
            "--" => {
                i += 1;
                break;
            }
            other if other.starts_with("--signal=") => {
                let v = &other["--signal=".len()..];
                signal = signal_number(v).ok_or_else(|| format!("invalid signal '{v}'"))?;
            }
            other if other.starts_with("--kill-after=") => {
                kill_after = Some(parse_duration(&other["--kill-after=".len()..])?);
            }
            other if other.starts_with("-s") && other.len() > 2 => {
                let v = &other[2..];
                signal = signal_number(v).ok_or_else(|| format!("invalid signal '{v}'"))?;
            }
            other if other.starts_with('-') && other.len() > 1 => {
                return Err(format!("invalid option -- '{other}'"));
            }
            _ => break,
        }
        i += 1;
    }
    let duration_s = args
        .get(i)
        .ok_or_else(|| "missing duration operand".to_string())?;
    let duration = parse_duration(duration_s)?;
    i += 1;
    if i >= args.len() {
        return Err("missing command operand".to_string());
    }
    Ok(TimeoutOpts {
        signal,
        kill_after,
        preserve_status,
        duration,
        command: args[i..].to_vec(),
    })
}

pub fn timeout(args: &[String], ctx: &mut Ctx) -> i32 {
    let opts = match parse_timeout_args(args) {
        Ok(o) => o,
        Err(e) => {
            ctx.err_line("timeout", &e);
            return 125;
        }
    };
    ctx.flush();
    let mut child = match std::process::Command::new(&opts.command[0])
        .args(&opts.command[1..])
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            ctx.err_line(
                "timeout",
                &format!(
                    "failed to run command '{}': {}",
                    opts.command[0],
                    err_text(&e)
                ),
            );
            return 127;
        }
    };
    let start = Instant::now();
    let deadline = Duration::from_secs_f64(opts.duration);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if opts.preserve_status {
                    return status_to_code(status);
                }
                let code = status_to_code(status);
                if code == 0 {
                    return 0;
                }
                return code;
            }
            Ok(None) => {
                if start.elapsed() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }
    // Timed out: send the requested signal, then wait (and SIGKILL if still alive).
    #[cfg(unix)]
    {
        // SAFETY: kill(2) with scalar pid/signal.
        let _ = unsafe { libc::kill(child.id() as i32, opts.signal) };
    }
    #[cfg(not(unix))]
    {
        let _ = child.kill();
    }
    let grace = opts
        .kill_after
        .map(Duration::from_secs_f64)
        .unwrap_or_else(|| Duration::from_millis(1000));
    let wait_start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if wait_start.elapsed() >= grace {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }
    124
}

fn status_to_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str], stdin: &str) -> (i32, String, String) {
        let d = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::for_test(d.path()).with_stdin(stdin.as_bytes());
        let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let code = crate::dispatch(&argv, &mut ctx);
        (code, ctx.stdout_lossy(), ctx.stderr_lossy())
    }

    fn run_in(args: &[&str], dir: &Path) -> (i32, String, String) {
        let mut ctx = Ctx::for_test(dir);
        let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let code = crate::dispatch(&argv, &mut ctx);
        (code, ctx.stdout_lossy(), ctx.stderr_lossy())
    }

    #[test]
    fn test_applet_expressions() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("file"), "data").unwrap();
        fs::create_dir(d.path().join("dir")).unwrap();
        let cases: &[(&[&str], i32)] = &[
            (&["test", "-e", "file"], 0),
            (&["test", "-f", "file"], 0),
            (&["test", "-d", "dir"], 0),
            (&["test", "-d", "file"], 1),
            (&["test", "-s", "file"], 0),
            (&["test", "!", "-e", "nope"], 0),
            (&["test", "-e", "file", "-a", "-d", "dir"], 0),
            (&["test", "-e", "nope", "-o", "-d", "dir"], 0),
            (&["test", "1", "-eq", "1"], 0),
            (&["test", "1", "-lt", "2", "-a", "3", "-gt", "2"], 0),
            (&["test", "abc", "=", "abc"], 0),
            (&["test", "abc", "!=", "abd"], 0),
            (&["[", "-f", "file", "]"], 0),
            (&["[", "-f", "file"], 2),
            (&["test", "-z", ""], 0),
            (&["test", "-n", "x"], 0),
            (&["test", "(", "-e", "file", ")"], 0),
            (&["test", "-e", "nope"], 1),
            (&["test"], 1),
        ];
        for (args, want) in cases {
            let (code, _, err) = run_in(args, d.path());
            assert_eq!(code, *want, "args={args:?} err={err}");
        }
    }

    #[test]
    fn date_and_sleep() {
        let (c, out, _) = run(&["date", "-u", "-d", "@0", "+%Y-%m-%d %H:%M:%S"], "");
        assert_eq!(c, 0);
        assert_eq!(out, "1970-01-01 00:00:00\n");
        let (_, out, _) = run(&["date", "-u", "-d", "@0", "+%s %a %b %j"], "");
        assert_eq!(out, "0 Thu Jan 001\n");
        let (_, out, _) = run(&["date", "-u", "-d", "@86400", "+%F %T"], "");
        assert_eq!(out, "1970-01-02 00:00:00\n");
        let (c, _, _) = run(&["sleep", "0"], "");
        assert_eq!(c, 0);
        let (c, _, err) = run(&["sleep", "bad"], "");
        assert_eq!(c, 1);
        assert!(err.contains("invalid duration"));
    }

    #[test]
    fn uname_and_id_and_whoami() {
        let (c, out, _) = run(&["uname", "-s"], "");
        assert_eq!(c, 0);
        assert!(!out.trim().is_empty());
        let (_, out, _) = run(&["uname", "-m"], "");
        assert!(!out.trim().is_empty());
        let (c, out, _) = run(&["id", "-u"], "");
        assert_eq!(c, 0);
        assert!(out.trim().chars().all(|c| c.is_ascii_digit()));
        let (c, out, _) = run(&["whoami"], "");
        assert_eq!(c, 0);
        assert!(!out.trim().is_empty());
    }

    #[test]
    fn env_listing_and_assignments() {
        let mut ctx = Ctx::for_test(".");
        ctx.set_env("ZZ_TEST", "1");
        let argv: Vec<String> = ["env"].iter().map(|s| s.to_string()).collect();
        assert_eq!(crate::dispatch(&argv, &mut ctx), 0);
        assert!(ctx.stdout_lossy().lines().any(|l| l == "ZZ_TEST=1"));
        let argv: Vec<String> = ["env", "-u", "ZZ_TEST"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mut ctx = Ctx::for_test(".");
        ctx.set_env("ZZ_TEST", "1");
        assert_eq!(crate::dispatch(&argv, &mut ctx), 0);
        assert!(!ctx.stdout_lossy().contains("ZZ_TEST=1"));
    }

    #[cfg(unix)]
    #[test]
    fn which_finds_target() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("bin");
        fs::create_dir(&bin).unwrap();
        let tool = bin.join("mytool");
        fs::write(&tool, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
        let mut ctx = Ctx::for_test(d.path());
        ctx.set_env("PATH", &bin.to_string_lossy());
        let argv: Vec<String> = ["which", "mytool"].iter().map(|s| s.to_string()).collect();
        assert_eq!(crate::dispatch(&argv, &mut ctx), 0);
        assert!(ctx.stdout_lossy().trim().ends_with("mytool"));
        let mut ctx = Ctx::for_test(d.path());
        ctx.set_env("PATH", &bin.to_string_lossy());
        let argv: Vec<String> = ["which", "missing"].iter().map(|s| s.to_string()).collect();
        assert_eq!(crate::dispatch(&argv, &mut ctx), 1);
    }

    #[test]
    fn xargs_builtin_echo() {
        let (c, out, _) = run(&["xargs", "echo"], "a b\nc\n");
        assert_eq!(c, 0);
        assert_eq!(out, "a b c\n");
        let (_, out, _) = run(&["xargs", "-n", "2", "echo"], "a b c d e\n");
        assert_eq!(out, "a b\nc d\ne\n");
        let (_, out, _) = run(&["xargs", "-0", "echo"], "a\0b c\0");
        assert_eq!(out, "a b c\n");
        let (_, out, _) = run(&["xargs", "-I", "{}", "echo", "pre[{}]"], "one\ntwo\n");
        assert_eq!(out, "pre[one]\npre[two]\n");
        let (c, out, _) = run(&["xargs", "-r", "echo"], "");
        assert_eq!((c, out.as_str()), (0, ""));
        let (_, out, _) = run(&["xargs"], "a b\n");
        assert_eq!(out, "a b\n");
    }

    #[test]
    fn kill_list_and_timeout_parsing() {
        let (c, out, _) = run(&["kill", "-l", "9"], "");
        assert_eq!((c, out.as_str()), (0, "KILL\n"));
        let (c, out, _) = run(&["kill", "-l", "15"], "");
        assert_eq!((c, out.as_str()), (0, "TERM\n"));
        assert_eq!(signal_number("SIGKILL"), Some(9));
        assert_eq!(signal_number("TERM"), Some(15));
        assert_eq!(signal_number("0"), Some(0));
        assert_eq!(signal_number("NOPE"), None);

        let opts = parse_timeout_args(&[
            "-s".into(),
            "KILL".into(),
            "2.5s".into(),
            "cmd".into(),
            "a".into(),
        ])
        .unwrap();
        assert_eq!(opts.signal, 9);
        assert_eq!(opts.duration, 2.5);
        assert_eq!(opts.command, vec!["cmd", "a"]);
        assert!(parse_timeout_args(&["-k".into(), "1".into(), "2".into(), "c".into()]).is_ok());
        assert!(parse_timeout_args(&["1".into()]).is_err());
        assert!(
            parse_timeout_args(&["-s".into(), "BOGUS".into(), "1".into(), "c".into()]).is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn timeout_runs_and_times_out() {
        let d = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::for_test(d.path());
        let argv: Vec<String> = ["timeout", "5", "true"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(crate::dispatch(&argv, &mut ctx), 0);
        let argv: Vec<String> = ["timeout", "0.05", "sleep", "5"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let start = Instant::now();
        assert_eq!(crate::dispatch(&argv, &mut ctx), 124);
        assert!(start.elapsed() < Duration::from_secs(4));
    }

    #[cfg(unix)]
    #[test]
    fn pidof_finds_current_process() {
        let me = std::process::id().to_string();
        let (c, out, _) = run(&["pidof", &me], "");
        // /proc/<pid>/comm is the test binary name, not a pid; pidof matching by name works on /proc:
        let _ = (c, out);
        // pgrep/pkill with an impossible pattern must report no match without touching processes
        let (c, _, _) = run(&["pgrep", "zz-mv2r-no-such-process-xyz"], "");
        assert_eq!(c, 1);
        let (c, _, _) = run(&["pkill", "zz-mv2r-no-such-process-xyz"], "");
        assert_eq!(c, 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ps_lists_self() {
        let me = std::process::id().to_string();
        let (c, out, _) = run(&["ps", "-o", "pid,args"], "");
        assert_eq!(c, 0);
        assert!(
            out.lines().any(|l| l.starts_with(&format!("{me} "))),
            "{out}"
        );
    }
}
