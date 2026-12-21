//! Text processing applets: echo/printf/grep/sed/awk/tr/cut/sort/uniq/seq/expr.

use crate::{err_text, Ctx};
use regex::{Captures, Regex, RegexBuilder};
use std::fs;

// ---------------------------------------------------------------------------
// shared escape / input helpers
// ---------------------------------------------------------------------------

fn push_escape(out: &mut String, chars: &[char], i: &mut usize) -> bool {
    // chars[*i] == '\\'; advances past the escape; returns true on \c
    *i += 1;
    if *i >= chars.len() {
        out.push('\\');
        return false;
    }
    let c = chars[*i];
    match c {
        'n' => out.push('\n'),
        't' => out.push('\t'),
        'r' => out.push('\r'),
        'a' => out.push('\x07'),
        'b' => out.push('\x08'),
        'f' => out.push('\x0c'),
        'v' => out.push('\x0b'),
        'e' | 'E' => out.push('\x1b'),
        '\\' => out.push('\\'),
        'c' => return true,
        '0'..='7' => {
            let mut v = c.to_digit(8).unwrap_or(0);
            let mut n = 0;
            while n < 2 && *i + 1 < chars.len() {
                if let Some(d) = chars[*i + 1].to_digit(8) {
                    *i += 1;
                    v = v * 8 + d;
                    n += 1;
                } else {
                    break;
                }
            }
            out.push((v & 0xff) as u8 as char);
        }
        'x' => {
            let mut v = 0u32;
            let mut n = 0;
            while n < 2 && *i + 1 < chars.len() {
                if let Some(d) = chars[*i + 1].to_digit(16) {
                    *i += 1;
                    v = v * 16 + d;
                    n += 1;
                } else {
                    break;
                }
            }
            if n > 0 {
                out.push((v & 0xff) as u8 as char);
            } else {
                out.push('x');
            }
        }
        other => {
            out.push('\\');
            out.push(other);
        }
    }
    false
}

fn unescape(input: &str) -> (String, bool) {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' {
            let mut j = i;
            let stop = push_escape(&mut out, &chars, &mut j);
            if stop {
                return (out, true);
            }
            i = j + 1;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    (out, false)
}

fn read_text(ctx: &mut Ctx, arg: &str) -> Result<Vec<u8>, String> {
    if arg == "-" {
        ctx.stdin_bytes().map_err(|e| err_text(&e))
    } else {
        fs::read(ctx.path(arg)).map_err(|e| format!("{arg}: {}", err_text(&e)))
    }
}

// ---------------------------------------------------------------------------
// echo / printf
// ---------------------------------------------------------------------------

pub fn echo(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut newline = true;
    let mut escapes = false;
    let mut idx = 0;
    while idx < args.len() {
        let a = &args[idx];
        if a.starts_with('-') && a.len() > 1 && a[1..].chars().all(|c| matches!(c, 'n' | 'e' | 'E'))
        {
            for ch in a[1..].chars() {
                match ch {
                    'n' => newline = false,
                    'e' => escapes = true,
                    'E' => escapes = false,
                    _ => {}
                }
            }
            idx += 1;
        } else {
            break;
        }
    }
    let joined = args[idx..].join(" ");
    let (text, stop) = if escapes {
        unescape(&joined)
    } else {
        (joined, false)
    };
    ctx.out_str(&text);
    if newline && !stop {
        ctx.out_str("\n");
    }
    0
}

fn parse_int_arg(s: Option<&String>) -> i64 {
    let Some(v) = s else { return 0 };
    let t = v.trim();
    let (neg, rest) = if let Some(r) = t.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = t.strip_prefix('+') {
        (false, r)
    } else {
        (false, t)
    };
    let parsed = if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else if rest.len() > 1 && rest.starts_with('0') {
        i64::from_str_radix(&rest[1..], 8).ok()
    } else {
        rest.parse::<i64>().ok()
    }
    .unwrap_or(0);
    if neg {
        -parsed
    } else {
        parsed
    }
}

fn pad_value(
    raw: String,
    width: Option<usize>,
    left: bool,
    zero_pad: bool,
    numeric: bool,
) -> String {
    let Some(w) = width else { return raw };
    let len = raw.chars().count();
    if len >= w {
        return raw;
    }
    let fill = if zero_pad && numeric && !left {
        '0'
    } else {
        ' '
    };
    let pad: String = std::iter::repeat_n(fill, w - len).collect();
    if left {
        format!("{raw}{pad}")
    } else if fill == '0' && numeric {
        // keep the sign in front of the zero padding
        if let Some(rest) = raw.strip_prefix('-') {
            format!("-{pad}{rest}")
        } else {
            format!("{pad}{raw}")
        }
    } else {
        format!("{pad}{raw}")
    }
}

fn printf_once(fmt: &str, args: &[String], ai: &mut usize) -> (String, usize) {
    let chars: Vec<char> = fmt.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    let consumed_before = *ai;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' {
            let stop = push_escape(&mut out, &chars, &mut i);
            if stop {
                return (out, *ai - consumed_before);
            }
            i += 1;
            continue;
        }
        if c != '%' {
            out.push(c);
            i += 1;
            continue;
        }
        i += 1;
        if i >= chars.len() {
            out.push('%');
            break;
        }
        if chars[i] == '%' {
            out.push('%');
            i += 1;
            continue;
        }
        let mut left = false;
        let mut zero = false;
        let mut plus = false;
        let mut space = false;
        while i < chars.len() && matches!(chars[i], '-' | '0' | '+' | ' ' | '#') {
            match chars[i] {
                '-' => left = true,
                '0' => zero = true,
                '+' => plus = true,
                ' ' => space = true,
                _ => {}
            }
            i += 1;
        }
        let mut width: Option<usize> = None;
        let mut w = 0usize;
        let mut has_w = false;
        while i < chars.len() && chars[i].is_ascii_digit() {
            has_w = true;
            w = w * 10 + chars[i].to_digit(10).unwrap_or(0) as usize;
            i += 1;
        }
        if has_w {
            width = Some(w);
        }
        let mut precision: Option<usize> = None;
        if i < chars.len() && chars[i] == '.' {
            i += 1;
            let mut p = 0usize;
            while i < chars.len() && chars[i].is_ascii_digit() {
                p = p * 10 + chars[i].to_digit(10).unwrap_or(0) as usize;
                i += 1;
            }
            precision = Some(p);
        }
        if i >= chars.len() {
            break;
        }
        let spec = chars[i];
        i += 1;
        let arg = if *ai < args.len() {
            let v = args[*ai].clone();
            *ai += 1;
            Some(v)
        } else {
            None
        };
        match spec {
            's' => {
                let mut v = arg.unwrap_or_default();
                if let Some(p) = precision {
                    v = v.chars().take(p).collect();
                }
                out.push_str(&pad_value(v, width, left, false, false));
            }
            'b' => {
                let raw = arg.unwrap_or_default();
                let (mut v, stop) = unescape(&raw);
                if let Some(p) = precision {
                    v = v.chars().take(p).collect();
                }
                out.push_str(&pad_value(v, width, left, false, false));
                if stop {
                    return (out, *ai - consumed_before);
                }
            }
            'c' => {
                let v = arg.unwrap_or_default();
                let ch = v.chars().next().unwrap_or('\0').to_string();
                out.push_str(&pad_value(ch, width, left, false, false));
            }
            'd' | 'i' => {
                let n = parse_int_arg(arg.as_ref());
                let sign = if n < 0 {
                    "-"
                } else if plus {
                    "+"
                } else if space {
                    " "
                } else {
                    ""
                };
                let mut digits = n.unsigned_abs().to_string();
                if let Some(p) = precision {
                    while digits.len() < p {
                        digits.insert(0, '0');
                    }
                }
                let raw = format!("{sign}{digits}");
                out.push_str(&pad_value(
                    raw,
                    width,
                    left,
                    zero && precision.is_none(),
                    true,
                ));
            }
            'u' | 'x' | 'X' | 'o' => {
                let n = parse_int_arg(arg.as_ref()) as u64;
                let mut digits = match spec {
                    'u' => n.to_string(),
                    'x' => format!("{n:x}"),
                    'X' => format!("{n:X}"),
                    _ => format!("{n:o}"),
                };
                if let Some(p) = precision {
                    while digits.len() < p {
                        digits.insert(0, '0');
                    }
                }
                out.push_str(&pad_value(
                    digits,
                    width,
                    left,
                    zero && precision.is_none(),
                    true,
                ));
            }
            other => {
                out.push('%');
                out.push(other);
            }
        }
    }
    (out, *ai - consumed_before)
}

pub fn printf(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut idx = 0;
    if args.first().map(String::as_str) == Some("--") {
        idx = 1;
    }
    let Some(fmt) = args.get(idx) else {
        ctx.err_line("printf", "usage: printf FORMAT [ARG...]");
        return 1;
    };
    let rest: Vec<String> = args[idx + 1..].to_vec();
    let mut ai = 0usize;
    let mut code = 0;
    loop {
        let (piece, consumed) = printf_once(fmt, &rest, &mut ai);
        ctx.out_str(&piece);
        if ai >= rest.len() || consumed == 0 {
            break;
        }
        if code != 0 {
            break;
        }
        code = 0;
    }
    code
}

// ---------------------------------------------------------------------------
// BRE -> Rust regex translation
// ---------------------------------------------------------------------------

fn is_regex_meta(c: char) -> bool {
    matches!(
        c,
        '.' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '^' | '$' | '\\'
    )
}

/// Translates a POSIX Basic Regular Expression (plus GNU extensions `\+`,
/// `\?`, `\|`, `\(`, `\)`, `\{`, `\}`) into Rust `regex` syntax.
pub(crate) fn translate_bre(pat: &str) -> String {
    let chars: Vec<char> = pat.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    let n = chars.len();
    while i < n {
        let c = chars[i];
        if c == '\\' {
            if i + 1 >= n {
                out.push_str("\\\\");
                i += 1;
                continue;
            }
            let next = chars[i + 1];
            match next {
                '(' | ')' | '{' | '}' | '+' | '?' | '|' => out.push(next),
                '<' | '>' => out.push_str("\\b"),
                'n' => out.push_str("\\n"),
                't' => out.push_str("\\t"),
                'r' => out.push_str("\\r"),
                'w' | 'W' | 's' | 'S' | 'b' | 'B' | 'd' | 'D' => {
                    out.push('\\');
                    out.push(next);
                }
                '1'..='9' => {
                    // Backreferences are not supported by the regex crate.
                    out.push('\\');
                    out.push(next);
                }
                other => {
                    if is_regex_meta(other) {
                        out.push('\\');
                    }
                    out.push(other);
                }
            }
            i += 2;
            continue;
        }
        if c == '[' {
            // Copy a bracket expression verbatim (Rust regex supports POSIX classes).
            let mut j = i + 1;
            if j < n && chars[j] == '^' {
                j += 1;
            }
            if j < n && chars[j] == ']' {
                j += 1;
            }
            while j < n && chars[j] != ']' {
                if chars[j] == '[' && j + 1 < n && matches!(chars[j + 1], ':' | '.' | '=') {
                    let kind = chars[j + 1];
                    j += 2;
                    while j + 1 < n && !(chars[j] == kind && chars[j + 1] == ']') {
                        j += 1;
                    }
                    j = (j + 2).min(n);
                } else if chars[j] == '\\' && j + 1 < n {
                    j += 2;
                } else {
                    j += 1;
                }
            }
            if j >= n {
                // unbalanced '[': literal
                out.push_str("\\[");
                i += 1;
                continue;
            }
            let inner: String = chars[i + 1..j].iter().collect();
            out.push('[');
            out.push_str(&inner);
            out.push(']');
            i = j + 1;
            continue;
        }
        match c {
            '.' | '*' => out.push(c),
            '^' => {
                if i == 0 {
                    out.push('^');
                } else {
                    out.push_str("\\^");
                }
            }
            '$' => {
                if i + 1 == n {
                    out.push('$');
                } else {
                    out.push_str("\\$");
                }
            }
            '+' | '?' | '(' | ')' | '{' | '}' | '|' | ']' => {
                out.push('\\');
                out.push(c);
            }
            other => out.push(other),
        }
        i += 1;
    }
    out
}

#[cfg(test)]
fn build_regex(pat: &str, ere: bool, fixed: bool, icase: bool) -> Result<Regex, String> {
    let translated = if fixed {
        regex::escape(pat)
    } else if ere {
        pat.to_string()
    } else {
        translate_bre(pat)
    };
    RegexBuilder::new(&translated)
        .case_insensitive(icase)
        .multi_line(false)
        .dot_matches_new_line(false)
        .build()
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// grep / egrep / fgrep
// ---------------------------------------------------------------------------

struct GrepOpts {
    quiet: bool,
    invert: bool,
    icase: bool,
    line_no: bool,
    with_filename: bool,
    no_filename: bool,
    count: bool,
    files_with: bool,
    files_without: bool,
    max_count: Option<usize>,
    ere: bool,
    fixed: bool,
    recursive: bool,
    suppress_errors: bool,
    only_matching: bool,
    word: bool,
    whole_line: bool,
}

fn grep_file(
    label: &str,
    data: &str,
    patterns: &[Regex],
    opts: &GrepOpts,
    show_name: bool,
    ctx: &mut Ctx,
    found_any: &mut bool,
) -> bool {
    let mut matched_lines = 0usize;
    let mut had_match = false;
    let mut out = String::new();
    for (idx, raw_line) in data.split('\n').enumerate() {
        if idx > 0
            && raw_line.is_empty()
            && idx == data.split('\n').count() - 1
            && data.ends_with('\n')
        {
            break;
        }
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let mut matches: Vec<(usize, usize)> = Vec::new();
        for re in patterns {
            for m in re.find_iter(line) {
                matches.push((m.start(), m.end()));
            }
        }
        let is_match = !matches.is_empty() != opts.invert;
        if !is_match {
            continue;
        }
        had_match = true;
        *found_any = true;
        matched_lines += 1;
        if opts.quiet {
            return true;
        }
        if opts.files_with || opts.files_without {
            continue;
        }
        if opts.only_matching && !opts.invert {
            matches.sort();
            for (s, e) in matches {
                let text = if opts.icase {
                    // preserve original casing from line
                    &line[s..e]
                } else {
                    &line[s..e]
                };
                if show_name {
                    out.push_str(label);
                    out.push(':');
                }
                if opts.line_no {
                    out.push_str(&format!("{}:", idx + 1));
                }
                out.push_str(text);
                out.push('\n');
            }
        } else {
            if show_name {
                out.push_str(label);
                out.push(':');
            }
            if opts.line_no {
                out.push_str(&format!("{}:", idx + 1));
            }
            out.push_str(line);
            out.push('\n');
        }
        if let Some(m) = opts.max_count {
            if matched_lines >= m {
                break;
            }
        }
    }
    if opts.files_with && had_match {
        ctx.out_str(label);
        ctx.out_str("\n");
    }
    if opts.files_without && !had_match {
        ctx.out_str(label);
        ctx.out_str("\n");
    }
    if opts.count && !opts.quiet && !opts.files_with && !opts.files_without {
        if show_name {
            ctx.out_str(&format!("{label}:{matched_lines}\n"));
        } else {
            ctx.out_str(&format!("{matched_lines}\n"));
        }
    } else {
        ctx.out_str(&out);
    }
    had_match
}

fn collect_recursive(
    dir: &std::path::Path,
    base_shown: &str,
    out: &mut Vec<(String, std::path::PathBuf)>,
) {
    let mut entries: Vec<std::path::PathBuf> = match fs::read_dir(dir) {
        Ok(r) => r.flatten().map(|e| e.path()).collect(),
        Err(_) => return,
    };
    entries.sort();
    for p in entries {
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let shown = format!("{base_shown}/{name}");
        let is_dir = fs::metadata(&p).map(|m| m.is_dir()).unwrap_or(false);
        if is_dir {
            collect_recursive(&p, &shown, out);
        } else {
            out.push((shown, p));
        }
    }
}

pub fn grep(applet: &str, args: &[String], ctx: &mut Ctx) -> i32 {
    let mut opts = GrepOpts {
        quiet: false,
        invert: false,
        icase: false,
        line_no: false,
        with_filename: false,
        no_filename: false,
        count: false,
        files_with: false,
        files_without: false,
        max_count: None,
        ere: applet == "egrep",
        fixed: applet == "fgrep",
        recursive: false,
        suppress_errors: false,
        only_matching: false,
        word: false,
        whole_line: false,
    };
    let mut patterns_raw: Vec<String> = Vec::new();
    let mut files: Vec<String> = Vec::new();
    let mut i = 0;
    let mut saw_pattern = false;
    let mut end_opts = false;
    while i < args.len() {
        let a = args[i].clone();
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 && a != "-" {
            if a.starts_with("--") {
                match a.as_str() {
                    "--quiet" | "--silent" => opts.quiet = true,
                    "--invert-match" => opts.invert = true,
                    "--ignore-case" => opts.icase = true,
                    "--line-number" => opts.line_no = true,
                    "--with-filename" => opts.with_filename = true,
                    "--no-filename" => opts.no_filename = true,
                    "--count" => opts.count = true,
                    "--files-with-matches" => opts.files_with = true,
                    "--files-without-match" => opts.files_without = true,
                    "--extended-regexp" => opts.ere = true,
                    "--fixed-strings" => opts.fixed = true,
                    "--recursive" => opts.recursive = true,
                    "--no-messages" => opts.suppress_errors = true,
                    "--only-matching" => opts.only_matching = true,
                    "--word-regexp" => opts.word = true,
                    "--line-regexp" => opts.whole_line = true,
                    "--text" => {}
                    other => {
                        if let Some(v) = other.strip_prefix("--max-count=") {
                            opts.max_count = v.parse().ok();
                        } else {
                            ctx.err_line(applet, &format!("unrecognized option '{other}'"));
                            return 2;
                        }
                    }
                }
                i += 1;
                continue;
            }
            let chars: Vec<char> = a[1..].chars().collect();
            let mut ci = 0;
            while ci < chars.len() {
                match chars[ci] {
                    'q' => opts.quiet = true,
                    'v' => opts.invert = true,
                    'i' => opts.icase = true,
                    'n' => opts.line_no = true,
                    'H' => opts.with_filename = true,
                    'h' => opts.no_filename = true,
                    'c' => opts.count = true,
                    'l' => opts.files_with = true,
                    'L' => opts.files_without = true,
                    'E' => opts.ere = true,
                    'F' => opts.fixed = true,
                    'r' | 'R' => opts.recursive = true,
                    's' => opts.suppress_errors = true,
                    'o' => opts.only_matching = true,
                    'w' => opts.word = true,
                    'x' => opts.whole_line = true,
                    'a' | 'I' => {}
                    'e' => {
                        let rest: String = chars[ci + 1..].iter().collect();
                        let pat = if !rest.is_empty() {
                            rest
                        } else {
                            i += 1;
                            match args.get(i) {
                                Some(v) => v.clone(),
                                None => {
                                    ctx.err_line(applet, "option requires an argument -- 'e'");
                                    return 2;
                                }
                            }
                        };
                        patterns_raw.push(pat);
                        saw_pattern = true;
                        break;
                    }
                    'm' => {
                        let rest: String = chars[ci + 1..].iter().collect();
                        let val = if !rest.is_empty() {
                            rest
                        } else {
                            i += 1;
                            match args.get(i) {
                                Some(v) => v.clone(),
                                None => {
                                    ctx.err_line(applet, "option requires an argument -- 'm'");
                                    return 2;
                                }
                            }
                        };
                        opts.max_count = val.parse().ok();
                        break;
                    }
                    other => {
                        ctx.err_line(applet, &format!("invalid option -- '{other}'"));
                        return 2;
                    }
                }
                ci += 1;
            }
            i += 1;
            continue;
        }
        if !saw_pattern {
            patterns_raw.push(a);
            saw_pattern = true;
        } else {
            files.push(a);
        }
        i += 1;
    }
    if patterns_raw.is_empty() && !saw_pattern {
        ctx.err_line(applet, "no pattern specified");
        return 2;
    }
    let mut regexes: Vec<Regex> = Vec::new();
    for raw in &patterns_raw {
        let mut pat = raw.clone();
        if opts.ere || opts.fixed {
            // already in target syntax
        } else {
            pat = translate_bre(&pat);
        }
        if opts.whole_line {
            pat = format!("^(?:{pat})$");
        } else if opts.word {
            pat = format!("\\b(?:{pat})\\b");
        }
        let re = if opts.fixed {
            RegexBuilder::new(&regex::escape(&pat))
                .case_insensitive(opts.icase)
                .build()
        } else {
            RegexBuilder::new(&pat).case_insensitive(opts.icase).build()
        };
        match re {
            Ok(r) => regexes.push(r),
            Err(e) => {
                ctx.err_line(applet, &format!("invalid regular expression: {e}"));
                return 2;
            }
        }
    }
    // Inputs: (label, path) pairs; stdin represented by None.
    let mut inputs: Vec<(String, Option<std::path::PathBuf>)> = Vec::new();
    if files.is_empty() {
        inputs.push(("(standard input)".to_string(), None));
    } else {
        for f in &files {
            if opts.recursive {
                let p = ctx.path(f);
                if fs::metadata(&p).map(|m| m.is_dir()).unwrap_or(false) {
                    let mut entries = Vec::new();
                    collect_recursive(&p, f, &mut entries);
                    for (shown, path) in entries {
                        inputs.push((shown, Some(path)));
                    }
                } else {
                    inputs.push((f.clone(), Some(p)));
                }
            } else if f == "-" {
                inputs.push(("(standard input)".to_string(), None));
            } else {
                inputs.push((f.clone(), Some(ctx.path(f))));
            }
        }
    }
    let show_name = if opts.no_filename {
        false
    } else if opts.with_filename {
        true
    } else {
        inputs.len() > 1
    };
    let mut found_any = false;
    let mut code = 1;
    for (label, path) in &inputs {
        let data = match path {
            None => ctx.stdin_bytes().map_err(|e| err_text(&e)),
            Some(p) => {
                let meta = fs::metadata(p);
                if meta.as_ref().map(|m| m.is_dir()).unwrap_or(false) {
                    if !opts.suppress_errors {
                        ctx.err_line(applet, &format!("{label}: Is a directory"));
                    }
                    if code == 1 {
                        code = 2;
                    }
                    continue;
                }
                fs::read(p).map_err(|e| format!("{label}: {}", err_text(&e)))
            }
        };
        let data = match data {
            Ok(d) => d,
            Err(e) => {
                if !opts.suppress_errors {
                    ctx.err_line(applet, &e);
                }
                if code == 1 {
                    code = 2;
                }
                continue;
            }
        };
        let text = String::from_utf8_lossy(&data).into_owned();
        let matched = grep_file(
            label,
            &text,
            &regexes,
            &opts,
            show_name,
            ctx,
            &mut found_any,
        );
        if matched {
            code = 0;
            if opts.quiet {
                return 0;
            }
        }
    }
    let _ = files;
    if code == 2 && found_any {
        code = 0;
    }
    let _ = &mut i;
    code
}

// ---------------------------------------------------------------------------
// sed
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum SedAddr {
    Line(usize),
    Last,
    Regex(Regex),
}

#[derive(Clone)]
struct SedSubst {
    re: Regex,
    replacement: Vec<ReplToken>,
    global: bool,
}

#[derive(Clone)]
enum ReplToken {
    Literal(String),
    Group(usize),
    Whole,
}

#[derive(Clone)]
enum SedAction {
    Subst { subst: SedSubst, print: bool },
    Delete,
    Print,
    Quit(i32),
    LineNumber,
}

#[derive(Clone)]
struct SedCmd {
    addr1: Option<SedAddr>,
    addr2: Option<SedAddr>,
    negate: bool,
    action: SedAction,
}

fn parse_repl(raw: &str) -> Vec<ReplToken> {
    let chars: Vec<char> = raw.chars().collect();
    let mut tokens = Vec::new();
    let mut lit = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '&' {
            if !lit.is_empty() {
                tokens.push(ReplToken::Literal(std::mem::take(&mut lit)));
            }
            tokens.push(ReplToken::Whole);
            i += 1;
        } else if c == '\\' && i + 1 < chars.len() {
            let n = chars[i + 1];
            match n {
                '1'..='9' => {
                    if !lit.is_empty() {
                        tokens.push(ReplToken::Literal(std::mem::take(&mut lit)));
                    }
                    tokens.push(ReplToken::Group(n.to_digit(10).unwrap_or(0) as usize));
                }
                'n' => lit.push('\n'),
                't' => lit.push('\t'),
                '&' => lit.push('&'),
                '\\' => lit.push('\\'),
                other => lit.push(other),
            }
            i += 2;
        } else {
            lit.push(c);
            i += 1;
        }
    }
    if !lit.is_empty() {
        tokens.push(ReplToken::Literal(lit));
    }
    tokens
}

fn apply_replacement(tokens: &[ReplToken], caps: &Captures) -> String {
    let mut out = String::new();
    for t in tokens {
        match t {
            ReplToken::Literal(s) => out.push_str(s),
            ReplToken::Whole => {
                if let Some(m) = caps.get(0) {
                    out.push_str(m.as_str());
                }
            }
            ReplToken::Group(n) => {
                if let Some(m) = caps.get(*n) {
                    out.push_str(m.as_str());
                }
            }
        }
    }
    out
}

fn find_unescaped(chars: &[char], from: usize, delim: char) -> Option<usize> {
    let mut i = from;
    while i < chars.len() {
        if chars[i] == '\\' {
            i += 2;
            continue;
        }
        if chars[i] == delim {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn read_delimited(chars: &[char], start: usize, delim: char) -> Option<(String, usize)> {
    let end = find_unescaped(chars, start, delim)?;
    let mut s = String::new();
    let mut i = start;
    while i < end {
        if chars[i] == '\\' && i + 1 < end {
            let n = chars[i + 1];
            if n == delim {
                s.push(delim);
            } else {
                s.push('\\');
                s.push(n);
            }
            i += 2;
        } else {
            s.push(chars[i]);
            i += 1;
        }
    }
    Some((s, end + 1))
}

fn parse_addr(chars: &[char], pos: &mut usize) -> Option<SedAddr> {
    let n = chars.len();
    if *pos >= n {
        return None;
    }
    match chars[*pos] {
        '$' => {
            *pos += 1;
            Some(SedAddr::Last)
        }
        c if c.is_ascii_digit() => {
            let mut v = 0usize;
            while *pos < n && chars[*pos].is_ascii_digit() {
                v = v * 10 + chars[*pos].to_digit(10).unwrap_or(0) as usize;
                *pos += 1;
            }
            Some(SedAddr::Line(v))
        }
        '/' => {
            *pos += 1;
            let (raw, next) = read_delimited(chars, *pos, '/')?;
            *pos = next;
            let translated = translate_bre(&raw);
            let re = RegexBuilder::new(&translated).build().ok()?;
            Some(SedAddr::Regex(re))
        }
        _ => None,
    }
}

fn parse_sed_script(script: &str, ere: bool) -> Result<Vec<SedCmd>, String> {
    let chars: Vec<char> = script.chars().collect();
    let n = chars.len();
    let mut pos = 0usize;
    let mut cmds = Vec::new();
    loop {
        while pos < n && matches!(chars[pos], ' ' | '\t' | ';' | '\n' | '\r') {
            pos += 1;
        }
        if pos >= n {
            break;
        }
        let start_pos = pos;
        let addr1 = parse_addr(&chars, &mut pos);
        let mut addr2 = None;
        if addr1.is_some() && pos < n && chars[pos] == ',' {
            pos += 1;
            while pos < n && matches!(chars[pos], ' ' | '\t') {
                pos += 1;
            }
            addr2 = parse_addr(&chars, &mut pos);
            if addr2.is_none() {
                return Err("missing address after ','".to_string());
            }
        }
        if addr1.is_none() && pos != start_pos {
            return Err("invalid address".to_string());
        }
        while pos < n && matches!(chars[pos], ' ' | '\t') {
            pos += 1;
        }
        let mut negate = false;
        if pos < n && chars[pos] == '!' {
            negate = true;
            pos += 1;
            while pos < n && matches!(chars[pos], ' ' | '\t') {
                pos += 1;
            }
        }
        if pos >= n {
            return Err("missing command".to_string());
        }
        let cmd = chars[pos];
        pos += 1;
        let action = match cmd {
            's' => {
                if pos >= n {
                    return Err("unterminated `s' command".to_string());
                }
                let delim = chars[pos];
                pos += 1;
                let (raw_pat, next) = read_delimited(&chars, pos, delim)
                    .ok_or_else(|| "unterminated `s' command".to_string())?;
                pos = next;
                let (raw_repl, next) = read_delimited(&chars, pos, delim)
                    .ok_or_else(|| "unterminated `s' command".to_string())?;
                pos = next;
                let mut global = false;
                let mut print = false;
                let mut icase = false;
                while pos < n && !matches!(chars[pos], ';' | '\n' | ' ' | '\t') {
                    match chars[pos] {
                        'g' => global = true,
                        'p' => print = true,
                        'i' | 'I' => icase = true,
                        '0'..='9' => {}
                        other => return Err(format!("unknown option to `s': {other}")),
                    }
                    pos += 1;
                }
                let pat = if ere {
                    raw_pat
                } else {
                    translate_bre(&raw_pat)
                };
                let re = RegexBuilder::new(&pat)
                    .case_insensitive(icase)
                    .build()
                    .map_err(|e| format!("invalid regular expression: {e}"))?;
                SedAction::Subst {
                    subst: SedSubst {
                        re,
                        replacement: parse_repl(&raw_repl),
                        global,
                    },
                    print,
                }
            }
            'd' => SedAction::Delete,
            'p' => SedAction::Print,
            'q' => {
                let mut code = 0i32;
                while pos < n && chars[pos].is_ascii_digit() {
                    code = code * 10 + chars[pos].to_digit(10).unwrap_or(0) as i32;
                    pos += 1;
                }
                SedAction::Quit(code)
            }
            '=' => SedAction::LineNumber,
            other => return Err(format!("unsupported sed command `{other}'")),
        };
        cmds.push(SedCmd {
            addr1,
            addr2,
            negate,
            action,
        });
    }
    Ok(cmds)
}

fn sed_addr_matches(addr: &SedAddr, line_no: usize, is_last: bool, line: &str) -> bool {
    match addr {
        SedAddr::Line(n) => *n == line_no,
        SedAddr::Last => is_last,
        SedAddr::Regex(re) => re.is_match(line),
    }
}

fn sed_cmd_selected(
    cmd: &SedCmd,
    active: &mut bool,
    line_no: usize,
    is_last: bool,
    line: &str,
) -> bool {
    let matched = match (&cmd.addr1, &cmd.addr2) {
        (None, _) => true,
        (Some(a1), None) => sed_addr_matches(a1, line_no, is_last, line),
        (Some(a1), Some(a2)) => {
            if *active {
                if sed_addr_matches(a2, line_no, is_last, line) {
                    *active = false;
                }
                true
            } else if sed_addr_matches(a1, line_no, is_last, line) {
                if !sed_addr_matches(a2, line_no, is_last, line) {
                    *active = true;
                }
                true
            } else {
                false
            }
        }
    };
    matched != cmd.negate
}

fn sed_apply_subst(subst: &SedSubst, line: &str) -> (String, bool) {
    let mut changed = false;
    let mut out = String::new();
    let mut last = 0usize;
    if subst.global {
        for caps in subst.re.captures_iter(line) {
            let Some(m) = caps.get(0) else { continue };
            out.push_str(&line[last..m.start()]);
            out.push_str(&apply_replacement(&subst.replacement, &caps));
            changed = true;
            if m.end() == m.start() {
                // avoid infinite loops on empty matches
                if m.end() < line.len() {
                    let ch = line[m.end()..].chars().next().unwrap();
                    out.push(ch);
                    last = m.end() + ch.len_utf8();
                } else {
                    last = m.end();
                }
            } else {
                last = m.end();
            }
        }
        if last <= line.len() {
            out.push_str(&line[last..]);
        }
    } else if let Some(caps) = subst.re.captures(line) {
        let Some(m) = caps.get(0) else {
            return (line.to_string(), false);
        };
        out.push_str(&line[..m.start()]);
        out.push_str(&apply_replacement(&subst.replacement, &caps));
        out.push_str(&line[m.end()..]);
        changed = true;
    } else {
        return (line.to_string(), false);
    }
    (out, changed)
}

fn sed_process(
    data: &str,
    cmds: &[SedCmd],
    quiet: bool,
    active: &mut [bool],
    ctx: &mut Ctx,
) -> (String, Option<i32>) {
    let mut out = String::new();
    let trailing_nl = data.ends_with('\n');
    let body = if trailing_nl {
        &data[..data.len() - 1]
    } else {
        data
    };
    let lines: Vec<&str> = if data.is_empty() {
        Vec::new()
    } else {
        body.split('\n').collect()
    };
    let total = lines.len();
    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let is_last = line_no == total;
        let mut pattern = (*line).to_string();
        let mut deleted = false;
        let mut printed_early = false;
        let mut quit: Option<i32> = None;
        for (ci, cmd) in cmds.iter().enumerate() {
            if !sed_cmd_selected(cmd, &mut active[ci], line_no, is_last, &pattern) {
                continue;
            }
            match &cmd.action {
                SedAction::Subst { subst, print } => {
                    let (next, changed) = sed_apply_subst(subst, &pattern);
                    pattern = next;
                    if changed && *print {
                        out.push_str(&pattern);
                        out.push('\n');
                        printed_early = true;
                    }
                }
                SedAction::Delete => {
                    deleted = true;
                    break;
                }
                SedAction::Print => {
                    out.push_str(&pattern);
                    out.push('\n');
                    printed_early = true;
                }
                SedAction::Quit(code) => {
                    quit = Some(*code);
                    break;
                }
                SedAction::LineNumber => {
                    out.push_str(&format!("{line_no}\n"));
                    printed_early = true;
                }
            }
        }
        if !deleted && !quiet {
            out.push_str(&pattern);
            if idx + 1 < total || trailing_nl {
                out.push('\n');
            }
        } else if deleted && idx + 1 == total && !trailing_nl && !out.is_empty() {
            // keep output as produced
        }
        let _ = printed_early;
        if let Some(code) = quit {
            let _ = ctx;
            return (out, Some(code));
        }
    }
    (out, None)
}

pub fn sed(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut quiet = false;
    let mut ere = false;
    let mut scripts: Vec<String> = Vec::new();
    let mut in_place: Option<String> = None;
    let mut files: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].clone();
        if a == "--" {
            files.extend(args[i + 1..].iter().cloned());
            break;
        }
        if a == "-n" || a == "--quiet" || a == "--silent" {
            quiet = true;
        } else if a == "-E" || a == "-r" || a == "--regexp-extended" {
            ere = true;
        } else if a == "-e" || a == "--expression" {
            i += 1;
            match args.get(i) {
                Some(s) => scripts.push(s.clone()),
                None => {
                    ctx.err_line("sed", "option requires an argument -- 'e'");
                    return 1;
                }
            }
        } else if let Some(rest) = a.strip_prefix("--expression=") {
            scripts.push(rest.to_string());
        } else if a == "-i" || a == "--in-place" {
            in_place = Some(String::new());
        } else if let Some(rest) = a.strip_prefix("-i") {
            in_place = Some(rest.to_string());
        } else if let Some(rest) = a.strip_prefix("--in-place=") {
            in_place = Some(rest.to_string());
        } else if a.starts_with('-') && a.len() > 1 && a != "-" {
            // combined short flags such as -ne
            let mut ok = true;
            for ch in a[1..].chars() {
                match ch {
                    'n' => quiet = true,
                    'E' | 'r' => ere = true,
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                ctx.err_line("sed", &format!("invalid option -- '{a}'"));
                return 1;
            }
        } else if scripts.is_empty() && !a.starts_with('-') {
            scripts.push(a);
        } else {
            files.push(a);
        }
        i += 1;
    }
    if scripts.is_empty() {
        ctx.err_line("sed", "no script specified");
        return 1;
    }
    let script = scripts.join("\n");
    let cmds = match parse_sed_script(&script, ere) {
        Ok(c) => c,
        Err(e) => {
            ctx.err_line("sed", &e);
            return 1;
        }
    };
    let list: Vec<String> = if files.is_empty() {
        vec!["-".to_string()]
    } else {
        files
    };
    let mut code = 0;
    for f in &list {
        let data = if f == "-" {
            match ctx.stdin_bytes() {
                Ok(d) => String::from_utf8_lossy(&d).into_owned(),
                Err(e) => {
                    ctx.err_line("sed", &err_text(&e));
                    return 1;
                }
            }
        } else {
            match fs::read(ctx.path(f)) {
                Ok(d) => String::from_utf8_lossy(&d).into_owned(),
                Err(e) => {
                    ctx.err_line("sed", &format!("{f}: {}", err_text(&e)));
                    code = 1;
                    continue;
                }
            }
        };
        let mut active = vec![false; cmds.len()];
        let (out, quit_code) = sed_process(&data, &cmds, quiet, &mut active, ctx);
        if let Some(in_place_suffix) = &in_place {
            if f != "-" {
                let path = ctx.path(f);
                if !in_place_suffix.is_empty() {
                    let backup = ctx.path(&format!("{f}{in_place_suffix}"));
                    let _ = fs::copy(&path, &backup);
                }
                if let Err(e) = fs::write(&path, out.as_bytes()) {
                    ctx.err_line("sed", &format!("{f}: {}", err_text(&e)));
                    code = 1;
                }
            } else {
                ctx.out_str(&out);
            }
        } else {
            ctx.out_str(&out);
        }
        if let Some(qc) = quit_code {
            if qc != 0 {
                code = qc;
            }
            break;
        }
    }
    code
}

// ---------------------------------------------------------------------------
// awk (small subset; unsupported programs fall back to toybox)
// ---------------------------------------------------------------------------

pub enum AwkError {
    Unsupported(String),
    Failed(String),
}

#[derive(Clone, Debug)]
enum AwkVal {
    Num(f64),
    Str(String),
}

impl AwkVal {
    fn to_str(&self) -> String {
        match self {
            AwkVal::Num(n) => {
                if n.fract() == 0.0 && n.abs() < 1e15 {
                    format!("{}", *n as i64)
                } else {
                    format!("{n}")
                }
            }
            AwkVal::Str(s) => s.clone(),
        }
    }
    fn truthy(&self) -> bool {
        match self {
            AwkVal::Num(n) => *n != 0.0,
            AwkVal::Str(s) => !s.is_empty(),
        }
    }
    fn as_num(&self) -> f64 {
        match self {
            AwkVal::Num(n) => *n,
            AwkVal::Str(s) => s.trim().parse::<f64>().unwrap_or(0.0),
        }
    }
}

#[derive(Clone)]
enum AwkExpr {
    Field(usize),
    FieldExpr(Box<AwkExpr>),
    Nr,
    Nf,
    Num(f64),
    Str(String),
}

#[derive(Clone)]
enum AwkCond {
    Always,
    Regex(Regex),
    Expr(AwkExpr),
    Cmp(AwkExpr, String, AwkExpr),
    Match(AwkExpr, Regex, bool),
    Not(Box<AwkCond>),
    And(Box<AwkCond>, Box<AwkCond>),
    Or(Box<AwkCond>, Box<AwkCond>),
}

#[derive(Clone)]
enum AwkAction {
    Print(Vec<AwkExpr>),
}

#[derive(Clone)]
struct AwkRule {
    begin: bool,
    end: bool,
    cond: AwkCond,
    action: Option<AwkAction>,
}

struct AwkState<'a> {
    fields: Vec<String>,
    record: &'a str,
    nr: usize,
}

fn awk_eval(expr: &AwkExpr, st: &AwkState) -> AwkVal {
    let field = |n: usize| -> AwkVal {
        if n == 0 {
            AwkVal::Str(st.record.to_string())
        } else {
            AwkVal::Str(st.fields.get(n - 1).cloned().unwrap_or_default())
        }
    };
    match expr {
        AwkExpr::Field(n) => field(*n),
        AwkExpr::FieldExpr(e) => {
            let n = awk_eval(e, st).as_num();
            field(if n < 0.0 { 0 } else { n as usize })
        }
        AwkExpr::Nr => AwkVal::Num(st.nr as f64),
        AwkExpr::Nf => AwkVal::Num(st.fields.len() as f64),
        AwkExpr::Num(n) => AwkVal::Num(*n),
        AwkExpr::Str(s) => AwkVal::Str(s.clone()),
    }
}

fn awk_cond(cond: &AwkCond, st: &AwkState) -> bool {
    match cond {
        AwkCond::Always => true,
        AwkCond::Regex(re) => re.is_match(st.record),
        AwkCond::Expr(e) => awk_eval(e, st).truthy(),
        AwkCond::Cmp(a, op, b) => {
            let av = awk_eval(a, st);
            let bv = awk_eval(b, st);
            let both_num = matches!(av, AwkVal::Num(_)) || matches!(bv, AwkVal::Num(_));
            match op.as_str() {
                "==" => {
                    if both_num {
                        av.as_num() == bv.as_num()
                    } else {
                        av.to_str() == bv.to_str()
                    }
                }
                "!=" => {
                    if both_num {
                        av.as_num() != bv.as_num()
                    } else {
                        av.to_str() != bv.to_str()
                    }
                }
                "<" => {
                    if both_num {
                        av.as_num() < bv.as_num()
                    } else {
                        av.to_str() < bv.to_str()
                    }
                }
                "<=" => {
                    if both_num {
                        av.as_num() <= bv.as_num()
                    } else {
                        av.to_str() <= bv.to_str()
                    }
                }
                ">" => {
                    if both_num {
                        av.as_num() > bv.as_num()
                    } else {
                        av.to_str() > bv.to_str()
                    }
                }
                ">=" => {
                    if both_num {
                        av.as_num() >= bv.as_num()
                    } else {
                        av.to_str() >= bv.to_str()
                    }
                }
                _ => false,
            }
        }
        AwkCond::Match(e, re, negate) => {
            let s = awk_eval(e, st).to_str();
            re.is_match(&s) != *negate
        }
        AwkCond::Not(c) => !awk_cond(c, st),
        AwkCond::And(a, b) => awk_cond(a, st) && awk_cond(b, st),
        AwkCond::Or(a, b) => awk_cond(a, st) || awk_cond(b, st),
    }
}

struct AwkTokens {
    toks: Vec<String>,
    pos: usize,
}

impl AwkTokens {
    fn new(src: &str) -> Result<Self, String> {
        let mut toks = Vec::new();
        let chars: Vec<char> = src.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            if c.is_whitespace() {
                i += 1;
                continue;
            }
            if c == '"' {
                i += 1;
                let mut s = String::new();
                while i < chars.len() && chars[i] != '"' {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        let n = chars[i + 1];
                        match n {
                            'n' => s.push('\n'),
                            't' => s.push('\t'),
                            'r' => s.push('\r'),
                            '\\' => s.push('\\'),
                            '"' => s.push('"'),
                            other => s.push(other),
                        }
                        i += 2;
                    } else {
                        s.push(chars[i]);
                        i += 1;
                    }
                }
                if i >= chars.len() {
                    return Err("unterminated string".to_string());
                }
                i += 1;
                toks.push(format!("\"{s}"));
                continue;
            }
            if c == '/' && !chars.get(i + 1).is_some_and(|n| *n == '/') {
                // regex literal (only valid where a pattern is expected)
                let mut j = i + 1;
                let mut re = String::new();
                while j < chars.len() && chars[j] != '/' {
                    if chars[j] == '\\' && j + 1 < chars.len() {
                        let n = chars[j + 1];
                        if n == '/' {
                            re.push('/');
                        } else {
                            re.push('\\');
                            re.push(n);
                        }
                        j += 2;
                    } else {
                        re.push(chars[j]);
                        j += 1;
                    }
                }
                if j >= chars.len() {
                    return Err("unterminated regex".to_string());
                }
                toks.push(format!("/{re}/"));
                i = j + 1;
                continue;
            }
            if c == '$' || c == '(' || c == ')' || c == ',' || c == '{' || c == '}' || c == ';' {
                toks.push(c.to_string());
                i += 1;
                continue;
            }
            if c == '~' || c == '!' || c == '=' || c == '<' || c == '>' || c == '&' || c == '|' {
                let two: String = chars[i..(i + 2).min(chars.len())].iter().collect();
                if matches!(two.as_str(), "==" | "!=" | "<=" | ">=" | "&&" | "||" | "!~") {
                    toks.push(two);
                    i += 2;
                } else {
                    toks.push(c.to_string());
                    i += 1;
                }
                continue;
            }
            if c == '-' || c == '+' || c == '*' || c == '/' || c == '%' {
                if c == '-'
                    && chars.get(i + 1).is_some_and(|n| n.is_ascii_digit())
                    && (i == 0 || !chars[i - 1].is_alphanumeric())
                {
                    // fallthrough: part of negative number
                } else {
                    return Err(format!("unsupported operator '{c}'"));
                }
            }
            if c.is_ascii_alphabetic() || c == '_' {
                let mut s = String::new();
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    s.push(chars[i]);
                    i += 1;
                }
                toks.push(format!("@{s}"));
                continue;
            }
            if c.is_ascii_digit() || c == '.' || c == '-' {
                let mut s = String::new();
                while i < chars.len()
                    && (chars[i].is_ascii_digit()
                        || chars[i] == '.'
                        || (s.is_empty() && chars[i] == '-'))
                {
                    s.push(chars[i]);
                    i += 1;
                }
                toks.push(format!("#{s}"));
                continue;
            }
            return Err(format!("unsupported character '{c}'"));
        }
        Ok(AwkTokens { toks, pos: 0 })
    }
    fn peek(&self) -> Option<&str> {
        self.toks.get(self.pos).map(String::as_str)
    }
    fn next(&mut self) -> Option<String> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }
}

fn parse_awk_expr(t: &mut AwkTokens) -> Result<AwkExpr, String> {
    let tok = t.next().ok_or_else(|| "expected expression".to_string())?;
    if tok == "$" {
        let inner = parse_awk_expr(t)?;
        return Ok(AwkExpr::FieldExpr(Box::new(inner)));
    }
    if let Some(rest) = tok.strip_prefix('#') {
        let n = rest
            .parse::<f64>()
            .map_err(|_| "invalid number".to_string())?;
        return Ok(AwkExpr::Num(n));
    }
    if let Some(rest) = tok.strip_prefix('"') {
        return Ok(AwkExpr::Str(rest.to_string()));
    }
    if let Some(name) = tok.strip_prefix('@') {
        return match name {
            "NR" => Ok(AwkExpr::Nr),
            "NF" => Ok(AwkExpr::Nf),
            _ => Err(format!("unsupported variable {name}")),
        };
    }
    Err(format!("unsupported expression token {tok}"))
}

fn parse_awk_cond(t: &mut AwkTokens) -> Result<AwkCond, String> {
    let mut lhs: Option<AwkExpr> = None;
    if let Some(tok) = t.peek() {
        if tok == "!" {
            t.next();
            let inner = parse_awk_cond(t)?;
            return Ok(AwkCond::Not(Box::new(inner)));
        }
        if tok == "/" {
            return Err("bad regex token".to_string());
        }
        if tok != "(" && !tok.starts_with('/') {
            lhs = Some(parse_awk_expr(t)?);
        }
    }
    let cond = if let Some(tok) = t.peek() {
        if tok.starts_with('/') && lhs.is_none() {
            let pat = &tok[1..tok.len() - 1];
            let re = RegexBuilder::new(pat).build().map_err(|e| e.to_string())?;
            t.next();
            AwkCond::Regex(re)
        } else if matches!(tok, "==" | "!=" | "<" | "<=" | ">" | ">=") {
            let op = t.next().unwrap();
            let rhs = parse_awk_expr(t)?;
            AwkCond::Cmp(lhs.unwrap_or(AwkExpr::Field(0)), op, rhs)
        } else if matches!(tok, "~" | "!~") {
            let negate = tok == "!~";
            t.next();
            let rtok = t.next().ok_or_else(|| "expected regex".to_string())?;
            if !rtok.starts_with('/') || !rtok.ends_with('/') {
                return Err("expected /regex/".to_string());
            }
            let pat = &rtok[1..rtok.len() - 1];
            let re = RegexBuilder::new(pat).build().map_err(|e| e.to_string())?;
            AwkCond::Match(lhs.unwrap_or(AwkExpr::Field(0)), re, negate)
        } else if tok == "&&" || tok == "||" {
            let op = t.next().unwrap();
            let rhs = parse_awk_cond(t)?;
            let l = AwkCond::Expr(lhs.unwrap_or(AwkExpr::Field(0)));
            if op == "&&" {
                AwkCond::And(Box::new(l), Box::new(rhs))
            } else {
                AwkCond::Or(Box::new(l), Box::new(rhs))
            }
        } else if let Some(l) = lhs {
            AwkCond::Expr(l)
        } else {
            AwkCond::Always
        }
    } else if let Some(l) = lhs {
        AwkCond::Expr(l)
    } else {
        AwkCond::Always
    };
    Ok(cond)
}

fn parse_awk_action(body: &str) -> Result<AwkAction, String> {
    let trimmed = body.trim().trim_end_matches(';').trim();
    let rest = trimmed
        .strip_prefix("print")
        .ok_or_else(|| format!("unsupported action `{trimmed}'"))?;
    if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
        return Err("unsupported action".to_string());
    }
    let rest = rest.trim().trim_end_matches(';').trim();
    if rest.contains('>') || rest.contains('|') || rest.contains(';') {
        return Err("unsupported print redirection or statements".to_string());
    }
    let mut exprs = Vec::new();
    if !rest.is_empty() {
        for part in rest.split(',') {
            let mut t = AwkTokens::new(part)?;
            let e = parse_awk_expr(&mut t)?;
            if t.peek().is_some() {
                return Err("unsupported print expression".to_string());
            }
            exprs.push(e);
        }
    }
    Ok(AwkAction::Print(exprs))
}

fn parse_awk_program(program: &str) -> Result<Vec<AwkRule>, String> {
    let chars: Vec<char> = program.chars().collect();
    let mut rules = Vec::new();
    let mut i = 0usize;
    let n = chars.len();
    let skip_ws = |i: &mut usize| {
        while *i < n && matches!(chars[*i], ' ' | '\t' | '\n' | '\r' | ';') {
            *i += 1;
        }
    };
    skip_ws(&mut i);
    while i < n {
        // pattern text up to '{' or end
        let start = i;
        while i < n && chars[i] != '{' {
            if chars[i] == '}' {
                return Err("unexpected '}'".to_string());
            }
            i += 1;
        }
        let pat_text: String = chars[start..i].iter().collect();
        let mut action: Option<AwkAction> = None;
        if i < n && chars[i] == '{' {
            i += 1;
            let bstart = i;
            let mut depth = 1usize;
            while i < n && depth > 0 {
                match chars[i] {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    '"' => {
                        i += 1;
                        while i < n && chars[i] != '"' {
                            if chars[i] == '\\' {
                                i += 1;
                            }
                            i += 1;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            if depth != 0 {
                return Err("unterminated action".to_string());
            }
            let body: String = chars[bstart..i].iter().collect();
            i += 1;
            action = Some(parse_awk_action(&body)?);
        }
        let pat_trim = pat_text.trim();
        let (begin, end, cond) = if pat_trim == "BEGIN" {
            (true, false, AwkCond::Always)
        } else if pat_trim == "END" {
            (false, true, AwkCond::Always)
        } else if pat_trim.is_empty() {
            (false, false, AwkCond::Always)
        } else {
            let mut t = AwkTokens::new(pat_trim)?;
            let cond = parse_awk_cond(&mut t)?;
            if t.peek().is_some() {
                return Err("unsupported pattern".to_string());
            }
            (false, false, cond)
        };
        rules.push(AwkRule {
            begin,
            end,
            cond,
            action,
        });
        skip_ws(&mut i);
    }
    Ok(rules)
}

fn awk_run_rules(rules: &[AwkRule], phase: u8, st: &AwkState, ctx: &mut Ctx) {
    for rule in rules {
        match phase {
            0 => {
                if !rule.begin {
                    continue;
                }
            }
            1 => {
                if rule.begin || rule.end {
                    continue;
                }
                if !awk_cond(&rule.cond, st) {
                    continue;
                }
            }
            _ => {
                if !rule.end {
                    continue;
                }
            }
        }
        match &rule.action {
            None => {
                if phase == 1 {
                    ctx.out_str(st.record);
                    ctx.out_str("\n");
                }
            }
            Some(AwkAction::Print(exprs)) => {
                if exprs.is_empty() {
                    ctx.out_str(st.record);
                } else {
                    let joined: Vec<String> =
                        exprs.iter().map(|e| awk_eval(e, st).to_str()).collect();
                    ctx.out_str(&joined.join(" "));
                }
                ctx.out_str("\n");
            }
        }
    }
}

pub fn awk_run(args: &[String], ctx: &mut Ctx) -> Result<i32, AwkError> {
    let mut fs_sep: Option<String> = None;
    let mut program: Option<String> = None;
    let mut files: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-F" {
            i += 1;
            match args.get(i) {
                Some(v) => fs_sep = Some(v.clone()),
                None => {
                    return Err(AwkError::Failed(
                        "option requires an argument -- 'F'".into(),
                    ))
                }
            }
        } else if let Some(v) = a.strip_prefix("-F") {
            if v.is_empty() {
                return Err(AwkError::Failed(
                    "option requires an argument -- 'F'".into(),
                ));
            }
            // -F: or -F, etc. (attached value)
            fs_sep = Some(v.to_string());
        } else if a.starts_with('-') && a.len() > 1 && a != "-" {
            return Err(AwkError::Unsupported(format!("option '{a}'")));
        } else if program.is_none() {
            program = Some(args[i].clone());
        } else {
            files.push(args[i].clone());
        }
        i += 1;
    }
    let Some(program) = program else {
        return Err(AwkError::Failed(
            "usage: awk [-F sep] 'program' [file...]".into(),
        ));
    };
    let rules = parse_awk_program(&program).map_err(AwkError::Unsupported)?;
    let split_fields = |record: &str| -> Vec<String> {
        match &fs_sep {
            None => record.split_whitespace().map(str::to_string).collect(),
            Some(sep) => {
                if sep == " " {
                    record.split_whitespace().map(str::to_string).collect()
                } else if sep.chars().count() == 1 {
                    let ch = sep.chars().next().unwrap();
                    record.split(ch).map(str::to_string).collect()
                } else {
                    record.split(sep.as_str()).map(str::to_string).collect()
                }
            }
        }
    };
    let empty_st = AwkState {
        fields: Vec::new(),
        record: "",
        nr: 0,
    };
    awk_run_rules(&rules, 0, &empty_st, ctx);
    let inputs: Vec<String> = if files.is_empty() {
        vec!["-".to_string()]
    } else {
        files
    };
    let mut nr = 0usize;
    for f in &inputs {
        let data = read_text(ctx, f).map_err(AwkError::Failed)?;
        let text = String::from_utf8_lossy(&data).into_owned();
        let trailing = text.ends_with('\n');
        let body = if trailing {
            &text[..text.len() - 1]
        } else {
            &text[..]
        };
        if text.is_empty() {
            continue;
        }
        for record in body.split('\n') {
            nr += 1;
            let fields = split_fields(record);
            let st = AwkState { fields, record, nr };
            awk_run_rules(&rules, 1, &st, ctx);
        }
    }
    let end_st = AwkState {
        fields: Vec::new(),
        record: "",
        nr,
    };
    awk_run_rules(&rules, 2, &end_st, ctx);
    Ok(0)
}

// ---------------------------------------------------------------------------
// tr
// ---------------------------------------------------------------------------

fn tr_set(spec: &str) -> Vec<u8> {
    let chars: Vec<char> = spec.chars().collect();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    let class_bytes = |name: &str| -> Option<Vec<u8>> {
        let mut v = Vec::new();
        match name {
            "space" => v.extend_from_slice(b" \t\n\r\x0b\x0c"),
            "blank" => v.extend_from_slice(b" \t"),
            "digit" => v.extend(b"0123456789"),
            "upper" => v.extend(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
            "lower" => v.extend(b"abcdefghijklmnopqrstuvwxyz"),
            "alpha" => {
                v.extend(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
                v.extend(b"abcdefghijklmnopqrstuvwxyz");
            }
            "alnum" => {
                v.extend(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
                v.extend(b"abcdefghijklmnopqrstuvwxyz");
                v.extend(b"0123456789");
            }
            "punct" => v.extend(b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"),
            "xdigit" => v.extend(b"0123456789ABCDEFabcdef"),
            "cntrl" => v.extend((0u8..=31).chain(std::iter::once(127))),
            "print" => v.extend(0x20u8..=0x7e),
            "graph" => v.extend(0x21u8..=0x7e),
            _ => return None,
        }
        Some(v)
    };
    while i < chars.len() {
        if chars[i] == '[' && i + 2 < chars.len() && chars[i + 1] == ':' {
            if let Some(end) = spec[i..].find(":]") {
                let name: String = chars[i + 2..i + end].iter().collect();
                if let Some(bytes) = class_bytes(&name) {
                    out.extend(bytes);
                    i += end + 2;
                    continue;
                }
            }
        }
        let start = if chars[i] == '\\' && i + 1 < chars.len() {
            i += 1;
            let c = match chars[i] {
                'n' => '\n',
                't' => '\t',
                'r' => '\r',
                '0' => '\0',
                '\\' => '\\',
                other => other,
            };
            i += 1;
            c
        } else {
            let c = chars[i];
            i += 1;
            c
        };
        if i + 1 < chars.len() && chars[i] == '-' && chars[i + 1] != ']' {
            let end_c = if chars[i + 1] == '\\' && i + 2 < chars.len() {
                i += 3;
                match chars[i - 1] {
                    'n' => '\n',
                    't' => '\t',
                    'r' => '\r',
                    other => other,
                }
            } else {
                let c = chars[i + 1];
                i += 2;
                c
            };
            let mut b = start as u8;
            let end_b = end_c as u8;
            while b <= end_b {
                out.push(b);
                if b == 255 {
                    break;
                }
                b += 1;
            }
        } else {
            out.extend(start.to_string().as_bytes());
        }
    }
    out
}

pub fn tr(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut delete = false;
    let mut squeeze = false;
    let mut complement = false;
    let mut operands: Vec<String> = Vec::new();
    let mut end_opts = false;
    for a in args {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 && a != "-" {
            for ch in a[1..].chars() {
                match ch {
                    'd' => delete = true,
                    's' => squeeze = true,
                    'c' | 'C' => complement = true,
                    other => {
                        ctx.err_line("tr", &format!("invalid option -- '{other}'"));
                        return 1;
                    }
                }
            }
            continue;
        }
        operands.push(a.clone());
    }
    if operands.is_empty() {
        ctx.err_line("tr", "missing operand");
        return 1;
    }
    let set1 = tr_set(&operands[0]);
    let set2 = if operands.len() > 1 {
        tr_set(&operands[1])
    } else {
        Vec::new()
    };
    if !delete && !squeeze && set2.is_empty() {
        ctx.err_line("tr", "missing operand");
        return 1;
    }
    if operands.len() > 2 {
        ctx.err_line("tr", "extra operand");
        return 1;
    }
    let data = ctx.stdin_bytes().unwrap_or_default();
    let mut out = Vec::with_capacity(data.len());
    let squeeze_set: &[u8] = if squeeze {
        if set2.is_empty() {
            &set1
        } else {
            &set2
        }
    } else {
        &[]
    };
    let in_set = |b: u8, set: &[u8]| -> Option<usize> { set.iter().position(|x| *x == b) };
    let mut prev: Option<u8> = None;
    for &b in &data {
        let idx = in_set(b, &set1);
        let member = if complement {
            idx.is_none()
        } else {
            idx.is_some()
        };
        if delete {
            if member {
                continue;
            }
        } else if complement && idx.is_none() {
            // map complement set into set2
            if !set2.is_empty() {
                // position within complement is hard; map to last char
                let mapped = *set2.last().unwrap();
                out.push(mapped);
                prev = Some(mapped);
                continue;
            }
        } else if let Some(pos) = idx {
            if !set2.is_empty() {
                let mapped = set2[pos.min(set2.len() - 1)];
                if squeeze && prev == Some(mapped) && squeeze_set.contains(&mapped) {
                    continue;
                }
                out.push(mapped);
                prev = Some(mapped);
                continue;
            }
        }
        if squeeze && prev == Some(b) && squeeze_set.contains(&b) {
            continue;
        }
        out.push(b);
        prev = Some(b);
    }
    ctx.out_bytes(&out);
    0
}

// ---------------------------------------------------------------------------
// cut
// ---------------------------------------------------------------------------

fn parse_range_list(spec: &str) -> Result<Vec<(usize, usize)>, String> {
    let mut out = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err(format!("invalid range '{spec}'"));
        }
        if let Some((a, b)) = part.split_once('-') {
            let start = if a.is_empty() {
                1
            } else {
                a.parse::<usize>()
                    .map_err(|_| format!("invalid range '{spec}'"))?
            };
            let end = if b.is_empty() {
                0
            } else {
                b.parse::<usize>()
                    .map_err(|_| format!("invalid range '{spec}'"))?
            };
            if start == 0 || (end != 0 && end < start) {
                return Err(format!("invalid range '{spec}'"));
            }
            out.push((start, end));
        } else {
            let n = part
                .parse::<usize>()
                .map_err(|_| format!("invalid range '{spec}'"))?;
            if n == 0 {
                return Err(format!("invalid range '{spec}'"));
            }
            out.push((n, n));
        }
    }
    Ok(out)
}

fn in_ranges(ranges: &[(usize, usize)], pos: usize) -> bool {
    ranges
        .iter()
        .any(|(a, b)| pos >= *a && (*b == 0 || pos <= *b))
}

pub fn cut(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut delim: Option<char> = None;
    let mut fields: Option<String> = None;
    let mut chars_spec: Option<String> = None;
    let mut suppress = false;
    let mut files: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].clone();
        if a == "-s" || a == "--only-delimited" {
            suppress = true;
        } else if a == "-n" || a == "--complement" && false {
            // no-op
        } else if a == "-d" || a == "--delimiter" {
            i += 1;
            let Some(v) = args.get(i) else {
                ctx.err_line("cut", "option requires an argument -- 'd'");
                return 1;
            };
            delim = v.chars().next();
        } else if let Some(v) = a.strip_prefix("--delimiter=") {
            delim = v.chars().next();
        } else if let Some(v) = a.strip_prefix("-d") {
            if v.is_empty() {
                i += 1;
                let Some(arg) = args.get(i) else {
                    ctx.err_line("cut", "option requires an argument -- 'd'");
                    return 1;
                };
                delim = arg.chars().next();
            } else {
                delim = v.chars().next();
            }
        } else if a == "-f" || a == "--fields" {
            i += 1;
            let Some(v) = args.get(i) else {
                ctx.err_line("cut", "option requires an argument -- 'f'");
                return 1;
            };
            fields = Some(v.clone());
        } else if let Some(v) = a.strip_prefix("--fields=") {
            fields = Some(v.to_string());
        } else if let Some(v) = a.strip_prefix("-f") {
            if v.is_empty() {
                i += 1;
                match args.get(i) {
                    Some(arg) => fields = Some(arg.clone()),
                    None => {
                        ctx.err_line("cut", "option requires an argument -- 'f'");
                        return 1;
                    }
                }
            } else {
                fields = Some(v.to_string());
            }
        } else if a == "-c" || a == "-b" || a == "--characters" || a == "--bytes" {
            i += 1;
            let Some(v) = args.get(i) else {
                ctx.err_line("cut", "option requires an argument -- 'c'");
                return 1;
            };
            chars_spec = Some(v.clone());
        } else if let Some(v) = a.strip_prefix("--characters=") {
            chars_spec = Some(v.to_string());
        } else if let Some(v) = a.strip_prefix("-c").or_else(|| a.strip_prefix("-b")) {
            if v.is_empty() {
                i += 1;
                match args.get(i) {
                    Some(arg) => chars_spec = Some(arg.clone()),
                    None => {
                        ctx.err_line("cut", "option requires an argument -- 'c'");
                        return 1;
                    }
                }
            } else {
                chars_spec = Some(v.to_string());
            }
        } else if a.starts_with('-') && a.len() > 1 && a != "-" {
            ctx.err_line("cut", &format!("invalid option -- '{a}'"));
            return 1;
        } else {
            files.push(a);
        }
        i += 1;
    }
    let (mode_fields, ranges_spec) = if let Some(f) = &fields {
        (true, f.clone())
    } else if let Some(c) = &chars_spec {
        (false, c.clone())
    } else {
        ctx.err_line(
            "cut",
            "you must specify a list of bytes, characters, or fields",
        );
        return 1;
    };
    let ranges = match parse_range_list(&ranges_spec) {
        Ok(r) => r,
        Err(e) => {
            ctx.err_line("cut", &e);
            return 1;
        }
    };
    if files.is_empty() {
        files.push("-".to_string());
    }
    let delim = delim.unwrap_or('\t');
    let mut code = 0;
    for f in &files {
        let data = match read_text(ctx, f) {
            Ok(d) => String::from_utf8_lossy(&d).into_owned(),
            Err(e) => {
                ctx.err_line("cut", &e);
                code = 1;
                continue;
            }
        };
        if data.is_empty() {
            continue;
        }
        let trailing = data.ends_with('\n');
        let body = if trailing {
            &data[..data.len() - 1]
        } else {
            &data[..]
        };
        for line in body.split('\n') {
            if mode_fields {
                if !line.contains(delim) {
                    if !suppress {
                        ctx.out_str(line);
                        ctx.out_str("\n");
                    }
                    continue;
                }
                let parts: Vec<&str> = line.split(delim).collect();
                let selected: Vec<&str> = parts
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| in_ranges(&ranges, idx + 1))
                    .map(|(_, s)| *s)
                    .collect();
                ctx.out_str(&selected.join(&delim.to_string()));
                ctx.out_str("\n");
            } else {
                let selected: String = line
                    .chars()
                    .enumerate()
                    .filter(|(idx, _)| in_ranges(&ranges, idx + 1))
                    .map(|(_, c)| c)
                    .collect();
                ctx.out_str(&selected);
                ctx.out_str("\n");
            }
        }
    }
    code
}

// ---------------------------------------------------------------------------
// sort / uniq
// ---------------------------------------------------------------------------

struct SortOpts {
    reverse: bool,
    numeric: bool,
    unique: bool,
    fold_case: bool,
    key: Option<(usize, usize)>,
    delim: Option<char>,
}

fn sort_key<'a>(line: &'a str, opts: &SortOpts) -> &'a str {
    let Some((start, _end)) = opts.key else {
        return line;
    };
    if let Some(d) = opts.delim {
        let parts: Vec<&str> = line.split(d).collect();
        return parts.get(start.saturating_sub(1)).copied().unwrap_or("");
    }
    let mut idx = 0usize;
    let mut in_field = false;
    let mut field_no = 0usize;
    let bytes = line.as_bytes();
    while idx < bytes.len() {
        let is_ws = bytes[idx].is_ascii_whitespace();
        if !is_ws && !in_field {
            field_no += 1;
            in_field = true;
            if field_no == start {
                let begin = idx;
                while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() {
                    idx += 1;
                }
                return &line[begin..idx];
            }
        } else if is_ws {
            in_field = false;
        }
        idx += 1;
    }
    ""
}

pub fn sort(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut opts = SortOpts {
        reverse: false,
        numeric: false,
        unique: false,
        fold_case: false,
        key: None,
        delim: None,
    };
    let mut out_file: Option<String> = None;
    let mut files: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].clone();
        if a == "--" {
            files.extend(args[i + 1..].iter().cloned());
            break;
        }
        if a == "-k" || a == "--key" {
            i += 1;
            let v = args.get(i).cloned().unwrap_or_default();
            let start = v
                .split([',', '.'])
                .next()
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(1);
            opts.key = Some((start, 0));
        } else if let Some(v) = a.strip_prefix("--key=") {
            let start = v
                .split([',', '.'])
                .next()
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(1);
            opts.key = Some((start, 0));
        } else if let Some(v) = a.strip_prefix("-k") {
            let start = v
                .split([',', '.'])
                .next()
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(1);
            opts.key = Some((start, 0));
        } else if a == "-t" || a == "--field-separator" {
            i += 1;
            opts.delim = args.get(i).and_then(|s| s.chars().next());
        } else if let Some(v) = a.strip_prefix("--field-separator=") {
            opts.delim = v.chars().next();
        } else if let Some(v) = a.strip_prefix("-t") {
            opts.delim = v.chars().next();
        } else if a == "-o" || a == "--output" {
            i += 1;
            out_file = args.get(i).cloned();
        } else if let Some(v) = a.strip_prefix("--output=") {
            out_file = Some(v.to_string());
        } else if let Some(v) = a.strip_prefix("-o") {
            out_file = Some(v.to_string());
        } else if a.starts_with('-') && a.len() > 1 && a != "-" {
            for ch in a[1..].chars() {
                match ch {
                    'r' => opts.reverse = true,
                    'n' | 'g' => opts.numeric = true,
                    'u' => opts.unique = true,
                    'f' => opts.fold_case = true,
                    'b' | 's' | 'h' | 'V' => {}
                    other => {
                        ctx.err_line("sort", &format!("invalid option -- '{other}'"));
                        return 2;
                    }
                }
            }
        } else {
            files.push(a);
        }
        i += 1;
    }
    if files.is_empty() {
        files.push("-".to_string());
    }
    let mut lines: Vec<String> = Vec::new();
    for f in &files {
        let data = match read_text(ctx, f) {
            Ok(d) => d,
            Err(e) => {
                ctx.err_line("sort", &e);
                return 2;
            }
        };
        let text = String::from_utf8_lossy(&data).into_owned();
        if text.is_empty() {
            continue;
        }
        let body = text.strip_suffix('\n').unwrap_or(&text);
        lines.extend(body.split('\n').map(str::to_string));
    }
    let key_cmp = |a: &str, b: &str| -> std::cmp::Ordering {
        let ka = sort_key(a, &opts);
        let kb = sort_key(b, &opts);
        if opts.numeric {
            let na = ka.trim().parse::<f64>().unwrap_or(0.0);
            let nb = kb.trim().parse::<f64>().unwrap_or(0.0);
            return na.partial_cmp(&nb).unwrap_or(std::cmp::Ordering::Equal);
        }
        if opts.fold_case {
            ka.to_lowercase().cmp(&kb.to_lowercase())
        } else {
            ka.as_bytes().cmp(kb.as_bytes())
        }
    };
    lines.sort_by(|a, b| {
        let ord = key_cmp(a, b);
        let ord = if opts.reverse { ord.reverse() } else { ord };
        if ord == std::cmp::Ordering::Equal {
            // keep original order for equal keys (stable + index tie is implicit)
            std::cmp::Ordering::Equal
        } else {
            ord
        }
    });
    if opts.unique {
        let mut deduped: Vec<String> = Vec::new();
        for line in lines {
            if let Some(last) = deduped.last() {
                if key_cmp(last, &line) == std::cmp::Ordering::Equal {
                    continue;
                }
            }
            deduped.push(line);
        }
        lines = deduped;
    }
    let mut out = String::new();
    for line in &lines {
        out.push_str(line);
        out.push('\n');
    }
    if let Some(f) = out_file {
        if let Err(e) = fs::write(ctx.path(&f), out.as_bytes()) {
            ctx.err_line("sort", &format!("{f}: {}", err_text(&e)));
            return 2;
        }
    } else {
        ctx.out_str(&out);
    }
    0
}

pub fn uniq(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut count = false;
    let mut only_dup = false;
    let mut only_unique = false;
    let mut operands: Vec<String> = Vec::new();
    for a in args {
        if a == "-c" || a == "--count" {
            count = true;
        } else if a == "-d" || a == "--repeated" {
            only_dup = true;
        } else if a == "-u" || a == "--unique" {
            only_unique = true;
        } else if a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'c' => count = true,
                    'd' => only_dup = true,
                    'u' => only_unique = true,
                    other => {
                        ctx.err_line("uniq", &format!("invalid option -- '{other}'"));
                        return 1;
                    }
                }
            }
        } else {
            operands.push(a.clone());
        }
    }
    let input = operands.first().cloned().unwrap_or_else(|| "-".to_string());
    let output_file = operands.get(1).cloned();
    let data = match read_text(ctx, &input) {
        Ok(d) => String::from_utf8_lossy(&d).into_owned(),
        Err(e) => {
            ctx.err_line("uniq", &e);
            return 1;
        }
    };
    let mut out = String::new();
    if !data.is_empty() {
        let trailing = data.ends_with('\n');
        let body = if trailing {
            &data[..data.len() - 1]
        } else {
            &data[..]
        };
        let lines: Vec<&str> = body.split('\n').collect();
        let mut i = 0;
        while i < lines.len() {
            let mut j = i + 1;
            while j < lines.len() && lines[j] == lines[i] {
                j += 1;
            }
            let n = j - i;
            let show = if only_dup && only_unique {
                false
            } else if only_dup {
                n > 1
            } else if only_unique {
                n == 1
            } else {
                true
            };
            if show {
                if count {
                    out.push_str(&format!("{:>7} ", n));
                }
                out.push_str(lines[i]);
                out.push('\n');
            }
            i = j;
        }
    }
    if let Some(f) = output_file {
        if let Err(e) = fs::write(ctx.path(&f), out.as_bytes()) {
            ctx.err_line("uniq", &format!("{f}: {}", err_text(&e)));
            return 1;
        }
    } else {
        ctx.out_str(&out);
    }
    0
}

// ---------------------------------------------------------------------------
// seq / expr
// ---------------------------------------------------------------------------

pub fn seq(args: &[String], ctx: &mut Ctx) -> i32 {
    let mut sep = "\n".to_string();
    let mut equal_width = false;
    let mut nums: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-s" || a == "--separator" {
            i += 1;
            if let Some(v) = args.get(i) {
                sep = v.clone();
            } else {
                ctx.err_line("seq", "option requires an argument -- 's'");
                return 1;
            }
        } else if let Some(v) = a.strip_prefix("-s") {
            sep = v.to_string();
        } else if a == "-w" || a == "--equal-width" {
            equal_width = true;
        } else if a.starts_with('-') && a.len() > 1 && a.parse::<f64>().is_err() {
            ctx.err_line("seq", &format!("invalid option -- '{a}'"));
            return 1;
        } else {
            nums.push(args[i].clone());
        }
        i += 1;
    }
    if nums.is_empty() || nums.len() > 3 {
        ctx.err_line("seq", "usage: seq [-w] [-s SEP] [first] [incr] last");
        return 1;
    }
    let (first_s, step_s, last_s) = match nums.len() {
        1 => ("1".to_string(), "1".to_string(), nums[0].clone()),
        2 => (nums[0].clone(), "1".to_string(), nums[1].clone()),
        _ => (nums[0].clone(), nums[1].clone(), nums[2].clone()),
    };
    let all_int = |s: &str| -> bool {
        let t = s
            .strip_prefix('-')
            .or_else(|| s.strip_prefix('+'))
            .unwrap_or(s);
        !t.is_empty() && t.chars().all(|c| c.is_ascii_digit())
    };
    if all_int(&first_s) && all_int(&step_s) && all_int(&last_s) {
        let (Ok(first), Ok(step), Ok(last)) = (
            first_s.parse::<i64>(),
            step_s.parse::<i64>(),
            last_s.parse::<i64>(),
        ) else {
            ctx.err_line("seq", "invalid number");
            return 1;
        };
        if step == 0 {
            ctx.err_line("seq", "zero increment");
            return 1;
        }
        let width = if equal_width {
            first
                .abs()
                .to_string()
                .len()
                .max(last.abs().to_string().len())
        } else {
            0
        };
        let mut vals: Vec<String> = Vec::new();
        let mut cur = first;
        let mut guard = 0usize;
        while (step > 0 && cur <= last) || (step < 0 && cur >= last) {
            vals.push(if width > 0 {
                let neg = cur < 0;
                let digits = cur.abs().to_string();
                let pad = width.saturating_sub(digits.len());
                format!(
                    "{}{}{}",
                    if neg { "-" } else { "" },
                    "0".repeat(pad),
                    digits
                )
            } else {
                cur.to_string()
            });
            match cur.checked_add(step) {
                Some(n) => cur = n,
                None => break,
            }
            guard += 1;
            if guard > 2_000_000 {
                break;
            }
        }
        ctx.out_str(&vals.join(&sep));
        if !vals.is_empty() {
            ctx.out_str("\n");
        }
        return 0;
    }
    let (Ok(first), Ok(step), Ok(last)) = (
        first_s.parse::<f64>(),
        step_s.parse::<f64>(),
        last_s.parse::<f64>(),
    ) else {
        ctx.err_line("seq", "invalid number");
        return 1;
    };
    if step == 0.0 {
        ctx.err_line("seq", "zero increment");
        return 1;
    }
    let mut vals: Vec<String> = Vec::new();
    let mut cur = first;
    let mut guard = 0usize;
    while (step > 0.0 && cur <= last + 1e-12) || (step < 0.0 && cur >= last - 1e-12) {
        vals.push(format!("{cur}"));
        cur += step;
        guard += 1;
        if guard > 2_000_000 {
            break;
        }
    }
    ctx.out_str(&vals.join(&sep));
    if !vals.is_empty() {
        ctx.out_str("\n");
    }
    0
}

#[derive(Clone, Debug)]
enum ExprVal {
    Int(i64),
    Str(String),
}

impl ExprVal {
    fn to_string_val(&self) -> String {
        match self {
            ExprVal::Int(n) => n.to_string(),
            ExprVal::Str(s) => s.clone(),
        }
    }
    fn to_int(&self) -> Result<i64, String> {
        match self {
            ExprVal::Int(n) => Ok(*n),
            ExprVal::Str(s) => s
                .trim()
                .parse::<i64>()
                .map_err(|_| format!("non-integer argument: {s}")),
        }
    }
    fn truthy(&self) -> bool {
        match self {
            ExprVal::Int(n) => *n != 0,
            ExprVal::Str(s) => !s.is_empty() && s != "0",
        }
    }
}

struct ExprParser<'a> {
    toks: &'a [String],
    pos: usize,
}

impl<'a> ExprParser<'a> {
    fn peek(&self) -> Option<&str> {
        self.toks.get(self.pos).map(String::as_str)
    }
    fn take(&mut self) -> Option<String> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }
    fn parse_or(&mut self) -> Result<ExprVal, String> {
        let mut left = self.parse_and()?;
        while self.peek() == Some("|") {
            self.take();
            let right = self.parse_and()?;
            let either = left.truthy() || right.truthy();
            left = if !left.truthy() { right } else { left };
            if !either {
                left = ExprVal::Int(0);
            }
        }
        Ok(left)
    }
    fn parse_and(&mut self) -> Result<ExprVal, String> {
        let mut left = self.parse_cmp()?;
        while self.peek() == Some("&") {
            self.take();
            let right = self.parse_cmp()?;
            left = if left.truthy() && right.truthy() {
                left
            } else {
                ExprVal::Int(0)
            };
        }
        Ok(left)
    }
    fn parse_cmp(&mut self) -> Result<ExprVal, String> {
        let left = self.parse_add()?;
        let Some(op) = self.peek() else {
            return Ok(left);
        };
        if !matches!(op, "=" | "==" | "!=" | "<" | "<=" | ">" | ">=") {
            return Ok(left);
        }
        let op = self.take().unwrap();
        let right = self.parse_add()?;
        let li = left.to_int();
        let ri = right.to_int();
        let ord = match (li, ri) {
            (Ok(a), Ok(b)) => a.cmp(&b),
            _ => left.to_string_val().cmp(&right.to_string_val()),
        };
        let res = match op.as_str() {
            "=" | "==" => ord == std::cmp::Ordering::Equal,
            "!=" => ord != std::cmp::Ordering::Equal,
            "<" => ord == std::cmp::Ordering::Less,
            "<=" => ord != std::cmp::Ordering::Greater,
            ">" => ord == std::cmp::Ordering::Greater,
            ">=" => ord != std::cmp::Ordering::Less,
            _ => false,
        };
        Ok(ExprVal::Int(i64::from(res)))
    }
    fn parse_add(&mut self) -> Result<ExprVal, String> {
        let mut left = self.parse_mul()?;
        while let Some(op) = self.peek() {
            if op != "+" && op != "-" {
                break;
            }
            let op = self.take().unwrap();
            let right = self.parse_mul()?;
            let a = left.to_int()?;
            let b = right.to_int()?;
            left = ExprVal::Int(if op == "+" { a + b } else { a - b });
        }
        Ok(left)
    }
    fn parse_mul(&mut self) -> Result<ExprVal, String> {
        let mut left = self.parse_primary()?;
        while let Some(op) = self.peek() {
            if !matches!(op, "*" | "/" | "%") {
                break;
            }
            let op = self.take().unwrap();
            let right = self.parse_primary()?;
            let a = left.to_int()?;
            let b = right.to_int()?;
            if (op == "/" || op == "%") && b == 0 {
                return Err("division by zero".to_string());
            }
            left = ExprVal::Int(match op.as_str() {
                "*" => a * b,
                "/" => a / b,
                _ => a % b,
            });
        }
        Ok(left)
    }
    fn parse_primary(&mut self) -> Result<ExprVal, String> {
        let Some(tok) = self.take() else {
            return Err("syntax error".to_string());
        };
        match tok.as_str() {
            "(" => {
                let v = self.parse_or()?;
                match self.take() {
                    Some(t) if t == ")" => Ok(v),
                    _ => Err("syntax error: missing ')'".to_string()),
                }
            }
            "length" => {
                let v = self.parse_primary()?;
                Ok(ExprVal::Int(v.to_string_val().chars().count() as i64))
            }
            t => {
                if let Ok(n) = t.parse::<i64>() {
                    Ok(ExprVal::Int(n))
                } else {
                    Ok(ExprVal::Str(t.to_string()))
                }
            }
        }
    }
}

pub fn expr(args: &[String], ctx: &mut Ctx) -> i32 {
    if args.is_empty() {
        ctx.err_line("expr", "missing operand");
        return 2;
    }
    let mut p = ExprParser { toks: args, pos: 0 };
    match p.parse_or() {
        Ok(v) => {
            if p.pos < args.len() {
                ctx.err_line("expr", "syntax error");
                return 2;
            }
            let out = v.to_string_val();
            ctx.out_str(&out);
            ctx.out_str("\n");
            if !v.truthy() {
                1
            } else {
                0
            }
        }
        Err(e) => {
            ctx.err_line("expr", &e);
            2
        }
    }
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

    fn run_in(args: &[&str], dir: &std::path::Path) -> (i32, String, String) {
        let mut ctx = Ctx::for_test(dir);
        let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let code = crate::dispatch(&argv, &mut ctx);
        (code, ctx.stdout_lossy(), ctx.stderr_lossy())
    }

    #[test]
    fn echo_options() {
        assert_eq!(run(&["echo", "a", "b"], "").1, "a b\n");
        assert_eq!(run(&["echo", "-n", "a"], "").1, "a");
        assert_eq!(run(&["echo", "-e", "a\\nb\\tc"], "").1, "a\nb\tc\n");
        assert_eq!(run(&["echo", "-e", "a\\cb"], "").1, "a");
        assert_eq!(run(&["echo", "-E", "a\\nb"], "").1, "a\\nb\n");
    }

    #[test]
    fn printf_formats() {
        assert_eq!(run(&["printf", "%s-%d\\n", "x", "42"], "").1, "x-42\n");
        assert_eq!(
            run(&["printf", "%05d|%-4s|%x\\n", "7", "ab", "255"], "").1,
            "00007|ab  |ff\n"
        );
        assert_eq!(run(&["printf", "%s,", "a", "b", "c"], "").1, "a,b,c,");
        assert_eq!(run(&["printf", "%s\\n"], "").1, "\n");
        assert_eq!(run(&["printf", "100%%\\n"], "").1, "100%\n");
        assert_eq!(run(&["printf", "a\\tb\\n"], "").1, "a\tb\n");
    }

    #[test]
    fn translate_bre_examples() {
        assert_eq!(
            translate_bre(".*UserInfo{\\([0-9]*\\):\\([^:]*\\):.*"),
            ".*UserInfo\\{\\([0-9]*\\):\\([^:]*\\):.*"
                .replace("\\(", "(")
                .replace("\\)", ")")
        );
        assert!(build_regex("^version=", false, false, false)
            .unwrap()
            .is_match("version=x"));
        assert!(build_regex("a\\+b", false, false, false)
            .unwrap()
            .is_match("aaab"));
        assert!(!build_regex("a+b", false, false, false)
            .unwrap()
            .is_match("aaab"));
        assert!(build_regex("a+b", false, false, false)
            .unwrap()
            .is_match("a+b"));
    }

    #[test]
    fn grep_basic_and_options() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("f.txt"), "alpha\nbeta\ngamma\nbeta2\n").unwrap();
        let (c, out, _) = run_in(&["grep", "beta", "f.txt"], d.path());
        assert_eq!((c, out.as_str()), (0, "beta\nbeta2\n"));
        let (c, out, _) = run_in(&["grep", "-c", "a", "f.txt"], d.path());
        assert_eq!((c, out.as_str()), (0, "4\n"));
        let (c, out, _) = run_in(&["grep", "-n", "-m1", "^beta", "f.txt"], d.path());
        assert_eq!((c, out.as_str()), (0, "2:beta\n"));
        let (c, out, _) = run_in(&["grep", "-v", "beta", "f.txt"], d.path());
        assert_eq!((c, out.as_str()), (0, "alpha\ngamma\n"));
        let (c, out, _) = run_in(&["grep", "-q", "zzz", "f.txt"], d.path());
        assert_eq!((c, out.as_str()), (1, ""));
        let (c, out, _) = run_in(&["grep", "-m1", "^version=", "f.txt"], d.path());
        assert_eq!((c, out.as_str()), (1, ""));
        fs::write(d.path().join("p.txt"), "version=v7.1.6\nx=1\n").unwrap();
        let (c, out, _) = run_in(&["grep", "-m1", "^version=", "p.txt"], d.path());
        assert_eq!((c, out.as_str()), (0, "version=v7.1.6\n"));
    }

    #[test]
    fn grep_multiple_files_and_recursive() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("sub")).unwrap();
        fs::write(d.path().join("a.txt"), "match one\nnone\n").unwrap();
        fs::write(d.path().join("sub/b.txt"), "also match\n").unwrap();
        let (c, out, _) = run_in(&["grep", "match", "a.txt", "sub/b.txt"], d.path());
        assert_eq!(c, 0);
        assert_eq!(out, "a.txt:match one\nsub/b.txt:also match\n");
        let (c, out, _) = run_in(&["grep", "-r", "match", "."], d.path());
        assert_eq!(c, 0);
        assert!(out.contains("./a.txt:match one"), "{out}");
        assert!(out.contains("./sub/b.txt:also match"), "{out}");
        let (c, out, _) = run_in(&["grep", "-il", "MATCH", "a.txt", "sub/b.txt"], d.path());
        assert_eq!(c, 0);
        assert_eq!(out, "a.txt\nsub/b.txt\n");
    }

    #[test]
    fn grep_patterns_from_pm_list_users() {
        // Exact command shape used by excludeapps: sed -n 's/.../\1 \2/p'
        let input = "Users:\n\tUserInfo{0:Owner:c13} running\n\tUserInfo{10:Work:ce0}\n";
        let (c, out, _) = run(
            &[
                "sed",
                "-n",
                "s/.*UserInfo{\\([0-9]*\\):\\([^:]*\\):.*/\\1 \\2/p",
            ],
            input,
        );
        assert_eq!(c, 0);
        assert_eq!(out, "0 Owner\n10 Work\n");
    }

    #[test]
    fn grep_bre_and_ere() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("f"), "abc\naxc\na.c\na+c\n").unwrap();
        let (_, out, _) = run_in(&["grep", "a.c", "f"], d.path());
        assert_eq!(out, "abc\naxc\na.c\na+c\n");
        let (_, out, _) = run_in(&["grep", "a\\.c", "f"], d.path());
        assert_eq!(out, "a.c\n");
        let (_, out, _) = run_in(&["egrep", "a(x|\\+)c", "f"], d.path());
        assert_eq!(out, "axc\na+c\n");
        let (_, out, _) = run_in(&["grep", "-F", "a+c", "f"], d.path());
        assert_eq!(out, "a+c\n");
        let (_, out, _) = run_in(&["grep", "-w", "abc", "f"], d.path());
        assert_eq!(out, "abc\n");
    }

    #[test]
    fn sed_substitute_and_flags() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("p"), "version=v7.1.6\nversionCode=251\n").unwrap();
        let (c, out, _) = run_in(&["sed", "-n", "s/^version=//p", "p"], d.path());
        assert_eq!((c, out.as_str()), (0, "v7.1.6\n"));
        let (_, out, _) = run_in(&["sed", "-n", "s/^versionCode=//p", "p"], d.path());
        assert_eq!(out, "251\n");
        let (_, out, _) = run(&["sed", "-E", "s/^([^ ]+).*/\\1/"], "v7.1.6 extra\n");
        assert_eq!(out, "v7.1.6\n");
        let (_, out, _) = run(&["sed", "s/a/b/g"], "banana\n");
        assert_eq!(out, "bbnbnb\n");
        let (_, out, _) = run(&["sed", "s/\\(b\\)a/\\1-&/"], "banana\n");
        assert_eq!(out, "b-banana\n");
        let (_, out, _) = run(&["sed", "-n", "2p"], "one\ntwo\nthree\n");
        assert_eq!(out, "two\n");
        let (_, out, _) = run(&["sed", "2d"], "one\ntwo\nthree\n");
        assert_eq!(out, "one\nthree\n");
        let (_, out, _) = run(
            &["sed", "s|^description=.*|description=Stub|"],
            "id=x\ndescription=Old\n",
        );
        assert_eq!(out, "id=x\ndescription=Stub\n");
    }

    #[test]
    fn sed_in_place() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("f"), "a\nb\n").unwrap();
        let (c, _, _) = run_in(&["sed", "-i", "s/a/A/", "f"], d.path());
        assert_eq!(c, 0);
        assert_eq!(fs::read_to_string(d.path().join("f")).unwrap(), "A\nb\n");
        let (c, _, _) = run_in(&["sed", "-i.bak", "s/b/B/", "f"], d.path());
        assert_eq!(c, 0);
        assert_eq!(fs::read_to_string(d.path().join("f")).unwrap(), "A\nB\n");
        assert_eq!(
            fs::read_to_string(d.path().join("f.bak")).unwrap(),
            "A\nb\n"
        );
    }

    #[test]
    fn awk_subset() {
        let (c, out, _) = run(&["awk", "{print $2}"], "a b c\nd e f\n");
        assert_eq!((c, out.as_str()), (0, "b\ne\n"));
        let (c, out, _) = run(
            &["awk", "-F:", "{print $1, $3}"],
            "root:x:0:0\nuser:x:1000\n",
        );
        assert_eq!((c, out.as_str()), (0, "root 0\nuser 1000\n"));
        let (c, out, _) = run(&["awk", "$1 == \"b\" {print $2}"], "a 1\nb 2\nc 3\n");
        assert_eq!((c, out.as_str()), (0, "2\n"));
        let (c, out, _) = run(&["awk", "END {print NR}"], "a\nb\nc\n");
        assert_eq!((c, out.as_str()), (0, "3\n"));
        let (c, out, _) = run(&["awk", "/^b/ {print}"], "a\nb1\nb2\n");
        assert_eq!((c, out.as_str()), (0, "b1\nb2\n"));
        let (c, out, _) = run(&["awk", "{print NF}"], "a b\nc d e\n");
        assert_eq!((c, out.as_str()), (0, "2\n3\n"));
        assert!(awk_run(
            &["BEGIN {for (i=0;i<3;i++) print i}".to_string()],
            &mut Ctx::for_test(".")
        )
        .is_err());
    }

    #[test]
    fn tr_cases() {
        assert_eq!(run(&["tr", "-d", "\\r"], "a\r\nb\r\n").1, "a\nb\n");
        assert_eq!(run(&["tr", " /&", "_"], "a b/c&d").1, "a_b_c_d");
        assert_eq!(run(&["tr", "-d", "[:space:]"], "a b\tc\n").1, "abc");
        assert_eq!(run(&["tr", "a-z", "A-Z"], "abcXYZ").1, "ABCXYZ");
        assert_eq!(run(&["tr", "-s", "a"], "baaab").1, "bab");
        let (c, out, _) = run(&["tr", "-d", " "], "a b\n");
        assert_eq!((c, out.as_str()), (0, "ab\n"));
    }

    #[test]
    fn cut_cases() {
        assert_eq!(run(&["cut", "-d:", "-f2"], "a:b:c\nx:y\n").1, "b\ny\n");
        assert_eq!(run(&["cut", "-d:", "-f2-"], "a:b:c\n").1, "b:c\n");
        assert_eq!(
            run(&["cut", "-d=", "-f2-"], "version=v7.1.6\n").1,
            "v7.1.6\n"
        );
        assert_eq!(run(&["cut", "-d", " ", "-f1"], "abc def\n").1, "abc\n");
        assert_eq!(run(&["cut", "-c", "1-3"], "abcdef\nxy\n").1, "abc\nxy\n");
        assert_eq!(run(&["cut", "-d:", "-f1,3"], "a:b:c:d\n").1, "a:c\n");
        assert_eq!(run(&["cut", "-d:", "-s", "-f1"], "nodelim\n").1, "");
        assert_eq!(run(&["cut", "-d:", "-f1"], "nodelim\n").1, "nodelim\n");
    }

    #[test]
    fn sort_and_uniq() {
        assert_eq!(run(&["sort"], "b\na\nc\n").1, "a\nb\nc\n");
        assert_eq!(run(&["sort", "-r"], "b\na\nc\n").1, "c\nb\na\n");
        assert_eq!(run(&["sort", "-n"], "10\n2\n1\n").1, "1\n2\n10\n");
        assert_eq!(run(&["sort", "-u"], "b\na\nb\n").1, "a\nb\n");
        assert_eq!(run(&["uniq"], "a\na\nb\na\n").1, "a\nb\na\n");
        assert_eq!(
            run(&["uniq", "-c"], "a\na\nb\n").1,
            "      2 a\n      1 b\n"
        );
        assert_eq!(run(&["uniq", "-d"], "a\na\nb\n").1, "a\n");
        assert_eq!(run(&["uniq", "-u"], "a\na\nb\n").1, "b\n");
    }

    #[test]
    fn seq_and_expr() {
        assert_eq!(run(&["seq", "3"], "").1, "1\n2\n3\n");
        assert_eq!(run(&["seq", "2", "4"], "").1, "2\n3\n4\n");
        assert_eq!(run(&["seq", "1", "2", "5"], "").1, "1\n3\n5\n");
        assert_eq!(run(&["seq", "-s", ",", "3"], "").1, "1,2,3\n");
        assert_eq!(run(&["seq", "-w", "8", "10"], "").1, "08\n09\n10\n");
        assert_eq!(run(&["expr", "2", "+", "3"], "").1, "5\n");
        let (c, out, _) = run(&["expr", "3", "*", "4"], "");
        assert_eq!((c, out.as_str()), (0, "12\n"));
        assert_eq!(run(&["expr", "1", "=", "1"], "").1, "1\n");
        assert_eq!(run(&["expr", "1", "=", "2"], "").0, 1);
    }
}
