//! Port of `SystemDnsServer.java` framing/JSON logic: serves dynamic system
//! DNS server lookups over an inherited stream socket/pipe
//! (`MV_DNS_SYSTEM_FD` in xray-core).
//!
//! Line protocol (ASCII):
//! ```text
//!   request : get SEQ
//!   reply   : SEQ IP1,IP2,...   (empty after SEQ when no usable DNS servers exist)
//!           | SEQ err MESSAGE
//! ```
//! Blank lines are skipped; a line equal to `quit` (case-insensitive, after
//! trimming) ends the loop. Nothing else is logged. The socketpair /
//! fd-passing setup stays platform glue; [`serve_reader`] runs the loop over
//! any `BufRead`/`Write` pair and [`serve_line`] handles one line.

use crate::external_nodes::java_trim;
use std::io::{BufRead, Write};

/// `SystemDnsServer.parseSeq`: sequence token of a request line (already
/// trimmed by the caller). Lines starting with `get` (case-insensitive, first
/// three chars) take the next token after the keyword; anything else takes
/// the first space-separated token. Empty token -> `"0"`.
pub fn parse_seq(req: &str) -> String {
    let bytes = req.as_bytes();
    let starts_with_get = bytes.len() >= 3 && bytes[..3].eq_ignore_ascii_case(b"get");
    if starts_with_get {
        let rest = java_trim(&req[3..]);
        let tok = match rest.find(' ') {
            Some(sp) => &rest[..sp],
            None => rest,
        };
        if tok.is_empty() {
            "0".to_string()
        } else {
            tok.to_string()
        }
    } else {
        let tok = match req.find(' ') {
            Some(sp) => &req[..sp],
            None => req,
        };
        if tok.is_empty() {
            "0".to_string()
        } else {
            tok.to_string()
        }
    }
}

/// Joins DNS server strings the way `serveStream` does: each entry coerced to
/// text, trimmed, empty entries skipped, comma separated.
pub fn join_servers<I, S>(servers: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut out = String::new();
    for s in servers {
        let ip = java_trim(s.as_ref());
        if ip.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(ip);
    }
    out
}

/// The reply line (without `\n`) for a parsed sequence and a DNS lookup
/// result. `Ok(servers)` -> `"<seq> <joined>"` (trailing space when empty);
/// `Err(class_simple_name)` -> `"<seq> err <class>"`.
pub fn reply_line(seq: &str, result: Result<Vec<String>, &str>) -> String {
    match result {
        Ok(servers) => format!("{seq} {}", join_servers(servers)),
        Err(class) => format!("{seq} err {class}"),
    }
}

/// Handles one raw request line: returns `None` when it is blank or `quit`
/// (the caller stops on `quit`, continues on blank), else the reply including
/// the trailing `\n`.
pub fn serve_line(
    line: &str,
    fetch_dns: &mut dyn FnMut() -> Result<Vec<String>, String>,
) -> LineOutcome {
    let trimmed = java_trim(line);
    if trimmed.is_empty() {
        return LineOutcome::Blank;
    }
    if trimmed.eq_ignore_ascii_case("quit") {
        return LineOutcome::Quit;
    }
    let seq = parse_seq(trimmed);
    let reply = match fetch_dns() {
        Ok(servers) => reply_line(&seq, Ok(servers)),
        Err(class) => reply_line(&seq, Err(&class)),
    };
    LineOutcome::Reply(format!("{reply}\n"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineOutcome {
    Blank,
    Quit,
    Reply(String),
}

/// `SystemDnsServer.serveStream` over any reader/writer: reads lines split on
/// `\n` (a trailing `\r` is stripped, covering CRLF), skips blank lines, stops
/// at `quit`, writes each reply and flushes per line.
pub fn serve_reader<R: BufRead, W: Write>(
    mut reader: R,
    out: &mut W,
    fetch_dns: &mut dyn FnMut() -> Result<Vec<String>, String>,
) -> std::io::Result<()> {
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        if buf.ends_with(b"\n") {
            buf.pop();
            if buf.ends_with(b"\r") {
                buf.pop();
            }
        }
        let line = String::from_utf8_lossy(&buf).into_owned();
        match serve_line(&line, fetch_dns) {
            LineOutcome::Blank => {}
            LineOutcome::Quit => break,
            LineOutcome::Reply(text) => {
                out.write_all(text.as_bytes())?;
                out.flush()?;
            }
        }
    }
    Ok(())
}

/// Convenience for tests: the full output text for an input of lines (each
/// split on `\n`, with optional trailing `\r`).
pub fn serve_text(
    input: &str,
    fetch_dns: &mut dyn FnMut() -> Result<Vec<String>, String>,
) -> String {
    let mut out = Vec::new();
    let _ = serve_reader(input.as_bytes(), &mut out, fetch_dns);
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_seq_rules() {
        assert_eq!(parse_seq("get 5"), "5");
        assert_eq!(parse_seq("GET 42 extra"), "42");
        assert_eq!(parse_seq("Get\t 7"), "7"); // after "get": "\t 7" trimmed -> "7"
        assert_eq!(parse_seq("get"), "0");
        assert_eq!(parse_seq("get   "), "0");
        assert_eq!(parse_seq("get 5 6"), "5");
        assert_eq!(parse_seq("getx 9"), "x"); // regionMatches on "get" + substring(3) = "x 9"
        assert_eq!(parse_seq("getx"), "x"); // substring(3) = "x"
        assert_eq!(parse_seq("ge 9"), "ge"); // shorter than 3 chars: not "get"
        assert_eq!(parse_seq("5"), "5");
        assert_eq!(parse_seq("5 6"), "5");
        assert_eq!(parse_seq(""), "0");
        assert_eq!(parse_seq(" 5"), "0"); // indexOf(' ') == 0 -> empty token
        assert_eq!(parse_seq("get 5 "), "5");
        assert_eq!(parse_seq("quit 1"), "quit");
    }

    #[test]
    fn join_and_reply_lines() {
        assert_eq!(join_servers(Vec::<String>::new()), "");
        assert_eq!(
            join_servers(vec![
                " 1.1.1.1 ",
                "",
                "  ",
                "8.8.8.8",
                "2606:4700:4700::1111"
            ]),
            "1.1.1.1,8.8.8.8,2606:4700:4700::1111"
        );
        assert_eq!(reply_line("5", Ok(vec![])), "5 ");
        assert_eq!(
            reply_line("5", Ok(vec!["1.1.1.1".into(), " 8.8.8.8 ".into()])),
            "5 1.1.1.1,8.8.8.8"
        );
        assert_eq!(
            reply_line("5", Err("SecurityException")),
            "5 err SecurityException"
        );
        assert_eq!(
            reply_line("0", Err("RuntimeException")),
            "0 err RuntimeException"
        );
    }

    #[test]
    fn serve_reader_full_flow() {
        // Each call returns a different outcome: Ok servers, Ok empty, Err, Ok servers.
        let scripted: Vec<Result<Vec<String>, String>> = vec![
            Ok(vec!["1.1.1.1".into(), " 8.8.8.8 ".into()]),
            Ok(vec![]),
            Err("SecurityException".into()),
            Ok(vec!["9.9.9.9".into()]),
        ];
        let mut it = scripted.into_iter();
        let mut fetch = || it.next().unwrap_or(Ok(vec![]));
        let input = "get 1\n\nget 2\r\nGET 3 extra\n  \nQUIT\nget 4\n";
        let out = serve_text(input, &mut fetch);
        assert_eq!(out, "1 1.1.1.1,8.8.8.8\n2 \n3 err SecurityException\n");
        // The last scripted entry was never fetched because QUIT stopped the loop.
        // A line ending in no newline is still processed.
        let mut calls = 0;
        let mut fetch = || {
            calls += 1;
            Ok(vec!["4.4.4.4".to_string()])
        };
        assert_eq!(serve_text("get 9", &mut fetch), "9 4.4.4.4\n");
        assert_eq!(calls, 1);
        // Empty input writes nothing.
        let mut calls = 0;
        assert_eq!(
            serve_text("", &mut || {
                calls += 1;
                Ok(vec![])
            }),
            ""
        );
        assert_eq!(calls, 0);
    }

    #[test]
    fn serve_line_outcomes() {
        let mut never = || -> Result<Vec<String>, String> { unreachable!() };
        assert_eq!(serve_line("   \r", &mut never), LineOutcome::Blank);
        assert_eq!(serve_line("\tquit\n", &mut never), LineOutcome::Quit);
        assert_eq!(serve_line("QuIt", &mut never), LineOutcome::Quit);
        assert_eq!(
            serve_line("get 7", &mut || Ok(vec!["1.1.1.1".into()])),
            LineOutcome::Reply("7 1.1.1.1\n".into())
        );
        assert_eq!(
            serve_line("get 7", &mut || Err("IOException".into())),
            LineOutcome::Reply("7 err IOException\n".into())
        );
    }
}
