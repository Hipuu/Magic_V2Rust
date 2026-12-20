//! `xhuskydg_helper` multi-call binary entry point.
//!
//! Dispatches to the ported applets with the same names, argv semantics,
//! usage text and exit codes as `native/jni/main.cpp`.

use std::io::Write;

fn main() {
    let argv: Vec<String> = std::env::args_os()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    let mut out = mv2r_helper::applets::Output::new();
    let rc = mv2r_helper::applets::dispatch(&argv, &mut out);
    if !out.stdout.is_empty() {
        let mut stdout = std::io::stdout();
        let _ = stdout.write_all(&out.stdout);
        let _ = stdout.flush();
    }
    if !out.stderr.is_empty() {
        let mut stderr = std::io::stderr();
        let _ = stderr.write_all(&out.stderr);
        let _ = stderr.flush();
    }
    std::process::exit(rc);
}
