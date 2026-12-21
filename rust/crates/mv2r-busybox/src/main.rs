//! `busybox` / `libbusybox.so` multi-call entry point.
//!
//! Applets are selected by the basename of `argv[0]` (the applet symlinks the
//! app places in the module `bin/` dir) or by `busybox <applet> [args...]`.

use std::io::Write;

fn main() {
    let argv: Vec<String> = std::env::args_os()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    let mut ctx = mv2r_busybox::Ctx::real();
    let code = mv2r_busybox::dispatch(&argv, &mut ctx);
    ctx.flush();
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    std::process::exit(code);
}
