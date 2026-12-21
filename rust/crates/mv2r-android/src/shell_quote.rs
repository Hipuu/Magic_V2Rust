//! `RootShell.sq`: POSIX single-quote escaping used by the root scripts the
//! app builds (`LogExporter`, `NonRootEnv`, `GeoAssets`).

/// Wraps `s` in single quotes, replacing each `'` with `'\''`.
pub fn sq(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sq_matches_root_shell() {
        assert_eq!(sq("plain"), "'plain'");
        assert_eq!(sq(""), "''");
        assert_eq!(sq("a'b"), "'a'\\''b'");
        assert_eq!(sq("it's a 'test'"), "'it'\\''s a '\\''test'\\'''");
        assert_eq!(sq("$HOME; rm -rf /"), "'$HOME; rm -rf /'");
    }
}
