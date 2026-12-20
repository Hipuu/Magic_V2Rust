//! In-memory log ring buffer (`ring` in engine.go).
//!
//! Output is appended verbatim; when it grows beyond 512 KiB it is trimmed to
//! the last 256 KiB, matching the Go implementation. `tail` keeps Go's
//! `strings.SplitAfter(s, "\n")` quirks (including the trailing empty element
//! and the fact that a buffer without a trailing newline returns everything
//! when one line is requested).

use std::io::Write;
use std::sync::Mutex;

const MAX_BYTES: usize = 512 << 10;
const KEEP_BYTES: usize = 256 << 10;

#[derive(Debug, Default)]
pub struct Ring {
    buf: Mutex<Vec<u8>>,
}

impl Ring {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn write(&self, p: &[u8]) -> usize {
        let mut b = self.buf.lock().unwrap_or_else(|e| e.into_inner());
        b.extend_from_slice(p);
        if b.len() > MAX_BYTES {
            let start = b.len() - KEEP_BYTES;
            b.drain(..start);
        }
        p.len()
    }

    pub fn tail(&self, n: usize) -> String {
        let b = self.buf.lock().unwrap_or_else(|e| e.into_inner());
        let text = String::from_utf8_lossy(&b);
        split_after_tail(&text, n)
    }

    pub fn clear(&self) {
        let mut b = self.buf.lock().unwrap_or_else(|e| e.into_inner());
        b.clear();
    }

    pub fn len(&self) -> usize {
        self.buf.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Write for Ring {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        Ok(Ring::write(self, buf))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Go's `strings.SplitAfter(s, "\n")` followed by keeping the last `n+1`
/// elements when the slice is longer than that, joined back together.
pub fn split_after_tail(s: &str, n: usize) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find('\n') {
        parts.push(&rest[..i + 1]);
        rest = &rest[i + 1..];
    }
    parts.push(rest);
    let keep = n.saturating_add(1);
    if parts.len() > keep {
        let start = parts.len() - keep;
        parts[start..].concat()
    } else {
        parts.concat()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_and_returns_all_small_output() {
        let r = Ring::new();
        r.write(b"line1\n");
        r.write(b"line2\n");
        assert_eq!(r.tail(200), "line1\nline2\n");
        assert_eq!(r.len(), 12);
    }

    #[test]
    fn tail_matches_go_split_after_quirks() {
        let r = Ring::new();
        r.write(b"a\nb\nc\n");
        // SplitAfter("a\nb\nc\n", "\n") = ["a\n","b\n","c\n",""].
        assert_eq!(r.tail(1), "c\n");
        assert_eq!(r.tail(2), "b\nc\n");
        assert_eq!(r.tail(3), "a\nb\nc\n");
        assert_eq!(r.tail(10), "a\nb\nc\n");
        // n=0 keeps the last n+1=1 element, which is the trailing empty one.
        assert_eq!(r.tail(0), "");

        let r = Ring::new();
        r.write(b"a\nb");
        // SplitAfter("a\nb", "\n") = ["a\n","b"], length 2 is not > 1+1.
        assert_eq!(r.tail(1), "a\nb");
        assert_eq!(r.tail(2), "a\nb");
    }

    #[test]
    fn tail_of_empty_and_single_line() {
        let r = Ring::new();
        assert_eq!(r.tail(5), "");
        r.write(b"only");
        assert_eq!(r.tail(5), "only");
        r.write(b"\n");
        assert_eq!(r.tail(5), "only\n");
        assert_eq!(r.tail(1), "only\n");
    }

    #[test]
    fn trims_to_last_256k_after_exceeding_512k() {
        let r = Ring::new();
        let chunk = vec![b'x'; 300 << 10];
        r.write(&chunk);
        assert_eq!(r.len(), 300 << 10);
        r.write(&chunk); // 600 KiB > 512 KiB -> last 256 KiB
        assert_eq!(r.len(), 256 << 10);
        r.write(b"tail");
        assert_eq!(r.len(), (256 << 10) + 4);
        assert!(r.tail(1).ends_with("tail"));
    }

    #[test]
    fn clear_empties_buffer() {
        let r = Ring::new();
        r.write(b"a\n");
        r.clear();
        assert!(r.is_empty());
        assert_eq!(r.tail(10), "");
    }

    #[test]
    fn invalid_utf8_is_replaced_lossily() {
        let r = Ring::new();
        r.write(&[b'a', 0xff, b'\n']);
        assert_eq!(r.tail(5), "a\u{fffd}\n");
    }
}
