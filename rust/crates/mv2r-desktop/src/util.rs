//! Small filesystem / base64 helpers that mirror the Go standard library
//! behavior used by the desktop code.

use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine as _;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;
use std::sync::Once;

/// Install the ring-backed rustls crypto provider once before any reqwest
/// client is built (the crate uses reqwest's `rustls-no-provider` feature to
/// avoid compiling aws-lc-rs).
#[allow(deprecated)] // ring provider is flagged as lacking post-quantum support
pub fn ensure_tls_provider() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// `os.WriteFile(path, data, mode)`: creates or truncates the file. On Unix
/// the mode is applied when the file is created (existing permissions are
/// kept, like Go).
pub fn write_file_mode(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    let mut f = opts.open(path)?;
    f.write_all(data)
}

/// `os.MkdirAll(path, mode)` with the mode applied to newly created Unix
/// directories (Go applies the umask as usual).
pub fn create_dir_all_mode(path: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(mode)
            .create(path)
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        std::fs::create_dir_all(path)
    }
}

/// Go's non-strict standard base64 (trailing unused bits are ignored unless
/// `Strict()` is enabled; padding is required).
const GO_STD_B64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);

/// Go's non-strict raw standard base64 (no padding).
const GO_RAW_STD_B64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone),
);

/// Base64 standard alphabet, ignoring CR/LF like Go's `base64.StdEncoding`.
/// Errors use Go's `illegal base64 data at input byte N` wording.
pub fn b64_std_decode(s: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = s.chars().filter(|&c| c != '\r' && c != '\n').collect();
    GO_STD_B64
        .decode(cleaned.as_bytes())
        .map_err(|e| go_b64_error(&e, cleaned.len()))
}

fn go_b64_error(e: &base64::DecodeError, len: usize) -> String {
    let offset = match e {
        base64::DecodeError::InvalidByte(offset, _) => *offset,
        base64::DecodeError::InvalidLastSymbol(offset, _) => *offset,
        base64::DecodeError::InvalidLength(_) => len,
        base64::DecodeError::InvalidPadding => {
            let rem = len % 4;
            if rem == 0 {
                len.saturating_sub(1)
            } else {
                len - rem
            }
        }
    };
    format!("illegal base64 data at input byte {offset}")
}

pub fn b64_std_encode(data: &[u8]) -> String {
    GO_STD_B64.encode(data)
}

/// Raw standard base64 (no padding), as used by `subNodes`.
pub fn b64_raw_std_decode(s: &str) -> Result<Vec<u8>, String> {
    GO_RAW_STD_B64
        .decode(s.as_bytes())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_std_ignores_newlines_and_requires_padding() {
        assert_eq!(b64_std_decode("aGVs\r\nbG8=").unwrap(), b"hello");
        assert_eq!(
            b64_std_decode("aGVsbG8").unwrap_err(),
            "illegal base64 data at input byte 4"
        );
        assert_eq!(
            b64_std_decode("!!!").unwrap_err(),
            "illegal base64 data at input byte 0"
        );
        // Non-strict trailing bits are accepted, like Go's default encoding.
        assert_eq!(b64_std_decode("aGVsbG9=").unwrap(), b"hello");
        assert_eq!(b64_std_encode(b"hello"), "aGVsbG8=");
    }

    #[test]
    fn raw_std_decode_has_no_padding() {
        assert_eq!(b64_raw_std_decode("aGVsbG8").unwrap(), b"hello");
        assert!(b64_raw_std_decode("aGVsbG8=").is_err());
    }
}
