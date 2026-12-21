//! Pure logic of `GeoAssets.java`: file-name validation/sanitising and the
//! cheap protobuf header check shared with the external API
//! (`ExternalAssets`).
//!
//! Streaming to the cache, the `place` step (private storage copy or root
//! script through `RootShell`) and the `XRAY_LOCATION_ASSET` directory stay
//! platform glue.

use regex::Regex;
use std::sync::OnceLock;

/// `GeoAssets.MAX_BYTES`.
pub const MAX_BYTES: u64 = 256 * 1024 * 1024;
/// `GeoAssets.MIN_BYTES`.
pub const MIN_BYTES: u64 = 16;
/// `GeoAssets.NAME_RE`: a bare file name ending in `.dat`.
pub const NAME_RE: &str = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.dat$";

pub fn name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(NAME_RE).expect("valid NAME_RE"))
}

/// `GeoAssets.sanitize`: last path segment reduced to the characters
/// [`NAME_RE`] allows.
pub fn sanitize(display: Option<&str>) -> String {
    let Some(display) = display else {
        return String::new();
    };
    let last = match display.rfind(['/', '\\']) {
        Some(i) => &display[i + 1..],
        None => display,
    };
    let mut out = String::with_capacity(last.len());
    for c in last.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    out
}

/// `GeoAssets.validate`: `total` bytes, first byte `first` (or `None` for an
/// empty stream). Returns the user-visible error text or `None` when valid.
pub fn validate(total: u64, first: Option<u8>) -> Option<&'static str> {
    if total < MIN_BYTES {
        return Some("file is empty or too small");
    }
    if first != Some(0x0A) {
        return Some("not a geoip/geosite database (unexpected file header)");
    }
    None
}

/// The name check of `GeoAssets.install`.
pub fn invalid_name_error(name: Option<&str>) -> Option<&'static str> {
    match name {
        Some(n) if name_re().is_match(n) => None,
        _ => Some("invalid file name (letters, digits, . _ - only, must end in .dat)"),
    }
}

/// The size-limit error text of `GeoAssets.install`.
pub fn too_large_error() -> String {
    format!("file is too large (limit {} MB)", MAX_BYTES >> 20)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_keeps_last_segment_and_safe_chars() {
        assert_eq!(sanitize(None), "");
        assert_eq!(sanitize(Some("geoip.dat")), "geoip.dat");
        assert_eq!(
            sanitize(Some("C:\\Users\\x\\my geo(1).dat")),
            "my_geo_1_.dat"
        );
        assert_eq!(
            sanitize(Some("/storage/emulated/0/Download/ext:foo.dat")),
            "ext_foo.dat"
        );
        assert_eq!(sanitize(Some("dir/")), "");
        assert_eq!(sanitize(Some("a/b\\c")), "c");
    }

    #[test]
    fn name_rules_match_geo_assets() {
        assert_eq!(invalid_name_error(Some("geoip.dat")), None);
        assert_eq!(invalid_name_error(Some("a.dat")), None);
        assert_eq!(invalid_name_error(Some("A1._-.dat")), None);
        for bad in [
            None,
            Some(""),
            Some(".dat"),
            Some("-a.dat"),
            Some("a.txt"),
            Some("a.dat "),
            Some("dir/a.dat"),
            Some("a b.dat"),
            Some(&format!("{}.dat", "a".repeat(65))),
        ] {
            assert_eq!(
                invalid_name_error(bad),
                Some("invalid file name (letters, digits, . _ - only, must end in .dat)"),
                "{bad:?}"
            );
        }
        // NAME_RE allows 1 + 63 = 64 base characters before ".dat".
        assert!(invalid_name_error(Some(&format!("{}.dat", "a".repeat(64)))).is_none());
        assert_eq!(too_large_error(), "file is too large (limit 256 MB)");
    }

    #[test]
    fn validate_checks_size_and_protobuf_header() {
        assert_eq!(validate(15, Some(0x0A)), Some("file is empty or too small"));
        assert_eq!(validate(0, None), Some("file is empty or too small"));
        assert_eq!(validate(15, None), Some("file is empty or too small"));
        assert_eq!(
            validate(16, Some(b'<')),
            Some("not a geoip/geosite database (unexpected file header)")
        );
        assert_eq!(
            validate(1000, None),
            Some("not a geoip/geosite database (unexpected file header)")
        );
        assert_eq!(validate(16, Some(0x0A)), None);
        assert_eq!(validate(MAX_BYTES, Some(0x0A)), None);
    }
}
