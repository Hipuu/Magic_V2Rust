//! Address, prefix, interface-string and MAC helpers matching the C engine's
//! `inet_pton` / `inet_ntop` / `parse_cidr` / `parse_mac` behavior.

use super::errno::EINVAL;
use super::wire::IFNAMSIZ;
use super::Family;

/// Mimics `snprintf(dst, cap, "%s", src)`: at most `cap - 1` bytes copied.
pub(crate) fn c_trunc(text: &str, cap: usize) -> String {
    if cap == 0 {
        return String::new();
    }
    let bytes = text.as_bytes();
    let n = bytes.len().min(cap - 1);
    String::from_utf8_lossy(&bytes[..n]).into_owned()
}

/// Mimics C `atoi` for the CIDR prefix length (whitespace, optional sign,
/// leading digits, 0 when there are no digits). Values saturate instead of
/// invoking C's undefined overflow behavior.
pub(crate) fn c_atoi(text: &str) -> i32 {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut negative = false;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        negative = bytes[i] == b'-';
        i += 1;
    }
    let mut value: i64 = 0;
    let limit = i64::from(i32::MAX) + 1;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        value = (value * 10 + i64::from(bytes[i] - b'0')).min(limit);
        i += 1;
    }
    if negative {
        -(value as i32)
    } else {
        value as i32
    }
}

fn hex_val(byte: u8) -> Option<u16> {
    match byte {
        b'0'..=b'9' => Some(u16::from(byte - b'0')),
        b'a'..=b'f' => Some(u16::from(byte - b'a') + 10),
        b'A'..=b'F' => Some(u16::from(byte - b'A') + 10),
        _ => None,
    }
}

/// Strict `inet_pton(AF_INET)`: four decimal octets, no leading zeros.
pub(crate) fn parse_ipv4(text: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = text.split('.');
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        let value: u32 = part.parse().ok()?;
        if value > 255 {
            return None;
        }
        *slot = value as u8;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

/// Strict `inet_pton(AF_INET6)`, including `::` compression and a trailing
/// embedded IPv4 address.
pub(crate) fn parse_ipv6(text: &str) -> Option<[u8; 16]> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut work = [0u8; 16];
    let mut n = 0usize;
    let mut i = 0usize;
    let mut compress: Option<usize> = None;

    if bytes.starts_with(b"::") {
        compress = Some(0);
        i = 2;
        if i == bytes.len() {
            return Some([0u8; 16]);
        }
    } else if bytes[0] == b':' {
        return None;
    }

    loop {
        let start = i;
        while i < bytes.len() && bytes[i] != b':' {
            i += 1;
        }
        let token = &text[start..i];
        if token.contains('.') {
            if i != bytes.len() {
                return None;
            }
            let v4 = parse_ipv4(token)?;
            if n + 4 > 16 {
                return None;
            }
            work[n..n + 4].copy_from_slice(&v4);
            n += 4;
            break;
        }
        if token.is_empty() || token.len() > 4 {
            return None;
        }
        let mut value: u16 = 0;
        for &ch in token.as_bytes() {
            value = value.checked_mul(16)?.checked_add(hex_val(ch)?)?;
        }
        if n + 2 > 16 {
            return None;
        }
        work[n] = (value >> 8) as u8;
        work[n + 1] = value as u8;
        n += 2;
        if i == bytes.len() {
            break;
        }
        // bytes[i] == b':'
        i += 1;
        if i < bytes.len() && bytes[i] == b':' {
            if compress.is_some() {
                return None;
            }
            compress = Some(n);
            i += 1;
            if i == bytes.len() {
                break;
            }
        } else if i == bytes.len() {
            return None;
        }
    }

    if let Some(pos) = compress {
        let fill = 16usize.checked_sub(n)?;
        if fill == 0 {
            return None;
        }
        let mut out = [0u8; 16];
        out[..pos].copy_from_slice(&work[..pos]);
        out[pos + fill..pos + fill + (n - pos)].copy_from_slice(&work[pos..n]);
        return Some(out);
    }
    if n != 16 {
        return None;
    }
    Some(work)
}

/// Formats IPv4 bytes as dotted decimal.
pub(crate) fn format_ipv4(bytes: &[u8]) -> String {
    format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3])
}

/// Formats IPv6 bytes the way glibc `inet_ntop(AF_INET6, ...)` does: longest
/// run of at least two zero groups compressed to `::` (leftmost on ties),
/// lowercase hex, and IPv4 dotted notation for `::a.b.c.d` and
/// `::ffff:a.b.c.d`.
pub(crate) fn format_ipv6(bytes: &[u8]) -> String {
    let mut words = [0u16; 8];
    for (i, word) in words.iter_mut().enumerate() {
        *word = (u16::from(bytes[2 * i]) << 8) | u16::from(bytes[2 * i + 1]);
    }
    let mut best_base: Option<usize> = None;
    let mut best_len = 0usize;
    let mut cur_base: Option<usize> = None;
    let mut cur_len = 0usize;
    for (i, &word) in words.iter().enumerate() {
        if word == 0 {
            if cur_base.is_none() {
                cur_base = Some(i);
                cur_len = 1;
            } else {
                cur_len += 1;
            }
        } else if let Some(base) = cur_base.take() {
            if best_base.is_none() || cur_len > best_len {
                best_base = Some(base);
                best_len = cur_len;
            }
            cur_len = 0;
        }
    }
    if let Some(base) = cur_base {
        if best_base.is_none() || cur_len > best_len {
            best_base = Some(base);
            best_len = cur_len;
        }
    }
    if best_len < 2 {
        best_base = None;
    }

    let mut out = String::new();
    for i in 0..8 {
        if let Some(base) = best_base {
            if i >= base && i < base + best_len {
                if i == base {
                    out.push(':');
                }
                continue;
            }
        }
        if i != 0 {
            out.push(':');
        }
        if i == 6
            && best_base == Some(0)
            && (best_len == 6 || (best_len == 5 && words[5] == 0xffff))
        {
            out.push_str(&format_ipv4(&bytes[12..16]));
            break;
        }
        out.push_str(&format!("{:x}", words[i]));
    }
    if let Some(base) = best_base {
        if base + best_len == 8 {
            out.push(':');
        }
    }
    out
}

/// Parses an address for `family` into raw bytes (4 for IPv4, 16 for IPv6).
pub(crate) fn parse_ip(family: Family, text: &str) -> Option<Vec<u8>> {
    match family {
        Family::V4 => parse_ipv4(text).map(|a| a.to_vec()),
        Family::V6 => parse_ipv6(text).map(|a| a.to_vec()),
    }
}

/// Formats raw address bytes for `family`.
pub(crate) fn format_ip(family: Family, bytes: &[u8]) -> String {
    match family {
        Family::V4 => format_ipv4(bytes),
        Family::V6 => format_ipv6(bytes),
    }
}

/// Parses `"addr[/len]"` into `(address, mask)` raw bytes, masking the
/// address with the prefix mask (`parse_cidr` in `ipt.c`).
pub(crate) fn parse_cidr(family: Family, text: &str) -> Result<(Vec<u8>, Vec<u8>), i32> {
    let (alen, max_bits) = match family {
        Family::V4 => (4usize, 32i32),
        Family::V6 => (16usize, 128i32),
    };
    // C copies the spec into char tmp[64] first.
    let tmp = c_trunc(text, 64);
    let (addr_text, plen) = match tmp.find('/') {
        Some(pos) => (&tmp[..pos], c_atoi(&tmp[pos + 1..])),
        None => (tmp.as_str(), max_bits),
    };
    if !(0..=max_bits).contains(&plen) {
        return Err(-EINVAL);
    }
    let addr = match family {
        Family::V4 => parse_ipv4(addr_text).map(|a| a.to_vec()),
        Family::V6 => parse_ipv6(addr_text).map(|a| a.to_vec()),
    }
    .ok_or(-EINVAL)?;
    if addr.len() != alen {
        return Err(-EINVAL);
    }
    let mut mask = vec![0u8; alen];
    for i in 0..plen as usize {
        mask[i / 8] |= 0x80 >> (i % 8);
    }
    let mut masked = addr;
    for i in 0..alen {
        masked[i] &= mask[i];
    }
    Ok((masked, mask))
}

/// Parses a MAC address with the same strictness as C `parse_mac`
/// (`sscanf("%2x:%2x:...")` plus `strlen == 17`).
pub(crate) fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let bytes = text.as_bytes();
    if bytes.len() != 17 {
        return None;
    }
    for (i, &byte) in bytes.iter().enumerate() {
        if i % 3 == 2 {
            if byte != b':' {
                return None;
            }
        } else if hex_val(byte).is_none() {
            return None;
        }
    }
    let mut out = [0u8; 6];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_val(bytes[i * 3])?;
        let lo = hex_val(bytes[i * 3 + 1])?;
        *slot = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

/// Formats six MAC bytes as lowercase `aa:bb:cc:dd:ee:ff` (`mac_str`).
pub(crate) fn format_mac(bytes: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

/// Whether an address is multicast (`224.0.0.0/4`, `ff00::/8`) or the IPv4
/// limited broadcast (`255.255.255.255`) (`addr_is_group` in `ipt.c`).
pub(crate) fn is_group_addr(family: Family, text: &str) -> bool {
    match family {
        Family::V4 => match parse_ipv4(text) {
            Some(addr) => {
                let host = u32::from_be_bytes(addr);
                (host >> 28) == 0xE || host == 0xFFFF_FFFF
            }
            None => false,
        },
        Family::V6 => match parse_ipv6(text) {
            Some(addr) => addr[0] == 0xff,
            None => false,
        },
    }
}

/// Applies `set_iface` semantics to the 16-byte name and mask arrays:
/// a trailing `+` is a wildcard prefix, otherwise the mask covers the name
/// plus its terminating NUL (`memset(mask, 0xff, n + 1)` in `ipt.c`).
pub(crate) fn set_iface(name: &mut [u8], mask: &mut [u8], spec: &str) {
    let bytes = spec.as_bytes();
    let n = bytes.len().min(IFNAMSIZ - 1);
    let mut tmp = bytes[..n].to_vec();
    if tmp.last() == Some(&b'+') {
        tmp.pop();
        let n = tmp.len();
        mask[..n].fill(0xff);
        name[..n].copy_from_slice(&tmp);
    } else {
        // The C buffer is zeroed before this point, so mask is all-zero past n.
        mask[..n + 1].fill(0xff);
        name[..n].copy_from_slice(&tmp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_parse_strictness() {
        assert_eq!(parse_ipv4("10.1.2.3"), Some([10, 1, 2, 3]));
        assert_eq!(parse_ipv4("0.0.0.0"), Some([0, 0, 0, 0]));
        assert_eq!(parse_ipv4("255.255.255.255"), Some([255; 4]));
        assert_eq!(parse_ipv4("010.0.0.1"), None);
        assert_eq!(parse_ipv4("10.0.0"), None);
        assert_eq!(parse_ipv4("10.0.0.1.2"), None);
        assert_eq!(parse_ipv4("10.0.0.256"), None);
        assert_eq!(parse_ipv4("10.0.0.1 "), None);
        assert_eq!(parse_ipv4(""), None);
    }

    #[test]
    fn ipv6_parse_and_format_roundtrip() {
        let cases = [
            ("::", "::"),
            ("::1", "::1"),
            ("2001:db8::1", "2001:db8::1"),
            ("1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8"),
            ("1:2:3:4:5:6:7::", "1:2:3:4:5:6:7:0"),
            (
                "2001:0db8:0000:0000:0001:0000:0000:0001",
                "2001:db8::1:0:0:1",
            ),
            ("::ffff:192.0.2.1", "::ffff:192.0.2.1"),
            ("::192.0.2.1", "::192.0.2.1"),
            ("1:0:0:2:0:0:0:3", "1:0:0:2::3"),
        ];
        for (text, canonical) in cases {
            let parsed = parse_ipv6(text).unwrap_or_else(|| panic!("parse {text}"));
            assert_eq!(format_ipv6(&parsed), canonical, "format {text}");
        }
    }

    #[test]
    fn ipv6_parse_rejects_malformed() {
        for bad in [
            "",
            ":",
            ":::",
            "1:2:3:4:5:6:7",
            "1:2:3:4:5:6:7:8:9",
            "1::2::3",
            "12345::",
            "1:2:3:4:5:6:7:8::",
            "::1:2:3:4:5:6:7:8",
            "1:2:3:4:5:6:7:",
            "1:2:3:4:5:6:1.2.3.4:5",
            "::ffff:1.2.3",
            "::ffff:1.2.3.4:1",
            "gggg::1",
        ] {
            assert_eq!(parse_ipv6(bad), None, "{bad}");
        }
    }

    #[test]
    fn cidr_masking_and_prefix_quirks() {
        let (addr, mask) = parse_cidr(Family::V4, "10.1.2.3/8").unwrap();
        assert_eq!(addr, vec![10, 0, 0, 0]);
        assert_eq!(mask, vec![255, 0, 0, 0]);
        // atoi() stops at the first non-digit, so "/8abc" is prefix 8.
        let (addr2, mask2) = parse_cidr(Family::V4, "10.1.2.3/8abc").unwrap();
        assert_eq!(addr2, addr);
        assert_eq!(mask2, mask);
        assert_eq!(parse_cidr(Family::V4, "10.0.0.0/33"), Err(-EINVAL));
        assert_eq!(parse_cidr(Family::V4, "10.0.0.0/-1"), Err(-EINVAL));
        assert_eq!(parse_cidr(Family::V6, "10.0.0.0/8"), Err(-EINVAL));
        let (a6, m6) = parse_cidr(Family::V6, "fc00::1/7").unwrap();
        assert_eq!(a6[0], 0xfc);
        assert_eq!(m6[0], 0xfe);
        assert!(m6[1..].iter().all(|&b| b == 0));
    }

    #[test]
    fn mac_parse_and_format() {
        assert_eq!(
            parse_mac("AA:bb:CC:dd:EE:ff"),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        );
        assert_eq!(
            format_mac(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            "aa:bb:cc:dd:ee:ff"
        );
        assert_eq!(parse_mac("aa:bb:cc"), None);
        assert_eq!(parse_mac("aa-bb-cc-dd-ee-ff"), None);
        assert_eq!(parse_mac("gg:bb:cc:dd:ee:ff"), None);
        assert_eq!(parse_mac("aa:bb:cc:dd:ee:ff "), None);
    }

    #[test]
    fn group_addresses() {
        assert!(is_group_addr(Family::V4, "224.0.0.1"));
        assert!(is_group_addr(Family::V4, "239.255.255.255"));
        assert!(is_group_addr(Family::V4, "255.255.255.255"));
        assert!(!is_group_addr(Family::V4, "223.255.255.255"));
        assert!(!is_group_addr(Family::V4, "240.0.0.1"));
        assert!(is_group_addr(Family::V6, "ff02::fb"));
        assert!(!is_group_addr(Family::V6, "fe80::1"));
        assert!(!is_group_addr(Family::V4, "not-an-ip"));
    }

    #[test]
    fn iface_wildcard_and_masks() {
        let mut name = [0u8; 16];
        let mut mask = [0u8; 16];
        set_iface(&mut name, &mut mask, "rmnet+");
        assert_eq!(read(&name), b"rmnet");
        assert_eq!(&mask[..5], &[0xff; 5]);
        assert_eq!(&mask[5..], &[0u8; 11]);

        let mut name = [0u8; 16];
        let mut mask = [0u8; 16];
        set_iface(&mut name, &mut mask, "tailscale0");
        assert_eq!(read(&name), b"tailscale0");
        // Non-wildcard covers the name AND its terminating NUL (n + 1 bytes).
        assert_eq!(&mask[..11], &[0xff; 11]);
        assert_eq!(&mask[11..], &[0u8; 5]);

        let mut name = [0u8; 16];
        let mut mask = [0u8; 16];
        let long = "abcdefghijklmnopqrstuvwxyz";
        set_iface(&mut name, &mut mask, long);
        assert_eq!(read(&name), b"abcdefghijklmno");
        // 15-byte name: n + 1 == IFNAMSIZ fills the whole mask.
        assert_eq!(&mask[..], &[0xff; 16]);
    }

    fn read(buf: &[u8]) -> &[u8] {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        &buf[..end]
    }
}
