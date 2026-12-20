//! Binary layout of legacy xtables entries, matches and targets.
//!
//! Layouts follow the 64-bit Linux UAPI headers (`x_tables.h`, `ip_tables.h`,
//! `ip6_tables.h` and the `xt_*` match/target headers): little-endian fields,
//! 8-byte alignment (`XT_ALIGN`) and 64-bit `xt_counters`.
//!
//! Header geometry (verified against the kernel headers):
//!
//! | item | IPv4 | IPv6 |
//! |---|---|---|
//! | entry header size | 112 | 168 |
//! | IP match area size | 84 | 136 |
//! | `target_offset` offset | 88 | 140 |
//! | `next_offset` offset | 90 | 142 |
//! | `counters` offset | 96 | 152 |
//! | standard target size (`XT_ALIGN(sizeof(xt_standard_target))`) | 40 | 40 |
//! | error target size (`XT_ALIGN(sizeof(xt_error_target))`) | 64 | 64 |

use super::Family;

pub const XT_FUNCTION_MAXNAMELEN: usize = 30;
pub const XT_EXTENSION_MAXNAMELEN: usize = 29;
pub const XT_TABLE_MAXNAMELEN: usize = 32;
pub const IFNAMSIZ: usize = 16;

/// `sizeof(struct xt_entry_match)` and `sizeof(struct xt_entry_target)`.
pub const EXT_HEADER_SIZE: usize = 32;
/// `XT_ALIGN(sizeof(struct xt_standard_target))`.
pub const STD_TARGET_SIZE: usize = 40;
/// `XT_ALIGN(sizeof(struct xt_error_target))`.
pub const ERR_TARGET_SIZE: usize = 64;

pub const V4_IP_SIZE: usize = 84;
pub const V4_HDR: usize = 112;
pub const V4_TARGET_OFFSET: usize = 88;
pub const V4_NEXT_OFFSET: usize = 90;
pub const V4_COUNTERS_OFFSET: usize = 96;

pub const V6_IP_SIZE: usize = 136;
pub const V6_HDR: usize = 168;
pub const V6_TARGET_OFFSET: usize = 140;
pub const V6_NEXT_OFFSET: usize = 142;
pub const V6_COUNTERS_OFFSET: usize = 152;

/// `XT_ALIGN`: round up to the 64-bit `_xt_align` boundary (8 bytes).
pub const fn align8(len: usize) -> usize {
    (len + 7) & !7
}

/// Byte offsets inside one entry for a family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub family: Family,
    /// Size of `struct ipt_entry` / `struct ip6t_entry`.
    pub hdr: usize,
    /// Size of `struct ipt_ip` / `struct ip6t_ip6`.
    pub ip_size: usize,
    pub target_offset: usize,
    pub next_offset: usize,
    pub counters_offset: usize,
}

impl Family {
    /// Entry layout for this family.
    pub const fn layout(self) -> Layout {
        match self {
            Family::V4 => Layout {
                family: Family::V4,
                hdr: V4_HDR,
                ip_size: V4_IP_SIZE,
                target_offset: V4_TARGET_OFFSET,
                next_offset: V4_NEXT_OFFSET,
                counters_offset: V4_COUNTERS_OFFSET,
            },
            Family::V6 => Layout {
                family: Family::V6,
                hdr: V6_HDR,
                ip_size: V6_IP_SIZE,
                target_offset: V6_TARGET_OFFSET,
                next_offset: V6_NEXT_OFFSET,
                counters_offset: V6_COUNTERS_OFFSET,
            },
        }
    }
}

/// Reads a little-endian `u16`. Panics if out of bounds.
pub fn rd16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

/// Writes a little-endian `u16`. Panics if out of bounds.
pub fn wr16(buf: &mut [u8], off: usize, value: u16) {
    buf[off..off + 2].copy_from_slice(&value.to_le_bytes());
}

/// Reads a little-endian `u32`. Panics if out of bounds.
pub fn rd32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// Reads a little-endian `i32`. Panics if out of bounds.
pub fn rd32s(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// Writes a little-endian `u32`. Panics if out of bounds.
pub fn wr32(buf: &mut [u8], off: usize, value: u32) {
    buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

/// Writes a little-endian `i32`. Panics if out of bounds.
pub fn wr32s(buf: &mut [u8], off: usize, value: i32) {
    buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

/// Reads a little-endian `u64`. Panics if out of bounds.
pub fn rd64(buf: &[u8], off: usize) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(bytes)
}

/// Writes a little-endian `u64`. Panics if out of bounds.
pub fn wr64(buf: &mut [u8], off: usize, value: u64) {
    buf[off..off + 8].copy_from_slice(&value.to_le_bytes());
}

/// Copies a NUL-terminated C string into `dst` (truncating to `dst.len() - 1`).
pub fn write_cstr(dst: &mut [u8], text: &str) {
    if dst.is_empty() {
        return;
    }
    let bytes = text.as_bytes();
    let n = bytes.len().min(dst.len() - 1);
    dst[..n].copy_from_slice(&bytes[..n]);
    dst[n] = 0;
}

/// Reads a NUL-terminated C string from the start of `src` (lossy if invalid UTF-8).
pub fn read_cstr(src: &[u8]) -> &str {
    let end = src.iter().position(|&b| b == 0).unwrap_or(src.len());
    std::str::from_utf8(&src[..end]).unwrap_or("")
}

/// Builds a standard-target-only entry with an unconditional verdict
/// (`make_std_entry` in `ipt.c`).
pub fn make_std_entry(family: Family, verdict: i32) -> Vec<u8> {
    let layout = family.layout();
    let len = layout.hdr + STD_TARGET_SIZE;
    let mut entry = vec![0u8; len];
    wr16(&mut entry, layout.target_offset, layout.hdr as u16);
    wr16(&mut entry, layout.next_offset, len as u16);
    wr16(&mut entry, layout.hdr, STD_TARGET_SIZE as u16);
    wr32s(&mut entry, layout.hdr + EXT_HEADER_SIZE, verdict);
    entry
}

/// Builds an ERROR-target entry (user-chain header or table terminator):
/// target name `"ERROR"`, `errorname` set to `name`.
pub fn make_error_entry(family: Family, name: &str) -> Vec<u8> {
    let layout = family.layout();
    let len = layout.hdr + ERR_TARGET_SIZE;
    let mut entry = vec![0u8; len];
    wr16(&mut entry, layout.target_offset, layout.hdr as u16);
    wr16(&mut entry, layout.next_offset, len as u16);
    wr16(&mut entry, layout.hdr, ERR_TARGET_SIZE as u16);
    write_cstr(
        &mut entry[layout.hdr + 2..layout.hdr + 2 + XT_EXTENSION_MAXNAMELEN],
        "ERROR",
    );
    // char errorname[XT_FUNCTION_MAXNAMELEN] (30 bytes); the 2 alignment
    // padding bytes after it stay zero.
    write_cstr(
        &mut entry
            [layout.hdr + EXT_HEADER_SIZE..layout.hdr + EXT_HEADER_SIZE + XT_FUNCTION_MAXNAMELEN],
        name,
    );
    entry
}

fn make_ext(name: &str, revision: u8, data: &[u8]) -> Vec<u8> {
    let size = align8(EXT_HEADER_SIZE + data.len());
    let mut ext = vec![0u8; size];
    wr16(&mut ext, 0, size as u16);
    write_cstr(&mut ext[2..2 + XT_EXTENSION_MAXNAMELEN], name);
    ext[31] = revision;
    ext[EXT_HEADER_SIZE..EXT_HEADER_SIZE + data.len()].copy_from_slice(data);
    ext
}

/// Encodes one `xt_entry_match` with aligned size and zero padding.
pub fn make_match(name: &str, revision: u8, data: &[u8]) -> Vec<u8> {
    make_ext(name, revision, data)
}

/// Encodes one `xt_entry_target` with aligned size and zero padding.
pub fn make_target(name: &str, revision: u8, data: &[u8]) -> Vec<u8> {
    make_ext(name, revision, data)
}

/// A decoded match header and payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MatchView<'a> {
    pub name: &'a str,
    pub revision: u8,
    /// Bytes after the 32-byte match header up to `match_size`, i.e. the
    /// payload plus the zero alignment padding (`raw.len() - 32` bytes).
    pub data: &'a [u8],
    /// Complete aligned match bytes (`match_size` bytes).
    pub raw: &'a [u8],
}

/// A decoded target header and payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetView<'a> {
    pub name: &'a str,
    pub revision: u8,
    /// Bytes after the 32-byte target header up to `target_size`, i.e. the
    /// payload plus the zero alignment padding (`raw.len() - 32` bytes).
    pub data: &'a [u8],
    /// Complete aligned target bytes (`target_size` bytes).
    pub raw: &'a [u8],
}

/// Returns `target_offset` of an entry slice.
pub fn entry_target_offset(entry: &[u8], family: Family) -> usize {
    rd16(entry, family.layout().target_offset) as usize
}

/// Returns `next_offset` of an entry slice.
pub fn entry_next_offset(entry: &[u8], family: Family) -> usize {
    rd16(entry, family.layout().next_offset) as usize
}

/// Decodes the target of an entry. Returns `None` when the offsets are malformed.
pub fn entry_target<'a>(entry: &'a [u8], family: Family) -> Option<TargetView<'a>> {
    let layout = family.layout();
    let toff = entry_target_offset(entry, family);
    let next = entry_next_offset(entry, family);
    if toff < layout.hdr
        || toff + EXT_HEADER_SIZE > entry.len()
        || next > entry.len()
        || next < toff + EXT_HEADER_SIZE
    {
        return None;
    }
    let raw = &entry[toff..next];
    let size = rd16(raw, 0) as usize;
    if size < EXT_HEADER_SIZE || size > raw.len() {
        return None;
    }
    let raw = &raw[..size];
    Some(TargetView {
        name: read_cstr(&raw[2..2 + XT_EXTENSION_MAXNAMELEN]),
        revision: raw[31],
        data: &raw[EXT_HEADER_SIZE..],
        raw,
    })
}

/// Decodes all matches of an entry, in wire order. Malformed lists stop early
/// (the kernel rejects them anyway).
pub fn entry_matches<'a>(entry: &'a [u8], family: Family) -> Vec<MatchView<'a>> {
    let layout = family.layout();
    let mut out = Vec::new();
    let toff = entry_target_offset(entry, family);
    if toff > entry.len() || toff < layout.hdr {
        return out;
    }
    let mut off = layout.hdr;
    while off + EXT_HEADER_SIZE <= toff {
        let size = rd16(entry, off) as usize;
        if size < EXT_HEADER_SIZE || off + size > toff {
            break;
        }
        let raw = &entry[off..off + size];
        out.push(MatchView {
            name: read_cstr(&raw[2..2 + XT_EXTENSION_MAXNAMELEN]),
            revision: raw[31],
            data: &raw[EXT_HEADER_SIZE..],
            raw,
        });
        off += size;
    }
    out
}

/// Returns the data area of the first match called `name` (`rule_match` in
/// `ipt.c`): payload bytes followed by the zero alignment padding.
pub fn find_match<'a>(entry: &'a [u8], family: Family, name: &str) -> Option<&'a [u8]> {
    let layout = family.layout();
    let end = entry_target_offset(entry, family);
    if end > entry.len() || end < layout.hdr {
        return None;
    }
    let mut off = layout.hdr;
    while off + EXT_HEADER_SIZE <= end {
        let size = rd16(entry, off) as usize;
        if size < EXT_HEADER_SIZE {
            break;
        }
        if off + size > end {
            break;
        }
        if read_cstr(&entry[off + 2..off + 2 + XT_EXTENSION_MAXNAMELEN]) == name {
            return Some(&entry[off + EXT_HEADER_SIZE..off + size]);
        }
        off += size;
    }
    None
}

/// Reads the `(packets, bytes)` counters of an entry.
pub fn read_counters(entry: &[u8], family: Family) -> (u64, u64) {
    let off = family.layout().counters_offset;
    (rd64(entry, off), rd64(entry, off + 8))
}

/// Writes the `(packets, bytes)` counters of an entry.
pub fn write_counters(entry: &mut [u8], family: Family, packets: u64, bytes: u64) {
    let off = family.layout().counters_offset;
    wr64(entry, off, packets);
    wr64(entry, off + 8, bytes);
}

/// Signed verdict stored in a standard target payload.
pub fn standard_verdict(data: &[u8]) -> Option<i32> {
    if data.len() < 4 {
        return None;
    }
    Some(rd32s(data, 0))
}
