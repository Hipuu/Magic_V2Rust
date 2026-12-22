//! Kernel backend seam (`ipt_backend` in `ipt.h`), the in-memory
//! [`FakeKernel`] used by the host tests, and the real Linux/Android socket
//! backend [`LinuxKernel`].

use std::sync::Mutex;

use super::errno::*;
use super::image::IptImage;
use super::wire::{self, EXT_HEADER_SIZE};
use super::Family;

/// Backend seam: `load` replaces `IPT_SO_GET_INFO` + `IPT_SO_GET_ENTRIES`,
/// `store` replaces `IPT_SO_SET_REPLACE` + `IPT_SO_SET_ADD_COUNTERS`.
///
/// Both return `0` on success or a negative Linux errno.
pub trait Kernel {
    /// Loads the table image for `family`/`table` into `out`.
    fn load(&self, family: Family, table: &str, out: &mut IptImage) -> i32;

    /// Stores `image` as the new `family`/`table`; `old_entries` is the
    /// number of entries in the table as the transaction loaded it.
    fn store(&self, family: Family, table: &str, image: &IptImage, old_entries: u32) -> i32;

    /// True for the kernel socket backend (`BE == &BE_SOCK` in `ipt.c`).
    fn is_real_backend(&self) -> bool {
        false
    }

    /// Queries the running kernel's revision for an xtables target/match
    /// (`ipt_probe_target` / `ipt_probe_match`). Only called when
    /// [`Kernel::is_real_backend`] is true.
    fn probe_revision(
        &self,
        family: Family,
        name: &str,
        is_target: bool,
        min_rev: i32,
        max_rev: i32,
    ) -> i32 {
        let _ = (family, name, is_target, min_rev, max_rev);
        -ENOENT
    }
}

/// `probe_ext` in `ipt.c`: validates the arguments, then returns `max_rev`
/// for the offline fake kernel or queries the real kernel.
fn probe_ext(
    kernel: &dyn Kernel,
    family: Family,
    name: &str,
    is_target: bool,
    min_rev: i32,
    max_rev: i32,
) -> i32 {
    if name.is_empty() || min_rev < 0 || max_rev < min_rev || max_rev > 255 {
        return -EINVAL;
    }
    if !kernel.is_real_backend() {
        return max_rev;
    }
    kernel.probe_revision(family, name, is_target, min_rev, max_rev)
}

/// `ipt_probe_target`: highest supported target revision in `[min_rev, max_rev]`.
pub fn probe_target(
    kernel: &dyn Kernel,
    family: Family,
    name: &str,
    min_rev: i32,
    max_rev: i32,
) -> i32 {
    probe_ext(kernel, family, name, true, min_rev, max_rev)
}

/// `ipt_probe_match`: highest supported match revision in `[min_rev, max_rev]`.
pub fn probe_match(
    kernel: &dyn Kernel,
    family: Family,
    name: &str,
    min_rev: i32,
    max_rev: i32,
) -> i32 {
    probe_ext(kernel, family, name, false, min_rev, max_rev)
}

// ============================================================ FakeKernel

struct FakeTable {
    family: Family,
    table: String,
    image: IptImage,
}

struct FakeState {
    tables: Vec<FakeTable>,
    stores: u32,
    stores_v4: u32,
    stores_v6: u32,
    eagain_once: bool,
    validate: bool,
    last_ctr_map: Option<Vec<i32>>,
    last_stored: Option<(Family, String, IptImage)>,
}

impl FakeState {
    fn table_index(&self, family: Family, table: &str) -> Option<usize> {
        self.tables
            .iter()
            .position(|t| t.family == family && t.table == table)
    }
}

/// In-memory kernel table model for host tests.
///
/// Mirrors the fake kernels of `test_ipt.c`, `test_counters.c`,
/// `test_fallthrough.c` and `test_traffic.c`:
/// - `load` returns a copy of the stored table (or `-ENOENT`);
/// - `store` can be forced to fail once with `-EAGAIN`
///   ([`FakeKernel::force_eagain_once`]), fails with `-EAGAIN` when
///   `old_entries` does not match the stored entry count, optionally runs the
///   structural validator of `test_ipt.c` ([`FakeKernel::with_validation`]),
///   then replaces the table and records the image and its `ctr_map`.
pub struct FakeKernel {
    state: Mutex<FakeState>,
}

impl Default for FakeKernel {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeKernel {
    /// Creates an empty fake kernel. Use [`FakeKernel::set_image`] to seed
    /// tables before starting transactions.
    pub fn new() -> Self {
        Self {
            state: Mutex::new(FakeState {
                tables: Vec::new(),
                stores: 0,
                stores_v4: 0,
                stores_v6: 0,
                eagain_once: false,
                validate: false,
                last_ctr_map: None,
                last_stored: None,
            }),
        }
    }

    /// Enables the structural validator from `test_ipt.c` on every `store`.
    pub fn with_validation(self, validate: bool) -> Self {
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.validate = validate;
        }
        self
    }

    /// Installs (or replaces) a table image, as the C tests' `init_table` /
    /// `fk_load` does. `ctr_map` is cleared because kernel tables do not keep
    /// that map.
    pub fn set_image(&self, family: Family, table: &str, mut image: IptImage) {
        image.ctr_map = None;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(index) = state.table_index(family, table) {
            state.tables[index].image = image;
        } else {
            state.tables.push(FakeTable {
                family,
                table: table.to_string(),
                image,
            });
        }
    }

    /// Returns a copy of the stored table image.
    pub fn image(&self, family: Family, table: &str) -> Option<IptImage> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .table_index(family, table)
            .map(|index| state.tables[index].image.clone())
    }

    /// Makes the next `store` return `-EAGAIN` once.
    pub fn force_eagain_once(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.eagain_once = true;
    }

    /// Total number of successful stores.
    pub fn stores(&self) -> u32 {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).stores
    }

    /// Successful stores for one family.
    pub fn stores_for(&self, family: Family) -> u32 {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match family {
            Family::V4 => state.stores_v4,
            Family::V6 => state.stores_v6,
        }
    }

    /// `ctr_map` of the last stored image (as `st()` in `test_counters.c`
    /// captures it).
    pub fn last_ctr_map(&self) -> Option<Vec<i32>> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_ctr_map
            .clone()
    }

    /// Image of the last successful store, without `ctr_map`.
    pub fn last_stored(&self) -> Option<IptImage> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_stored
            .as_ref()
            .map(|(_, _, image)| image.clone())
    }
}

impl Kernel for FakeKernel {
    fn load(&self, family: Family, table: &str, out: &mut IptImage) -> i32 {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(index) = state.table_index(family, table) else {
            return -ENOENT;
        };
        *out = state.tables[index].image.clone();
        out.ctr_map = None;
        0
    }

    fn store(&self, family: Family, table: &str, image: &IptImage, old_entries: u32) -> i32 {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.eagain_once {
            state.eagain_once = false;
            return -EAGAIN;
        }
        let Some(index) = state.table_index(family, table) else {
            return -ENOENT;
        };
        if old_entries != state.tables[index].image.num_entries {
            return -EAGAIN;
        }
        if state.validate && validate_image(image, family).is_err() {
            return -EINVAL;
        }
        let mut stored = image.clone();
        stored.ctr_map = None;
        state.tables[index].image = stored.clone();
        state.stores += 1;
        match family {
            Family::V4 => state.stores_v4 += 1,
            Family::V6 => state.stores_v6 += 1,
        }
        state.last_ctr_map = image.ctr_map.clone();
        state.last_stored = Some((family, table.to_string(), stored));
        0
    }
}

/// Structural validation ported from `validate()` in `test_ipt.c`.
fn validate_image(im: &IptImage, family: Family) -> Result<(), &'static str> {
    let layout = family.layout();
    let size = im.size as usize;
    if im.entries.len() < size {
        return Err("entries shorter than size");
    }
    let entries = &im.entries[..size];
    let mut ok = vec![false; size + 1];
    let mut off = 0usize;
    let mut n = 0u32;
    let mut last = 0usize;
    let mut nerr = 0u32;
    while off < size {
        if off + layout.hdr + EXT_HEADER_SIZE > size {
            return Err("truncated entry");
        }
        let nx = wire::rd16(entries, off + layout.next_offset) as usize;
        let to = wire::rd16(entries, off + layout.target_offset) as usize;
        if nx % 8 != 0 || off + nx > size || to < layout.hdr || to + EXT_HEADER_SIZE > nx {
            return Err("bad offsets");
        }
        let entry = &entries[off..off + nx];
        let mut m = layout.hdr;
        while m < to {
            if m + EXT_HEADER_SIZE > to {
                return Err("bad match");
            }
            let ms = wire::rd16(entry, m) as usize;
            if ms < EXT_HEADER_SIZE || ms % 8 != 0 || m + ms > to {
                return Err("bad match size");
            }
            m += ms;
        }
        if m != to {
            return Err("match sum != target_offset");
        }
        let tsize = wire::rd16(entry, to) as usize;
        if tsize != nx - to {
            return Err("target_size mismatch");
        }
        let name = wire::read_cstr(&entry[to + 2..to + 2 + wire::XT_EXTENSION_MAXNAMELEN]);
        if name.is_empty() && tsize != wire::STD_TARGET_SIZE {
            return Err("std target size");
        }
        if name == "ERROR" {
            nerr += 1;
            if tsize != wire::ERR_TARGET_SIZE {
                return Err("error target size");
            }
        }
        ok[off] = true;
        last = off;
        off += nx;
        n += 1;
    }
    if n != im.num_entries {
        return Err("num_entries mismatch");
    }
    if nerr == 0 || size == 0 {
        return Err("no terminator");
    }
    let last_to = wire::rd16(entries, last + layout.target_offset) as usize;
    if last + last_to + EXT_HEADER_SIZE > size {
        return Err("bad terminator");
    }
    let last_name = wire::read_cstr(
        &entries[last + last_to + 2..last + last_to + 2 + wire::XT_EXTENSION_MAXNAMELEN],
    );
    if last_name != "ERROR" {
        return Err("no terminator");
    }
    for h in 0..5 {
        if im.valid_hooks & (1u32 << h) == 0 {
            continue;
        }
        let he = im.hook_entry[h] as usize;
        let uf = im.underflow[h] as usize;
        if he >= ok.len() || uf >= ok.len() || !ok[he] || !ok[uf] {
            return Err("hook entry not an entry start");
        }
        if uf + layout.hdr + EXT_HEADER_SIZE > size {
            return Err("underflow truncated");
        }
        let uto = wire::rd16(entries, uf + layout.target_offset) as usize;
        if uf + uto + EXT_HEADER_SIZE + 4 > size {
            return Err("underflow target truncated");
        }
        let uname =
            wire::read_cstr(&entries[uf + uto + 2..uf + uto + 2 + wire::XT_EXTENSION_MAXNAMELEN]);
        let verdict = wire::rd32s(entries, uf + uto + EXT_HEADER_SIZE);
        if !uname.is_empty() || (verdict != -1 && verdict != -2) {
            return Err("underflow not ACCEPT/DROP");
        }
    }
    // Every jump must land right after an ERROR (chain head) entry.
    let mut o = 0usize;
    while o < size {
        let nx = wire::rd16(entries, o + layout.next_offset) as usize;
        if nx == 0 || o + nx > size {
            return Err("bad walk");
        }
        let entry = &entries[o..o + nx];
        let to = wire::rd16(entry, layout.target_offset) as usize;
        if to + EXT_HEADER_SIZE + 4 > nx {
            return Err("bad target offset");
        }
        let name = wire::read_cstr(&entry[to + 2..to + 2 + wire::XT_EXTENSION_MAXNAMELEN]);
        if name.is_empty() {
            let v = wire::rd32s(entry, to + EXT_HEADER_SIZE);
            if v >= 0 {
                let vu = v as usize;
                if vu >= ok.len() || !ok[vu] {
                    return Err("jump to non-entry");
                }
                let mut prev = 0usize;
                let mut p2 = 0usize;
                while p2 < vu {
                    prev = p2;
                    let nx2 = wire::rd16(entries, p2 + layout.next_offset) as usize;
                    if nx2 == 0 || p2 + nx2 > size {
                        return Err("bad jump walk");
                    }
                    p2 += nx2;
                }
                let pe = &entries[prev..];
                if pe.len() < layout.hdr + EXT_HEADER_SIZE {
                    return Err("bad prev entry");
                }
                let pto = wire::rd16(pe, layout.target_offset) as usize;
                if pto + EXT_HEADER_SIZE + 4 > pe.len() {
                    return Err("bad prev target");
                }
                let pname = wire::read_cstr(&pe[pto + 2..pto + 2 + wire::XT_EXTENSION_MAXNAMELEN]);
                if pname != "ERROR" {
                    return Err("jump not after chain head");
                }
            }
        }
        o += nx;
    }
    Ok(())
}

// ============================================================= LinuxKernel

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux {
    use std::ffi::c_void;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::super::errno::*;
    use super::super::image::IptImage;
    use super::super::wire::{self, EXT_HEADER_SIZE};
    use super::super::Family;
    use super::Kernel;

    // Legacy iptables socket option numbers (same for IPv4 and IPv6).
    const IPT_SO_GET_INFO: libc::c_int = 64;
    const IPT_SO_GET_ENTRIES: libc::c_int = 65;
    const IPT_SO_SET_REPLACE: libc::c_int = 64;
    const IPT_SO_SET_ADD_COUNTERS: libc::c_int = 65;

    const GETINFO_SIZE: usize = 84;
    const GET_ENTRIES_HDR: usize = 40;
    const REPLACE_HDR: usize = 96;
    const COUNTERS_INFO_HDR: usize = 40;
    const XT_COUNTERS_SIZE: usize = 16;

    const _: () = assert!(
        std::mem::size_of::<usize>() == 8,
        "legacy xtables wire layout assumes 64-bit pointers"
    );

    fn errno() -> i32 {
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO)
    }

    fn level(family: Family) -> libc::c_int {
        match family {
            Family::V4 => libc::IPPROTO_IP,
            Family::V6 => libc::IPPROTO_IPV6,
        }
    }

    fn open_raw_socket(family: Family) -> Result<OwnedFd, i32> {
        let domain = match family {
            Family::V4 => libc::AF_INET,
            Family::V6 => libc::AF_INET6,
        };
        // SAFETY: socket(2) with constant arguments; returns -1 on error.
        let fd = unsafe {
            libc::socket(
                domain,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::IPPROTO_RAW,
            )
        };
        if fd < 0 {
            return Err(-errno());
        }
        // SAFETY: fd is a fresh descriptor owned exclusively by this function.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn load_raw(family: Family, table: &str, out: &mut IptImage) -> i32 {
        let fd = match open_raw_socket(family) {
            Ok(fd) => fd,
            Err(rc) => return rc,
        };
        let raw = fd.as_raw_fd();
        let lvl = level(family);

        let mut info = [0u8; GETINFO_SIZE];
        wire::write_cstr(&mut info[..wire::XT_TABLE_MAXNAMELEN], table);
        let mut len = GETINFO_SIZE as libc::socklen_t;
        // SAFETY: info/len are valid writable buffers of the sizes passed to
        // getsockopt for IPT_SO_GET_INFO.
        let rc = unsafe {
            libc::getsockopt(
                raw,
                lvl,
                IPT_SO_GET_INFO,
                info.as_mut_ptr().cast::<c_void>(),
                &mut len,
            )
        };
        if rc < 0 {
            return -errno();
        }

        let size = wire::rd32(&info, 80);
        let alloc = match GET_ENTRIES_HDR.checked_add(size as usize) {
            Some(n) => n,
            None => return -ENOMEM,
        };
        let mut buf = vec![0u8; alloc];
        wire::write_cstr(&mut buf[..wire::XT_TABLE_MAXNAMELEN], table);
        wire::wr32(&mut buf, wire::XT_TABLE_MAXNAMELEN, size);
        let mut len = alloc as libc::socklen_t;
        // SAFETY: buf has GET_ENTRIES_HDR + size bytes as the kernel expects
        // for IPT_SO_GET_ENTRIES, and len describes it.
        let rc = unsafe {
            libc::getsockopt(
                raw,
                lvl,
                IPT_SO_GET_ENTRIES,
                buf.as_mut_ptr().cast::<c_void>(),
                &mut len,
            )
        };
        if rc < 0 {
            return -errno();
        }

        out.valid_hooks = wire::rd32(&info, 32);
        for h in 0..5 {
            out.hook_entry[h] = wire::rd32(&info, 36 + 4 * h);
            out.underflow[h] = wire::rd32(&info, 56 + 4 * h);
        }
        out.num_entries = wire::rd32(&info, 76);
        out.size = size;
        let size = size as usize;
        out.entries = buf[GET_ENTRIES_HDR..GET_ENTRIES_HDR + size].to_vec();
        out.ctr_map = None;
        0
    }

    /// Real kernel backend using the legacy `iptables` raw socket interface
    /// (`IPT_SO_GET_INFO` / `GET_ENTRIES` / `SET_REPLACE` / `SET_ADD_COUNTERS`).
    ///
    /// `store` ports `be_store`: after the atomic replace it reads the new
    /// table back and adds `want - now` counters through
    /// `IPT_SO_SET_ADD_COUNTERS` based on `image.ctr_map`, wrapping modulo
    /// 2^64. The old counters come from the user `counters` array that the
    /// kernel fills during `SET_REPLACE`.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct LinuxKernel;

    impl LinuxKernel {
        pub fn new() -> Self {
            Self
        }
    }

    impl Kernel for LinuxKernel {
        fn load(&self, family: Family, table: &str, out: &mut IptImage) -> i32 {
            load_raw(family, table, out)
        }

        fn is_real_backend(&self) -> bool {
            true
        }

        fn probe_revision(
            &self,
            family: Family,
            name: &str,
            is_target: bool,
            min_rev: i32,
            max_rev: i32,
        ) -> i32 {
            const IPT_SO_GET_REVISION_MATCH: libc::c_int = 66;
            const IPT_SO_GET_REVISION_TARGET: libc::c_int = 67;
            let opt = if is_target {
                IPT_SO_GET_REVISION_TARGET
            } else {
                IPT_SO_GET_REVISION_MATCH
            };
            let fd = match open_raw_socket(family) {
                Ok(fd) => fd,
                Err(rc) => return rc,
            };
            let raw = fd.as_raw_fd();
            let lvl = level(family);
            let mut last_err = -ENOENT;
            for r in (min_rev..=max_rev).rev() {
                // struct xt_get_revision { char name[29]; __u8 revision; }
                let mut rev = [0u8; 30];
                wire::write_cstr(&mut rev[..29], name);
                rev[29] = r as u8;
                let mut len = rev.len() as libc::socklen_t;
                // SAFETY: rev is a valid xt_get_revision buffer and len its size.
                let rc = unsafe {
                    libc::getsockopt(raw, lvl, opt, rev.as_mut_ptr().cast::<c_void>(), &mut len)
                };
                if rc == 0 {
                    return r;
                }
                last_err = -errno();
            }
            if last_err < 0 {
                last_err
            } else {
                -ENOENT
            }
        }

        fn store(&self, family: Family, table: &str, image: &IptImage, old_entries: u32) -> i32 {
            let size = image.size as usize;
            if image.entries.len() < size {
                return -EINVAL;
            }
            let fd = match open_raw_socket(family) {
                Ok(fd) => fd,
                Err(rc) => return rc,
            };
            let raw = fd.as_raw_fd();
            let lvl = level(family);

            let mut buf = vec![0u8; REPLACE_HDR + size];
            // Old counters: zeroed on input; the kernel copies the old table's
            // counters into this array while replacing.
            let mut ctr = vec![0u8; old_entries.max(1) as usize * XT_COUNTERS_SIZE];
            wire::write_cstr(&mut buf[..wire::XT_TABLE_MAXNAMELEN], table);
            wire::wr32(&mut buf, 32, image.valid_hooks);
            wire::wr32(&mut buf, 36, image.num_entries);
            wire::wr32(&mut buf, 40, image.size);
            for h in 0..5 {
                wire::wr32(&mut buf, 44 + 4 * h, image.hook_entry[h]);
                wire::wr32(&mut buf, 64 + 4 * h, image.underflow[h]);
            }
            wire::wr32(&mut buf, 84, old_entries);
            let counters_ptr = ctr.as_mut_ptr() as usize as u64;
            buf[88..96].copy_from_slice(&counters_ptr.to_le_bytes());
            buf[REPLACE_HDR..REPLACE_HDR + size].copy_from_slice(&image.entries[..size]);

            // SAFETY: buf is the complete ipt_replace buffer (header plus
            // entries) and the counters pointer inside it points to `ctr`,
            // which stays alive for the duration of the syscall.
            let rc = unsafe {
                libc::setsockopt(
                    raw,
                    lvl,
                    IPT_SO_SET_REPLACE,
                    buf.as_ptr().cast::<c_void>(),
                    buf.len() as libc::socklen_t,
                )
            };
            let rc = if rc < 0 { -errno() } else { 0 };

            if rc == 0 && image.ctr_map.is_some() && image.num_entries > 0 {
                let layout = family.layout();
                let csz = COUNTERS_INFO_HDR + image.num_entries as usize * XT_COUNTERS_SIZE;
                let mut ci = vec![0u8; csz];
                let mut cur = IptImage::default();
                if load_raw(family, table, &mut cur) == 0 && cur.num_entries == image.num_entries {
                    let map = image.ctr_map.as_deref().unwrap_or(&[]);
                    wire::write_cstr(&mut ci[..wire::XT_TABLE_MAXNAMELEN], table);
                    wire::wr32(&mut ci, wire::XT_TABLE_MAXNAMELEN, image.num_entries);
                    let mut any = false;
                    let mut p = 0usize;
                    let mut i = 0u32;
                    while i < image.num_entries && p < cur.entries.len() {
                        if p + layout.hdr > cur.entries.len()
                            || p + layout.next_offset + 2 > cur.entries.len()
                        {
                            break;
                        }
                        let m = map.get(i as usize).copied().unwrap_or(-1);
                        let (mut want_pcnt, mut want_bcnt) = (0u64, 0u64);
                        if m >= 0 && (m as u32) < old_entries {
                            let off = m as usize * XT_COUNTERS_SIZE;
                            if off + XT_COUNTERS_SIZE <= ctr.len() {
                                want_pcnt = wire::rd64(&ctr, off);
                                want_bcnt = wire::rd64(&ctr, off + 8);
                            }
                        }
                        let now_off = p + layout.counters_offset;
                        if now_off + XT_COUNTERS_SIZE > cur.entries.len() {
                            break;
                        }
                        let now_pcnt = wire::rd64(&cur.entries, now_off);
                        let now_bcnt = wire::rd64(&cur.entries, now_off + 8);
                        let dp = want_pcnt.wrapping_sub(now_pcnt);
                        let db = want_bcnt.wrapping_sub(now_bcnt);
                        let ci_off = COUNTERS_INFO_HDR + i as usize * XT_COUNTERS_SIZE;
                        wire::wr64(&mut ci, ci_off, dp);
                        wire::wr64(&mut ci, ci_off + 8, db);
                        if dp != 0 || db != 0 {
                            any = true;
                        }
                        let next = wire::rd16(&cur.entries, p + layout.next_offset) as usize;
                        if next < EXT_HEADER_SIZE {
                            break;
                        }
                        p += next;
                        i += 1;
                    }
                    if any {
                        // SAFETY: ci is a valid xt_counters_info buffer of csz
                        // bytes for IPT_SO_SET_ADD_COUNTERS; failure is ignored
                        // (best effort, counters only).
                        let _ = unsafe {
                            libc::setsockopt(
                                raw,
                                lvl,
                                IPT_SO_SET_ADD_COUNTERS,
                                ci.as_ptr().cast::<c_void>(),
                                csz as libc::socklen_t,
                            )
                        };
                    }
                }
            }
            rc
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use linux::LinuxKernel;
