//! Transaction object (`ipt_tx`), operation log/replay, global xtables lock
//! and `ipt_diagnose`.

use std::marker::PhantomData;
use std::sync::{Condvar, Mutex, OnceLock};
use std::thread::{self, ThreadId};

use super::addr;
use super::errno::*;
use super::image::{self, LoadDiag, XChain, HOOKS};
use super::wire::{self, EXT_HEADER_SIZE};
use super::{probe_match, probe_target, Family, IptImage, IptSpec, Kernel};

/// The transaction object (`ipt_tx`). Holds the process-wide xtables lock
/// until committed or aborted/dropped.
pub struct IptTx {
    pub(crate) family: Family,
    pub(crate) table: String,
    pub(crate) valid_hooks: u32,
    pub(crate) old_entries: u32,
    pub(crate) chains: Vec<XChain>,
    log: Vec<Op>,
    pub(crate) dirty: bool,
    pub(crate) replaying: bool,
    lock: Option<LockGuard>,
    /// Cached xtables revision probes (`BE == &BE_SOCK` shortcuts to 1 on the
    /// offline backend, like `build_rule` in `ipt.c`).
    pub(crate) socket_rev_plain: i32,
    pub(crate) socket_rev_flags: i32,
    pub(crate) tproxy_rev: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpKind {
    New,
    Flush,
    DelChain,
    Append,
    Insert,
    Delete,
    Zero,
    ZeroSrc,
    ZeroDst,
    DelMac,
    PurgeSrc,
    PurgeDst,
    DedupChain,
    DedupRule,
}

#[derive(Clone, Debug)]
struct Op {
    kind: OpKind,
    chain: String,
    pos: i32,
    spec: Option<IptSpec>,
}

fn truncate_spec(spec: &IptSpec) -> IptSpec {
    let mut out = spec.clone();
    out.in_if = spec.in_if.as_deref().map(|s| addr::c_trunc(s, 24));
    out.out_if = spec.out_if.as_deref().map(|s| addr::c_trunc(s, 24));
    out.src = spec.src.as_deref().map(|s| addr::c_trunc(s, 64));
    out.dst = spec.dst.as_deref().map(|s| addr::c_trunc(s, 64));
    out.jump_chain = spec.jump_chain.as_deref().map(|s| addr::c_trunc(s, 32));
    out.dnat_to = spec.dnat_to.as_deref().map(|s| addr::c_trunc(s, 48));
    out.mac = spec.mac.as_deref().map(|s| addr::c_trunc(s, 20));
    out.tproxy_ip = spec.tproxy_ip.as_deref().map(|s| addr::c_trunc(s, 64));
    out
}

// ============================================================ global lock

#[cfg(any(target_os = "linux", target_os = "android"))]
const XTABLES_LOCK_PATH: &str = "/system/etc/xtables.lock\0";

struct LockState {
    owner: Option<ThreadId>,
    depth: usize,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    lock_fd: i32,
}

struct GlobalLock {
    state: Mutex<LockState>,
    cond: Condvar,
}

fn global_lock() -> &'static GlobalLock {
    static LOCK: OnceLock<GlobalLock> = OnceLock::new();
    LOCK.get_or_init(|| GlobalLock {
        state: Mutex::new(LockState {
            owner: None,
            depth: 0,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            lock_fd: -1,
        }),
        cond: Condvar::new(),
    })
}

/// Guards the process-wide xtables lock (recursive per thread, like the
/// `PTHREAD_MUTEX_RECURSIVE` in `ipt.c`), plus `/system/etc/xtables.lock`
/// with `flock` on Linux/Android to stay serialised with netd.
struct LockGuard {
    _not_send: PhantomData<*const ()>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn xtables_lock_open() -> i32 {
    // SAFETY: path is a valid NUL-terminated C string; open only reads it.
    let fd = unsafe {
        libc::open(
            XTABLES_LOCK_PATH.as_ptr().cast(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if fd >= 0 {
        // SAFETY: fd is an open file descriptor owned by the global lock.
        unsafe {
            libc::flock(fd, libc::LOCK_EX);
        }
    }
    fd
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn xtables_lock_close(fd: i32) {
    if fd >= 0 {
        // SAFETY: fd was opened by xtables_lock_open and is owned here.
        unsafe {
            libc::flock(fd, libc::LOCK_UN);
            libc::close(fd);
        }
    }
}

fn acquire_lock() -> LockGuard {
    let global = global_lock();
    let me = thread::current().id();
    let mut state = global.state.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        match state.owner {
            None => {
                state.owner = Some(me);
                state.depth = 1;
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    state.lock_fd = xtables_lock_open();
                }
                return LockGuard {
                    _not_send: PhantomData,
                };
            }
            Some(owner) if owner == me => {
                state.depth += 1;
                return LockGuard {
                    _not_send: PhantomData,
                };
            }
            Some(_) => {
                state = global.cond.wait(state).unwrap_or_else(|e| e.into_inner());
            }
        }
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let global = global_lock();
        let me = thread::current().id();
        let mut state = global.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.owner != Some(me) {
            return;
        }
        state.depth -= 1;
        if state.depth == 0 {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                xtables_lock_close(state.lock_fd);
                state.lock_fd = -1;
            }
            state.owner = None;
            global.cond.notify_all();
        }
    }
}

// ============================================================== run / log

fn run_op(tx: &mut IptTx, op: &Op) -> i32 {
    match op.kind {
        OpKind::New => image::do_new(tx, &op.chain),
        OpKind::Flush => image::do_flush(tx, &op.chain),
        OpKind::DelChain => image::do_delchain(tx, &op.chain),
        OpKind::Append | OpKind::Insert => {
            let Some(spec) = &op.spec else {
                return -EINVAL;
            };
            if tx.replaying && image::do_find(tx, &op.chain, spec).is_ok() {
                return 0;
            }
            let pos = if op.kind == OpKind::Append {
                -1
            } else {
                op.pos
            };
            image::do_add(tx, &op.chain, pos, spec)
        }
        OpKind::Delete => match &op.spec {
            Some(spec) => image::do_del(tx, &op.chain, spec),
            None => -EINVAL,
        },
        OpKind::Zero => image::do_zero(tx, &op.chain),
        OpKind::ZeroSrc => {
            let src = op
                .spec
                .as_ref()
                .and_then(|s| s.src.as_deref())
                .unwrap_or("");
            image::do_zero_addr(tx, &op.chain, src, false)
        }
        OpKind::ZeroDst => {
            let dst = op
                .spec
                .as_ref()
                .and_then(|s| s.dst.as_deref())
                .unwrap_or("");
            image::do_zero_addr(tx, &op.chain, dst, true)
        }
        OpKind::DelMac => {
            let mac = op
                .spec
                .as_ref()
                .and_then(|s| s.mac.as_deref())
                .unwrap_or("");
            image::do_del_mac(tx, &op.chain, mac)
        }
        OpKind::PurgeSrc => image::do_purge_group(tx, &op.chain, false),
        OpKind::PurgeDst => image::do_purge_group(tx, &op.chain, true),
        OpKind::DedupChain => image::do_dedup_chain(tx, &op.chain),
        OpKind::DedupRule => match &op.spec {
            Some(spec) => image::do_dedup_rule(tx, &op.chain, spec),
            None => -EINVAL,
        },
    }
}

fn log_op(tx: &mut IptTx, kind: OpKind, chain: &str, pos: i32, spec: Option<&IptSpec>) -> i32 {
    let op = Op {
        kind,
        chain: addr::c_trunc(chain, 32),
        pos,
        spec: spec.map(truncate_spec),
    };
    let rc = run_op(tx, &op);
    if rc == 0 {
        tx.dirty = true;
    }
    tx.log.push(op);
    rc
}

impl IptTx {
    pub(crate) fn new_unlocked(family: Family, table: &str) -> Self {
        Self {
            family,
            table: addr::c_trunc(table, wire::XT_TABLE_MAXNAMELEN),
            valid_hooks: 0,
            old_entries: 0,
            chains: Vec::new(),
            log: Vec::new(),
            dirty: false,
            replaying: false,
            lock: None,
            socket_rev_plain: 1,
            socket_rev_flags: 1,
            tproxy_rev: 1,
        }
    }

    /// Takes the process-wide xtables lock, loads `table` for `family`
    /// (`ipt_tx_begin`). Returns the negative errno on failure.
    pub fn begin(kernel: &dyn Kernel, family: Family, table: &str) -> Result<Self, i32> {
        let guard = acquire_lock();
        let mut tx = Self::new_unlocked(family, table);
        if kernel.is_real_backend() {
            tx.socket_rev_plain = if family == Family::V4 {
                probe_match(kernel, family, "socket", 0, 3)
            } else {
                1
            };
            tx.socket_rev_flags = probe_match(kernel, family, "socket", 1, 3);
            tx.tproxy_rev = if family == Family::V4 {
                probe_target(kernel, family, "TPROXY", 0, 1)
            } else {
                1
            };
        }
        tx.lock = Some(guard);
        let mut diag = LoadDiag::default();
        let rc = tx.load_table(kernel, &mut diag);
        if rc < 0 {
            return Err(rc);
        }
        Ok(tx)
    }

    /// Creates a new user chain (`ipt_new_chain`). `0`, `-EEXIST`, `-EINVAL`.
    pub fn new_chain(&mut self, chain: &str) -> i32 {
        log_op(self, OpKind::New, chain, 0, None)
    }

    /// Flushes the rules of a chain, keeping a builtin policy (`ipt_flush_chain`).
    pub fn flush_chain(&mut self, chain: &str) -> i32 {
        log_op(self, OpKind::Flush, chain, 0, None)
    }

    /// Deletes an empty, unreferenced user chain (`ipt_delete_chain`).
    pub fn delete_chain(&mut self, chain: &str) -> i32 {
        log_op(self, OpKind::DelChain, chain, 0, None)
    }

    /// Appends a rule to a chain (`ipt_append`).
    pub fn append(&mut self, chain: &str, spec: &IptSpec) -> i32 {
        log_op(self, OpKind::Append, chain, -1, Some(spec))
    }

    /// Inserts a rule at 1-based position `pos1` (`ipt_insert`).
    pub fn insert(&mut self, chain: &str, pos1: i32, spec: &IptSpec) -> i32 {
        let pos = if pos1 > 0 { pos1 - 1 } else { 0 };
        log_op(self, OpKind::Insert, chain, pos, Some(spec))
    }

    /// Deletes the first rule equal to `spec` (`ipt_delete`).
    pub fn delete(&mut self, chain: &str, spec: &IptSpec) -> i32 {
        log_op(self, OpKind::Delete, chain, 0, Some(spec))
    }

    /// Checks whether a rule equal to `spec` exists in the chain (`ipt_check`);
    /// `0` when present, `-ENOENT` when not.
    pub fn check(&self, chain: &str, spec: &IptSpec) -> i32 {
        match image::do_find(self, chain, spec) {
            Ok(_) => 0,
            Err(rc) => rc,
        }
    }

    /// Marks every rule of the chain to have its counters zeroed on commit
    /// (`ipt_zero_chain`). Builtin policies keep their counters.
    pub fn zero_chain(&mut self, chain: &str) -> i32 {
        log_op(self, OpKind::Zero, chain, 0, None)
    }

    /// Collapses duplicate rules in the chain, keeping the one with the
    /// biggest byte counter. `0` if something was removed, `-ENOENT` otherwise.
    pub fn dedup_chain(&mut self, chain: &str) -> i32 {
        log_op(self, OpKind::DedupChain, chain, 0, None)
    }

    /// Collapses duplicate copies of one rule only (`ipt_dedup_rule`).
    pub fn dedup_rule(&mut self, chain: &str, spec: &IptSpec) -> i32 {
        log_op(self, OpKind::DedupRule, chain, 0, Some(spec))
    }

    /// Zeroes the counters of rules matching source address `src`
    /// (`ipt_zero_src`).
    pub fn zero_src(&mut self, chain: &str, src: &str) -> i32 {
        let spec = IptSpec {
            src: Some(src.to_string()),
            ..IptSpec::default()
        };
        log_op(self, OpKind::ZeroSrc, chain, 0, Some(&spec))
    }

    /// Zeroes the counters of rules matching destination address `dst`
    /// (`ipt_zero_dst`).
    pub fn zero_dst(&mut self, chain: &str, dst: &str) -> i32 {
        let spec = IptSpec {
            dst: Some(dst.to_string()),
            ..IptSpec::default()
        };
        log_op(self, OpKind::ZeroDst, chain, 0, Some(&spec))
    }

    /// Removes rules whose source (`dst = false`) or destination (`dst = true`)
    /// is multicast or limited broadcast (`ipt_purge_group`).
    pub fn purge_group(&mut self, chain: &str, dst: bool) -> i32 {
        log_op(
            self,
            if dst {
                OpKind::PurgeDst
            } else {
                OpKind::PurgeSrc
            },
            chain,
            0,
            None,
        )
    }

    /// Removes every rule matching this source MAC (`ipt_delete_mac`).
    pub fn delete_mac(&mut self, chain: &str, mac: &str) -> i32 {
        let spec = IptSpec {
            mac: Some(mac.to_string()),
            ..IptSpec::default()
        };
        log_op(self, OpKind::DelMac, chain, 0, Some(&spec))
    }

    /// Pushes every change in one kernel call, retrying on `-EAGAIN` against a
    /// fresh copy of the table (`ipt_tx_commit`). Always releases the
    /// transaction. Returns `0` or a negative errno.
    pub fn commit(mut self, kernel: &dyn Kernel) -> i32 {
        let mut rc = 0;
        if self.dirty {
            for _attempt in 0..8 {
                let mut im = IptImage::default();
                rc = self.serialise(&mut im);
                if rc < 0 {
                    break;
                }
                rc = kernel.store(self.family, &self.table, &im, self.old_entries);
                drop(im);
                if rc != -EAGAIN {
                    break;
                }
                // Someone (netd) changed the table under us: reload and replay.
                self.chains.clear();
                let mut diag = LoadDiag::default();
                rc = self.load_table(kernel, &mut diag);
                if rc < 0 {
                    break;
                }
                self.replaying = true;
                for i in 0..self.log.len() {
                    let op = self.log[i].clone();
                    let _ = run_op(&mut self, &op);
                }
                self.replaying = false;
            }
        }
        rc
    }

    /// Discards the transaction and releases the xtables lock (`ipt_tx_abort`).
    pub fn abort(self) {}
}

impl Drop for IptTx {
    fn drop(&mut self) {
        self.chains.clear();
        self.log.clear();
        self.lock = None;
    }
}

// ============================================================= diagnostics

fn strerror(errno: i32) -> String {
    let text = match errno {
        EPERM => "Operation not permitted",
        ENOENT => "No such file or directory",
        EINTR => "Interrupted system call",
        EIO => "Input/output error",
        EAGAIN => "Resource temporarily unavailable",
        ENOMEM => "Cannot allocate memory",
        EACCES => "Permission denied",
        EFAULT => "Bad address",
        EBUSY => "Device or resource busy",
        EEXIST => "File exists",
        ENODEV => "No such device",
        EINVAL => "Invalid argument",
        EMFILE => "Too many open files",
        ENOSPC => "No space left on device",
        ENOTEMPTY => "Directory not empty",
        ELOOP => "Too many levels of symbolic links",
        EPROTO => "Protocol error",
        _ => return format!("Unknown error {errno}"),
    };
    text.to_string()
}

fn diag_entry_name(entry: &[u8], layout: wire::Layout) -> String {
    if entry.len() < layout.hdr {
        return String::new();
    }
    let toff = wire::rd16(entry, layout.target_offset) as usize;
    if toff + EXT_HEADER_SIZE > entry.len() {
        return String::new();
    }
    wire::read_cstr(&entry[toff + 2..toff + 2 + wire::XT_EXTENSION_MAXNAMELEN]).to_string()
}

/// Re-walks the kernel image with the same invariants `load_table` enforces
/// and reports which one broke, plus the table geometry (`ipt_diagnose`).
///
/// Always fills the returned string. Returns `-EPROTO` when the image loaded
/// but the parser rejected it, or the `load` error (negative errno) otherwise.
pub fn diagnose(kernel: &dyn Kernel, family: Family, table: &str) -> (i32, String) {
    let layout = family.layout();
    let mut im = IptImage::default();
    let rc = kernel.load(family, table, &mut im);
    if rc < 0 {
        return (rc, format!("load: {}", strerror(-rc)));
    }
    let header = format!(
        "size={} n={} valid=0x{:x} hook=[{} {} {} {} {}] under=[{} {} {} {} {}] hdr={}",
        im.size,
        im.num_entries,
        im.valid_hooks,
        im.hook_entry[0],
        im.hook_entry[1],
        im.hook_entry[2],
        im.hook_entry[3],
        im.hook_entry[4],
        im.underflow[0],
        im.underflow[1],
        im.underflow[2],
        im.underflow[3],
        im.underflow[4],
        layout.hdr
    );

    let size = im.size as usize;
    let mut why: Option<String> = None;
    if im.entries.len() < size {
        why = Some("entries shorter than declared size".to_string());
    }
    let mut pol = [false; 5];
    let mut off = 0usize;
    let mut idx = 0i32;
    let mut curhook = -2i32;
    let mut usercnt = -1i32;
    let mut user = String::new();
    let entries = if im.entries.len() >= size {
        &im.entries[..size]
    } else {
        &im.entries[..]
    };
    while why.is_none() && off < size {
        if off + layout.hdr + EXT_HEADER_SIZE > size {
            why = Some(format!("entry #{idx} off={off}: truncated header"));
            break;
        }
        let len = wire::rd16(entries, off + layout.next_offset) as usize;
        let toff = wire::rd16(entries, off + layout.target_offset) as usize;
        if len < layout.hdr + EXT_HEADER_SIZE
            || off + len > size
            || toff < layout.hdr
            || toff >= len
        {
            why = Some(format!(
                "entry #{idx} off={off}: bad next_offset={len} target_offset={toff}"
            ));
            break;
        }
        for h in 0..5 {
            if im.valid_hooks & (1u32 << h) != 0 && im.hook_entry[h] as usize == off {
                curhook = h as i32;
                usercnt = -1;
            }
        }
        let entry = &entries[off..off + len];
        let tn = diag_entry_name(entry, layout);
        if tn == image::XT_ERROR_TARGET {
            if usercnt == 0 {
                why = Some(format!(
                    "user chain '{user}' has no entries (before off={off})"
                ));
                break;
            }
            if off + len == size {
                break;
            }
            let name_end = if toff + EXT_HEADER_SIZE <= entry.len() {
                (toff + EXT_HEADER_SIZE + wire::XT_FUNCTION_MAXNAMELEN).min(entry.len())
            } else {
                toff
            };
            if toff + EXT_HEADER_SIZE <= entry.len() {
                user = wire::read_cstr(&entry[toff + EXT_HEADER_SIZE..name_end]).to_string();
            } else {
                user.clear();
            }
            curhook = -1;
            usercnt = 0;
        } else {
            if curhook == -2 {
                why = Some(format!(
                    "entry #{idx} off={off} target='{tn}' belongs to no chain"
                ));
                break;
            }
            if curhook >= 0 && im.underflow[curhook as usize] as usize == off {
                pol[curhook as usize] = true;
            }
            if curhook == -1 {
                usercnt += 1;
            }
        }
        off += len;
        idx += 1;
    }
    if why.is_none() {
        for h in 0..5 {
            if im.valid_hooks & (1u32 << h) != 0 && !pol[h] {
                why = Some(format!(
                    "chain {}: no entry at underflow={}",
                    HOOKS[h], im.underflow[h]
                ));
                break;
            }
        }
    }

    // Authoritative part: run the real parser and report which check fired.
    let mut tx = IptTx::new_unlocked(family, table);
    let mut diag = LoadDiag::default();
    let lr = tx.load_table(kernel, &mut diag);
    if lr == 0 {
        tx.chains.clear();
    }
    let mut out = format!(
        "{} | {} | load_table rc={} src_line={} a={} b={}",
        header,
        why.as_deref().unwrap_or("walk ok"),
        lr,
        diag.line,
        diag.a,
        diag.b
    );

    if lr < 0 && diag.a != 0 {
        let mut j = IptImage::default();
        if kernel.load(family, table, &mut j) == 0 && j.entries.len() >= j.size as usize {
            let jentries = &j.entries[..j.size as usize];
            let a = diag.a as usize;
            let mut o = 0usize;
            let mut what = "inside no entry boundary";
            let mut tgtname = String::new();
            while o < jentries.len() {
                if o + layout.hdr > jentries.len() {
                    break;
                }
                let len = wire::rd16(jentries, o + layout.next_offset) as usize;
                if len < layout.hdr + EXT_HEADER_SIZE || o + len > jentries.len() {
                    break;
                }
                if o == a {
                    tgtname = diag_entry_name(&jentries[o..o + len], layout);
                    what = if tgtname == image::XT_ERROR_TARGET {
                        "an ERROR (chain header/terminator) entry"
                    } else if tgtname.is_empty() {
                        "a standard-target rule"
                    } else {
                        "a rule with extension target"
                    };
                } else if o < a && a < o + len {
                    what = "the middle of an entry";
                }
                o += len;
            }
            let quoted = if tgtname.is_empty() {
                String::new()
            } else {
                format!(" '{tgtname}'")
            };
            out.push_str(&format!(
                " | jump a={a} points at {what}{quoted} | chains(hdr/first):"
            ));
            let mut o = 0usize;
            let mut listed = 0;
            while o < jentries.len() && listed < 24 {
                let len = wire::rd16(jentries, o + layout.next_offset) as usize;
                if len < layout.hdr + EXT_HEADER_SIZE || o + len > jentries.len() {
                    break;
                }
                let entry = &jentries[o..o + len];
                if diag_entry_name(entry, layout) == image::XT_ERROR_TARGET
                    && o + len != jentries.len()
                {
                    let toff = wire::rd16(entry, layout.target_offset) as usize;
                    let name = if toff + EXT_HEADER_SIZE <= entry.len() {
                        let end = (toff + EXT_HEADER_SIZE + wire::XT_FUNCTION_MAXNAMELEN)
                            .min(entry.len());
                        wire::read_cstr(&entry[toff + EXT_HEADER_SIZE..end])
                    } else {
                        ""
                    };
                    out.push_str(&format!(" {name}:{o}/{}", o + len));
                    listed += 1;
                }
                o += len;
            }
        }
    }
    (-EPROTO, out)
}
