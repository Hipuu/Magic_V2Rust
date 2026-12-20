//! Run a process as an unprivileged uid:gid while keeping every Linux
//! capability root had, ported from `native/jni/service/privdrop.h`.

use crate::paths::{AID_INET, AID_NET_ADMIN, AID_NET_RAW};

/// Maximum supplementary groups (`MV_PRIV_MAX_GROUPS`).
pub const MV_PRIV_MAX_GROUPS: usize = 4;

/// Steps reported by [`drop_priv`] on failure (`MV_PRIV_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivStep {
    Ok,
    KeepCaps,
    Groups,
    SetGid,
    SetUid,
    CapSet,
    Ambient,
}

impl PrivStep {
    /// `mv_priv_step_name`: the failing step's description.
    pub fn name(self) -> &'static str {
        match self {
            PrivStep::Ok => "exec",
            PrivStep::KeepCaps => "prctl(PR_SET_KEEPCAPS)",
            PrivStep::Groups => "setgroups",
            PrivStep::SetGid => "setresgid",
            PrivStep::SetUid => "setresuid",
            PrivStep::CapSet => "capset",
            PrivStep::Ambient => "prctl(PR_CAP_AMBIENT_RAISE)",
        }
    }
}

/// Prepared privilege drop (`mv_priv`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MvPriv {
    pub uid: u32,
    pub gid: u32,
    /// Every capability still in the bounding set.
    pub caps: u64,
    pub groups: Vec<u32>,
}

impl MvPriv {
    /// Builds the group list used by Android: `AID_INET`, `AID_NET_RAW`,
    /// `AID_NET_ADMIN`.
    pub fn android_groups() -> Vec<u32> {
        vec![AID_INET, AID_NET_RAW, AID_NET_ADMIN]
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use super::*;

    const PR_SET_KEEPCAPS: libc::c_int = 8;
    const PR_CAPBSET_READ: libc::c_int = 23;
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_IS_SET: libc::c_ulong = 1;
    const PR_CAP_AMBIENT_RAISE: libc::c_ulong = 2;
    const CAP_VERSION_3: u32 = 0x2008_0522;

    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    fn last_errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(1)
    }

    /// `mv_priv_prepare`: checks for ambient capabilities and collects the
    /// bounding set.  Returns `Err(errno)` when the kernel has no ambient
    /// capabilities (caller keeps running as root).
    pub fn prepare(uid: u32, gid: u32) -> Result<MvPriv, i32> {
        // SAFETY: prctl(PR_CAP_AMBIENT, IS_SET, CAP_CHOWN, 0, 0) only probes
        // kernel support and has no pointer arguments.
        let rc = unsafe {
            libc::prctl(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_IS_SET,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        if rc < 0 {
            return Err(last_errno());
        }
        let mut caps: u64 = 0;
        for c in 0..64u64 {
            // SAFETY: prctl(PR_CAPBSET_READ, c) takes only scalar arguments.
            let r = unsafe {
                libc::prctl(
                    PR_CAPBSET_READ,
                    c as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                )
            };
            if r < 0 {
                break; // EINVAL: past the last capability of this kernel
            }
            if r > 0 {
                caps |= 1u64 << c;
            }
        }
        if caps == 0 {
            return Err(1); // EPERM
        }
        Ok(MvPriv {
            uid,
            gid,
            caps,
            groups: MvPriv::android_groups(),
        })
    }

    /// `mv_priv_drop`: performs the drop (system calls only).  Returns the
    /// failing step and errno, or `(PrivStep::Ok, 0)`.
    pub fn drop_priv(p: &MvPriv) -> (PrivStep, i32) {
        // SAFETY: prctl(PR_SET_KEEPCAPS, 1) takes scalar arguments.
        if unsafe { libc::prctl(PR_SET_KEEPCAPS, 1 as libc::c_ulong, 0, 0, 0) } < 0 {
            return (PrivStep::KeepCaps, last_errno());
        }
        let groups: Vec<libc::gid_t> = p.groups.iter().map(|&g| g as libc::gid_t).collect();
        // SAFETY: groups.as_ptr() is valid for groups.len() gid_t values.
        if unsafe { libc::setgroups(groups.len(), groups.as_ptr()) } < 0 {
            return (PrivStep::Groups, last_errno());
        }
        // SAFETY: setresgid takes scalar ids.
        if unsafe {
            libc::setresgid(
                p.gid as libc::gid_t,
                p.gid as libc::gid_t,
                p.gid as libc::gid_t,
            )
        } < 0
        {
            return (PrivStep::SetGid, last_errno());
        }
        // SAFETY: setresuid takes scalar ids.
        if unsafe {
            libc::setresuid(
                p.uid as libc::uid_t,
                p.uid as libc::uid_t,
                p.uid as libc::uid_t,
            )
        } < 0
        {
            return (PrivStep::SetUid, last_errno());
        }
        let hdr = CapHeader {
            version: CAP_VERSION_3,
            pid: 0,
        };
        let mut data = [
            CapData {
                effective: (p.caps & 0xffff_ffff) as u32,
                permitted: (p.caps & 0xffff_ffff) as u32,
                inheritable: (p.caps & 0xffff_ffff) as u32,
            },
            CapData {
                effective: (p.caps >> 32) as u32,
                permitted: (p.caps >> 32) as u32,
                inheritable: (p.caps >> 32) as u32,
            },
        ];
        // SAFETY: hdr and data point to valid __user_cap_* structs; capset
        // copies them from userspace and does not retain the pointers.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_capset,
                &hdr as *const CapHeader,
                data.as_mut_ptr(),
            )
        };
        if rc < 0 {
            return (PrivStep::CapSet, last_errno());
        }
        for c in 0..64u64 {
            if p.caps & (1u64 << c) != 0 {
                // SAFETY: prctl(PR_CAP_AMBIENT, RAISE, c) takes scalars.
                let r = unsafe {
                    libc::prctl(
                        PR_CAP_AMBIENT,
                        PR_CAP_AMBIENT_RAISE,
                        c as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                    )
                };
                if r < 0 {
                    return (PrivStep::Ambient, last_errno());
                }
            }
        }
        (PrivStep::Ok, 0)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod imp {
    use super::*;

    /// Non-Unix hosts have no Linux capabilities; the drop is unsupported.
    pub fn prepare(_uid: u32, _gid: u32) -> Result<MvPriv, i32> {
        Err(38) // ENOSYS
    }

    pub fn drop_priv(_p: &MvPriv) -> (PrivStep, i32) {
        (PrivStep::KeepCaps, 38)
    }
}

pub use imp::{drop_priv, prepare};

/// Initializes the privilege-drop structure (`mv_priv_prepare`).
pub fn mv_priv_prepare(uid: u32, gid: u32) -> Result<MvPriv, i32> {
    prepare(uid, gid)
}

/// Performs the prepared drop (`mv_priv_drop`).
pub fn mv_priv_drop(p: &MvPriv) -> (PrivStep, i32) {
    drop_priv(p)
}

/// `mv_oom_protect(pid)`: writes `-1000` to `/proc/<pid|self>/oom_score_adj`.
/// Returns `Ok(())` when exactly 5 bytes were written.
pub fn oom_protect(pid: i32) -> Result<(), i32> {
    use std::io::Write;
    let target = if pid > 0 {
        format!("/proc/{pid}/oom_score_adj")
    } else {
        "/proc/self/oom_score_adj".to_string()
    };
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(&target)
        .map_err(|e| e.raw_os_error().unwrap_or(5))?;
    match file.write(b"-1000") {
        Ok(5) => Ok(()),
        Ok(_) => Err(5),
        Err(e) => Err(e.raw_os_error().unwrap_or(5)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_names_match_c_strings() {
        assert_eq!(PrivStep::Ok.name(), "exec");
        assert_eq!(PrivStep::KeepCaps.name(), "prctl(PR_SET_KEEPCAPS)");
        assert_eq!(PrivStep::Groups.name(), "setgroups");
        assert_eq!(PrivStep::SetGid.name(), "setresgid");
        assert_eq!(PrivStep::SetUid.name(), "setresuid");
        assert_eq!(PrivStep::CapSet.name(), "capset");
        assert_eq!(PrivStep::Ambient.name(), "prctl(PR_CAP_AMBIENT_RAISE)");
    }

    #[test]
    fn android_groups_match_privdrop_h() {
        let groups = MvPriv::android_groups();
        assert_eq!(groups, vec![3003, 3004, 3005]);
        assert!(groups.len() <= MV_PRIV_MAX_GROUPS);
    }

    #[test]
    fn mv_priv_fields_round_trip() {
        let p = MvPriv {
            uid: 9999,
            gid: 0,
            caps: 0b1011,
            groups: MvPriv::android_groups(),
        };
        assert_eq!(p.uid, 9999);
        assert_eq!(p.gid, 0);
        assert_eq!(p.caps, 11);
        assert_eq!(p.groups.len(), 3);
    }

    #[test]
    fn oom_protect_fails_cleanly_for_missing_pid_dir() {
        // In a container/host without that pid, writing /proc/<large>/oom_score_adj fails.
        let r = oom_protect(i32::MAX - 1);
        assert!(r.is_err());
    }
}
