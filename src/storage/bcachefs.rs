//! Direct Linux kernel ioctl management for per-group `bcachefs` subvolumes,
//! read-only snapshots, tiered retention pruning, CoW snapshot tree accounting,
//! and instant `FICLONE` repository restores.
//!
//! All kernel calls run unprivileged (no `CAP_SYS_ADMIN` and zero external
//! `bcachefs` CLI subprocesses), using exact Linux kernel UAPI layouts from
//! `fs/bcachefs/bcachefs_ioctl.rs`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::{Mutex as SyncMutex, RwLock};
use serde::Serialize;
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

use crate::auth::{AuthStore, EffectiveBackend, has_local_repos};
use crate::config::{
    BcachefsSnapshotMode, SnapshotRetentionPolicy, parse_snapshot_retention_spec,
};
use crate::peer::PeerReplicationEngine;
use crate::storage::fd_cache::{rename_noreplace, sync_dir};
use crate::storage::multi_repo::{MultiRepo, StorageManager};
use crate::storage::{
    ObjectRepo, RepoStats, StorageError, unix_now_secs, validate_repo_or_group_name,
};
use crate::telemetry;

/// `BCACHEFS_SUPER_MAGIC` from `fs/bcachefs/format.rs`.
pub const BCACHEFS_SUPER_MAGIC: i64 = 0xca45_1a4e;
/// bcachefs ioctl magic byte (`'¼' == 0xbc`).
pub const BCH_IOCTL_TYPE: u32 = 0xbc;

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;
const IOC_RW: u32 = IOC_READ | IOC_WRITE;

const IOC_NRBITS: u32 = 8;
const IOC_TYPEBITS: u32 = 8;
const IOC_SIZEBITS: u32 = 14;

const IOC_NRSHIFT: u32 = 0;
const IOC_TYPESHIFT: u32 = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;

const fn linux_ioc(dir: u32, ty: u32, nr: u32, size: usize) -> libc::Ioctl {
    let raw = (dir << IOC_DIRSHIFT)
        | (ty << IOC_TYPESHIFT)
        | (nr << IOC_NRSHIFT)
        | ((size as u32) << IOC_SIZESHIFT);
    raw as libc::Ioctl
}

/// `_IOW(0x94, 9, int)` from `<linux/fs.h>` (`0x4004_9409`).
pub const FICLONE: libc::Ioctl = linux_ioc(IOC_WRITE, 0x94, 9, std::mem::size_of::<libc::c_int>());

/// `SubvolFlags::SNAPSHOT_CREATE`
pub const BCH_SUBVOL_SNAPSHOT_CREATE: u32 = 1 << 0;
/// `SubvolFlags::SNAPSHOT_RO`
pub const BCH_SUBVOL_SNAPSHOT_RO: u32 = 1 << 1;

/// `SubvolumeFlags::ro` bit returned in `IoctlSubvolDirent::flags`.
pub const BCH_SUBVOL_FLAG_RO: u32 = 1 << 0;
/// `SubvolumeFlags::snap` bit returned in `IoctlSubvolDirent::flags`.
pub const BCH_SUBVOL_FLAG_SNAP: u32 = 1 << 1;

const SNAPSHOTS_DIR_NAME: &str = ".snapshots";
const QUERY_ACCOUNTING_FREE_NR: usize = 8;
const SECTOR_BYTES: u64 = 512;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IoctlErrMsg {
    pub msg_ptr: u64,
    pub msg_len: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IoctlSubvolume {
    pub flags: u32,
    pub dirfd: u32,
    pub mode: u16,
    pub pad: [u16; 3],
    pub dst_ptr: u64,
    pub src_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IoctlSubvolumeV2 {
    pub flags: u32,
    pub dirfd: u32,
    pub mode: u16,
    pub pad: [u16; 3],
    pub dst_ptr: u64,
    pub src_ptr: u64,
    pub err: IoctlErrMsg,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IoctlSubvolDirentHead {
    pub reclen: u32,
    pub subvolid: u32,
    pub flags: u32,
    pub snapshot_parent: u32,
    pub otime_sec: u64,
    pub otime_nsec: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IoctlSubvolReaddir {
    pub pos: u32,
    pub buf_size: u32,
    pub buf: u64,
    pub used: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IoctlSubvolToPath {
    pub subvolid: u32,
    pub buf_size: u32,
    pub buf: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IoctlSnapshotNode {
    pub id: u32,
    pub parent: u32,
    pub children: [u32; 2],
    pub subvol: u32,
    pub flags: u32,
    pub pad: [u32; 2],
    pub sectors: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IoctlSnapshotTreeQuery {
    pub tree_id: u32,
    pub master_subvol: u32,
    pub root_snapshot: u32,
    pub nr: u32,
    pub total: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IoctlSnapshotNodeV2 {
    pub id: u32,
    pub parent: u32,
    pub children: [u32; 2],
    pub subvol: u32,
    pub flags: u32,
    pub pad: [u32; 2],
    pub sectors: u64,
    pub nr_keys: u64,
    pub key_bytes: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IoctlSnapshotTreeQueryV2 {
    pub tree_id: u32,
    pub master_subvol: u32,
    pub root_snapshot: u32,
    pub nr: u32,
    pub total: u32,
    pub node_size: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IoctlQueryAccountingV2 {
    pub capacity: u64,
    pub used: u64,
    pub online_reserved: u64,
    pub free: [u64; QUERY_ACCOUNTING_FREE_NR],
    pub free_now: [u64; QUERY_ACCOUNTING_FREE_NR],
    pub accounting_u64s: u32,
    pub accounting_types_mask: u32,
}

// Compile-time UAPI ABI size verification matching `fs/bcachefs/bcachefs_ioctl.rs`.
const _: () = assert!(std::mem::size_of::<IoctlErrMsg>() == 16);
const _: () = assert!(std::mem::size_of::<IoctlSubvolume>() == 32);
const _: () = assert!(std::mem::size_of::<IoctlSubvolumeV2>() == 48);
const _: () = assert!(std::mem::size_of::<IoctlSubvolDirentHead>() == 32);
const _: () = assert!(std::mem::size_of::<IoctlSubvolReaddir>() == 24);
const _: () = assert!(std::mem::size_of::<IoctlSubvolToPath>() == 16);
const _: () = assert!(std::mem::size_of::<IoctlSnapshotNode>() == 40);
const _: () = assert!(std::mem::size_of::<IoctlSnapshotTreeQuery>() == 24);
const _: () = assert!(std::mem::size_of::<IoctlSnapshotNodeV2>() == 56);
const _: () = assert!(std::mem::size_of::<IoctlSnapshotTreeQueryV2>() == 24);
const _: () = assert!(std::mem::size_of::<IoctlQueryAccountingV2>() == 160);

pub const BCH_IOCTL_SUBVOLUME_CREATE: libc::Ioctl =
    linux_ioc(IOC_WRITE, BCH_IOCTL_TYPE, 16, std::mem::size_of::<IoctlSubvolume>());
pub const BCH_IOCTL_SUBVOLUME_DESTROY: libc::Ioctl =
    linux_ioc(IOC_WRITE, BCH_IOCTL_TYPE, 17, std::mem::size_of::<IoctlSubvolume>());
pub const BCH_IOCTL_SUBVOLUME_CREATE_V2: libc::Ioctl = linux_ioc(
    IOC_WRITE,
    BCH_IOCTL_TYPE,
    29,
    std::mem::size_of::<IoctlSubvolumeV2>(),
);
pub const BCH_IOCTL_SUBVOLUME_DESTROY_V2: libc::Ioctl = linux_ioc(
    IOC_WRITE,
    BCH_IOCTL_TYPE,
    30,
    std::mem::size_of::<IoctlSubvolumeV2>(),
);
pub const BCH_IOCTL_SUBVOLUME_LIST: libc::Ioctl = linux_ioc(
    IOC_RW,
    BCH_IOCTL_TYPE,
    31,
    std::mem::size_of::<IoctlSubvolReaddir>(),
);
pub const BCH_IOCTL_SUBVOLUME_TO_PATH: libc::Ioctl = linux_ioc(
    IOC_RW,
    BCH_IOCTL_TYPE,
    32,
    std::mem::size_of::<IoctlSubvolToPath>(),
);
pub const BCH_IOCTL_SNAPSHOT_TREE: libc::Ioctl = linux_ioc(
    IOC_RW,
    BCH_IOCTL_TYPE,
    33,
    std::mem::size_of::<IoctlSnapshotTreeQuery>(),
);
pub const BCH_IOCTL_SNAPSHOT_TREE_V2: libc::Ioctl = linux_ioc(
    IOC_RW,
    BCH_IOCTL_TYPE,
    35,
    std::mem::size_of::<IoctlSnapshotTreeQueryV2>(),
);
/// Note: kernel defines `BCH_IOCTL_QUERY_ACCOUNTING_v2` with `_IOW` (dir = write), NOT `_IOWR`.
pub const BCH_IOCTL_QUERY_ACCOUNTING_V2: libc::Ioctl = linux_ioc(
    IOC_WRITE,
    BCH_IOCTL_TYPE,
    37,
    std::mem::size_of::<IoctlQueryAccountingV2>(),
);

/// Metadata for a child subvolume or snapshot returned by `BCH_IOCTL_SUBVOLUME_LIST`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubvolInfo {
    pub subvol_id: u32,
    pub flags: u32,
    pub snapshot_parent: u32,
    pub otime_sec: u64,
    pub otime_nsec: u32,
    pub rel_path: String,
}

impl SubvolInfo {
    #[inline]
    pub fn is_ro(&self) -> bool {
        self.flags & BCH_SUBVOL_FLAG_RO != 0
    }

    #[inline]
    pub fn is_snapshot(&self) -> bool {
        self.flags & BCH_SUBVOL_FLAG_SNAP != 0
    }
}

/// Snapshot tree node from `BCH_IOCTL_SNAPSHOT_TREE_v2` (or v1 fallback).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotNodeInfo {
    pub id: u32,
    pub parent: u32,
    pub children: [u32; 2],
    pub subvol: u32,
    pub flags: u32,
    pub sectors: u64,
    pub nr_keys: u64,
    pub key_bytes: u64,
}

/// Snapshot tree query result for a subvolume's snapshot tree.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnapshotTreeInfo {
    pub tree_id: u32,
    pub master_subvol: u32,
    pub root_snapshot: u32,
    pub nodes: Vec<SnapshotNodeInfo>,
}

/// Abstract kernel interface enabling both unprivileged mock-kernel testing and
/// production Linux kernel ioctls.
pub trait BcachefsBackend: Send + Sync {
    fn is_bcachefs(&self, path: &Path) -> io::Result<bool>;
    fn is_subvolume(&self, base_path: &Path, dir_path: &Path) -> io::Result<bool>;
    fn create_subvolume(&self, fs_dir: &Path, dst: &Path) -> io::Result<()>;
    fn create_ro_snapshot(&self, fs_dir: &Path, src: &Path, dst: &Path) -> io::Result<()>;
    fn destroy_subvolume(&self, fs_dir: &Path, dst: &Path) -> io::Result<()>;
    fn list_subvolumes(&self, dir: &Path) -> io::Result<Vec<SubvolInfo>>;
    fn subvolume_to_path(&self, dir: &Path, subvol_id: u32) -> io::Result<String>;
    fn query_snapshot_tree(&self, dir: &Path) -> io::Result<SnapshotTreeInfo>;
    fn query_free_now_bytes(&self, dir: &Path) -> io::Result<Option<u64>>;
    fn swap_in_subvolume(&self, tmp_subvol: &Path, target_dir: &Path) -> io::Result<()>;
}

#[derive(Debug, Default)]
pub struct KernelBcachefsBackend;

fn path_to_cstring(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))
}

fn open_dir_fd(dir: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(dir)
}

fn extract_err_msg(err_buf: &[u8]) -> Option<String> {
    let nul_pos = err_buf.iter().position(|&b| b == 0).unwrap_or(err_buf.len());
    let msg = String::from_utf8_lossy(&err_buf[..nul_pos]).trim().to_string();
    if msg.is_empty() { None } else { Some(msg) }
}

fn subvol_ioctl_with_v2_fallback(
    fs_dir: &Path,
    flags: u32,
    mode: u16,
    dst: &Path,
    src: Option<&Path>,
    cmd_v2: libc::Ioctl,
    cmd_v1: libc::Ioctl,
) -> io::Result<()> {
    let dir_file = open_dir_fd(fs_dir)?;
    let dst_c = path_to_cstring(dst)?;
    let src_c = src.map(path_to_cstring).transpose()?;
    let mut err_buf = vec![0u8; 4096];

    let mut v2 = IoctlSubvolumeV2 {
        flags,
        dirfd: libc::AT_FDCWD as u32,
        mode,
        pad: [0; 3],
        dst_ptr: dst_c.as_ptr() as u64,
        src_ptr: src_c.as_ref().map_or(0, |s| s.as_ptr() as u64),
        err: IoctlErrMsg {
            msg_ptr: err_buf.as_mut_ptr() as u64,
            msg_len: err_buf.len() as u32,
            pad: 0,
        },
    };
    // SAFETY: `v2` matches kernel `IoctlSubvolumeV2`, and `dst_c`/`src_c`/`err_buf` remain alive for call duration.
    let rc = unsafe { libc::ioctl(dir_file.as_raw_fd(), cmd_v2, &mut v2) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(libc::ENOTTY) {
        if let Some(kernel_msg) = extract_err_msg(&err_buf) {
            return Err(io::Error::new(err.kind(), format!("{err}: {kernel_msg}")));
        }
        return Err(err);
    }

    let v1 = IoctlSubvolume {
        flags,
        dirfd: libc::AT_FDCWD as u32,
        mode,
        pad: [0; 3],
        dst_ptr: dst_c.as_ptr() as u64,
        src_ptr: src_c.as_ref().map_or(0, |s| s.as_ptr() as u64),
    };
    // SAFETY: `v1` matches legacy kernel `IoctlSubvolume`, and `dst_c`/`src_c` outlive the ioctl.
    let rc_v1 = unsafe { libc::ioctl(dir_file.as_raw_fd(), cmd_v1, &v1) };
    if rc_v1 == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

impl KernelBcachefsBackend {
    fn query_snapshot_tree_inner(
        &self,
        dir: &Path,
        header_only: bool,
    ) -> io::Result<SnapshotTreeInfo> {
        let dir_file = open_dir_fd(dir)?;
        let fd = dir_file.as_raw_fd();

        if header_only {
            let mut q2 = IoctlSnapshotTreeQueryV2 {
                tree_id: 0,
                master_subvol: 0,
                root_snapshot: 0,
                nr: 0,
                total: 0,
                node_size: std::mem::size_of::<IoctlSnapshotNodeV2>() as u32,
            };
            // SAFETY: `q2` has `nr = 0`, `node_size > 0`, and valid aligned header storage.
            let rc = unsafe { libc::ioctl(fd, BCH_IOCTL_SNAPSHOT_TREE_V2, &mut q2) };
            if rc == 0 {
                return Ok(SnapshotTreeInfo {
                    tree_id: q2.tree_id,
                    master_subvol: q2.master_subvol,
                    root_snapshot: q2.root_snapshot,
                    nodes: Vec::new(),
                });
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOTTY) {
                return Err(err);
            }

            let mut q1 = IoctlSnapshotTreeQuery::default();
            // SAFETY: `q1` has `nr = 0` and valid aligned header storage.
            let rc1 = unsafe { libc::ioctl(fd, BCH_IOCTL_SNAPSHOT_TREE, &mut q1) };
            if rc1 == 0 {
                return Ok(SnapshotTreeInfo {
                    tree_id: q1.tree_id,
                    master_subvol: q1.master_subvol,
                    root_snapshot: q1.root_snapshot,
                    nodes: Vec::new(),
                });
            }
            return Err(io::Error::last_os_error());
        }

        // Full tree query with v2 negotiation and ERANGE resize loop.
        let hdr_size = std::mem::size_of::<IoctlSnapshotTreeQueryV2>();
        let elem_v2_size = std::mem::size_of::<IoctlSnapshotNodeV2>();
        let mut cap = 64usize;
        let mut try_v1 = false;

        for _attempt in 0..6 {
            let total_bytes = hdr_size + cap * elem_v2_size;
            let mut words = vec![0u64; total_bytes.div_ceil(8)];
            let hdr_ptr = words.as_mut_ptr() as *mut IoctlSnapshotTreeQueryV2;
            // SAFETY: `words` is 8-byte aligned and sized at least `hdr_size + cap * elem_v2_size`.
            unsafe {
                std::ptr::write(
                    hdr_ptr,
                    IoctlSnapshotTreeQueryV2 {
                        tree_id: 0,
                        master_subvol: 0,
                        root_snapshot: 0,
                        nr: cap as u32,
                        total: 0,
                        node_size: elem_v2_size as u32,
                    },
                );
            }
            // SAFETY: `words` contains an initialized header followed by `cap * elem_v2_size` bytes.
            let rc = unsafe { libc::ioctl(fd, BCH_IOCTL_SNAPSHOT_TREE_V2, words.as_mut_ptr()) };
            // SAFETY: `words` remains valid and aligned; kernel may populate `total` even on `ERANGE`.
            let hdr = unsafe { std::ptr::read(hdr_ptr) };

            if rc == 0 {
                let stride = (hdr.node_size as usize).min(elem_v2_size);
                let count = (hdr.nr as usize).min(cap);
                let raw_bytes = unsafe {
                    std::slice::from_raw_parts(words.as_ptr() as *const u8, words.len() * 8)
                };
                let mut nodes = Vec::with_capacity(count);
                if stride > 0 {
                    for i in 0..count {
                        let start = hdr_size + i * stride;
                        let end = start + stride;
                        if end > raw_bytes.len() {
                            break;
                        }
                        let mut node = IoctlSnapshotNodeV2::default();
                        // SAFETY: `stride <= elem_v2_size` and `raw_bytes[start..end]` is within slice.
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                raw_bytes.as_ptr().add(start),
                                &mut node as *mut IoctlSnapshotNodeV2 as *mut u8,
                                stride,
                            );
                        }
                        nodes.push(SnapshotNodeInfo {
                            id: node.id,
                            parent: node.parent,
                            children: node.children,
                            subvol: node.subvol,
                            flags: node.flags,
                            sectors: node.sectors,
                            nr_keys: node.nr_keys,
                            key_bytes: node.key_bytes,
                        });
                    }
                }
                return Ok(SnapshotTreeInfo {
                    tree_id: hdr.tree_id,
                    master_subvol: hdr.master_subvol,
                    root_snapshot: hdr.root_snapshot,
                    nodes,
                });
            }

            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ENOTTY) => {
                    try_v1 = true;
                    break;
                }
                Some(libc::ERANGE) => {
                    let next = (hdr.total as usize)
                        .saturating_add(16)
                        .max(cap.saturating_mul(2))
                        .min(1_048_576);
                    if next <= cap {
                        return Err(err);
                    }
                    cap = next;
                }
                _ => return Err(err),
            }
        }

        if !try_v1 {
            return Err(io::Error::other(
                "BCH_IOCTL_SNAPSHOT_TREE_v2 exceeded retry bound",
            ));
        }

        // Legacy v1 fallback
        let hdr1_size = std::mem::size_of::<IoctlSnapshotTreeQuery>();
        let elem_v1_size = std::mem::size_of::<IoctlSnapshotNode>();
        let mut cap1 = 64usize;
        for _attempt in 0..6 {
            let total_bytes = hdr1_size + cap1 * elem_v1_size;
            let mut words = vec![0u64; total_bytes.div_ceil(8)];
            let hdr_ptr = words.as_mut_ptr() as *mut IoctlSnapshotTreeQuery;
            // SAFETY: `words` is 8-byte aligned and large enough for header + `cap1` nodes.
            unsafe {
                std::ptr::write(
                    hdr_ptr,
                    IoctlSnapshotTreeQuery {
                        tree_id: 0,
                        master_subvol: 0,
                        root_snapshot: 0,
                        nr: cap1 as u32,
                        total: 0,
                        pad: 0,
                    },
                );
            }
            // SAFETY: `words` is properly aligned and sized for v1 query.
            let rc = unsafe { libc::ioctl(fd, BCH_IOCTL_SNAPSHOT_TREE, words.as_mut_ptr()) };
            // SAFETY: kernel may update header fields even on ERANGE.
            let hdr = unsafe { std::ptr::read(hdr_ptr) };
            if rc == 0 {
                let count = (hdr.nr as usize).min(cap1);
                let raw_bytes = unsafe {
                    std::slice::from_raw_parts(words.as_ptr() as *const u8, words.len() * 8)
                };
                let mut nodes = Vec::with_capacity(count);
                for i in 0..count {
                    let start = hdr1_size + i * elem_v1_size;
                    if start + elem_v1_size > raw_bytes.len() {
                        break;
                    }
                    let mut node = IoctlSnapshotNode::default();
                    // SAFETY: bounded read of `IoctlSnapshotNode` into aligned local struct.
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            raw_bytes.as_ptr().add(start),
                            &mut node as *mut IoctlSnapshotNode as *mut u8,
                            elem_v1_size,
                        );
                    }
                    nodes.push(SnapshotNodeInfo {
                        id: node.id,
                        parent: node.parent,
                        children: node.children,
                        subvol: node.subvol,
                        flags: node.flags,
                        sectors: node.sectors,
                        nr_keys: 0,
                        key_bytes: 0,
                    });
                }
                return Ok(SnapshotTreeInfo {
                    tree_id: hdr.tree_id,
                    master_subvol: hdr.master_subvol,
                    root_snapshot: hdr.root_snapshot,
                    nodes,
                });
            }

            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ERANGE) {
                let next = (hdr.total as usize)
                    .saturating_add(16)
                    .max(cap1.saturating_mul(2))
                    .min(1_048_576);
                if next <= cap1 {
                    return Err(err);
                }
                cap1 = next;
            } else {
                return Err(err);
            }
        }

        Err(io::Error::other(
            "BCH_IOCTL_SNAPSHOT_TREE exceeded retry bound",
        ))
    }
}

impl BcachefsBackend for KernelBcachefsBackend {
    fn is_bcachefs(&self, path: &Path) -> io::Result<bool> {
        let c_path = path_to_cstring(path)?;
        // SAFETY: `st` is zeroed and `c_path` is a valid NUL-terminated path.
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut st) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(st.f_type as i64 == BCACHEFS_SUPER_MAGIC)
    }

    fn is_subvolume(&self, base_path: &Path, dir_path: &Path) -> io::Result<bool> {
        if !dir_path.is_dir() {
            return Ok(false);
        }
        match (
            self.query_snapshot_tree_inner(base_path, true),
            self.query_snapshot_tree_inner(dir_path, true),
        ) {
            (Ok(base_hdr), Ok(dir_hdr)) => {
                if dir_hdr.master_subvol != base_hdr.master_subvol
                    || dir_hdr.root_snapshot != base_hdr.root_snapshot
                {
                    return Ok(true);
                }
            }
            (Err(e), _) | (_, Err(e))
                if !matches!(
                    e.raw_os_error(),
                    Some(libc::ENOTTY | libc::EOPNOTSUPP | libc::ENOENT)
                ) =>
            {
                return Err(e);
            }
            _ => {}
        }

        // Fallback via `list_subvolumes` (handles writable snapshot subvols or legacy kernels).
        let Ok(rel) = dir_path.strip_prefix(base_path) else {
            return Ok(false);
        };
        let rel_norm = rel.to_string_lossy().trim_matches('/').to_string();
        if rel_norm.is_empty() {
            return Ok(false);
        }
        match self.list_subvolumes(base_path) {
            Ok(list) => Ok(list.iter().any(|s| {
                let s_norm = s.rel_path.trim_matches('/');
                s_norm == rel_norm || s_norm.ends_with(&format!("/{rel_norm}"))
            })),
            Err(e) if e.raw_os_error() == Some(libc::ENOTTY) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn create_subvolume(&self, fs_dir: &Path, dst: &Path) -> io::Result<()> {
        subvol_ioctl_with_v2_fallback(
            fs_dir,
            0,
            0o750,
            dst,
            None,
            BCH_IOCTL_SUBVOLUME_CREATE_V2,
            BCH_IOCTL_SUBVOLUME_CREATE,
        )
    }

    fn create_ro_snapshot(&self, fs_dir: &Path, src: &Path, dst: &Path) -> io::Result<()> {
        // Note: `mode = 0o750` allows unprivileged owner (`megarest`) to later pass `MAY_WRITE`
        // during `BCH_IOCTL_SUBVOLUME_DESTROY` while the subvolume remains immutable (`SNAPSHOT_RO`).
        subvol_ioctl_with_v2_fallback(
            fs_dir,
            BCH_SUBVOL_SNAPSHOT_CREATE | BCH_SUBVOL_SNAPSHOT_RO,
            0o750,
            dst,
            Some(src),
            BCH_IOCTL_SUBVOLUME_CREATE_V2,
            BCH_IOCTL_SUBVOLUME_CREATE,
        )
    }

    fn destroy_subvolume(&self, fs_dir: &Path, dst: &Path) -> io::Result<()> {
        subvol_ioctl_with_v2_fallback(
            fs_dir,
            0,
            0,
            dst,
            None,
            BCH_IOCTL_SUBVOLUME_DESTROY_V2,
            BCH_IOCTL_SUBVOLUME_DESTROY,
        )
    }

    fn list_subvolumes(&self, dir: &Path) -> io::Result<Vec<SubvolInfo>> {
        let dir_file = open_dir_fd(dir)?;
        let fd = dir_file.as_raw_fd();
        let mut buf_size = 64 * 1024usize;
        let mut words = vec![0u64; buf_size.div_ceil(8)];
        let mut pos = 0u32;
        let mut out = Vec::new();
        let head_size = std::mem::size_of::<IoctlSubvolDirentHead>();

        loop {
            let mut arg = IoctlSubvolReaddir {
                pos,
                buf_size: buf_size as u32,
                buf: words.as_mut_ptr() as u64,
                used: 0,
                pad: 0,
            };
            // SAFETY: `arg` and `words` buffer remain valid and 8-byte aligned across the ioctl.
            let rc = unsafe { libc::ioctl(fd, BCH_IOCTL_SUBVOLUME_LIST, &mut arg) };
            if rc != 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ERANGE) && buf_size < 4 * 1024 * 1024 {
                    buf_size *= 2;
                    words = vec![0u64; buf_size.div_ceil(8)];
                    continue;
                }
                return Err(err);
            }

            let used = (arg.used as usize).min(buf_size);
            if used == 0 {
                break;
            }
            // SAFETY: reading initialized bytes `0..used` written by kernel into `words`.
            let raw = unsafe { std::slice::from_raw_parts(words.as_ptr() as *const u8, used) };
            let mut off = 0usize;
            while off + head_size <= used {
                let mut hdr = IoctlSubvolDirentHead::default();
                // SAFETY: bounded copy of aligned `IoctlSubvolDirentHead`.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        raw.as_ptr().add(off),
                        &mut hdr as *mut IoctlSubvolDirentHead as *mut u8,
                        head_size,
                    );
                }
                let reclen = hdr.reclen as usize;
                if reclen < head_size || off + reclen > used {
                    break;
                }
                let path_slice = &raw[off + head_size..off + reclen];
                let nul_end = path_slice
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(path_slice.len());
                let rel_path = String::from_utf8_lossy(&path_slice[..nul_end]).into_owned();
                out.push(SubvolInfo {
                    subvol_id: hdr.subvolid,
                    flags: hdr.flags,
                    snapshot_parent: hdr.snapshot_parent,
                    otime_sec: hdr.otime_sec,
                    otime_nsec: hdr.otime_nsec,
                    rel_path,
                });
                off += reclen;
            }

            if arg.pos == pos {
                break;
            }
            pos = arg.pos;
        }

        Ok(out)
    }

    fn subvolume_to_path(&self, dir: &Path, subvol_id: u32) -> io::Result<String> {
        let dir_file = open_dir_fd(dir)?;
        let fd = dir_file.as_raw_fd();
        let mut buf_size = 4096usize;
        loop {
            let mut buf = vec![0u8; buf_size];
            let mut arg = IoctlSubvolToPath {
                subvolid: subvol_id,
                buf_size: buf.len() as u32,
                buf: buf.as_mut_ptr() as u64,
            };
            // SAFETY: `arg` and `buf` outlive the ioctl.
            let rc = unsafe { libc::ioctl(fd, BCH_IOCTL_SUBVOLUME_TO_PATH, &mut arg) };
            if rc == 0 {
                let cstr = CStr::from_bytes_until_nul(&buf).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "missing NUL in subvolume path")
                })?;
                return Ok(cstr.to_string_lossy().into_owned());
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ERANGE) && buf_size < 65_536 {
                buf_size *= 2;
                continue;
            }
            return Err(err);
        }
    }

    fn query_snapshot_tree(&self, dir: &Path) -> io::Result<SnapshotTreeInfo> {
        self.query_snapshot_tree_inner(dir, false)
    }

    fn query_free_now_bytes(&self, dir: &Path) -> io::Result<Option<u64>> {
        let dir_file = open_dir_fd(dir)?;
        // `accounting_types_mask = 0` + `accounting_u64s = 0` passes unprivileged checks in
        // `fs/bcachefs/init/chardev.rs` while populating `free` and `free_now`.
        let mut arg = IoctlQueryAccountingV2::default();
        // SAFETY: `BCH_IOCTL_QUERY_ACCOUNTING_V2` reads `accounting_types_mask = 0` and writes counts.
        let rc = unsafe {
            libc::ioctl(
                dir_file.as_raw_fd(),
                BCH_IOCTL_QUERY_ACCOUNTING_V2,
                &mut arg,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOTTY | libc::EOPNOTSUPP | libc::EPERM | libc::EACCES)
            ) {
                return Ok(None);
            }
            return Err(err);
        }
        if arg.free_now[0] > 0 {
            Ok(Some(arg.free_now[0].saturating_mul(SECTOR_BYTES)))
        } else if arg.free[0] > 0 {
            Ok(Some(arg.free[0].saturating_mul(SECTOR_BYTES)))
        } else {
            Ok(None)
        }
    }

    fn swap_in_subvolume(&self, tmp_subvol: &Path, target_dir: &Path) -> io::Result<()> {
        let tmp_c = path_to_cstring(tmp_subvol)?;
        let target_c = path_to_cstring(target_dir)?;
        // SAFETY: valid NUL-terminated path strings passed to `renameat2(RENAME_EXCHANGE)`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                tmp_c.as_ptr(),
                libc::AT_FDCWD,
                target_c.as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if !matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EINVAL)) {
            return Err(err);
        }

        let parent = target_dir.parent().unwrap_or_else(|| Path::new("."));
        let backup = parent.join(format!(".swap-backup-{}", Uuid::new_v4()));
        rename_noreplace(target_dir, &backup)?;
        if let Err(e) = rename_noreplace(tmp_subvol, target_dir) {
            let _ = rename_noreplace(&backup, target_dir);
            return Err(e);
        }
        let _ = rename_noreplace(&backup, tmp_subvol);
        Ok(())
    }
}

/// Strategy selected by [`reflink_or_copy_file`] when cloning pack/log files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReflinkMethod {
    Ficlone,
    CopyFileRange,
    ReadWriteCopy,
}

/// Reflinks `src` into newly created `dst` using `ioctl(FICLONE)`, falling back to
/// `copy_file_range` and finally buffered read/write copy when unsupported.
pub fn reflink_or_copy_file(src: &Path, dst: &Path) -> io::Result<(u64, ReflinkMethod)> {
    let mut src_file = OpenOptions::new().read(true).open(src)?;
    let len = src_file.metadata()?.len();
    let mut dst_file = OpenOptions::new().write(true).create_new(true).open(dst)?;

    if len == 0 {
        dst_file.sync_data()?;
        return Ok((0, ReflinkMethod::Ficlone));
    }

    let src_fd = src_file.as_raw_fd();
    let dst_fd = dst_file.as_raw_fd();

    // SAFETY: `FICLONE` takes `src_fd as libc::c_int` directly by value as its 3rd ioctl argument.
    let rc = unsafe { libc::ioctl(dst_fd, FICLONE, src_fd as libc::c_int) };
    if rc == 0 {
        dst_file.sync_data()?;
        return Ok((len, ReflinkMethod::Ficlone));
    }
    let ioctl_err = io::Error::last_os_error();
    if !matches!(
        ioctl_err.raw_os_error(),
        Some(
            libc::EXDEV
                | libc::EOPNOTSUPP
                | libc::ENOSYS
                | libc::EINVAL
                | libc::EBADF
                | libc::EPERM
        )
    ) {
        return Err(ioctl_err);
    }

    // Fallback 1: kernel-space `copy_file_range` loop.
    let mut remaining = len;
    let mut use_rw_fallback = false;
    while remaining > 0 {
        let chunk = (remaining as usize).min(64 * 1024 * 1024);
        // SAFETY: passing null offset pointers advances the kernel file positions for both fds.
        let n = unsafe {
            libc::copy_file_range(
                src_fd,
                std::ptr::null_mut(),
                dst_fd,
                std::ptr::null_mut(),
                chunk,
                0,
            )
        };
        if n > 0 {
            remaining -= n as u64;
            continue;
        }
        if n == 0 {
            break;
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EXDEV | libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL)
                if remaining == len =>
            {
                use_rw_fallback = true;
                break;
            }
            _ => return Err(err),
        }
    }

    if !use_rw_fallback && remaining == 0 {
        dst_file.sync_data()?;
        return Ok((len, ReflinkMethod::CopyFileRange));
    }

    // Fallback 2: buffered read/write stream copy.
    use std::io::Seek as _;
    src_file.seek(io::SeekFrom::Start(0))?;
    dst_file.seek(io::SeekFrom::Start(0))?;
    dst_file.set_len(0)?;
    let mut copied = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = src_file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        dst_file.write_all(&buf[..n])?;
        copied += n as u64;
    }
    dst_file.sync_data()?;
    Ok((copied, ReflinkMethod::ReadWriteCopy))
}

fn civil_from_days(days_since_unix_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_unix_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Formats UNIX seconds as compact UTC snapshot timestamp `YYYYMMDDTHHMMSSZ`.
pub fn format_snapshot_timestamp(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = (unix_secs % 86_400) as u32;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}{month:02}{day:02}T{hour:02}{min:02}{sec:02}Z")
}

/// Strictly parses `YYYYMMDDTHHMMSSZ` (UTC calendar validation) into UNIX seconds.
pub fn parse_snapshot_timestamp(name: &str) -> Option<u64> {
    let b = name.as_bytes();
    if b.len() != 16 || b[8] != b'T' || b[15] != b'Z' {
        return None;
    }
    let year: i64 = name[0..4].parse().ok()?;
    let month: u32 = name[4..6].parse().ok()?;
    let day: u32 = name[6..8].parse().ok()?;
    let hour: u64 = name[9..11].parse().ok()?;
    let min: u64 = name[11..13].parse().ok()?;
    let sec: u64 = name[13..15].parse().ok()?;
    if year < 1970
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour >= 24
        || min >= 60
        || sec >= 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    let ts = (days as u64)
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec)?;
    if format_snapshot_timestamp(ts) == name {
        Some(ts)
    } else {
        None
    }
}

pub fn validate_snapshot_name(name: &str) -> Result<u64, String> {
    parse_snapshot_timestamp(name)
        .ok_or_else(|| format!("invalid snapshot name {name:?} (expected UTC YYYYMMDDTHHMMSSZ)"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NodeAccounting {
    pub exclusive_bytes: u64,
    pub cumulative_bytes: u64,
}

/// Computes per-node exclusive bytes (`sectors * 512`) and cumulative ancestor-chain bytes
/// from a `SnapshotTreeInfo`, guarding against parent pointer cycles.
pub fn compute_snapshot_accounting(tree: &SnapshotTreeInfo) -> HashMap<u32, NodeAccounting> {
    let mut by_id: HashMap<u32, &SnapshotNodeInfo> = HashMap::with_capacity(tree.nodes.len());
    for node in &tree.nodes {
        by_id.insert(node.id, node);
    }

    let mut out = HashMap::with_capacity(tree.nodes.len());
    for node in &tree.nodes {
        let exclusive = node.sectors.saturating_mul(SECTOR_BYTES);
        let mut cumulative = 0u64;
        let mut cur = node.id;
        let mut visited = HashSet::new();
        while cur != 0 {
            if !visited.insert(cur) {
                break;
            }
            let Some(n) = by_id.get(&cur) else {
                break;
            };
            cumulative = cumulative.saturating_add(n.sectors.saturating_mul(SECTOR_BYTES));
            cur = n.parent;
        }
        out.insert(
            node.id,
            NodeAccounting {
                exclusive_bytes: exclusive,
                cumulative_bytes: cumulative,
            },
        );
    }
    out
}

/// Selects snapshot names to delete according to tiered retention rules, spreading kept
/// snapshots evenly across each tier window and returning victims sorted oldest-first.
pub fn select_snapshots_to_prune(
    snapshots: &[(String, u64)],
    policy: &SnapshotRetentionPolicy,
    now_unix: u64,
) -> Vec<String> {
    let mut sorted = snapshots.to_vec();
    sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));

    let mut keep_set: HashSet<String> = HashSet::new();
    for tier in &policy.tiers {
        let window_secs = tier.window.as_secs();
        let in_window: Vec<&(String, u64)> = sorted
            .iter()
            .filter(|(_, ts)| now_unix.saturating_sub(*ts) <= window_secs)
            .collect();

        match tier.keep {
            None => {
                for (name, _) in in_window {
                    keep_set.insert(name.clone());
                }
            }
            Some(max_keep) => {
                if in_window.len() <= max_keep {
                    for (name, _) in in_window {
                        keep_set.insert(name.clone());
                    }
                } else {
                    let bucket_secs = (window_secs / (max_keep as u64)).max(1);
                    let max_bucket = (max_keep - 1) as u64;
                    let mut seen_buckets = HashSet::with_capacity(max_keep);
                    let mut tier_kept: HashSet<&str> = HashSet::with_capacity(max_keep);

                    // Pass 1: pick newest representative in each uniform age bucket across the window.
                    for (name, ts) in &in_window {
                        let age = now_unix.saturating_sub(*ts);
                        let bucket = (age / bucket_secs).min(max_bucket);
                        if seen_buckets.insert(bucket) && tier_kept.len() < max_keep {
                            tier_kept.insert(name.as_str());
                        }
                    }

                    // Pass 2: if bursts leave buckets empty, top up with newest remaining snapshots.
                    if tier_kept.len() < max_keep {
                        for (name, _) in &in_window {
                            if tier_kept.len() >= max_keep {
                                break;
                            }
                            tier_kept.insert(name.as_str());
                        }
                    }

                    for name in tier_kept {
                        keep_set.insert(name.to_string());
                    }
                }
            }
        }
    }

    let mut prune: Vec<(String, u64)> = snapshots
        .iter()
        .filter(|(name, _)| !keep_set.contains(name))
        .cloned()
        .collect();
    prune.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    prune.into_iter().map(|(name, _)| name).collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GroupSnapshotEntry {
    pub name: String,
    pub created_unix: u64,
    pub exclusive_bytes: u64,
    pub cumulative_bytes: u64,
    pub subvol_id: Option<u32>,
    pub snapshot_id: Option<u32>,
    pub repos: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GroupSnapshotStatus {
    pub group: String,
    pub is_subvolume: bool,
    pub snapshots: Vec<GroupSnapshotEntry>,
    pub total_exclusive_bytes: u64,
    pub last_success_unix: u64,
    pub accounting_updated_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GroupSnapshotMetrics {
    pub group: String,
    pub snapshots_count: usize,
    pub total_exclusive_bytes: u64,
    pub last_success_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum InitGroupOutcome {
    AlreadySubvolume,
    CreatedEmpty,
    Migrated {
        files_reflinked: u64,
        files_copied: u64,
        bytes_copied: u64,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct RestoreRepoOutcome {
    pub source_group: String,
    pub source_snapshot: String,
    pub source_repo: String,
    pub target_repo: String,
    pub files_reflinked: u64,
    pub files_copied: u64,
    pub total_bytes: u64,
    pub stats: RepoStats,
    pub max_local_seq: u64,
    pub peer_notified: bool,
}

#[derive(Debug, Clone)]
struct GroupSnapshotCache {
    status: GroupSnapshotStatus,
    last_source_modified_unix: Option<u64>,
}

struct TempDirGuard {
    path: Option<PathBuf>,
}

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) -> Option<PathBuf> {
        self.path.take()
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_dir_all(p);
        }
    }
}

/// Manages per-group `bcachefs` subvolumes, read-only snapshots, retention pruning,
/// memory-cached CoW accounting, and instant `FICLONE` repo restores.
pub struct SnapshotManager {
    base_path: PathBuf,
    mode: BcachefsSnapshotMode,
    enabled: bool,
    backend: Arc<dyn BcachefsBackend>,
    group_locks: SyncMutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    cache: RwLock<BTreeMap<String, GroupSnapshotCache>>,
}

impl SnapshotManager {
    pub fn new(
        base_path: PathBuf,
        mode: BcachefsSnapshotMode,
        backend: Arc<dyn BcachefsBackend>,
    ) -> Result<Self, StorageError> {
        let enabled = match mode {
            BcachefsSnapshotMode::Disabled => {
                tracing::info!("bcachefs snapshots disabled (MEGAREST_BCACHEFS_SNAPSHOTS=false)");
                false
            }
            BcachefsSnapshotMode::Auto => match backend.is_bcachefs(&base_path) {
                Ok(true) => {
                    tracing::info!(
                        base_path = %base_path.display(),
                        "detected bcachefs filesystem; enabling subvolume snapshot support"
                    );
                    true
                }
                Ok(false) => {
                    tracing::debug!(
                        base_path = %base_path.display(),
                        "non-bcachefs local filesystem detected; bcachefs snapshots auto-disabled"
                    );
                    false
                }
                Err(e) => {
                    tracing::warn!(
                        base_path = %base_path.display(),
                        error = %e,
                        "statfs probe failed; bcachefs snapshots auto-disabled"
                    );
                    false
                }
            },
            BcachefsSnapshotMode::Enabled => {
                let is_bch = backend.is_bcachefs(&base_path).map_err(|e| {
                    StorageError::Unsupported(format!(
                        "MEGAREST_BCACHEFS_SNAPSHOTS=true failed probing {}: {e}",
                        base_path.display()
                    ))
                })?;
                if !is_bch {
                    return Err(StorageError::Unsupported(format!(
                        "MEGAREST_BCACHEFS_SNAPSHOTS=true requires {} to reside on a bcachefs filesystem",
                        base_path.display()
                    )));
                }
                tracing::info!(
                    base_path = %base_path.display(),
                    "bcachefs snapshots explicitly enabled"
                );
                true
            }
        };

        Ok(Self {
            base_path,
            mode,
            enabled,
            backend,
            group_locks: SyncMutex::new(HashMap::new()),
            cache: RwLock::new(BTreeMap::new()),
        })
    }

    pub fn new_disabled(base_path: PathBuf) -> Self {
        Self {
            base_path,
            mode: BcachefsSnapshotMode::Disabled,
            enabled: false,
            backend: Arc::new(KernelBcachefsBackend),
            group_locks: SyncMutex::new(HashMap::new()),
            cache: RwLock::new(BTreeMap::new()),
        }
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    #[inline]
    pub fn mode(&self) -> BcachefsSnapshotMode {
        self.mode
    }

    #[inline]
    pub fn base_path(&self) -> &Path {
        &self.base_path
    }

    #[inline]
    pub fn backend(&self) -> &Arc<dyn BcachefsBackend> {
        &self.backend
    }

    #[inline]
    pub fn snapshots_group_dir(&self, group: &str) -> PathBuf {
        self.base_path.join(SNAPSHOTS_DIR_NAME).join(group)
    }

    fn require_enabled(&self) -> Result<(), StorageError> {
        if self.enabled {
            Ok(())
        } else {
            Err(StorageError::Unsupported(
                "bcachefs snapshot management is not active on this storage backend".to_string(),
            ))
        }
    }

    fn group_lock(&self, group: &str) -> Arc<AsyncMutex<()>> {
        let mut g = self.group_locks.lock();
        g.entry(group.to_string())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    /// Ensures `$BASE/{group}` exists as a subvolume when `bcachefs` is active and `{group}`
    /// does not already exist. Returns `Ok(true)` if created.
    pub fn ensure_group_subvolume(&self, group: &str) -> Result<bool, StorageError> {
        validate_repo_or_group_name(group).map_err(StorageError::InvalidInput)?;
        if !self.enabled {
            return Ok(false);
        }
        let group_dir = self.base_path.join(group);
        if group_dir.exists() {
            return Ok(false);
        }
        match self.backend.create_subvolume(&self.base_path, &group_dir) {
            Ok(()) => {
                let _ = sync_dir(&self.base_path);
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(StorageError::Io(e)),
        }
    }

    /// Migrates an existing plain `{group}/` directory into a `bcachefs` subvolume while idle,
    /// or creates an empty subvolume if absent.
    pub async fn init_group_subvolume(
        &self,
        group: &str,
        local: &MultiRepo,
    ) -> Result<InitGroupOutcome, StorageError> {
        self.require_enabled()?;
        validate_repo_or_group_name(group).map_err(StorageError::InvalidInput)?;

        let lock = self.group_lock(group);
        let _guard = lock.lock().await;

        let _evicted = local.evict_idle_repos_in_group(group).await?;

        let base_path = self.base_path.clone();
        let group_dir = base_path.join(group);
        let backend = Arc::clone(&self.backend);
        let group_owned = group.to_string();

        let outcome = tokio::task::spawn_blocking(move || -> Result<InitGroupOutcome, StorageError> {
            if !group_dir.exists() {
                match backend.create_subvolume(&base_path, &group_dir) {
                    Ok(()) => {
                        let _ = sync_dir(&base_path);
                        return Ok(InitGroupOutcome::CreatedEmpty);
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(StorageError::Io(e)),
                }
            }

            if !group_dir.is_dir() {
                return Err(StorageError::InvalidInput(format!(
                    "{} exists and is not a directory",
                    group_dir.display()
                )));
            }
            if backend.is_subvolume(&base_path, &group_dir)? {
                return Ok(InitGroupOutcome::AlreadySubvolume);
            }

            let tmp_subvol = base_path.join(format!(".{group_owned}.subvol.tmp-{}", Uuid::new_v4()));
            backend.create_subvolume(&base_path, &tmp_subvol)?;

            let clone_res = clone_directory_tree_into(&group_dir, &tmp_subvol);
            let (files_reflinked, files_copied, bytes_copied) = match clone_res {
                Ok(counts) => counts,
                Err(e) => {
                    let _ = backend.destroy_subvolume(&base_path, &tmp_subvol);
                    let _ = fs::remove_dir_all(&tmp_subvol);
                    return Err(StorageError::Io(e));
                }
            };

            if let Err(e) = sync_dir(&tmp_subvol).and_then(|()| sync_dir(&base_path)) {
                let _ = backend.destroy_subvolume(&base_path, &tmp_subvol);
                let _ = fs::remove_dir_all(&tmp_subvol);
                return Err(StorageError::Io(e));
            }

            if let Err(e) = backend.swap_in_subvolume(&tmp_subvol, &group_dir) {
                let _ = backend.destroy_subvolume(&base_path, &tmp_subvol);
                let _ = fs::remove_dir_all(&tmp_subvol);
                return Err(StorageError::Io(e));
            }

            let _ = sync_dir(&base_path);
            if let Err(e) = fs::remove_dir_all(&tmp_subvol) {
                tracing::warn!(
                    path = %tmp_subvol.display(),
                    error = %e,
                    "failed removing temporary plain group directory after subvolume swap"
                );
            }

            Ok(InitGroupOutcome::Migrated {
                files_reflinked,
                files_copied,
                bytes_copied,
            })
        })
        .await
        .map_err(|e| StorageError::Other(format!("init_group_subvolume panicked: {e}")))??;

        local.fd_cache().invalidate_prefix(&self.base_path.join(group));
        let _ = self.refresh_accounting_for_group_locked(group).await;
        Ok(outcome)
    }

    pub async fn take_snapshot(
        &self,
        group: &str,
        local: Option<&MultiRepo>,
    ) -> Result<GroupSnapshotEntry, StorageError> {
        self.take_snapshot_at(group, local, unix_now_secs()).await
    }

    pub async fn take_snapshot_at(
        &self,
        group: &str,
        local: Option<&MultiRepo>,
        now_unix: u64,
    ) -> Result<GroupSnapshotEntry, StorageError> {
        self.require_enabled()?;
        validate_repo_or_group_name(group).map_err(StorageError::InvalidInput)?;

        let lock = self.group_lock(group);
        let _guard = lock.lock().await;

        let max_repo_modified = if let Some(mr) = local {
            if let Err(e) = mr.flush_open_repos_in_group(group).await {
                tracing::warn!(
                    group = %group,
                    error = %e,
                    "pre-snapshot flush returned warning; proceeding with crash-consistent pack snapshot"
                );
            }
            max_group_last_modified(mr, group)
        } else {
            0
        };

        let base_path = self.base_path.clone();
        let group_dir = base_path.join(group);
        let snap_group_dir = self.snapshots_group_dir(group);
        let backend = Arc::clone(&self.backend);
        let group_owned = group.to_string();

        let (snap_name, created_ts, repos) =
            tokio::task::spawn_blocking(move || -> Result<(String, u64, Vec<String>), StorageError> {
                if !group_dir.is_dir() {
                    return Err(StorageError::NotFound(format!(
                        "local group directory for {group_owned:?} does not exist"
                    )));
                }
                if !backend.is_subvolume(&base_path, &group_dir)? {
                    return Err(StorageError::Unsupported(format!(
                        "group {group_owned:?} is a plain directory, not a bcachefs subvolume; run `megarest snapshot init-group {group_owned}` first"
                    )));
                }
                fs::create_dir_all(&snap_group_dir)?;

                let mut chosen = None;
                for offset in 0..6u64 {
                    let ts = now_unix.saturating_add(offset);
                    let candidate = format_snapshot_timestamp(ts);
                    let p = snap_group_dir.join(&candidate);
                    if !p.exists() {
                        chosen = Some((candidate, ts, p));
                        break;
                    }
                }
                let (snap_name, created_ts, snap_path) = chosen.ok_or_else(|| {
                    StorageError::Conflict(format!(
                        "snapshot timestamp collision for group {group_owned:?} near {now_unix}"
                    ))
                })?;

                backend.create_ro_snapshot(&base_path, &group_dir, &snap_path)?;
                let _ = sync_dir(&snap_group_dir);
                let repos = enumerate_snapshot_repos(&snap_path);
                Ok((snap_name, created_ts, repos))
            })
            .await
            .map_err(|e| StorageError::Other(format!("take_snapshot panicked: {e}")))??;

        let status = self
            .refresh_accounting_for_group_inner(group, Some(created_ts), Some(max_repo_modified))
            .await?;

        if let Some(entry) = status.snapshots.into_iter().find(|s| s.name == snap_name) {
            Ok(entry)
        } else {
            Ok(GroupSnapshotEntry {
                name: snap_name,
                created_unix: created_ts,
                exclusive_bytes: 0,
                cumulative_bytes: 0,
                subvol_id: None,
                snapshot_id: None,
                repos,
            })
        }
    }

    pub async fn delete_snapshot(&self, group: &str, snap_name: &str) -> Result<(), StorageError> {
        self.require_enabled()?;
        validate_repo_or_group_name(group).map_err(StorageError::InvalidInput)?;
        validate_snapshot_name(snap_name).map_err(StorageError::InvalidInput)?;

        let lock = self.group_lock(group);
        let _guard = lock.lock().await;

        let base_path = self.base_path.clone();
        let snap_group_dir = self.snapshots_group_dir(group);
        let snap_path = snap_group_dir.join(snap_name);
        let backend = Arc::clone(&self.backend);
        let group_owned = group.to_string();
        let snap_owned = snap_name.to_string();

        tokio::task::spawn_blocking(move || -> Result<(), StorageError> {
            if !snap_path.exists() {
                return Err(StorageError::NotFound(format!(
                    "snapshot {group_owned}/{snap_owned} not found"
                )));
            }
            backend.destroy_subvolume(&base_path, &snap_path)?;
            let _ = sync_dir(&snap_group_dir);
            Ok(())
        })
        .await
        .map_err(|e| StorageError::Other(format!("delete_snapshot panicked: {e}")))??;

        let _ = self.refresh_accounting_for_group_locked(group).await;
        Ok(())
    }

    pub async fn prune_group_snapshots(
        &self,
        group: &str,
        policy: &SnapshotRetentionPolicy,
        now_unix: u64,
    ) -> Result<Vec<String>, StorageError> {
        self.require_enabled()?;
        validate_repo_or_group_name(group).map_err(StorageError::InvalidInput)?;

        let lock = self.group_lock(group);
        let _guard = lock.lock().await;

        let base_path = self.base_path.clone();
        let snap_group_dir = self.snapshots_group_dir(group);
        let backend = Arc::clone(&self.backend);
        let policy = policy.clone();

        let pruned = tokio::task::spawn_blocking(move || -> Result<Vec<String>, StorageError> {
            let on_disk = list_on_disk_snapshot_timestamps(&snap_group_dir);
            if on_disk.is_empty() {
                return Ok(Vec::new());
            }
            let victims = select_snapshots_to_prune(&on_disk, &policy, now_unix);
            let mut destroyed = Vec::new();
            for snap_name in victims {
                let p = snap_group_dir.join(&snap_name);
                if p.exists() {
                    backend.destroy_subvolume(&base_path, &p)?;
                    destroyed.push(snap_name);
                }
            }
            if !destroyed.is_empty() {
                let _ = sync_dir(&snap_group_dir);
            }
            Ok(destroyed)
        })
        .await
        .map_err(|e| StorageError::Other(format!("prune_group_snapshots panicked: {e}")))??;

        let _ = self.refresh_accounting_for_group_locked(group).await;
        Ok(pruned)
    }

    pub fn cached_group_status(&self, group: &str) -> Option<GroupSnapshotStatus> {
        self.cache.read().get(group).map(|c| c.status.clone())
    }

    pub async fn list_group_snapshots(
        &self,
        group: &str,
    ) -> Result<GroupSnapshotStatus, StorageError> {
        validate_repo_or_group_name(group).map_err(StorageError::InvalidInput)?;
        if !self.enabled {
            return Ok(GroupSnapshotStatus {
                group: group.to_string(),
                is_subvolume: false,
                snapshots: Vec::new(),
                total_exclusive_bytes: 0,
                last_success_unix: 0,
                accounting_updated_unix: 0,
            });
        }
        self.refresh_accounting_for_group(group).await
    }

    pub async fn refresh_accounting_for_group(
        &self,
        group: &str,
    ) -> Result<GroupSnapshotStatus, StorageError> {
        validate_repo_or_group_name(group).map_err(StorageError::InvalidInput)?;
        if !self.enabled {
            return Ok(GroupSnapshotStatus {
                group: group.to_string(),
                is_subvolume: false,
                snapshots: Vec::new(),
                total_exclusive_bytes: 0,
                last_success_unix: 0,
                accounting_updated_unix: 0,
            });
        }
        let lock = self.group_lock(group);
        let _guard = lock.lock().await;
        self.refresh_accounting_for_group_locked(group).await
    }

    async fn refresh_accounting_for_group_locked(
        &self,
        group: &str,
    ) -> Result<GroupSnapshotStatus, StorageError> {
        self.refresh_accounting_for_group_inner(group, None, None)
            .await
    }

    async fn refresh_accounting_for_group_inner(
        &self,
        group: &str,
        override_last_success: Option<u64>,
        override_source_modified: Option<u64>,
    ) -> Result<GroupSnapshotStatus, StorageError> {
        let base_path = self.base_path.clone();
        let group_dir = base_path.join(group);
        let snap_group_dir = self.snapshots_group_dir(group);
        let backend = Arc::clone(&self.backend);
        let group_owned = group.to_string();

        let status = tokio::task::spawn_blocking(move || -> Result<GroupSnapshotStatus, StorageError> {
            let mut entries = list_on_disk_snapshots_with_repos(&snap_group_dir);
            let is_subvol = group_dir.is_dir()
                && backend.is_subvolume(&base_path, &group_dir).unwrap_or(false);

            let mut total_exclusive = 0u64;
            if is_subvol && !entries.is_empty() {
                match backend.query_snapshot_tree(&group_dir) {
                    Ok(tree) => {
                        let acct_map = compute_snapshot_accounting(&tree);
                        let mut by_subvol: HashMap<u32, &SnapshotNodeInfo> =
                            HashMap::with_capacity(tree.nodes.len());
                        for node in &tree.nodes {
                            if node.subvol != 0 {
                                by_subvol.insert(node.subvol, node);
                            }
                        }

                        let subvols = backend.list_subvolumes(&base_path).unwrap_or_default();
                        let mut subvol_by_snap: HashMap<String, u32> = HashMap::new();
                        let suffix_prefix = format!("{SNAPSHOTS_DIR_NAME}/{group_owned}/");

                        for sv in &subvols {
                            let norm = sv.rel_path.trim_matches('/');
                            if let Some(snap_part) = norm.strip_prefix(&suffix_prefix) {
                                if !snap_part.contains('/') {
                                    subvol_by_snap.insert(snap_part.to_string(), sv.subvol_id);
                                }
                            } else if let Some(idx) = norm.rfind(&format!("/{suffix_prefix}")) {
                                let snap_part = &norm[idx + 1 + suffix_prefix.len()..];
                                if !snap_part.contains('/') {
                                    subvol_by_snap.insert(snap_part.to_string(), sv.subvol_id);
                                }
                            }
                        }

                        // Resolve any tree leaf subvolumes missed by `list_subvolumes` via `subvolume_to_path`.
                        let matched_ids: HashSet<u32> = subvol_by_snap.values().copied().collect();
                        for &subvol_id in by_subvol.keys() {
                            if matched_ids.contains(&subvol_id) {
                                continue;
                            }
                            if let Ok(resolved) = backend.subvolume_to_path(&group_dir, subvol_id) {
                                let norm = resolved.trim_matches('/');
                                let snap_opt = norm.strip_prefix(&suffix_prefix).or_else(|| {
                                    norm.rfind(&format!("/{suffix_prefix}"))
                                        .map(|idx| &norm[idx + 1 + suffix_prefix.len()..])
                                });
                                if let Some(snap_part) = snap_opt
                                    && !snap_part.contains('/')
                                {
                                    subvol_by_snap.insert(snap_part.to_string(), subvol_id);
                                }
                            }
                        }

                        for entry in &mut entries {
                            if let Some(&subvol_id) = subvol_by_snap.get(&entry.name) {
                                entry.subvol_id = Some(subvol_id);
                                if let Some(node) = by_subvol.get(&subvol_id) {
                                    entry.snapshot_id = Some(node.id);
                                    if let Some(na) = acct_map.get(&node.id) {
                                        entry.exclusive_bytes = na.exclusive_bytes;
                                        entry.cumulative_bytes = na.cumulative_bytes;
                                        total_exclusive =
                                            total_exclusive.saturating_add(na.exclusive_bytes);
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::debug!(
                            group = %group_owned,
                            error = %e,
                            "snapshot tree accounting unavailable"
                        );
                    }
                }
            }

            let latest_ts = entries.iter().map(|e| e.created_unix).max().unwrap_or(0);
            Ok(GroupSnapshotStatus {
                group: group_owned,
                is_subvolume: is_subvol,
                snapshots: entries,
                total_exclusive_bytes: total_exclusive,
                last_success_unix: latest_ts,
                accounting_updated_unix: unix_now_secs(),
            })
        })
        .await
        .map_err(|e| StorageError::Other(format!("refresh_accounting panicked: {e}")))??;

        let mut cache = self.cache.write();
        let prev = cache.get(group);
        let mut final_status = status;
        let prev_success = prev.map_or(0, |c| c.status.last_success_unix);
        final_status.last_success_unix = override_last_success
            .unwrap_or_else(|| final_status.last_success_unix.max(prev_success));
        let next_source_modified = override_source_modified
            .or_else(|| prev.and_then(|c| c.last_source_modified_unix));

        cache.insert(
            group.to_string(),
            GroupSnapshotCache {
                status: final_status.clone(),
                last_source_modified_unix: next_source_modified,
            },
        );
        Ok(final_status)
    }

    pub async fn refresh_all_accounting(&self, groups: &[String]) {
        if !self.enabled {
            return;
        }
        let configured: HashSet<&str> = groups.iter().map(String::as_str).collect();
        self.cache.write().retain(|g, _| configured.contains(g.as_str()));
        for g in groups {
            let _ = self.refresh_accounting_for_group(g).await;
        }
    }

    /// Memory-only snapshot of cached snapshot counts, CoW exclusive bytes, and last success time
    /// for Prometheus metrics export (never performs kernel ioctls or filesystem calls).
    pub fn metrics_snapshot(&self) -> Vec<GroupSnapshotMetrics> {
        let cache = self.cache.read();
        cache
            .iter()
            .map(|(group, entry)| GroupSnapshotMetrics {
                group: group.clone(),
                snapshots_count: entry.status.snapshots.len(),
                total_exclusive_bytes: entry.status.total_exclusive_bytes,
                last_success_unix: entry.status.last_success_unix,
            })
            .collect()
    }

    /// Evaluates scheduled local groups, skipping unchanged groups, taking due RO snapshots,
    /// and pruning expired snapshots per each group's configured retention policy.
    pub async fn run_scheduler_pass(
        &self,
        storage: &StorageManager,
        auth: &AuthStore,
        now_unix: u64,
    ) {
        if !self.enabled {
            return;
        }
        let auth_snap = auth.snapshot();
        for (group_name, group_cfg) in &auth_snap.groups {
            if !matches!(group_cfg.backend, EffectiveBackend::Local { .. }) || !group_cfg.is_hosted()
            {
                continue;
            }
            let Some(schedule) = group_cfg.snapshot_schedule else {
                continue;
            };
            let base_path = self.base_path.clone();
            let group_dir = base_path.join(group_name);
            let backend = Arc::clone(&self.backend);
            let group_owned = group_name.clone();
            let Ok((is_dir, is_subvol, has_repos)) = tokio::task::spawn_blocking(move || {
                let is_dir = group_dir.is_dir();
                let is_subvol = is_dir && backend.is_subvolume(&base_path, &group_dir).unwrap_or(false);
                let has_repos = is_subvol && has_local_repos(&base_path, &group_owned);
                (is_dir, is_subvol, has_repos)
            })
            .await
            else {
                continue;
            };
            if !is_dir {
                continue;
            }
            if !is_subvol {
                tracing::debug!(
                    group = %group_name,
                    "skipping scheduled snapshot: group directory is not a bcachefs subvolume yet"
                );
                continue;
            }

            if self.cache.read().get(group_name).is_none() {
                let _ = self.refresh_accounting_for_group(group_name).await;
            }

            let max_repo_modified = max_group_last_modified(storage.local(), group_name);
            let (existing_count, last_success, last_source_modified) = {
                let cache = self.cache.read();
                match cache.get(group_name) {
                    Some(c) => (
                        c.status.snapshots.len(),
                        c.status.last_success_unix,
                        c.last_source_modified_unix,
                    ),
                    None => (0, 0, None),
                }
            };

            if existing_count > 0 {
                if now_unix.saturating_sub(last_success) < schedule.as_secs() {
                    continue;
                }
                let baseline_modified = last_source_modified.unwrap_or(last_success);
                if max_repo_modified <= baseline_modified {
                    continue;
                }
            } else if !has_repos {
                continue;
            }

            match self
                .take_snapshot_at(group_name, Some(storage.local()), now_unix)
                .await
            {
                Ok(entry) => {
                    tracing::info!(
                        group = %group_name,
                        snapshot = %entry.name,
                        exclusive_bytes = entry.exclusive_bytes,
                        "created scheduled read-only bcachefs snapshot"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        group = %group_name,
                        error = %e,
                        "scheduled bcachefs snapshot failed"
                    );
                    continue;
                }
            }

            if let Some(ref raw_ret) = group_cfg.snapshot_retention {
                match parse_snapshot_retention_spec(raw_ret) {
                    Ok(policy) => {
                        match self.prune_group_snapshots(group_name, &policy, now_unix).await {
                            Ok(pruned) if !pruned.is_empty() => {
                                tracing::info!(
                                    group = %group_name,
                                    pruned_count = pruned.len(),
                                    ?pruned,
                                    "pruned expired bcachefs snapshots"
                                );
                            }
                            Ok(_) => {}
                            Err(e) => {
                                tracing::warn!(
                                    group = %group_name,
                                    error = %e,
                                    "snapshot retention prune failed"
                                );
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            group = %group_name,
                            error = %e,
                            "invalid snapshot_retention policy"
                        );
                    }
                }
            }
        }
    }

    /// Restores `source_repo` from `$BASE/.snapshots/{group}/{snap_name}/{source_repo}` into
    /// a brand-new `{group}/{target_repo}` using `FICLONE` reflinks (with `copy_file_range` /
    /// stream copy fallback), omitting `index.redb` so `open_repo` performs TOC-based
    /// `RedbIndex::open_or_rebuild` and optionally notifies peer replication.
    #[allow(clippy::too_many_arguments)]
    pub async fn restore_repo_from_snapshot(
        &self,
        storage: &StorageManager,
        group: &str,
        snap_name: &str,
        source_repo: &str,
        target_repo: &str,
        pack_target_size: u64,
        quota_bytes: Option<u64>,
        group_replicated: bool,
        replicator: Option<&PeerReplicationEngine>,
    ) -> Result<RestoreRepoOutcome, StorageError> {
        validate_repo_or_group_name(group).map_err(StorageError::InvalidInput)?;
        validate_snapshot_name(snap_name).map_err(StorageError::InvalidInput)?;
        validate_repo_or_group_name(source_repo).map_err(StorageError::InvalidInput)?;
        validate_repo_or_group_name(target_repo).map_err(StorageError::InvalidInput)?;

        let lock = self.group_lock(group);
        let _guard = lock.lock().await;

        let target_key = ObjectRepo {
            group: group.to_string(),
            repo: target_repo.to_string(),
        };
        if storage.local().repo_exists_on_disk(&target_key)
            || self.base_path.join(group).join(target_repo).exists()
        {
            return Err(StorageError::RepoAlreadyExists(target_key.to_string()));
        }

        let src_repo_dir = self.snapshots_group_dir(group).join(snap_name).join(source_repo);
        let src_packs_dir = src_repo_dir.join("packs");
        if !src_packs_dir.is_dir() {
            return Err(StorageError::NotFound(format!(
                "snapshot repository {group}/{snap_name}/{source_repo} not found"
            )));
        }

        let estimated_bytes = measure_repo_snapshot_bytes(&src_repo_dir);
        if let Some(quota) = quota_bytes {
            let used = storage.group_logical_bytes(group);
            if used.saturating_add(estimated_bytes) > quota {
                telemetry::record_quota_rejection("group_quota");
                return Err(StorageError::InsufficientStorage(format!(
                    "group {group:?} logical quota exceeded by restore ({used} + {estimated_bytes} > {quota} bytes)"
                )));
            }
        }

        if self.enabled {
            let _ = self.ensure_group_subvolume(group)?;
        }

        let group_dir = self.base_path.join(group);
        let target_dir = group_dir.join(target_repo);
        let target_label = target_key.to_string();
        let target_repo_owned = target_repo.to_string();

        let (files_reflinked, files_copied, total_bytes) =
            tokio::task::spawn_blocking(move || -> Result<(u64, u64, u64), StorageError> {
                fs::create_dir_all(&group_dir)?;
                if target_dir.exists() {
                    return Err(StorageError::RepoAlreadyExists(target_label));
                }

                let stage_dir = group_dir.join(format!(
                    ".restore-{target_repo_owned}-{}",
                    Uuid::new_v4()
                ));
                let mut stage_guard = TempDirGuard::new(stage_dir.clone());
                let stage_packs = stage_dir.join("packs");
                let stage_tmp = stage_dir.join("tmp");
                fs::create_dir_all(&stage_packs)?;
                fs::create_dir_all(&stage_tmp)?;

                let mut reflinked = 0u64;
                let mut copied = 0u64;
                let mut total = 0u64;

                let mut pack_entries: Vec<(String, PathBuf)> = Vec::new();
                for entry in fs::read_dir(&src_packs_dir)? {
                    let entry = entry?;
                    let ft = entry.file_type()?;
                    if !ft.is_file() {
                        continue;
                    }
                    let fname = entry.file_name();
                    let Some(s) = fname.to_str() else {
                        continue;
                    };
                    if s.ends_with(".mrpk") {
                        pack_entries.push((s.to_string(), entry.path()));
                    }
                }
                pack_entries.sort_by(|a, b| a.0.cmp(&b.0));

                for (fname, src_file) in pack_entries {
                    let dst_file = stage_packs.join(&fname);
                    let (bytes, method) = reflink_or_copy_file(&src_file, &dst_file)?;
                    total = total.saturating_add(bytes);
                    match method {
                        ReflinkMethod::Ficlone => reflinked += 1,
                        ReflinkMethod::CopyFileRange | ReflinkMethod::ReadWriteCopy => copied += 1,
                    }
                }

                let src_deletes = src_repo_dir.join("deletes.log");
                if src_deletes.is_file() {
                    let (bytes, method) =
                        reflink_or_copy_file(&src_deletes, &stage_dir.join("deletes.log"))?;
                    total = total.saturating_add(bytes);
                    match method {
                        ReflinkMethod::Ficlone => reflinked += 1,
                        ReflinkMethod::CopyFileRange | ReflinkMethod::ReadWriteCopy => copied += 1,
                    }
                }

                // Intentionally omit `index.redb` so `open_repo` runs TOC-based `full_reindex`.
                sync_dir(&stage_packs)?;
                sync_dir(&stage_dir)?;

                if let Err(e) = rename_noreplace(&stage_dir, &target_dir) {
                    if e.kind() == io::ErrorKind::AlreadyExists {
                        return Err(StorageError::RepoAlreadyExists(target_label));
                    }
                    return Err(StorageError::Io(e));
                }
                stage_guard.disarm();
                sync_dir(&group_dir)?;
                Ok((reflinked, copied, total))
            })
            .await
            .map_err(|e| StorageError::Other(format!("restore_repo_from_snapshot panicked: {e}")))??;

        let guard = storage.local().open_repo(&target_key, pack_target_size).await?;
        let stats = guard.stats_snapshot();
        let max_local_seq = guard.max_local_seq().unwrap_or(0);
        let max_seq = guard.max_seq().unwrap_or(0);
        drop(guard);

        let peer_notified = if group_replicated && (max_local_seq > 0 || max_seq > 0) {
            if let Some(repl) = replicator {
                repl.notify_local_write(target_key.clone(), max_local_seq.max(max_seq));
                true
            } else {
                false
            }
        } else {
            false
        };

        storage.invalidate_free_bytes_cache();

        Ok(RestoreRepoOutcome {
            source_group: group.to_string(),
            source_snapshot: snap_name.to_string(),
            source_repo: source_repo.to_string(),
            target_repo: target_repo.to_string(),
            files_reflinked,
            files_copied,
            total_bytes,
            stats,
            max_local_seq,
            peer_notified,
        })
    }
}

fn max_group_last_modified(local: &MultiRepo, group: &str) -> u64 {
    local
        .list_repos_with_stats()
        .into_iter()
        .filter(|(rk, _)| rk.group == group && !rk.repo.starts_with('.'))
        .map(|(_, st)| st.last_modified_unix)
        .max()
        .unwrap_or(0)
}

fn enumerate_snapshot_repos(snap_dir: &Path) -> Vec<String> {
    let mut repos = Vec::new();
    let Ok(entries) = fs::read_dir(snap_dir) else {
        return repos;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if s.starts_with('.') || validate_repo_or_group_name(s).is_err() {
            continue;
        }
        if entry.path().join("packs").is_dir() {
            repos.push(s.to_string());
        }
    }
    repos.sort();
    repos
}

fn list_on_disk_snapshot_timestamps(snap_group_dir: &Path) -> Vec<(String, u64)> {
    let Ok(entries) = fs::read_dir(snap_group_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if let Some(ts) = parse_snapshot_timestamp(s)
            && entry.path().is_dir()
        {
            out.push((s.to_string(), ts));
        }
    }
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
    out
}

fn list_on_disk_snapshots_with_repos(snap_group_dir: &Path) -> Vec<GroupSnapshotEntry> {
    let items = list_on_disk_snapshot_timestamps(snap_group_dir);
    items
        .into_iter()
        .map(|(name, created_unix)| {
            let repos = enumerate_snapshot_repos(&snap_group_dir.join(&name));
            GroupSnapshotEntry {
                name,
                created_unix,
                exclusive_bytes: 0,
                cumulative_bytes: 0,
                subvol_id: None,
                snapshot_id: None,
                repos,
            }
        })
        .collect()
}

fn measure_repo_snapshot_bytes(src_repo_dir: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(src_repo_dir.join("packs")) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_str().is_some_and(|s| s.ends_with(".mrpk"))
                && let Ok(meta) = entry.metadata()
                && meta.is_file()
            {
                total = total.saturating_add(meta.len());
            }
        }
    }
    if let Ok(meta) = fs::metadata(src_repo_dir.join("deletes.log"))
        && meta.is_file()
    {
        total = total.saturating_add(meta.len());
    }
    total
}

fn clone_directory_tree_into(src_root: &Path, dst_root: &Path) -> io::Result<(u64, u64, u64)> {
    let mut reflinked = 0u64;
    let mut copied = 0u64;
    let mut bytes = 0u64;

    for entry in fs::read_dir(src_root)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst_root.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)?;
        let ft = meta.file_type();

        if ft.is_dir() {
            fs::create_dir_all(&dst_path)?;
            let _ = fs::set_permissions(&dst_path, meta.permissions());
            let (r, c, b) = clone_directory_tree_into(&src_path, &dst_path)?;
            reflinked += r;
            copied += c;
            bytes += b;
            let _ = sync_dir(&dst_path);
        } else if ft.is_file() {
            let (n, method) = reflink_or_copy_file(&src_path, &dst_path)?;
            let _ = fs::set_permissions(&dst_path, meta.permissions());
            bytes = bytes.saturating_add(n);
            match method {
                ReflinkMethod::Ficlone => reflinked += 1,
                ReflinkMethod::CopyFileRange | ReflinkMethod::ReadWriteCopy => copied += 1,
            }
        } else if ft.is_symlink() {
            let target = fs::read_link(&src_path)?;
            std::os::unix::fs::symlink(target, &dst_path)?;
        }
    }

    Ok((reflinked, copied, bytes))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use std::time::Duration;

    use arc_swap::ArcSwap;
    use sha2::{Digest, Sha256};
    use tempfile::TempDir;
    use tokio_util::sync::CancellationToken;

    use crate::auth::{AuthConfigFile, CompiledAuth};
    use crate::config::{DEFAULT_PACK_TARGET_SIZE, PeerConfig, StorageConfig};
    use crate::config_store::{ConfigStore, ConfigTarget, ConfigValidator};
    use crate::peer::{
        PeerKeyAlg, PeerRpcHandler, PeerTransport, PeersConfig, generate_self_signed_peer_cert,
        write_peer_cert_files,
    };
    use crate::reload::Reloader;
    use crate::storage::peer_state::PeerStateStore;
    use crate::storage::{ObjectId, ObjectKind};

    pub(crate) struct MockBcachefsBackend {
        is_bch: bool,
        free_now: Option<u64>,
        ioctl_calls: AtomicU64,
        next_subvol_id: AtomicU32,
        next_snap_id: AtomicU32,
        next_tree_id: AtomicU32,
        subvols: SyncMutex<HashSet<PathBuf>>,
        group_trees: SyncMutex<HashMap<PathBuf, SnapshotTreeInfo>>,
        snap_meta: SyncMutex<HashMap<PathBuf, (PathBuf, u32, u32, String)>>,
        fixed_leaf_sectors: SyncMutex<Option<u64>>,
    }

    impl MockBcachefsBackend {
        pub(crate) fn new(is_bch: bool, free_now: Option<u64>) -> Arc<Self> {
            Arc::new(Self {
                is_bch,
                free_now,
                ioctl_calls: AtomicU64::new(0),
                next_subvol_id: AtomicU32::new(10),
                next_snap_id: AtomicU32::new(100),
                next_tree_id: AtomicU32::new(2),
                subvols: SyncMutex::new(HashSet::new()),
                group_trees: SyncMutex::new(HashMap::new()),
                snap_meta: SyncMutex::new(HashMap::new()),
                fixed_leaf_sectors: SyncMutex::new(None),
            })
        }

        pub(crate) fn ioctl_count(&self) -> u64 {
            self.ioctl_calls.load(Ordering::Acquire)
        }

        pub(crate) fn set_fixed_leaf_sectors(&self, sectors: Option<u64>) {
            *self.fixed_leaf_sectors.lock() = sectors;
        }
    }

    fn copy_tree_for_snapshot(src: &Path, dst: &Path) -> io::Result<()> {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.starts_with(".restore-") || s.starts_with(".purging-") {
                continue;
            }
            let sp = entry.path();
            let dp = dst.join(&name);
            let meta = fs::symlink_metadata(&sp)?;
            if meta.is_dir() {
                copy_tree_for_snapshot(&sp, &dp)?;
            } else if meta.is_file() {
                let _ = reflink_or_copy_file(&sp, &dp)?;
            }
        }
        Ok(())
    }

    fn set_tree_ro(root: &Path, ro: bool) {
        use std::os::unix::fs::PermissionsExt as _;
        if let Ok(entries) = fs::read_dir(root) {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    set_tree_ro(&p, ro);
                } else if p.is_file()
                    && let Ok(meta) = fs::metadata(&p)
                {
                    let mut perm = meta.permissions();
                    let cur = perm.mode();
                    perm.set_mode(if ro { cur & !0o222 } else { cur | 0o200 });
                    let _ = fs::set_permissions(&p, perm);
                }
            }
        }
        let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o750));
    }

    impl BcachefsBackend for MockBcachefsBackend {
        fn is_bcachefs(&self, _path: &Path) -> io::Result<bool> {
            Ok(self.is_bch)
        }

        fn is_subvolume(&self, _base_path: &Path, dir_path: &Path) -> io::Result<bool> {
            self.ioctl_calls.fetch_add(1, Ordering::AcqRel);
            Ok(self.subvols.lock().contains(dir_path))
        }

        fn create_subvolume(&self, _fs_dir: &Path, dst: &Path) -> io::Result<()> {
            self.ioctl_calls.fetch_add(1, Ordering::AcqRel);
            if !self.is_bch {
                return Err(io::Error::from_raw_os_error(libc::ENOTTY));
            }
            if dst.exists() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "subvolume already exists",
                ));
            }
            fs::create_dir_all(dst)?;
            let subvol_id = self.next_subvol_id.fetch_add(1, Ordering::AcqRel);
            let snap_id = self.next_snap_id.fetch_add(1, Ordering::AcqRel);
            let tree_id = self.next_tree_id.fetch_add(1, Ordering::AcqRel);
            self.subvols.lock().insert(dst.to_path_buf());
            self.group_trees.lock().insert(
                dst.to_path_buf(),
                SnapshotTreeInfo {
                    tree_id,
                    master_subvol: subvol_id,
                    root_snapshot: snap_id,
                    nodes: vec![SnapshotNodeInfo {
                        id: snap_id,
                        parent: 0,
                        children: [0, 0],
                        subvol: subvol_id,
                        flags: 0,
                        sectors: 0,
                        nr_keys: 0,
                        key_bytes: 0,
                    }],
                },
            );
            Ok(())
        }

        fn create_ro_snapshot(&self, fs_dir: &Path, src: &Path, dst: &Path) -> io::Result<()> {
            self.ioctl_calls.fetch_add(1, Ordering::AcqRel);
            if !self.is_bch {
                return Err(io::Error::from_raw_os_error(libc::ENOTTY));
            }
            if !self.subvols.lock().contains(src) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "source is not a subvolume",
                ));
            }
            if dst.exists() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "snapshot already exists",
                ));
            }
            copy_tree_for_snapshot(src, dst)?;
            let bytes = measure_repo_tree_bytes(dst);
            let sectors = self
                .fixed_leaf_sectors
                .lock()
                .unwrap_or_else(|| bytes.div_ceil(SECTOR_BYTES));
            let ro_subvol_id = self.next_subvol_id.fetch_add(1, Ordering::AcqRel);
            let ro_snap_id = self.next_snap_id.fetch_add(1, Ordering::AcqRel);

            let mut trees = self.group_trees.lock();
            if let Some(tree) = trees.get_mut(src) {
                let parent = tree.root_snapshot;
                tree.nodes.push(SnapshotNodeInfo {
                    id: ro_snap_id,
                    parent,
                    children: [0, 0],
                    subvol: ro_subvol_id,
                    flags: BCH_SUBVOL_FLAG_RO | BCH_SUBVOL_FLAG_SNAP,
                    sectors,
                    nr_keys: 10,
                    key_bytes: 512,
                });
            }
            let rel = dst
                .strip_prefix(fs_dir)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| dst.to_string_lossy().into_owned());
            self.subvols.lock().insert(dst.to_path_buf());
            self.snap_meta.lock().insert(
                dst.to_path_buf(),
                (src.to_path_buf(), ro_subvol_id, ro_snap_id, rel),
            );
            set_tree_ro(dst, true);
            Ok(())
        }

        fn destroy_subvolume(&self, _fs_dir: &Path, dst: &Path) -> io::Result<()> {
            self.ioctl_calls.fetch_add(1, Ordering::AcqRel);
            if !self.is_bch {
                return Err(io::Error::from_raw_os_error(libc::ENOTTY));
            }
            if !self.subvols.lock().contains(dst) {
                return Err(io::Error::new(io::ErrorKind::NotFound, "not a subvolume"));
            }
            set_tree_ro(dst, false);
            if dst.exists() {
                fs::remove_dir_all(dst)?;
            }
            self.subvols.lock().remove(dst);
            self.group_trees.lock().remove(dst);
            if let Some((src_group, _sv_id, snap_id, _rel)) = self.snap_meta.lock().remove(dst)
                && let Some(tree) = self.group_trees.lock().get_mut(&src_group)
            {
                tree.nodes.retain(|n| n.id != snap_id);
            }
            Ok(())
        }

        fn list_subvolumes(&self, dir: &Path) -> io::Result<Vec<SubvolInfo>> {
            self.ioctl_calls.fetch_add(1, Ordering::AcqRel);
            let mut out = Vec::new();
            for p in self.subvols.lock().iter() {
                let Ok(rel) = p.strip_prefix(dir) else {
                    continue;
                };
                let rel_str = rel.to_string_lossy().into_owned();
                if let Some((_, sv_id, _, _)) = self.snap_meta.lock().get(p) {
                    out.push(SubvolInfo {
                        subvol_id: *sv_id,
                        flags: BCH_SUBVOL_FLAG_RO | BCH_SUBVOL_FLAG_SNAP,
                        snapshot_parent: 1,
                        otime_sec: 1_700_000_000,
                        otime_nsec: 0,
                        rel_path: rel_str,
                    });
                } else if let Some(tree) = self.group_trees.lock().get(p) {
                    out.push(SubvolInfo {
                        subvol_id: tree.master_subvol,
                        flags: 0,
                        snapshot_parent: 0,
                        otime_sec: 1_700_000_000,
                        otime_nsec: 0,
                        rel_path: rel_str,
                    });
                }
            }
            Ok(out)
        }

        fn subvolume_to_path(&self, _dir: &Path, subvol_id: u32) -> io::Result<String> {
            self.ioctl_calls.fetch_add(1, Ordering::AcqRel);
            for (_, id, _, rel) in self.snap_meta.lock().values() {
                if *id == subvol_id {
                    return Ok(rel.clone());
                }
            }
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                "unknown subvol_id",
            ))
        }

        fn query_snapshot_tree(&self, dir: &Path) -> io::Result<SnapshotTreeInfo> {
            self.ioctl_calls.fetch_add(1, Ordering::AcqRel);
            self.group_trees
                .lock()
                .get(dir)
                .cloned()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "snapshot tree not found"))
        }

        fn query_free_now_bytes(&self, _dir: &Path) -> io::Result<Option<u64>> {
            self.ioctl_calls.fetch_add(1, Ordering::AcqRel);
            Ok(self.free_now)
        }

        fn swap_in_subvolume(&self, tmp_subvol: &Path, target_dir: &Path) -> io::Result<()> {
            self.ioctl_calls.fetch_add(1, Ordering::AcqRel);
            KernelBcachefsBackend.swap_in_subvolume(tmp_subvol, target_dir)?;
            let mut subvols = self.subvols.lock();
            subvols.remove(tmp_subvol);
            subvols.insert(target_dir.to_path_buf());
            let mut trees = self.group_trees.lock();
            if let Some(t) = trees.remove(tmp_subvol) {
                trees.insert(target_dir.to_path_buf(), t);
            }
            Ok(())
        }
    }

    fn measure_repo_tree_bytes(root: &Path) -> u64 {
        let mut total = 0u64;
        if let Ok(entries) = fs::read_dir(root) {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    total = total.saturating_add(measure_repo_tree_bytes(&p));
                } else if p.is_file()
                    && let Ok(m) = e.metadata()
                {
                    total = total.saturating_add(m.len());
                }
            }
        }
        total
    }

    fn sha256_id(kind: ObjectKind, data: &[u8]) -> ObjectId {
        if kind == ObjectKind::Config {
            return ObjectId::config();
        }
        let d: [u8; 32] = Sha256::digest(data).into();
        ObjectId::with_digest(kind, d).unwrap()
    }

    #[test]
    fn uapi_constants_and_struct_sizes_match_kernel_headers() {
        assert_eq!(BCACHEFS_SUPER_MAGIC, 0xca45_1a4e);
        assert_eq!(FICLONE, 0x4004_9409);
        // Verify `BCH_IOCTL_QUERY_ACCOUNTING_V2` encodes `_IOW` (dir = 1 = write-only, NOT _IOWR = 3).
        let dir = ((BCH_IOCTL_QUERY_ACCOUNTING_V2 as u32) >> IOC_DIRSHIFT) & 0b11;
        assert_eq!(dir, IOC_WRITE);
        let nr = (BCH_IOCTL_QUERY_ACCOUNTING_V2 as u32) & 0xff;
        assert_eq!(nr, 37);
        assert_eq!(std::mem::size_of::<IoctlSubvolumeV2>(), 48);
        assert_eq!(std::mem::size_of::<IoctlSnapshotNodeV2>(), 56);
        assert_eq!(std::mem::size_of::<IoctlQueryAccountingV2>(), 160);
    }

    #[test]
    fn snapshot_timestamp_formatting_and_strict_utc_validation() {
        assert_eq!(format_snapshot_timestamp(0), "19700101T000000Z");
        // Leap day 2024-02-29T23:59:59Z
        let leap = parse_snapshot_timestamp("20240229T235959Z").unwrap();
        assert_eq!(format_snapshot_timestamp(leap), "20240229T235959Z");

        // 2025 is not a leap year -> Feb 29 rejected
        assert_eq!(parse_snapshot_timestamp("20250229T000000Z"), None);
        assert_eq!(parse_snapshot_timestamp("20260431T000000Z"), None);
        assert_eq!(parse_snapshot_timestamp("20261208T240000Z"), None);
        assert_eq!(parse_snapshot_timestamp("20261208T020000"), None);
        assert!(validate_snapshot_name("../escape").is_err());
        assert!(validate_snapshot_name("20261208T020000Z").is_ok());
    }

    #[test]
    fn snapshot_tree_cow_accounting_exclusive_cumulative_and_cycle_safe() {
        let tree = SnapshotTreeInfo {
            tree_id: 2,
            master_subvol: 10,
            root_snapshot: 1,
            nodes: vec![
                SnapshotNodeInfo {
                    id: 1,
                    parent: 0,
                    children: [2, 3],
                    subvol: 10,
                    flags: 0,
                    sectors: 100, // shared root ancestor: 51,200 B
                    nr_keys: 1,
                    key_bytes: 64,
                },
                SnapshotNodeInfo {
                    id: 2,
                    parent: 1,
                    children: [4, 5],
                    subvol: 0, // interior branch node
                    flags: 0,
                    sectors: 40, // 20,480 B
                    nr_keys: 2,
                    key_bytes: 128,
                },
                SnapshotNodeInfo {
                    id: 4,
                    parent: 2,
                    children: [0, 0],
                    subvol: 11,
                    flags: BCH_SUBVOL_FLAG_RO | BCH_SUBVOL_FLAG_SNAP,
                    sectors: 10, // exclusive 5,120 B; cumulative (10+40+100)*512 = 76,800 B
                    nr_keys: 3,
                    key_bytes: 256,
                },
                // Artificial cycle guard check
                SnapshotNodeInfo {
                    id: 99,
                    parent: 99,
                    children: [0, 0],
                    subvol: 12,
                    flags: BCH_SUBVOL_FLAG_RO | BCH_SUBVOL_FLAG_SNAP,
                    sectors: 4,
                    nr_keys: 0,
                    key_bytes: 0,
                },
            ],
        };

        let acct = compute_snapshot_accounting(&tree);
        assert_eq!(acct[&1].exclusive_bytes, 51_200);
        assert_eq!(acct[&1].cumulative_bytes, 51_200);
        assert_eq!(acct[&4].exclusive_bytes, 5_120);
        assert_eq!(acct[&4].cumulative_bytes, (10 + 40 + 100) * 512);
        assert_eq!(acct[&99].exclusive_bytes, 2_048);
        assert_eq!(acct[&99].cumulative_bytes, 2_048);
    }

    #[test]
    fn retention_pruning_supports_simple_max_age_and_tiered_windows() {
        let now = parse_snapshot_timestamp("20261231T120000Z").unwrap();
        // Hourly snapshots across 48 hours + daily snapshots over 40 days.
        let mut snaps = Vec::new();
        for h in 0..48u64 {
            let ts = now - h * 3600;
            snaps.push((format_snapshot_timestamp(ts), ts));
        }
        for d in 3..40u64 {
            let ts = now - d * 86_400;
            snaps.push((format_snapshot_timestamp(ts), ts));
        }

        // 1. Simple max-age `"14d"` keeps everything <= 14d, prunes > 14d.
        let simple = parse_snapshot_retention_spec("14d").unwrap();
        let pruned_simple = select_snapshots_to_prune(&snaps, &simple, now);
        assert!(!pruned_simple.is_empty());
        for name in &pruned_simple {
            let ts = parse_snapshot_timestamp(name).unwrap();
            assert!(now - ts > 14 * 86_400, "unexpectedly pruned recent {name}");
        }
        for (name, ts) in &snaps {
            if now - ts <= 14 * 86_400 {
                assert!(!pruned_simple.contains(name), "expected {name} to stay");
            }
        }

        // 2. Tiered `"24h:7,7d:4,30d:6"` bounds total kept <= 7 + 4 + 6 = 17.
        let tiered = parse_snapshot_retention_spec("24h:7,7d:4,30d:6").unwrap();
        let pruned_tiered = select_snapshots_to_prune(&snaps, &tiered, now);
        let kept_count = snaps.len() - pruned_tiered.len();
        assert!((12..=17).contains(&kept_count), "kept_count={kept_count}");
        // Oldest snapshot (39d old) must be pruned.
        let oldest = snaps.last().unwrap().0.clone();
        assert!(pruned_tiered.contains(&oldest));
        // Future clock-skew snapshot (age = 0) stays kept safely.
        let mut with_future = snaps.clone();
        let future_ts = now + 300;
        let future_name = format_snapshot_timestamp(future_ts);
        with_future.push((future_name.clone(), future_ts));
        let pruned_future = select_snapshots_to_prune(&with_future, &tiered, now);
        assert!(!pruned_future.contains(&future_name));
    }

    #[tokio::test]
    async fn detection_modes_free_now_and_subvolume_creation() {
        // Auto on tmpfs disables cleanly without failing.
        let dir = TempDir::new().unwrap();
        let cancel = CancellationToken::new();
        let auto_mgr = StorageManager::open(
            StorageConfig {
                base_path: dir.path().to_path_buf(),
                bcachefs_snapshots: BcachefsSnapshotMode::Auto,
                ..StorageConfig::default()
            },
            cancel.child_token(),
        )
        .unwrap();
        assert!(!auto_mgr.snapshots().is_enabled());
        auto_mgr.shutdown().await;

        // Enabled (true) on non-bcachefs fails fast.
        let err = StorageManager::open_with_bcachefs_backend(
            StorageConfig {
                base_path: dir.path().to_path_buf(),
                bcachefs_snapshots: BcachefsSnapshotMode::Enabled,
                ..StorageConfig::default()
            },
            cancel.child_token(),
            MockBcachefsBackend::new(false, None),
        );
        assert!(matches!(err, Err(StorageError::Unsupported(_))));

        // Disabled (false) stays disabled even when backend reports bcachefs.
        let disabled_mgr = StorageManager::open_with_bcachefs_backend(
            StorageConfig {
                base_path: dir.path().to_path_buf(),
                bcachefs_snapshots: BcachefsSnapshotMode::Disabled,
                ..StorageConfig::default()
            },
            cancel.child_token(),
            MockBcachefsBackend::new(true, Some(123_456)),
        )
        .unwrap();
        assert!(!disabled_mgr.snapshots().is_enabled());
        disabled_mgr.shutdown().await;

        // Auto on mock bcachefs enables, uses free_now, and creates new groups as subvolumes.
        let mock = MockBcachefsBackend::new(true, Some(42_000_000_000));
        let bch_mgr = StorageManager::open_with_bcachefs_backend(
            StorageConfig {
                base_path: dir.path().join("bch"),
                bcachefs_snapshots: BcachefsSnapshotMode::Auto,
                ..StorageConfig::default()
            },
            cancel.child_token(),
            Arc::clone(&mock) as Arc<dyn BcachefsBackend>,
        )
        .unwrap();
        assert!(bch_mgr.snapshots().is_enabled());
        assert_eq!(bch_mgr.cached_free_bytes(), 42_000_000_000);
        assert_eq!(
            bch_mgr.refresh_free_bytes_async(true).await,
            Some(42_000_000_000)
        );

        let key = ObjectRepo {
            group: "alice".to_string(),
            repo: "laptop".to_string(),
        };
        bch_mgr.local().create_repo(&key, 1024 * 1024).await.unwrap();
        assert!(
            mock.is_subvolume(bch_mgr.local().base_path(), &bch_mgr.local().base_path().join("alice"))
                .unwrap()
        );
        bch_mgr.shutdown().await;
    }

    #[tokio::test]
    async fn init_group_migrates_plain_dir_respects_busy_and_refuses_plain_snapshot() {
        let dir = TempDir::new().unwrap();
        let base = dir.path().join("pool");
        let cancel = CancellationToken::new();

        // Simulate legacy plain directory created before bcachefs snapshots were enabled.
        let legacy_repo_key = ObjectRepo {
            group: "legacy".to_string(),
            repo: "workstation".to_string(),
        };
        let plain_mr = Arc::new(MultiRepo::new(
            &base,
            StorageConfig {
                base_path: base.clone(),
                ..StorageConfig::default()
            },
            cancel.child_token(),
        ));
        plain_mr.create_repo(&legacy_repo_key, 1024 * 1024).await.unwrap();
        let payload = b"important historical restic pack payload";
        let blob_id = sha256_id(ObjectKind::Data, payload);
        {
            let guard = plain_mr.open_repo(&legacy_repo_key, 1024 * 1024).await.unwrap();
            guard.put_blob_bytes(blob_id, payload).await.unwrap();
            guard.flush().await.unwrap();
        }
        plain_mr.shutdown().await;

        // Open on mock bcachefs: plain `legacy/` is NOT a subvolume yet.
        let mock = MockBcachefsBackend::new(true, Some(100 * 1024 * 1024 * 1024));
        let mgr = StorageManager::open_with_bcachefs_backend(
            StorageConfig {
                base_path: base.clone(),
                bcachefs_snapshots: BcachefsSnapshotMode::Enabled,
                ..StorageConfig::default()
            },
            cancel.child_token(),
            Arc::clone(&mock) as Arc<dyn BcachefsBackend>,
        )
        .unwrap();

        // Refusing snapshot of plain dir prevents accidentally snapshotting the entire root subvol.
        let snap_err = mgr
            .snapshots()
            .take_snapshot("legacy", Some(mgr.local()))
            .await
            .unwrap_err();
        assert!(matches!(snap_err, StorageError::Unsupported(_)), "got {snap_err:?}");

        // Holding an active RepoGuard blocks init_group_subvolume with RepoBusy.
        let active_guard = mgr
            .local()
            .open_repo(&legacy_repo_key, 1024 * 1024)
            .await
            .unwrap();
        let busy_err = mgr
            .snapshots()
            .init_group_subvolume("legacy", mgr.local())
            .await
            .unwrap_err();
        assert!(matches!(busy_err, StorageError::RepoBusy(_)), "got {busy_err:?}");
        drop(active_guard);

        // Once idle, migration converts plain `legacy/` into a subvolume preserving all repo data.
        let migrated = mgr
            .snapshots()
            .init_group_subvolume("legacy", mgr.local())
            .await
            .unwrap();
        assert!(matches!(migrated, InitGroupOutcome::Migrated { .. }));
        assert!(mock.is_subvolume(&base, &base.join("legacy")).unwrap());

        // Second call is idempotent.
        assert_eq!(
            mgr.snapshots()
                .init_group_subvolume("legacy", mgr.local())
                .await
                .unwrap(),
            InitGroupOutcome::AlreadySubvolume
        );

        // Verify migrated repo opens cleanly and passes full integrity check.
        {
            let guard = mgr
                .local()
                .open_repo(&legacy_repo_key, 1024 * 1024)
                .await
                .unwrap();
            let got = guard
                .read_blob_range(&blob_id, 0, payload.len() as u64)
                .await
                .unwrap();
            assert_eq!(got.as_ref(), payload);
        }

        // Now snapshotting succeeds!
        let snap = mgr
            .snapshots()
            .take_snapshot("legacy", Some(mgr.local()))
            .await
            .unwrap();
        assert_eq!(snap.repos, vec!["workstation".to_string()]);
        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn scheduler_skips_unchanged_prunes_retention_and_metrics_make_zero_ioctls() {
        let dir = TempDir::new().unwrap();
        let base = dir.path().join("data");
        let mock = MockBcachefsBackend::new(true, Some(50 * 1024 * 1024 * 1024));
        mock.set_fixed_leaf_sectors(Some(16)); // 8,192 B per snapshot

        let cancel = CancellationToken::new();
        let storage = Arc::new(
            StorageManager::open_with_bcachefs_backend(
                StorageConfig {
                    base_path: base.clone(),
                    bcachefs_snapshots: BcachefsSnapshotMode::Enabled,
                    ..StorageConfig::default()
                },
                cancel.child_token(),
                Arc::clone(&mock) as Arc<dyn BcachefsBackend>,
            )
            .unwrap(),
        );

        let toml_text = r#"
[groups.bch_metrics_grp]
backend = "local"
snapshot_schedule = "1h"
snapshot_retention = "2h:2"
"#;
        let doc = AuthConfigFile::parse(toml_text).unwrap();
        let compiled = CompiledAuth::from_file_doc(&doc, &base, DEFAULT_PACK_TARGET_SIZE).unwrap();
        let auth = Arc::new(AuthStore::new(compiled, Duration::from_secs(60)));
        storage.sync_groups(&auth.snapshot(), false).await.unwrap();

        let key = ObjectRepo {
            group: "bch_metrics_grp".to_string(),
            repo: "laptop".to_string(),
        };
        storage.local().create_repo(&key, 1024 * 1024).await.unwrap();
        let b1 = b"first backup snapshot content";
        let id1 = sha256_id(ObjectKind::Data, b1);
        {
            let g = storage.local().open_repo(&key, 1024 * 1024).await.unwrap();
            g.put_blob_bytes(id1, b1).await.unwrap();
            g.flush().await.unwrap();
        }

        let t0 = parse_snapshot_timestamp("20261210T000000Z").unwrap();
        storage.snapshots().run_scheduler_pass(&storage, &auth, t0).await;
        assert_eq!(
            storage
                .snapshots()
                .cached_group_status("bch_metrics_grp")
                .unwrap()
                .snapshots
                .len(),
            1
        );

        // Even well past 1h interval, unchanged group (same last_modified_unix) is skipped!
        storage
            .snapshots()
            .run_scheduler_pass(&storage, &auth, t0 + 7200)
            .await;
        assert_eq!(
            storage
                .snapshots()
                .cached_group_status("bch_metrics_grp")
                .unwrap()
                .snapshots
                .len(),
            1
        );

        // Simulate new write later (if fast wall-clock didn't advance the sec counter, wait 1.1s or write after tick).
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let b2 = b"second backup after modification";
        let id2 = sha256_id(ObjectKind::Data, b2);
        {
            let g = storage.local().open_repo(&key, 1024 * 1024).await.unwrap();
            g.put_blob_bytes(id2, b2).await.unwrap();
            g.flush().await.unwrap();
        }
        storage
            .snapshots()
            .run_scheduler_pass(&storage, &auth, t0 + 7200)
            .await;
        assert_eq!(
            storage
                .snapshots()
                .cached_group_status("bch_metrics_grp")
                .unwrap()
                .snapshots
                .len(),
            2
        );

        // Third snapshot with retention "2h:2" forces pruning back down to 2 snapshots.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let b3 = b"third backup triggering prune";
        let id3 = sha256_id(ObjectKind::Data, b3);
        {
            let g = storage.local().open_repo(&key, 1024 * 1024).await.unwrap();
            g.put_blob_bytes(id3, b3).await.unwrap();
            g.flush().await.unwrap();
        }
        let t2 = t0 + 10_800;
        storage.snapshots().run_scheduler_pass(&storage, &auth, t2).await;
        let final_status = storage
            .snapshots()
            .cached_group_status("bch_metrics_grp")
            .unwrap();
        assert_eq!(final_status.snapshots.len(), 2);
        assert_eq!(final_status.total_exclusive_bytes, 2 * 16 * 512);
        assert_eq!(final_status.last_success_unix, t2);

        // Register upkeep hook and assert `render_metrics()` emits all 3 gauges with ZERO ioctls.
        let ioctls_before_metrics = mock.ioctl_count();
        let hook_storage = Arc::clone(&storage);
        let hook_auth = Arc::clone(&auth);
        let hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            telemetry::refresh_storage_metrics(&hook_storage, &hook_auth);
        });
        telemetry::register_upkeep_hook(&hook);
        telemetry::refresh_storage_metrics(&storage, &auth);
        let metrics_text = telemetry::render_metrics();
        assert_eq!(
            mock.ioctl_count(),
            ioctls_before_metrics,
            "/metrics must never invoke kernel ioctls"
        );
        for expected in [
            r#"megarest_bcachefs_snapshots_count{group="bch_metrics_grp"} 2"#,
            r#"megarest_bcachefs_snapshot_exclusive_bytes{group="bch_metrics_grp"} 16384"#,
            &format!(
                r#"megarest_bcachefs_snapshot_last_success_seconds{{group="bch_metrics_grp"}} {t2}"#
            ),
        ] {
            assert!(
                metrics_text.contains(expected),
                "missing metric `{expected}` in:\n{metrics_text}"
            );
        }

        storage.shutdown().await;
    }

    async fn run_restore_roundtrip_on_dir(root: &Path, expect_ficlone: bool) {
        let base = root.join("pool");
        let mock = MockBcachefsBackend::new(true, Some(100 * 1024 * 1024 * 1024));
        let cancel = CancellationToken::new();
        let storage = Arc::new(
            StorageManager::open_with_bcachefs_backend(
                StorageConfig {
                    base_path: base.clone(),
                    bcachefs_snapshots: BcachefsSnapshotMode::Enabled,
                    ..StorageConfig::default()
                },
                cancel.child_token(),
                Arc::clone(&mock) as Arc<dyn BcachefsBackend>,
            )
            .unwrap(),
        );

        let src_key = ObjectRepo {
            group: "alice".to_string(),
            repo: "laptop".to_string(),
        };
        storage.local().create_repo(&src_key, 1024 * 1024).await.unwrap();

        let cfg_data = b"restic-config-v1";
        let keep_data = b"live-data-block-for-ficlone-restore";
        let del_data = b"deleted-before-snapshot";
        let cfg_id = ObjectId::config();
        let keep_id = sha256_id(ObjectKind::Data, keep_data);
        let del_id = sha256_id(ObjectKind::Data, del_data);
        {
            let g = storage.local().open_repo(&src_key, 1024 * 1024).await.unwrap();
            g.put_blob_bytes(cfg_id, cfg_data).await.unwrap();
            g.put_blob_bytes(keep_id, keep_data).await.unwrap();
            g.put_blob_bytes(del_id, del_data).await.unwrap();
            g.delete_blob(&del_id).await.unwrap();
            g.flush().await.unwrap();
        }

        let snap = storage
            .snapshots()
            .take_snapshot("alice", Some(storage.local()))
            .await
            .unwrap();
        assert!(
            base.join(".snapshots/alice")
                .join(&snap.name)
                .join("laptop/index.redb")
                .exists(),
            "mock snapshot includes index.redb to prove restore omits it"
        );

        // 1. Existing target rejects with RepoAlreadyExists (409).
        let conflict = storage
            .snapshots()
            .restore_repo_from_snapshot(
                &storage,
                "alice",
                &snap.name,
                "laptop",
                "laptop",
                1024 * 1024,
                None,
                false,
                None,
            )
            .await
            .unwrap_err();
        assert!(matches!(conflict, StorageError::RepoAlreadyExists(_)));

        // 2. Insufficient quota headroom rejects with InsufficientStorage (507).
        let quota_err = storage
            .snapshots()
            .restore_repo_from_snapshot(
                &storage,
                "alice",
                &snap.name,
                "laptop",
                "laptop-too-big",
                1024 * 1024,
                Some(1),
                false,
                None,
            )
            .await
            .unwrap_err();
        assert!(matches!(quota_err, StorageError::InsufficientStorage(_)));

        // 3. Valid restore into brand-new repo rebuilds index.redb cleanly and passes verify.
        let out = storage
            .snapshots()
            .restore_repo_from_snapshot(
                &storage,
                "alice",
                &snap.name,
                "laptop",
                "laptop-restored",
                1024 * 1024,
                Some(1024 * 1024 * 1024),
                false,
                None,
            )
            .await
            .unwrap();
        if expect_ficlone {
            assert!(out.files_reflinked >= 2, "expected FICLONE reflink: {out:?}");
            assert_eq!(out.files_copied, 0);
        } else {
            assert!(out.files_copied >= 2, "expected fallback copy: {out:?}");
        }
        assert!(out.max_local_seq >= 2);
        assert!(!out.peer_notified);

        let restored_key = ObjectRepo {
            group: "alice".to_string(),
            repo: "laptop-restored".to_string(),
        };
        let g = storage
            .local()
            .open_repo(&restored_key, 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(
            g.read_blob_range(&cfg_id, 0, cfg_data.len() as u64)
                .await
                .unwrap()
                .as_ref(),
            cfg_data
        );
        assert_eq!(
            g.read_blob_range(&keep_id, 0, keep_data.len() as u64)
                .await
                .unwrap()
                .as_ref(),
            keep_data
        );
        assert!(matches!(
            g.head_blob(&del_id),
            Err(StorageError::NotFound(_))
        ));
        let vr = g.verify(CancellationToken::new(), None).await.unwrap();
        assert!(
            vr.corrupt_items.is_empty() && vr.blobs_verified > 0,
            "restored repo verify failed: {vr:?}"
        );
        drop(g);
        storage
            .snapshots()
            .delete_snapshot("alice", &snap.name)
            .await
            .unwrap();
        storage.shutdown().await;
    }

    #[tokio::test]
    async fn restore_uses_native_ficlone_on_btrfs_and_falls_back_on_tmpfs() {
        // Workspace sits on btrfs -> tests real kernel `FICLONE` ioctl (tiny < 64 KiB fixture).
        let btrfs_tmp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let src = btrfs_tmp.path().join("src.bin");
        let dst = btrfs_tmp.path().join("dst.bin");
        fs::write(&src, b"ficlone-test-data-block-on-btrfs").unwrap();
        let (len, method) = reflink_or_copy_file(&src, &dst).unwrap();
        assert_eq!(len, 32);
        assert_eq!(method, ReflinkMethod::Ficlone);

        run_restore_roundtrip_on_dir(btrfs_tmp.path(), true).await;

        // `/tmp` sits on tmpfs -> tests fallback path when `FICLONE` returns `EOPNOTSUPP`.
        let tmpfs_dir = TempDir::new().unwrap();
        run_restore_roundtrip_on_dir(tmpfs_dir.path(), false).await;
    }

    struct MiniPeerNode {
        _root: TempDir,
        storage: Arc<StorageManager>,
        repl: Arc<PeerReplicationEngine>,
        pt: Arc<PeerTransport>,
    }

    async fn spawn_mini_peer_node(
        cert_dir: &Path,
        peer_sha: [u8; 32],
        endpoint: Option<String>,
        bind_udp: Option<std::net::UdpSocket>,
        config_toml: &str,
        peers_toml: &str,
        mock_bch: Option<Arc<dyn BcachefsBackend>>,
    ) -> MiniPeerNode {
        let root = TempDir::new().unwrap();
        let data_dir = root.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let cfg_path = root.path().join("config.toml");
        let ui_path = root.path().join("ui-users.toml");
        fs::write(&cfg_path, config_toml).unwrap();

        let peers_cfg = PeersConfig::from_toml_str(peers_toml).unwrap();
        let peer_state = Arc::new(PeerStateStore::init_on_base_path(&data_dir).unwrap());
        let validator = ConfigValidator::new(data_dir.clone(), 1024 * 1024, None)
            .with_peers_config(
                Some(peers_cfg.node_name.clone()),
                Arc::new(ArcSwap::from_pointee(Some(peers_cfg))),
            );
        let config_store = Arc::new(ConfigStore::local_with_peer(
            cfg_path,
            ui_path,
            Arc::clone(&peer_state),
            validator,
        ));
        let cfg_snap = config_store.load(ConfigTarget::Config).await.unwrap();
        config_store
            .sync_startup_peer_meta(ConfigTarget::Config, Some(&cfg_snap))
            .unwrap();
        config_store
            .sync_startup_peer_meta(ConfigTarget::UiUsers, None)
            .unwrap();

        let compiled = config_store
            .compile_auth_from_str(&cfg_snap.raw_toml)
            .unwrap();
        let auth = Arc::new(AuthStore::new(compiled, Duration::from_secs(60)));

        let storage_cfg = StorageConfig {
            base_path: data_dir,
            pack_target_size: 1024 * 1024,
            group_commit_window: Duration::ZERO,
            bcachefs_snapshots: if mock_bch.is_some() {
                BcachefsSnapshotMode::Enabled
            } else {
                BcachefsSnapshotMode::Auto
            },
            ..StorageConfig::default()
        };
        let cancel = CancellationToken::new();
        let storage = Arc::new(match mock_bch {
            Some(b) => StorageManager::open_with_bcachefs_backend(storage_cfg, cancel, b).unwrap(),
            None => StorageManager::open(storage_cfg, cancel).unwrap(),
        });
        storage.sync_groups(&auth.snapshot(), false).await.unwrap();

        let udp = match bind_udp {
            Some(u) => {
                u.set_nonblocking(true).unwrap();
                vec![u]
            }
            None => Vec::new(),
        };

        let peer_cfg = PeerConfig {
            enabled: true,
            listen_quic: Vec::new(),
            endpoint,
            tls_cert_file: Some(cert_dir.join("peer.crt")),
            tls_key_file: Some(cert_dir.join("peer.key")),
            cert_sha256: Some(peer_sha),
            concurrency: 4,
            max_bandwidth_bytes_per_sec: 0,
            sync_timeout: Duration::from_secs(5),
            reconcile_interval: Duration::ZERO,
            ..PeerConfig::default()
        };

        let reloader = Arc::new(Reloader::with_config_store(
            Arc::clone(&auth),
            Arc::clone(&storage),
            Arc::clone(&config_store),
            None,
        ));
        config_store.attach_reloader(&reloader);

        let repl = PeerReplicationEngine::new(
            Arc::clone(&storage),
            Arc::clone(&auth),
            Arc::clone(&peer_state),
            peer_cfg.clone(),
            CancellationToken::new(),
        );
        repl.attach_config_sync(&config_store, &reloader);
        config_store.attach_peer_replicator(&repl);

        let free_storage = Arc::clone(&storage);
        let free_fn = Arc::new(move || free_storage.cached_free_bytes());
        let groups_auth = Arc::clone(&auth);
        let groups_fn = Arc::new(move || {
            groups_auth
                .snapshot()
                .groups
                .values()
                .filter(|g| g.is_hosted() && g.has_any_replication())
                .map(|g| g.name.clone())
                .collect()
        });

        let pt = PeerTransport::start(
            peer_cfg,
            peer_state,
            udp,
            free_fn,
            groups_fn,
            Arc::clone(&repl) as Arc<dyn PeerRpcHandler>,
            CancellationToken::new(),
        )
        .unwrap();
        repl.attach_transport(&pt);
        repl.spawn_background_tasks().await;

        MiniPeerNode {
            _root: root,
            storage,
            repl,
            pt,
        }
    }

    #[tokio::test]
    async fn restored_repo_replicates_over_pqc_quic_to_peer() {
        let cert_dir_a = TempDir::new().unwrap();
        let cert_dir_b = TempDir::new().unwrap();
        let cert_a = generate_self_signed_peer_cert(PeerKeyAlg::MlDsa65, "node-a", 365).unwrap();
        write_peer_cert_files(cert_dir_a.path(), &cert_a, true).unwrap();
        let sha_a = crate::storage::parse_hex_sha256(&cert_a.sha256_hex).unwrap();
        let cert_b = generate_self_signed_peer_cert(PeerKeyAlg::MlDsa65, "node-b", 365).unwrap();
        write_peer_cert_files(cert_dir_b.path(), &cert_b, true).unwrap();
        let sha_b = crate::storage::parse_hex_sha256(&cert_b.sha256_hex).unwrap();

        let sock_b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let toml_cfg = r#"
[meta]
version = 1
updated_unix = 1700000000

[replication_profiles.pair]
active = ["node-a", "node-b"]

[default]
replication_profile = "pair"

[groups.alice]
backend = "local"
"#;
        let peers_b = format!(
            "node_name = \"node-b\"\n\n[[peers]]\nname = \"node-a\"\ncert_sha256 = \"{}\"\nsync_config = \"bidirectional\"\n",
            cert_a.sha256_hex
        );
        let peers_a = format!(
            "node_name = \"node-a\"\n\n[[peers]]\nname = \"node-b\"\ncert_sha256 = \"{}\"\nendpoint = \"{addr_b}\"\nsync_config = \"bidirectional\"\n",
            cert_b.sha256_hex
        );
        let mock_a = MockBcachefsBackend::new(true, Some(100 * 1024 * 1024 * 1024));
        let node_b = spawn_mini_peer_node(
            cert_dir_b.path(),
            sha_a,
            None,
            Some(sock_b),
            toml_cfg,
            &peers_b,
            None,
        )
        .await;
        let node_a = spawn_mini_peer_node(
            cert_dir_a.path(),
            sha_b,
            Some(addr_b.to_string()),
            None,
            toml_cfg,
            &peers_a,
            Some(mock_a),
        )
        .await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !node_a.pt.is_connected() || !node_b.pt.is_connected() {
            assert!(tokio::time::Instant::now() < deadline, "peers failed to connect");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // Seed repo on Node A and take a RO snapshot.
        let src_key = ObjectRepo {
            group: "alice".to_string(),
            repo: "work".to_string(),
        };
        node_a
            .storage
            .local()
            .create_repo(&src_key, 1024 * 1024)
            .await
            .unwrap();
        let payload = b"snapshot-restored-and-replicated-over-pqc-quic";
        let blob_id = sha256_id(ObjectKind::Data, payload);
        {
            let g = node_a
                .storage
                .local()
                .open_repo(&src_key, 1024 * 1024)
                .await
                .unwrap();
            g.put_blob_bytes(blob_id, payload).await.unwrap();
            g.flush().await.unwrap();
        }
        let snap = node_a
            .storage
            .snapshots()
            .take_snapshot("alice", Some(node_a.storage.local()))
            .await
            .unwrap();

        // Restore into `work-restored` on Node A with `repl` attached.
        let out = node_a
            .storage
            .snapshots()
            .restore_repo_from_snapshot(
                &node_a.storage,
                "alice",
                &snap.name,
                "work",
                "work-restored",
                1024 * 1024,
                None,
                true,
                Some(&node_a.repl),
            )
            .await
            .unwrap();
        assert!(out.peer_notified);

        // Node B should pull `alice/work-restored` asynchronously via QUIC NotifySeq -> FetchBlobs!
        let restored_key = ObjectRepo {
            group: "alice".to_string(),
            repo: "work-restored".to_string(),
        };
        let sync_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if node_b.storage.local().repo_exists_on_disk(&restored_key)
                && let Ok(g_b) = node_b
                    .storage
                    .local()
                    .open_repo(&restored_key, 1024 * 1024)
                    .await
                && let Ok(got) = g_b.read_blob_range(&blob_id, 0, payload.len() as u64).await
            {
                assert_eq!(got.as_ref(), payload);
                let vr = g_b.verify(CancellationToken::new(), None).await.unwrap();
                assert!(
                    vr.corrupt_items.is_empty() && vr.blobs_verified > 0,
                    "replicated restored repo failed verify: {vr:?}"
                );
                break;
            }
            assert!(
                tokio::time::Instant::now() < sync_deadline,
                "Node B timed out pulling restored repo"
            );
            tokio::time::sleep(Duration::from_millis(40)).await;
        }

        node_a.repl.shutdown().await;
        node_b.repl.shutdown().await;
        node_a.pt.shutdown().await;
        node_b.pt.shutdown().await;
        node_a.storage.shutdown().await;
        node_b.storage.shutdown().await;
    }
}
