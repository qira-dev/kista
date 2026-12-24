//! Live read-only FUSE filesystem implementation (`--features mount`).
//!
//! Contract:
//! - Read-only: `lookup`, `getattr`, `readdir`, `open`, `read`, `release`, `statfs`,
//!   `readlink`, `getxattr`, `listxattr`.
//! - All mutating operations return `EROFS`.
//! - Corrupt or missing chunks return `EIO` (zero panics).
//! - Stable session `u64` inodes + `128 MiB` bounded LRU chunk cache.
//! - Never enables `allow_other` by default.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fuser::{
    FileAttr, FileType, Filesystem, MountOption, ReplyAttr, ReplyData, ReplyDirectory, ReplyEmpty,
    ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, ReplyXattr, Request, TimeOrNow,
};
use kista_repo::{ChunkLoc, RepoError, Repository, SnapshotFileEntry, SnapshotManifest};
use thiserror::Error;

use crate::cache::{InodeTable, LruChunkCache, DEFAULT_CACHE_CAPACITY_BYTES};

const TTL: Duration = Duration::from_secs(1);
const EIO: i32 = 5;
const ENOENT: i32 = 2;
const ENODATA: i32 = 61;
const EROFS: i32 = 30;
const EISDIR: i32 = 21;
const ENOTDIR: i32 = 20;

#[derive(Debug, Error)]
pub enum MountError {
    #[error("repository error: {0}")]
    Repo(#[from] RepoError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

enum Node {
    Dir {
        ino: u64,
        parent_ino: u64,
        mode: u32,
        uid: u32,
        gid: u32,
        mtime: SystemTime,
        atime: SystemTime,
        children: BTreeMap<Vec<u8>, u64>,
        xattrs: Vec<(Vec<u8>, Vec<u8>)>,
    },
    File {
        entry: SnapshotFileEntry,
    },
}

pub struct KistaFuseFs<F> {
    nodes: BTreeMap<u64, Node>,
    cache: LruChunkCache,
    fetch_chunk: F,
}

impl<F> KistaFuseFs<F>
where
    F: Fn(&[u8; 32]) -> Result<Vec<u8>, RepoError>,
{
    pub fn from_manifest(manifest: &SnapshotManifest, fetch_chunk: F) -> Self {
        let mut inodes = InodeTable::new();
        let mut nodes: BTreeMap<u64, Node> = BTreeMap::new();
        let epoch = UNIX_EPOCH;

        nodes.insert(
            1,
            Node::Dir {
                ino: 1,
                parent_ino: 1,
                mode: 0o555,
                uid: 0,
                gid: 0,
                mtime: epoch,
                atime: epoch,
                children: BTreeMap::new(),
                xattrs: Vec::new(),
            },
        );

        for entry in &manifest.files {
            if entry.segments.is_empty() {
                continue;
            }
            let mut parent_segs = Vec::new();
            let mut parent_ino = 1u64;
            for seg in &entry.segments[..entry.segments.len() - 1] {
                parent_segs.push(seg.clone());
                let child_ino = inodes.get_or_assign(parent_segs.clone());
                let p_ino = parent_ino;
                nodes.entry(child_ino).or_insert_with(|| Node::Dir {
                    ino: child_ino,
                    parent_ino: p_ino,
                    mode: 0o555,
                    uid: 0,
                    gid: 0,
                    mtime: epoch,
                    atime: epoch,
                    children: BTreeMap::new(),
                    xattrs: Vec::new(),
                });
                if let Some(Node::Dir { children, .. }) = nodes.get_mut(&parent_ino) {
                    children.entry(seg.clone()).or_insert(child_ino);
                }
                parent_ino = child_ino;
            }

            let leaf_name = entry.segments[entry.segments.len() - 1].clone();
            let ino = inodes.get_or_assign(entry.segments.clone());
            if entry.kind == 1 {
                // Directory
                let mut existing_children = BTreeMap::new();
                if let Some(Node::Dir { children, .. }) = nodes.get(&ino) {
                    existing_children = children.clone();
                }
                nodes.insert(
                    ino,
                    Node::Dir {
                        ino,
                        parent_ino,
                        mode: entry.mode,
                        uid: entry.uid,
                        gid: entry.gid,
                        mtime: sys_time(entry.mtime_sec, entry.mtime_nsec),
                        atime: sys_time(entry.atime_sec, entry.atime_nsec),
                        children: existing_children,
                        xattrs: entry.xattrs.clone(),
                    },
                );
            } else {
                nodes.insert(
                    ino,
                    Node::File {
                        entry: entry.clone(),
                    },
                );
            }
            if let Some(Node::Dir { children, .. }) = nodes.get_mut(&parent_ino) {
                children.insert(leaf_name, ino);
            }
        }

        Self {
            nodes,
            cache: LruChunkCache::new(DEFAULT_CACHE_CAPACITY_BYTES),
            fetch_chunk,
        }
    }

    fn attr_for(&self, ino: u64) -> Option<FileAttr> {
        match self.nodes.get(&ino)? {
            Node::Dir {
                ino,
                mode,
                uid,
                gid,
                mtime,
                atime,
                ..
            } => Some(FileAttr {
                ino: *ino,
                size: 0,
                blocks: 0,
                atime: *atime,
                mtime: *mtime,
                ctime: *mtime,
                crtime: *mtime,
                kind: FileType::Directory,
                perm: (*mode & 0o7777) as u16,
                nlink: 2,
                uid: *uid,
                gid: *gid,
                rdev: 0,
                blksize: 4096,
                flags: 0,
            }),
            Node::File { entry } => {
                let kind = match entry.kind {
                    2 => FileType::Symlink,
                    3 => FileType::NamedPipe,
                    4 => FileType::Socket,
                    5 => FileType::BlockDevice,
                    6 => FileType::CharDevice,
                    _ => FileType::RegularFile,
                };
                let rdev = ((entry.rdev_major & 0xfff) << 8)
                    | (entry.rdev_minor & 0xff)
                    | ((entry.rdev_minor & 0xfff00) << 12);
                Some(FileAttr {
                    ino,
                    size: entry.size,
                    blocks: entry.size.div_ceil(512),
                    atime: sys_time(entry.atime_sec, entry.atime_nsec),
                    mtime: sys_time(entry.mtime_sec, entry.mtime_nsec),
                    ctime: sys_time(entry.mtime_sec, entry.mtime_nsec),
                    crtime: sys_time(entry.mtime_sec, entry.mtime_nsec),
                    kind,
                    perm: (entry.mode & 0o7777) as u16,
                    nlink: 1,
                    uid: entry.uid,
                    gid: entry.gid,
                    rdev,
                    blksize: 4096,
                    flags: 0,
                })
            }
        }
    }

    fn read_chunk_cached(&mut self, chunk_id: &[u8; 32]) -> Result<Vec<u8>, i32> {
        if let Some(hit) = self.cache.get(chunk_id) {
            return Ok(hit.to_vec());
        }
        let data = (self.fetch_chunk)(chunk_id).map_err(|_| EIO)?;
        self.cache.insert(*chunk_id, data.clone());
        Ok(data)
    }
}

fn sys_time(sec: i64, nsec: u32) -> SystemTime {
    if sec >= 0 {
        UNIX_EPOCH + Duration::new(sec as u64, nsec)
    } else {
        UNIX_EPOCH
    }
}

#[cfg(unix)]
fn os_bytes(s: &OsStr) -> &[u8] {
    use std::os::unix::ffi::OsStrExt;
    s.as_bytes()
}

#[cfg(not(unix))]
fn os_bytes(s: &OsStr) -> &[u8] {
    s.to_str().unwrap_or("").as_bytes()
}

#[cfg(unix)]
fn bytes_to_os(b: &[u8]) -> &OsStr {
    use std::os::unix::ffi::OsStrExt;
    OsStr::from_bytes(b)
}

#[cfg(not(unix))]
fn bytes_to_os(b: &[u8]) -> &OsStr {
    OsStr::new(std::str::from_utf8(b).unwrap_or(""))
}

impl<F> Filesystem for KistaFuseFs<F>
where
    F: Fn(&[u8; 32]) -> Result<Vec<u8>, RepoError>,
{
    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let Some(Node::Dir { children, .. }) = self.nodes.get(&parent) else {
            reply.error(ENOENT);
            return;
        };
        let Some(&child_ino) = children.get(os_bytes(name)) else {
            reply.error(ENOENT);
            return;
        };
        match self.attr_for(child_ino) {
            Some(attr) => reply.entry(&TTL, &attr, 0),
            None => reply.error(ENOENT),
        }
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, _fh: Option<u64>, reply: ReplyAttr) {
        match self.attr_for(ino) {
            Some(attr) => reply.attr(&TTL, &attr),
            None => reply.error(ENOENT),
        }
    }

    fn readlink(&mut self, _req: &Request<'_>, ino: u64, reply: ReplyData) {
        match self.nodes.get(&ino) {
            Some(Node::File { entry }) => {
                if let Some(target) = &entry.symlink_target {
                    reply.data(target);
                } else {
                    reply.error(ENOENT);
                }
            }
            _ => reply.error(ENOENT),
        }
    }

    fn readdir(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        let Some(Node::Dir {
            children,
            parent_ino,
            ..
        }) = self.nodes.get(&ino)
        else {
            reply.error(ENOTDIR);
            return;
        };
        let mut entries: Vec<(u64, FileType, Vec<u8>)> = vec![
            (ino, FileType::Directory, b".".to_vec()),
            (*parent_ino, FileType::Directory, b"..".to_vec()),
        ];
        for (name, &child_ino) in children {
            let kind = self
                .attr_for(child_ino)
                .map(|a| a.kind)
                .unwrap_or(FileType::RegularFile);
            entries.push((child_ino, kind, name.clone()));
        }
        for (idx, (child_ino, kind, name)) in entries.into_iter().enumerate().skip(offset as usize)
        {
            if reply.add(child_ino, (idx + 1) as i64, kind, bytes_to_os(&name)) {
                break;
            }
        }
        reply.ok();
    }

    fn open(&mut self, _req: &Request<'_>, ino: u64, _flags: i32, reply: ReplyOpen) {
        match self.nodes.get(&ino) {
            Some(Node::File { .. }) => reply.opened(ino, 0),
            Some(Node::Dir { .. }) => reply.error(EISDIR),
            None => reply.error(ENOENT),
        }
    }

    fn read(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        if offset < 0 {
            reply.error(EIO);
            return;
        }
        let entry = match self.nodes.get(&ino) {
            Some(Node::File { entry }) => entry.clone(),
            Some(Node::Dir { .. }) => {
                reply.error(EISDIR);
                return;
            }
            None => {
                reply.error(ENOENT);
                return;
            }
        };
        // Resolve hardlink target if present so reads return target bytes rather than empty.
        let resolved_entry = if let Some(hl_segs) = &entry.hardlink_target {
            self.nodes
                .values()
                .find_map(|n| match n {
                    Node::File { entry: e } if &e.segments == hl_segs => Some(e.clone()),
                    _ => None,
                })
                .unwrap_or(entry)
        } else {
            entry
        };
        let file_size = resolved_entry.size;
        let chunks = resolved_entry.chunks;
        let sparse_extents = resolved_entry.sparse_extents;
        let start = offset as u64;
        if start >= file_size || size == 0 {
            reply.data(&[]);
            return;
        }
        let end = start.saturating_add(size as u64).min(file_size);
        let read_len = (end - start) as usize;
        let mut out = vec![0u8; read_len];

        // Load dense data payload spanned by chunks.
        let mut payload = Vec::new();
        for cid in &chunks {
            let plain = match self.read_chunk_cached(cid) {
                Ok(b) => b,
                Err(code) => {
                    reply.error(code);
                    return;
                }
            };
            payload.extend_from_slice(&plain);
        }

        if !sparse_extents.is_empty() {
            // Map sparse extents into requested window, leaving holes zero-filled.
            let mut cursor = 0usize;
            for (ext_off, ext_len) in sparse_extents {
                let ext_end = ext_off.saturating_add(ext_len);
                let ov_start = start.max(ext_off);
                let ov_end = end.min(ext_end);
                if ov_end > ov_start {
                    let p_start = cursor.saturating_add((ov_start - ext_off) as usize);
                    let copy_len = (ov_end - ov_start) as usize;
                    let out_start = (ov_start - start) as usize;
                    if p_start + copy_len <= payload.len() && out_start + copy_len <= out.len() {
                        out[out_start..out_start + copy_len]
                            .copy_from_slice(&payload[p_start..p_start + copy_len]);
                    }
                }
                cursor = cursor.saturating_add(ext_len as usize);
            }
        } else {
            let s = start as usize;
            let copy_end = (end as usize).min(payload.len());
            if s < copy_end {
                let n = copy_end - s;
                out[..n].copy_from_slice(&payload[s..copy_end]);
            }
        }
        reply.data(&out);
    }

    fn release(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _fh: u64,
        _flags: i32,
        _lock_owner: Option<u64>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn statfs(&mut self, _req: &Request<'_>, _ino: u64, reply: ReplyStatfs) {
        reply.statfs(0, 0, 0, self.nodes.len() as u64, 0, 4096, 255, 4096);
    }

    fn listxattr(&mut self, _req: &Request<'_>, ino: u64, size: u32, reply: ReplyXattr) {
        let xattrs = match self.nodes.get(&ino) {
            Some(Node::Dir { xattrs, .. }) => xattrs,
            Some(Node::File { entry }) => &entry.xattrs,
            None => {
                reply.error(ENOENT);
                return;
            }
        };
        let mut buf = Vec::new();
        for (k, _) in xattrs {
            buf.extend_from_slice(k);
            buf.push(0);
        }
        if size == 0 {
            reply.size(buf.len() as u32);
        } else if buf.len() <= size as usize {
            reply.data(&buf);
        } else {
            reply.error(34); // ERANGE
        }
    }

    fn getxattr(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        name: &OsStr,
        size: u32,
        reply: ReplyXattr,
    ) {
        let xattrs = match self.nodes.get(&ino) {
            Some(Node::Dir { xattrs, .. }) => xattrs,
            Some(Node::File { entry }) => &entry.xattrs,
            None => {
                reply.error(ENOENT);
                return;
            }
        };
        let target = os_bytes(name);
        let Some((_, val)) = xattrs.iter().find(|(k, _)| k.as_slice() == target) else {
            reply.error(ENODATA);
            return;
        };
        if size == 0 {
            reply.size(val.len() as u32);
        } else if val.len() <= size as usize {
            reply.data(val);
        } else {
            reply.error(34); // ERANGE
        }
    }

    // Read-only enforcement: every mutation returns EROFS.
    fn write(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _fh: u64,
        _offset: i64,
        _data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        reply.error(EROFS);
    }

    fn mkdir(
        &mut self,
        _req: &Request<'_>,
        _parent: u64,
        _name: &OsStr,
        _mode: u32,
        _umask: u32,
        reply: ReplyEntry,
    ) {
        reply.error(EROFS);
    }

    fn unlink(&mut self, _req: &Request<'_>, _parent: u64, _name: &OsStr, reply: ReplyEmpty) {
        reply.error(EROFS);
    }

    fn rmdir(&mut self, _req: &Request<'_>, _parent: u64, _name: &OsStr, reply: ReplyEmpty) {
        reply.error(EROFS);
    }

    fn rename(
        &mut self,
        _req: &Request<'_>,
        _parent: u64,
        _name: &OsStr,
        _newparent: u64,
        _newname: &OsStr,
        _flags: u32,
        reply: ReplyEmpty,
    ) {
        reply.error(EROFS);
    }

    fn setattr(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _mode: Option<u32>,
        _uid: Option<u32>,
        _gid: Option<u32>,
        _size: Option<u64>,
        _atime: Option<TimeOrNow>,
        _mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<u64>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        reply.error(EROFS);
    }
}

/// Mount a `kista` snapshot read-only at `mountpoint` (without `allow_other`).
pub fn mount_snapshot_readonly<B: kista_backend::StorageBackend>(
    repo: &Repository<'_, B>,
    snapshot_id: &str,
    mountpoint: &Path,
) -> Result<(), MountError> {
    let (_, manifest) = repo.load_snapshot(snapshot_id)?;
    let index: BTreeMap<[u8; 32], ChunkLoc> = repo.load_index_map()?;
    let fs = KistaFuseFs::from_manifest(&manifest, |cid| {
        let loc = index
            .get(cid)
            .ok_or_else(|| RepoError::MissingChunk(format!("{cid:x?}")))?;
        repo.read_chunk_bytes(cid, loc)
    });
    let opts = [
        MountOption::RO,
        MountOption::FSName("kista".to_string()),
        MountOption::NoDev,
        MountOption::NoSuid,
        MountOption::DefaultPermissions,
    ];
    fuser::mount2(fs, mountpoint, &opts)?;
    Ok(())
}
