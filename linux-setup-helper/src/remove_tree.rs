//! Removes an agent's home. Its content belongs to the agent, who may have planted
//! links or very deep trees and may still be changing it: nothing is addressed by a
//! path, no link is followed, no mount is entered, and the tree is flattened instead of
//! recursed into. So depth costs neither stack nor descriptors, and no system call ever
//! names an entry more than two levels below the home, however deep the tree was: the
//! kernel's and a storage driver's path limits do not matter either.

use crate::files::{self, open_at, rename_at, stat_at, unlink_at};
use crate::layout::Layout;
use crate::refusal::{Refusal, Result, io};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{Error, ErrorKind};
use std::os::fd::{AsRawFd, IntoRawFd};

const DIRECTORY: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
/// A process of the agent could add files for ever.
pub const MAX_ENTRIES: u64 = 20_000_000;
/// Names held in memory at a time; a directory may have millions.
pub const BATCH: usize = 1024;

const MOUNT: &str = "a mount point or a btrfs subvolume; unmount or delete that first";

/// Remove the directory `path` and everything in it, if `uid` owns it. At most `budget`
/// entries are looked at; repeating goes on from there.
pub fn remove_tree(layout: &Layout, path: &str, uid: u32, mut budget: u64) -> Result<()> {
    let Some(entry) = files::entry(layout, path)? else {
        return Ok(());
    };
    if !entry.directory || entry.uid != uid {
        return Err(Refusal::Tampered.because(format!("{path} is not a directory of UID {uid}")));
    }
    let (parent, name) = files::parent(layout, path)?;
    let home = enter(&parent, &name).map_err(io(format!("open {path}")))?;
    let mut walk = Walk {
        home: &home,
        path,
        budget: &mut budget,
        moved: 0,
    };
    walk.empty()
        .and_then(|()| unlink_at(parent.as_raw_fd(), &name, libc::AT_REMOVEDIR))
        .and_then(|()| parent.sync_all())
        .map_err(io(format!("remove {path}")))
}

/// Open the directory `name` in `parent`, unless something is mounted there: a bind mount
/// of the same file system has the same device number, and emptying it would destroy
/// somebody's files.
pub fn enter(parent: &File, name: &CStr) -> std::io::Result<File> {
    let directory = open_at(parent.as_raw_fd(), name, DIRECTORY, 0)?;
    if device(&directory)? != device(parent)? || is_mount_root(&directory)? {
        return Err(Error::other(MOUNT));
    }
    Ok(directory)
}

#[cfg(target_os = "linux")]
pub fn is_mount_root(directory: &File) -> std::io::Result<bool> {
    let root = u64::from(libc::STATX_ATTR_MOUNT_ROOT.unsigned_abs());
    // SAFETY: an empty NUL-terminated name with AT_EMPTY_PATH means the descriptor
    // itself; `stat` is written by the call before it is read.
    let stat = unsafe {
        let mut stat: libc::statx = std::mem::zeroed();
        let flags = libc::AT_EMPTY_PATH | libc::AT_NO_AUTOMOUNT;
        let descriptor = directory.as_raw_fd();
        if libc::statx(
            descriptor,
            c"".as_ptr(),
            flags,
            libc::STATX_TYPE,
            &raw mut stat,
        ) != 0
        {
            return Err(Error::last_os_error());
        }
        stat
    };
    if stat.stx_attributes_mask & root == 0 {
        return Err(Error::other("this kernel does not report mount points"));
    }
    Ok(stat.stx_attributes & root != 0)
}

/// The tests also run on macOS, which has no bind mounts.
#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)]
const fn is_mount_root(_: &File) -> std::io::Result<bool> {
    Ok(false)
}

struct Walk<'a> {
    home: &'a File,
    path: &'a str,
    budget: &'a mut u64,
    moved: u64,
}

impl Walk<'_> {
    /// Empty `home`: each directory in it has its files unlinked and its own directories
    /// moved up into `home`, until none is left. Moving a mount point fails, so only the
    /// directories opened here need `enter`'s check.
    fn empty(&mut self) -> std::io::Result<()> {
        let home = self.home;
        loop {
            let names = entries(home, BATCH)?;
            if names.is_empty() {
                return Ok(());
            }
            for name in names {
                self.spend()?;
                if !is_directory(home, &name)? {
                    unlink_at(home.as_raw_fd(), &name, 0).map_err(self.at(&[&name]))?;
                    continue;
                }
                let inner = enter(home, &name).map_err(self.at(&[&name]))?;
                self.flatten(&inner, &name)?;
                match unlink_at(home.as_raw_fd(), &name, libc::AT_REMOVEDIR) {
                    // Something was added meanwhile; the next pass takes it.
                    Err(error) if error.kind() == ErrorKind::DirectoryNotEmpty => {}
                    other => other.map_err(self.at(&[&name]))?,
                }
            }
        }
    }

    /// Unlink the files of `inner` and move its directories up into `home`.
    fn flatten(&mut self, inner: &File, outer: &CStr) -> std::io::Result<()> {
        loop {
            let names = entries(inner, BATCH).map_err(self.at(&[outer]))?;
            if names.is_empty() {
                return Ok(());
            }
            for name in names {
                self.spend()?;
                if is_directory(inner, &name)? {
                    self.lift(inner, &name)
                } else {
                    unlink_at(inner.as_raw_fd(), &name, 0)
                }
                .map_err(self.at(&[outer, &name]))?;
            }
        }
    }

    fn spend(&mut self) -> std::io::Result<()> {
        *self.budget = self.budget.checked_sub(1).ok_or_else(|| {
            Error::other(
                "too many entries for one run, or something keeps adding them; run it again",
            )
        })?;
        Ok(())
    }

    /// Move a directory up into `home` under a name that is free there.
    fn lift(&mut self, from: &File, name: &CStr) -> std::io::Result<()> {
        loop {
            self.moved += 1;
            let target = CString::new(format!(".vw-removing-{}", self.moved))?;
            if stat_at(self.home.as_raw_fd(), &target)?.is_none() {
                return rename_at(from.as_raw_fd(), name, self.home.as_raw_fd(), &target);
            }
        }
    }

    /// Where the entry is now: what lay deeper has been moved up, so its old place would
    /// not be found. Quoted, because the agent chose the names.
    fn at(&self, names: &[&CStr]) -> impl FnOnce(Error) -> Error + use<> {
        let mut path = self.path.to_owned();
        for name in names {
            path.push('/');
            path.push_str(&name.to_string_lossy());
        }
        move |error| {
            if error.raw_os_error() == Some(libc::EBUSY) {
                return Error::other(format!("{path:?}: {MOUNT}"));
            }
            Error::other(format!("{path:?}: {error}"))
        }
    }
}

fn is_directory(parent: &File, name: &CStr) -> std::io::Result<bool> {
    Ok(stat_at(parent.as_raw_fd(), name)?
        .is_some_and(|stat| stat.st_mode & libc::S_IFMT == libc::S_IFDIR))
}

fn device(file: &File) -> std::io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(file.metadata()?.dev())
}

/// Some entries of a directory, at most `limit`; none only when it is empty.
pub fn entries(directory: &File, limit: usize) -> std::io::Result<Vec<CString>> {
    // A fresh open file description, so each listing starts at the beginning.
    let copy = open_at(directory.as_raw_fd(), c".", DIRECTORY, 0)?;
    let mut names = Vec::new();
    // SAFETY: fdopendir takes the descriptor over and closedir closes it; each dirent
    // is read before the next readdir call.
    unsafe {
        let stream = libc::fdopendir(copy.into_raw_fd());
        if stream.is_null() {
            return Err(Error::last_os_error());
        }
        while names.len() < limit {
            let entry = libc::readdir(stream);
            if entry.is_null() {
                break;
            }
            let name = CStr::from_ptr((*entry).d_name.as_ptr());
            if name != c"." && name != c".." {
                names.push(name.to_owned());
            }
        }
        libc::closedir(stream);
    }
    Ok(names)
}
