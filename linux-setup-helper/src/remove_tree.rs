//! Removes an agent's home. Its content belongs to the agent, who may have planted
//! links or very deep trees and may still be changing it: nothing is addressed by a
//! path, no link is followed, no other file system is entered, and the tree is
//! flattened instead of recursed into, so depth costs neither stack nor descriptors.

use crate::files::{self, open_at, rename_at, stat_at, unlink_at};
use crate::layout::Layout;
use crate::refusal::{Refusal, Result, io};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{Error, ErrorKind};
use std::os::fd::{AsRawFd, IntoRawFd};

const DIRECTORY: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
/// A process of the agent could add files for ever.
const MAX_ENTRIES: u64 = 20_000_000;

/// Remove the directory `path` and everything in it, if `uid` owns it.
pub fn remove_tree(layout: &Layout, path: &str, uid: u32) -> Result<()> {
    let Some(entry) = files::entry(layout, path)? else {
        return Ok(());
    };
    if !entry.directory || entry.uid != uid {
        return Err(Refusal::Tampered.because(format!("{path} is not a directory of UID {uid}")));
    }
    let (parent, name) = files::parent(layout, path)?;
    let home =
        open_at(parent.as_raw_fd(), &name, DIRECTORY, 0).map_err(io(format!("open {path}")))?;
    let device = device(&home).map_err(io(format!("stat {path}")))?;
    if device != self::device(&parent).map_err(io(format!("stat the parent of {path}")))? {
        return Err(Refusal::Tampered.because(format!("{path} is a mount point")));
    }
    let mut budget = MAX_ENTRIES;
    empty(&home, device, &mut budget)
        .and_then(|()| unlink_at(parent.as_raw_fd(), &name, libc::AT_REMOVEDIR))
        .and_then(|()| parent.sync_all())
        .map_err(io(format!("remove {path}")))
}

/// Empty `home`: each directory in it has its files unlinked and its own directories
/// moved up into `home`, until none is left.
fn empty(home: &File, device: u64, budget: &mut u64) -> std::io::Result<()> {
    let mut moved = 0_u64;
    loop {
        let names = entries(home)?;
        if names.is_empty() {
            return Ok(());
        }
        for name in names {
            spend(budget)?;
            if !is_directory(home, &name)? {
                unlink_at(home.as_raw_fd(), &name, 0)?;
                continue;
            }
            let inner = open_at(home.as_raw_fd(), &name, DIRECTORY, 0)?;
            if self::device(&inner)? != device {
                return Err(Error::other("another file system is mounted in it"));
            }
            for child in entries(&inner)? {
                spend(budget)?;
                if is_directory(&inner, &child)? {
                    lift(&inner, &child, home, &mut moved)?;
                } else {
                    unlink_at(inner.as_raw_fd(), &child, 0)?;
                }
            }
            match unlink_at(home.as_raw_fd(), &name, libc::AT_REMOVEDIR) {
                // Something was added meanwhile; the next pass takes it.
                Err(error) if error.kind() == ErrorKind::DirectoryNotEmpty => {}
                other => other?,
            }
        }
    }
}

fn spend(budget: &mut u64) -> std::io::Result<()> {
    *budget = budget.checked_sub(1).ok_or_else(|| {
        Error::other("too many entries, or one of its processes keeps adding them")
    })?;
    Ok(())
}

/// Move a directory up into `home` under a name that is free there.
fn lift(from: &File, name: &CStr, home: &File, moved: &mut u64) -> std::io::Result<()> {
    loop {
        *moved += 1;
        let target = CString::new(format!(".vw-removing-{moved}"))?;
        if stat_at(home.as_raw_fd(), &target)?.is_none() {
            return rename_at(from.as_raw_fd(), name, home.as_raw_fd(), &target);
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

fn entries(directory: &File) -> std::io::Result<Vec<CString>> {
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
        loop {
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
