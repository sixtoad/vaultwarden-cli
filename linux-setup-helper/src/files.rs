//! Root's file access: fixed absolute paths, opened component by component from the
//! root with no symbolic link followed, every directory root-owned and not writable by
//! group or others. Writes are atomic and have the mode asked for, whatever the umask.

use crate::layout::Layout;
use crate::refusal::{Error, Refusal, Result, io};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{Error as IoError, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};

const DIRECTORY: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

/// A checked directory and the last component of a path in it.
struct Place {
    directory: File,
    name: CString,
}

/// What a directory entry is, without following a link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    pub directory: bool,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

fn cstring(text: &str) -> Result<CString> {
    CString::new(text).map_err(|error| Refusal::Internal.because(format!("{text:?}: {error}")))
}

pub fn open_at(
    directory: RawFd,
    name: &CStr,
    flags: i32,
    mode: libc::c_uint,
) -> std::io::Result<File> {
    // SAFETY: `name` is NUL-terminated and `directory` is an open descriptor; the
    // result is owned by the returned File.
    unsafe {
        let descriptor = libc::openat(directory, name.as_ptr(), flags, mode);
        if descriptor < 0 {
            return Err(IoError::last_os_error());
        }
        Ok(File::from_raw_fd(descriptor))
    }
}

pub fn unlink_at(directory: RawFd, name: &CStr, flags: i32) -> std::io::Result<()> {
    // SAFETY: as in `open_at`.
    check(unsafe { libc::unlinkat(directory, name.as_ptr(), flags) })
}

pub fn rename_at(from: RawFd, name: &CStr, to: RawFd, target: &CStr) -> std::io::Result<()> {
    // SAFETY: as in `open_at`.
    check(unsafe { libc::renameat(from, name.as_ptr(), to, target.as_ptr()) })
}

/// `fstatat` without following a link; None when there is no such entry.
pub fn stat_at(directory: RawFd, name: &CStr) -> std::io::Result<Option<libc::stat>> {
    // SAFETY: as in `open_at`; `stat` is written by the call before it is read.
    unsafe {
        let mut stat: libc::stat = std::mem::zeroed();
        match check(libc::fstatat(
            directory,
            name.as_ptr(),
            &raw mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )) {
            Ok(()) => Ok(Some(stat)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }
}

fn check(status: i32) -> std::io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(IoError::last_os_error())
    }
}

/// `None` when a component is missing (and `create` is false).
fn open_directory(layout: &Layout, path: &str, create: bool) -> Result<Option<File>> {
    let mut current = open_at(
        libc::AT_FDCWD,
        &cstring(&layout.root().to_string_lossy())?,
        DIRECTORY,
        0,
    )
    .map_err(io("open the root directory"))?;
    trusted_directory(layout, &current, "/")?;
    for component in path.split('/').filter(|part| !part.is_empty()) {
        let name = cstring(component)?;
        let next = match open_at(current.as_raw_fd(), &name, DIRECTORY, 0) {
            Err(error) if error.kind() == ErrorKind::NotFound && create => {
                // SAFETY: as in `open_at`.
                check(unsafe { libc::mkdirat(current.as_raw_fd(), name.as_ptr(), 0o700) })
                    .map_err(io(format!("create {path}")))?;
                let made = open_at(current.as_raw_fd(), &name, DIRECTORY, 0)
                    .map_err(io(format!("open {path}")))?;
                settle(layout, &made, 0o755, path)?;
                current
                    .sync_all()
                    .map_err(io(format!("sync the parent of {path}")))?;
                made
            }
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            other => other.map_err(io(format!("open {path} without following links")))?,
        };
        trusted_directory(layout, &next, path)?;
        current = next;
    }
    Ok(Some(current))
}

fn trusted_directory(layout: &Layout, directory: &File, path: &str) -> Result<()> {
    let metadata = directory.metadata().map_err(io(format!("stat {path}")))?;
    if metadata.uid() != layout.trusted().0 || metadata.mode() & 0o022 != 0 {
        return Err(Refusal::Internal.because(format!(
            "a directory of {path} is not root-owned or is writable by others"
        )));
    }
    Ok(())
}

/// Owner root:root and exactly `mode`, whatever the umask or a setgid parent gave.
fn settle(layout: &Layout, file: &File, mode: u32, path: &str) -> Result<()> {
    let (uid, gid) = layout.trusted();
    // SAFETY: the descriptor is open for the whole call.
    check(unsafe { libc::fchown(file.as_raw_fd(), uid, gid) })
        .and_then(|()| file.set_permissions(std::fs::Permissions::from_mode(mode)))
        .and_then(|()| file.sync_all())
        .map_err(io(format!("set the owner and mode of {path}")))
}

fn place(layout: &Layout, path: &str) -> Result<Option<Place>> {
    let (parent, name) = path
        .rsplit_once('/')
        .ok_or_else(|| Refusal::Internal.because(format!("{path} is not absolute")))?;
    let name = cstring(name)?;
    Ok(open_directory(layout, parent, false)?.map(|directory| Place { directory, name }))
}

fn required(layout: &Layout, path: &str) -> Result<Place> {
    place(layout, path)?.ok_or_else(|| Refusal::Internal.because(format!("no parent of {path}")))
}

pub fn make_directory(layout: &Layout, path: &str) -> Result<()> {
    open_directory(layout, path, true).map(drop)
}

pub fn entry(layout: &Layout, path: &str) -> Result<Option<Entry>> {
    let Some(place) = place(layout, path)? else {
        return Ok(None);
    };
    let stat =
        stat_at(place.directory.as_raw_fd(), &place.name).map_err(io(format!("stat {path}")))?;
    Ok(stat.map(|stat| {
        let (uid, gid) = owner(layout, path, &stat);
        // mode_t is u16 on macOS, where the tests also run.
        #[allow(clippy::useless_conversion)]
        let mode = u32::from(stat.st_mode) & 0o7777;
        Entry {
            directory: stat.st_mode & libc::S_IFMT == libc::S_IFDIR,
            uid,
            gid,
            mode,
        }
    }))
}

#[cfg(not(test))]
pub const fn owner(_: &Layout, _: &str, stat: &libc::stat) -> (u32, u32) {
    (stat.st_uid, stat.st_gid)
}

/// Tests run without root, so the fake systemd-tmpfiles records the owner it was asked
/// for instead of setting it. The container test checks the real ones.
#[cfg(test)]
pub fn owner(layout: &Layout, path: &str, stat: &libc::stat) -> (u32, u32) {
    crate::tests::support::recorded_owner(layout, path).unwrap_or((stat.st_uid, stat.st_gid))
}

/// A root-owned regular file with one link and no group/other write, at most `limit`
/// bytes. Anything else at that path is `tampered`.
pub fn read(layout: &Layout, path: &str, limit: u64) -> Result<Option<Vec<u8>>> {
    let Some(place) = place(layout, path)? else {
        return Ok(None);
    };
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let file = match open_at(place.directory.as_raw_fd(), &place.name, flags, 0) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            return Err(Refusal::Tampered.because(format!("{path} is a symbolic link")));
        }
        other => other.map_err(io(format!("open {path}")))?,
    };
    let metadata = file.metadata().map_err(io(format!("stat {path}")))?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != layout.trusted().0
        || metadata.mode() & 0o022 != 0
    {
        return Err(Refusal::Tampered.because(format!(
            "{path} is not a root-owned regular file with one link and no group or other write"
        )));
    }
    let mut data = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut data)
        .map_err(io(format!("read {path}")))?;
    if data.len() as u64 > limit {
        return Err(Refusal::Tampered.because(format!("{path} is larger than {limit} bytes")));
    }
    Ok(Some(data))
}

/// Replace `path` (0644): a fresh temporary file beside it, synced, then renamed. The
/// temporary name is fixed and ends in neither `.conf` nor `.json`, so a leftover of a
/// crash is inert and the next write removes it. The caller holds the lock.
pub fn write(layout: &Layout, path: &str, data: &[u8]) -> Result<()> {
    let Place { directory, name } = required(layout, path)?;
    let temporary = temporary(&name)?;
    let parent = directory.as_raw_fd();
    remove_at(parent, &temporary, path)?;
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let mut file = open_at(parent, &temporary, flags, 0o600)
        .map_err(io(format!("create a temporary file for {path}")))?;
    file.write_all(data).map_err(io(format!("write {path}")))?;
    settle(layout, &file, 0o644, path)?;
    rename_at(parent, &temporary, parent, &name)
        .and_then(|()| directory.sync_all())
        .map_err(io(format!("replace {path}")))
}

fn temporary(name: &CStr) -> Result<CString> {
    cstring(&format!(".{}.vw-new", name.to_string_lossy()))
}

fn remove_at(parent: RawFd, name: &CStr, path: &str) -> Result<()> {
    match unlink_at(parent, name, 0) {
        Err(error) if error.kind() != ErrorKind::NotFound => {
            Err(io(format!("remove {path}"))(error))
        }
        _ => Ok(()),
    }
}

/// Remove a file if it is there, and what a crash in `write` may have left beside it.
pub fn remove(layout: &Layout, path: &str) -> Result<()> {
    let Some(place) = place(layout, path)? else {
        return Ok(());
    };
    for name in [&place.name, &temporary(&place.name)?] {
        remove_at(place.directory.as_raw_fd(), name, path)?;
    }
    place
        .directory
        .sync_all()
        .map_err(io(format!("sync the parent of {path}")))
}

/// Remove a directory if it is there and empty; whether it is gone.
pub fn remove_empty_directory(layout: &Layout, path: &str) -> Result<bool> {
    let Some(place) = place(layout, path)? else {
        return Ok(true);
    };
    match unlink_at(place.directory.as_raw_fd(), &place.name, libc::AT_REMOVEDIR) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(true),
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DirectoryNotEmpty | ErrorKind::NotADirectory
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(io(format!("remove {path}"))(error)),
    }
}

/// The checked parent directory of `path` and its last component.
pub fn parent(layout: &Layout, path: &str) -> Result<(File, CString)> {
    let Place { directory, name } = required(layout, path)?;
    Ok((directory, name))
}

/// The same; None when the parent is missing.
pub fn parent_if_any(layout: &Layout, path: &str) -> Result<Option<(File, CString)>> {
    Ok(place(layout, path)?.map(|Place { directory, name }| (directory, name)))
}

/// The helper's exclusive lock, held until the returned file is dropped.
pub fn lock(layout: &Layout, path: &str) -> Result<Lock> {
    let Place { directory, name } = required(layout, path)?;
    let flags = libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let file =
        open_at(directory.as_raw_fd(), &name, flags, 0o600).map_err(io(format!("open {path}")))?;
    let metadata = file.metadata().map_err(io(format!("stat {path}")))?;
    if !metadata.is_file() || metadata.uid() != layout.trusted().0 || metadata.mode() & 0o077 != 0 {
        return Err(Refusal::Internal.because(format!("{path} is not root's private file")));
    }
    // SAFETY: the descriptor is open for the whole call.
    check(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }).map_err(
        |error| -> Error {
            if error.kind() == ErrorKind::WouldBlock {
                Refusal::Busy.because("another setup helper run is in progress")
            } else {
                io(format!("lock {path}"))(error)
            }
        },
    )?;
    Ok(Lock(file))
}

/// Unlocked explicitly: closing alone would leave the lock with a child process that
/// has been forked but has not started its program yet.
#[derive(Debug)]
pub struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        // SAFETY: plain system call on an open descriptor; closing follows anyway.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}
