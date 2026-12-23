//! What would still start programs for an agent after its account is gone: its crontab,
//! its `at` jobs and its linger flag. `userdel` leaves all three, and an account made
//! later with the same name or UID would run them.
//!
//! They are unlinked here instead of with `crontab -r`, `atrm` and `loginctl`: those need
//! the account to exist, the first two need packages that may not be installed, and
//! nothing but a fixed name in a fixed directory has to go. cron's and at's directories
//! are writable by the group of their own programs, so they have an opener of their own.

use crate::files::{self, open_at, owner, stat_at, unlink_at};
use crate::layout::{ATJOBS_DIR, CRONTABS_DIR, LINGER_DIR, Layout};
use crate::refusal::{Refusal, Result, io};
use crate::remove_tree::entries;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::ErrorKind;
use std::os::fd::AsRawFd;

const DIRECTORY: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
/// Debian's fixed UID of `daemon`, which owns at's directory.
const DAEMON: u32 = 1;
/// at's directory holds everybody's jobs; more than this is not a list to walk as root.
const MAX_JOBS: usize = if cfg!(test) { 20 } else { 100_000 };

/// The files that are keyed by the account's name and are there.
pub fn named(layout: &Layout, account: &str) -> Result<Vec<String>> {
    let mut found = Vec::new();
    for directory in [CRONTABS_DIR, LINGER_DIR] {
        if let Some(spool) = open(layout, directory)?
            && stat_at(spool.as_raw_fd(), &name(account)?)
                .map_err(io(format!("stat {directory}/{account}")))?
                .is_some()
        {
            found.push(format!("{directory}/{account}"));
        }
    }
    Ok(found)
}

/// Remove the crontab and the linger flag of `account`. `uid` is the recorded one: a
/// crontab of another owner is not provably the agent's.
pub fn remove_named(layout: &Layout, account: &str, uid: Option<u32>) -> Result<()> {
    remove_file(layout, CRONTABS_DIR, account, uid)?;
    remove_file(layout, LINGER_DIR, account, Some(layout.trusted().0))
}

/// Remove every `at` job of `uid`. The caller knows that no other account has that UID.
pub fn remove_jobs(layout: &Layout, uid: u32) -> Result<()> {
    let Some(spool) = open(layout, ATJOBS_DIR)? else {
        return Ok(());
    };
    for job in jobs_of(layout, &spool, uid)? {
        unlink(&spool, &job, ATJOBS_DIR)?;
    }
    Ok(())
}

pub fn has_jobs(layout: &Layout, uid: u32) -> Result<bool> {
    open(layout, ATJOBS_DIR)?.map_or(Ok(false), |spool| {
        jobs_of(layout, &spool, uid).map(|jobs| !jobs.is_empty())
    })
}

/// at runs only regular files, as their owner.
fn jobs_of(layout: &Layout, spool: &File, uid: u32) -> Result<Vec<CString>> {
    let failed = || io(format!("list {ATJOBS_DIR}"));
    let names = entries(spool, MAX_JOBS).map_err(failed())?;
    if names.len() == MAX_JOBS {
        return Err(Refusal::Internal.because(format!(
            "{ATJOBS_DIR} has too many entries; remove the jobs of UID {uid} yourself: sudo find \
             {ATJOBS_DIR} -type f -user {uid} -delete"
        )));
    }
    let mut jobs = Vec::new();
    for job in names {
        let path = format!("{ATJOBS_DIR}/{}", job.to_string_lossy());
        let stat = stat_at(spool.as_raw_fd(), &job).map_err(failed())?;
        if stat.is_some_and(|stat| is_file(&stat) && owner(layout, &path, &stat).0 == uid) {
            jobs.push(job);
        }
    }
    Ok(jobs)
}

fn remove_file(layout: &Layout, directory: &str, account: &str, uid: Option<u32>) -> Result<()> {
    let Some(spool) = open(layout, directory)? else {
        return Ok(());
    };
    let name = name(account)?;
    let path = format!("{directory}/{account}");
    let stat = stat_at(spool.as_raw_fd(), &name).map_err(io(format!("stat {path}")))?;
    let Some(stat) = stat else {
        return Ok(());
    };
    if !is_file(&stat) || Some(owner(layout, &path, &stat).0) != uid {
        return Err(Refusal::Tampered.because(format!(
            "{path} is not a file the agent made, so it was not touched; it would start programs \
             for a new {account}. Look at it, remove it yourself (sudo rm -r {path}) and run this \
             again"
        )));
    }
    unlink(&spool, &name, &path)
}

fn unlink(spool: &File, name: &CStr, path: &str) -> Result<()> {
    match unlink_at(spool.as_raw_fd(), name, 0) {
        Err(error) if error.kind() != ErrorKind::NotFound => Err(error),
        _ => spool.sync_all(),
    }
    .map_err(io(format!("remove {} from {path}", name.to_string_lossy())))
}

/// A spool directory, or None when the program it belongs to is not installed. Its
/// parents are as strict as everywhere. It may itself be writable by its own group, as
/// cron's (root:crontab 1730) and at's (daemon:daemon 1770) are, but never by others, and
/// then only with the sticky bit. Whoever swaps an entry between the check and the unlink
/// can thus only lose an entry of that same directory.
fn open(layout: &Layout, path: &str) -> Result<Option<File>> {
    let Some((parent, name)) = files::parent_if_any(layout, path)? else {
        return Ok(None);
    };
    let spool = match open_at(parent.as_raw_fd(), &name, DIRECTORY, 0) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        other => other.map_err(io(format!("open {path} without following links")))?,
    };
    let stat = stat_at(spool.as_raw_fd(), c".")
        .map_err(io(format!("stat {path}")))?
        .ok_or_else(|| Refusal::Internal.because(format!("{path} vanished")))?;
    let uid = owner(layout, path, &stat).0;
    let owned = uid == layout.trusted().0 || (path == ATJOBS_DIR && uid == DAEMON);
    let open_to_others = stat.st_mode & 0o002 != 0;
    let loose_group = stat.st_mode & 0o020 != 0 && stat.st_mode & libc::S_ISVTX == 0;
    if !owned || open_to_others || loose_group {
        return Err(Refusal::Internal.because(format!(
            "{path} does not have the owner and mode its package gives it; repair it, then run \
             this again"
        )));
    }
    Ok(Some(spool))
}

const fn is_file(stat: &libc::stat) -> bool {
    stat.st_mode & libc::S_IFMT == libc::S_IFREG
}

fn name(account: &str) -> Result<CString> {
    CString::new(account).map_err(|error| Refusal::Internal.because(format!("{error}")))
}
