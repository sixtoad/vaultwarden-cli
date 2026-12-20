//! Read-only facts from /proc, /sys and the install directory.

use crate::layout::{INSTALL_DIR, Layout};
use crate::refusal::{Refusal, Result, io};
use crate::verb::is_release;
use std::fs;

/// Whether the operator's running user manager carries `gid` (§6.5): the provider it
/// starts has the groups it got at login. None when no user manager runs.
pub fn user_manager_has_group(layout: &Layout, uid: u32, gid: u32) -> Option<bool> {
    let scope = format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/init.scope/cgroup.procs"
    );
    let processes = fs::read_to_string(layout.at(&scope)).ok()?;
    processes
        .lines()
        .filter(|line| !line.is_empty() && line.bytes().all(|b| b.is_ascii_digit()))
        .find_map(|process| {
            let status = fs::read_to_string(layout.at(&format!("/proc/{process}/status"))).ok()?;
            let field = |name: &str| status.lines().find_map(|line| line.strip_prefix(name));
            // The scope also holds systemd's own "(sd-pam)" helper process.
            if field("Name:")?.trim() != "systemd" {
                return None;
            }
            let ids = format!("{}\t{}", field("Gid:")?, field("Groups:")?);
            Some(ids.split_whitespace().any(|id| id.parse() == Ok(gid)))
        })
}

/// The release directories under /usr/lib/vaultwarden-access; dpkg owns them.
pub fn installed_versions(layout: &Layout) -> Vec<String> {
    let mut versions: Vec<String> = fs::read_dir(layout.at(INSTALL_DIR))
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| is_release(name))
        .collect();
    versions.sort();
    versions
}

/// The processes that have `uid` as one of their four UIDs, as `userdel` counts them. An
/// unreadable or empty /proc is an error, never "none".
pub fn processes_of(layout: &Layout, uid: u32) -> Result<Vec<u32>> {
    let directory = fs::read_dir(layout.at("/proc")).map_err(io("list /proc"))?;
    let (mut seen, mut found) = (0_usize, Vec::new());
    for entry in directory {
        let entry = entry.map_err(io("list /proc"))?;
        let name = entry.file_name();
        let Some(process) = name.to_str().and_then(|name| name.parse::<u32>().ok()) else {
            continue;
        };
        let status = match fs::read_to_string(entry.path().join("status")) {
            Ok(status) => status,
            // It ended meanwhile.
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(libc::ESRCH) =>
            {
                continue;
            }
            Err(error) => return Err(io(format!("read /proc/{process}/status"))(error)),
        };
        seen += 1;
        let ids = status.lines().find_map(|line| line.strip_prefix("Uid:"));
        if ids.is_some_and(|ids| ids.split_whitespace().any(|id| id.parse() == Ok(uid))) {
            found.push(process);
        }
    }
    if seen == 0 {
        return Err(Refusal::Internal.because("/proc shows no process at all"));
    }
    found.sort_unstable();
    Ok(found)
}
