//! Every path and tool the helper uses. The program has exactly one layout
//! (`production`); nothing at run time can change it. Tests build another one, with a
//! constructor that does not exist outside `cfg(test)`.

use std::path::{Path, PathBuf};

pub const SYSUSERS_DIR: &str = "/etc/sysusers.d";
pub const TMPFILES_DIR: &str = "/etc/tmpfiles.d";
pub const STATE_DIR: &str = "/var/lib/vaultwarden-access";
pub const HOMES_DIR: &str = "/var/lib/vaultwarden-access/agents";
pub const RECEIPT: &str = "/var/lib/vaultwarden-access/setup-receipt.json";
/// cron's, at's and logind's: absent when the program is not installed.
pub const CRONTABS_DIR: &str = "/var/spool/cron/crontabs";
pub const ATJOBS_DIR: &str = "/var/spool/cron/atjobs";
pub const LINGER_DIR: &str = "/var/lib/systemd/linger";
pub const RUN_DIR: &str = "/run/vaultwarden-access";
/// Root-only (0600): a world-readable lock file could be held by any local user.
pub const LOCK: &str = "/run/vaultwarden-access-setup.lock";
pub const INSTALL_DIR: &str = "/usr/lib/vaultwarden-access";
pub const NOLOGIN: &str = "/usr/sbin/nologin";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tool {
    Sysusers,
    Tmpfiles,
    Usermod,
    Userdel,
    Groupdel,
    Gpasswd,
    Getent,
}

impl Tool {
    pub const fn path(self) -> &'static str {
        match self {
            Self::Sysusers => "/usr/bin/systemd-sysusers",
            Self::Tmpfiles => "/usr/bin/systemd-tmpfiles",
            Self::Usermod => "/usr/sbin/usermod",
            Self::Userdel => "/usr/sbin/userdel",
            Self::Groupdel => "/usr/sbin/groupdel",
            Self::Gpasswd => "/usr/bin/gpasswd",
            Self::Getent => "/usr/bin/getent",
        }
    }
}

pub struct Layout {
    root: PathBuf,
    /// The owner of every file and directory the helper trusts.
    trusted: (u32, u32),
}

impl Layout {
    pub fn production() -> Self {
        Self {
            root: PathBuf::from("/"),
            trusted: (0, 0),
        }
    }

    #[cfg(test)]
    pub const fn testing(root: PathBuf, trusted: (u32, u32)) -> Self {
        Self { root, trusted }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub const fn trusted(&self) -> (u32, u32) {
        self.trusted
    }

    /// The real place of one of the absolute paths above.
    pub fn at(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    /// `at` as a tool's argument; every path is made of ASCII constants and names.
    pub fn text(&self, path: &str) -> String {
        self.at(path).to_string_lossy().into_owned()
    }
}

pub fn home(agent: &str) -> String {
    format!("{HOMES_DIR}/{agent}")
}

pub fn operator_run_dir(uid: u32) -> String {
    format!("{RUN_DIR}/{uid}")
}

pub fn socket_dir(uid: u32) -> String {
    format!("{RUN_DIR}/{uid}/agents")
}
