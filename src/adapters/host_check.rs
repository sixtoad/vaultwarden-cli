//! `vaultwarden-accessd --check-host` (docs/design/linux-setup-helper.md §4.6):
//! one JSON object naming each Linux host prerequisite of §2 and whether this
//! machine meets it, so the companion never re-implements the provider's rules.
//!
//! Read-only. It reads `/proc` and `/sys`, the user manager's `Version` and
//! `ControlGroup` properties, the session bus's name table and, only when a
//! Secret Service is already running, whether its default collection is locked;
//! it creates and immediately closes one anonymous executable memfd (the exact
//! seals protected delivery uses). It starts, activates, writes and configures
//! nothing. The rules are the provider's own predicates
//! ([`crate::adapters::host_requirements`]).
//!
//! Shape (`schema` is bumped only for an incompatible change; new checks may be
//! appended):
//!
//! ```json
//! {"schema":"vaultwarden-accessd.check-host/1","platform":"linux","ok":false,
//!  "checks":[{"name":"kernel","status":"pass","detail":"…"}, …]}
//! ```
//!
//! `status` is `pass`, `warn` (usable, but needs the user's attention, such as a
//! locked keyring) or `fail`. `ok` is true when no check failed. Exit code: 0
//! when `ok`, 1 otherwise (including an unsupported platform), 2 for a usage
//! error.
use crate::adapters::host_requirements::{
    MIN_KERNEL, MIN_SYSTEMD_VERSION, cgroup_v2_available, memfd_noexec_permits_exec,
    ptrace_scope_permits_traceme, supported_kernel_release, supported_systemd_version,
};
use serde::Serialize;
use std::path::Path;

pub const SCHEMA: &str = "vaultwarden-accessd.check-host/1";

/// The stable check names, in report order.
pub const CHECK_NAMES: [&str; 10] = [
    "kernel",
    "memfd_noexec",
    "memfd_exec",
    "cgroup_v2",
    "user_bus",
    "systemd_version",
    "ptrace_scope",
    "secret_service",
    "helper_installation",
    "runtime_directory",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub status: Status,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub platform: &'static str,
    pub checks: Vec<Check>,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.checks.iter().all(|check| check.status != Status::Fail)
    }
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "schema": SCHEMA,
            "platform": self.platform,
            "ok": self.ok(),
            "checks": self.checks,
        })
    }
    pub fn exit_code(&self) -> u8 {
        if self.ok() { 0 } else { 1 }
    }
    /// A platform whose provider is not the Linux one: one failing check.
    pub fn unsupported(platform: &'static str) -> Self {
        Self {
            platform,
            checks: vec![Check {
                name: "platform",
                status: Status::Fail,
                detail: format!(
                    "--check-host checks the Linux provider's host prerequisites; this is {platform}"
                ),
            }],
        }
    }
}

/// What the user manager answered on `/run/user/<uid>/bus`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserManager {
    /// No connection to the user bus.
    Unreachable,
    /// Connected, but the manager's `Version` could not be read.
    NoVersion,
    Reachable {
        version: String,
        /// The manager's `ControlGroup` passes the provider's cgroup rule.
        control_group_valid: bool,
    },
}

/// The Secret Service as the session bus shows it, without activating it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretService {
    BusUnreachable,
    Absent,
    /// Not running, but the bus would start it on first use.
    Activatable,
    Running {
        /// `None`: no default collection, or its `Locked` property unreadable.
        default_unlocked: Option<bool>,
    },
}

/// Everything `--check-host` observes, so the rules are tested against fixtures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observations {
    pub kernel_release: Option<String>,
    pub memfd_noexec: Option<String>,
    /// The live executable-memfd probe; `Err` names why it failed.
    pub memfd_exec: Result<(), String>,
    pub cgroup_v2: bool,
    pub user_manager: UserManager,
    /// `None`: no Yama.
    pub ptrace_scope: Option<String>,
    pub secret_service: SecretService,
    /// The provider's installation check of its `vaultwarden-access-exec`.
    pub helper: Result<String, String>,
    /// The provider's private-directory check of `/run/user/<uid>`.
    pub runtime_directory: Result<String, String>,
}

fn read_trimmed(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|text| text.trim().to_owned())
}

impl Observations {
    /// The file-backed observations under `root` (`/` on a live host, a fixture
    /// directory in tests); the live probes start out as "not probed".
    pub fn from_root(root: &Path) -> Self {
        Self {
            kernel_release: read_trimmed(&root.join("proc/sys/kernel/osrelease")),
            memfd_noexec: read_trimmed(&root.join("proc/sys/vm/memfd_noexec")),
            memfd_exec: Err("not probed".into()),
            cgroup_v2: cgroup_v2_available(root),
            user_manager: UserManager::Unreachable,
            ptrace_scope: read_trimmed(&root.join("proc/sys/kernel/yama/ptrace_scope")),
            secret_service: SecretService::BusUnreachable,
            helper: Err("not probed".into()),
            runtime_directory: Err("not probed".into()),
        }
    }
}

/// The installation rule, as the report states it.
pub const HELPER_RULE: &str = "owned by the provider or root, readable and executable by its owner, no group/other write or special bits, in root- or provider-owned directories that no group or other user can write";

/// A plain reading of a [`checked_installation`]/[`checked_directory`] refusal.
///
/// [`checked_installation`]: crate::adapters::host_requirements::checked_installation
/// [`checked_directory`]: crate::adapters::host_requirements::checked_directory
pub fn installation_failure(error: crate::access::ports::ExecutionError) -> String {
    use crate::access::ports::ExecutionError;
    match error {
        ExecutionError::UnsafeSource => {
            format!("unsafe file; it must be a regular file {HELPER_RULE}")
        }
        ExecutionError::UnsafePath => "unsafe location: a link, a relative path, or a directory \
             that is not root- or provider-owned or that a group or other user can write"
            .into(),
        ExecutionError::ManagerUnavailable => "missing or unreadable".into(),
        other => other.to_string(),
    }
}

fn check(name: &'static str, pass: bool, detail: String) -> Check {
    Check {
        name,
        status: if pass { Status::Pass } else { Status::Fail },
        detail,
    }
}

/// The report for `observations`, with every check in [`CHECK_NAMES`] order.
pub fn evaluate(o: &Observations) -> Report {
    let (major, minor) = MIN_KERNEL;
    let mut checks = Vec::with_capacity(CHECK_NAMES.len());
    checks.push(match &o.kernel_release {
        Some(release) => check(
            "kernel",
            supported_kernel_release(release),
            format!("Linux {release}; {major}.{minor} or later is required"),
        ),
        None => check("kernel", false, "kernel release unreadable".into()),
    });
    checks.push(match &o.memfd_noexec {
        Some(value) => check(
            "memfd_noexec",
            memfd_noexec_permits_exec(value),
            format!("vm.memfd_noexec = {value}; 0 or 1 is required (2 refuses executable memfds)"),
        ),
        None => check(
            "memfd_noexec",
            false,
            format!("vm.memfd_noexec is absent: the kernel predates Linux {major}.{minor}"),
        ),
    });
    checks.push(match &o.memfd_exec {
        Ok(()) => check(
            "memfd_exec",
            true,
            "an executable memfd with write/grow/shrink/exec/seal seals was created".into(),
        ),
        Err(reason) => check(
            "memfd_exec",
            false,
            format!("cannot create a sealed executable memfd: {reason}"),
        ),
    });
    checks.push(check(
        "cgroup_v2",
        o.cgroup_v2,
        if o.cgroup_v2 {
            "unified cgroup v2 is mounted at /sys/fs/cgroup".into()
        } else {
            "unified cgroup v2 is not mounted at /sys/fs/cgroup".into()
        },
    ));
    let (bus, systemd) = match &o.user_manager {
        UserManager::Unreachable => (
            check(
                "user_bus",
                false,
                "no user manager at /run/user/<uid>/bus (log in to a systemd user session)".into(),
            ),
            check(
                "systemd_version",
                false,
                "unknown: the user manager is unreachable".into(),
            ),
        ),
        UserManager::NoVersion => (
            check("user_bus", true, "the user manager answers".into()),
            check(
                "systemd_version",
                false,
                "the user manager's Version is unreadable".into(),
            ),
        ),
        UserManager::Reachable {
            version,
            control_group_valid,
        } => (
            check(
                "user_bus",
                *control_group_valid,
                if *control_group_valid {
                    "the user manager answers".into()
                } else {
                    "the user manager answers, but its control group is unusable".into()
                },
            ),
            check(
                "systemd_version",
                supported_systemd_version(version),
                format!("systemd {version}; {MIN_SYSTEMD_VERSION} or later is required"),
            ),
        ),
    };
    checks.push(bus);
    checks.push(systemd);
    checks.push(check(
        "ptrace_scope",
        ptrace_scope_permits_traceme(o.ptrace_scope.as_deref()),
        match &o.ptrace_scope {
            Some(value) => format!(
                "kernel.yama.ptrace_scope = {value}; 0 or 1 is required for parent/child exec observation"
            ),
            None => "no Yama ptrace restriction".into(),
        },
    ));
    checks.push(match o.secret_service {
        SecretService::BusUnreachable => check(
            "secret_service",
            false,
            "the session bus is unreachable".into(),
        ),
        SecretService::Absent => check(
            "secret_service",
            false,
            "no Secret Service (org.freedesktop.secrets) on the session bus; install a keyring such as GNOME Keyring".into(),
        ),
        SecretService::Activatable => Check {
            name: "secret_service",
            status: Status::Warn,
            detail: "a Secret Service is installed but not running; it starts on first use and must be unlocked".into(),
        },
        SecretService::Running {
            default_unlocked: Some(true),
        } => check(
            "secret_service",
            true,
            "a Secret Service is running and its default collection is unlocked".into(),
        ),
        SecretService::Running {
            default_unlocked: Some(false),
        } => Check {
            name: "secret_service",
            status: Status::Warn,
            detail: "a Secret Service is running but its default collection is locked; unlock it before starting the provider".into(),
        },
        SecretService::Running {
            default_unlocked: None,
        } => Check {
            name: "secret_service",
            status: Status::Warn,
            detail: "a Secret Service is running but has no readable default collection".into(),
        },
    });
    checks.push(match &o.helper {
        Ok(detail) => check("helper_installation", true, detail.clone()),
        Err(detail) => check("helper_installation", false, detail.clone()),
    });
    checks.push(match &o.runtime_directory {
        Ok(detail) => check("runtime_directory", true, detail.clone()),
        Err(detail) => check("runtime_directory", false, detail.clone()),
    });
    Report {
        platform: "linux",
        checks,
    }
}

/// The live report for this host.
#[cfg(target_os = "linux")]
pub fn run() -> Report {
    let mut observations = Observations::from_root(Path::new("/"));
    observations.memfd_exec =
        crate::adapters::execution::probe_executable_memfd().map_err(|error| error.to_string());
    observations.user_manager = crate::adapters::supervisor::observe_user_manager();
    observations.secret_service = linux::observe_secret_service();
    observations.helper = crate::adapters::supervisor::installed_helper()
        .map_err(|_error| "the helper's path next to this executable is unknown".to_owned())
        .and_then(|helper| {
            let shown = helper.display().to_string();
            crate::adapters::host_requirements::checked_installation(&helper)
                .map(|()| format!("{shown}: {HELPER_RULE}"))
                .map_err(|error| format!("{shown}: {}", installation_failure(error)))
        });
    let runtime = format!("/run/user/{}", unsafe { libc::geteuid() });
    observations.runtime_directory =
        crate::adapters::host_requirements::checked_directory(Path::new(&runtime), true)
            .map(|()| format!("{runtime} is the provider's own 0700 directory"))
            .map_err(|error| {
                format!(
                    "{runtime}: {}; it must be the provider's own 0700 directory",
                    installation_failure(error)
                )
            });
    evaluate(&observations)
}

/// Every other provider platform: an unsupported report.
#[cfg(not(target_os = "linux"))]
pub fn run() -> Report {
    Report::unsupported(std::env::consts::OS)
}

#[cfg(target_os = "linux")]
mod linux {
    use super::SecretService;
    use dbus::blocking::{Connection, stdintf::org_freedesktop_dbus::Properties};
    use std::time::Duration;

    const NAME: &str = "org.freedesktop.secrets";
    const TIMEOUT: Duration = Duration::from_secs(2);

    /// The session bus named by `DBUS_SESSION_BUS_ADDRESS`, else the systemd user
    /// bus. Never libdbus's default lookup, which may autolaunch a bus daemon.
    fn session() -> Option<Connection> {
        let address = std::env::var("DBUS_SESSION_BUS_ADDRESS")
            .ok()
            .filter(|address| !address.is_empty())
            .unwrap_or_else(|| format!("unix:path=/run/user/{}/bus", unsafe { libc::geteuid() }));
        Connection::new_address(&address).ok()
    }

    /// Asks the bus who owns the Secret Service name and, only when it is already
    /// running, whether its default collection is locked. Never activates it.
    pub(super) fn observe_secret_service() -> SecretService {
        let Some(connection) = session() else {
            return SecretService::BusUnreachable;
        };
        let bus = connection.with_proxy("org.freedesktop.DBus", "/org/freedesktop/DBus", TIMEOUT);
        let owned: Result<(bool,), dbus::Error> =
            bus.method_call("org.freedesktop.DBus", "NameHasOwner", (NAME,));
        match owned {
            Err(_) => return SecretService::BusUnreachable,
            Ok((false,)) => {
                let names: Result<(Vec<String>,), dbus::Error> =
                    bus.method_call("org.freedesktop.DBus", "ListActivatableNames", ());
                return match names {
                    Ok((names,)) if names.iter().any(|name| name == NAME) => {
                        SecretService::Activatable
                    }
                    Ok(_) => SecretService::Absent,
                    Err(_) => SecretService::BusUnreachable,
                };
            }
            Ok((true,)) => {}
        }
        let service = connection.with_proxy(NAME, "/org/freedesktop/secrets", TIMEOUT);
        let alias: Result<(dbus::Path<'static>,), dbus::Error> =
            service.method_call("org.freedesktop.Secret.Service", "ReadAlias", ("default",));
        let default_unlocked = match alias {
            Ok((collection,)) if &*collection != "/" => {
                let locked: Result<bool, dbus::Error> = connection
                    .with_proxy(NAME, collection, TIMEOUT)
                    .get("org.freedesktop.Secret.Collection", "Locked");
                locked.ok().map(|locked| !locked)
            }
            _ => None,
        };
        SecretService::Running { default_unlocked }
    }
}

#[cfg(test)]
#[path = "host_check_tests.rs"]
mod tests;
