use super::*;
use crate::access::ports::ExecutionError;
use std::collections::BTreeMap;

/// A fixture `/proc` + `/sys` root: Ubuntu 24.04 by default.
fn fixture(
    release: &str,
    memfd_noexec: Option<&str>,
    yama: Option<&str>,
    cgroup2: bool,
) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    let write = |path: &str, text: &str| {
        let path = root.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    write("proc/sys/kernel/osrelease", &format!("{release}\n"));
    if let Some(value) = memfd_noexec {
        write("proc/sys/vm/memfd_noexec", &format!("{value}\n"));
    }
    if let Some(value) = yama {
        write("proc/sys/kernel/yama/ptrace_scope", &format!("{value}\n"));
    }
    if cgroup2 {
        write(
            "sys/fs/cgroup/cgroup.controllers",
            "cpuset cpu io memory pids\n",
        );
    }
    root
}

fn passing() -> Observations {
    let root = fixture("6.8.0-45-generic", Some("0"), Some("1"), true);
    Observations {
        memfd_exec: Ok(()),
        user_manager: UserManager::Reachable {
            version: "255.4-1ubuntu8".into(),
            control_group_valid: true,
        },
        secret_service: SecretService::Running {
            default_unlocked: Some(true),
        },
        helper: Ok("/usr/lib/vaultwarden-access/1/vaultwarden-access-exec: ok".into()),
        runtime_directory: Ok("/run/user/1000: ok".into()),
        ..Observations::from_root(root.path())
    }
}

fn statuses(report: &Report) -> BTreeMap<&'static str, Status> {
    report
        .checks
        .iter()
        .map(|check| (check.name, check.status))
        .collect()
}

#[test]
fn a_supported_host_passes_every_check_in_the_stable_order() {
    let report = evaluate(&passing());
    let names: Vec<_> = report.checks.iter().map(|check| check.name).collect();
    assert_eq!(names, CHECK_NAMES);
    assert!(
        report
            .checks
            .iter()
            .all(|check| check.status == Status::Pass),
        "{report:?}"
    );
    assert!(report.ok());
    assert_eq!(report.exit_code(), 0);
    assert!(report.checks.iter().all(|check| !check.detail.is_empty()));
}

#[test]
fn the_json_shape_is_stable() {
    let json = evaluate(&passing()).json();
    let object = json.as_object().unwrap();
    let mut keys: Vec<_> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["checks", "ok", "platform", "schema"]);
    assert_eq!(json["schema"], "vaultwarden-accessd.check-host/1");
    assert_eq!(json["platform"], "linux");
    assert_eq!(json["ok"], true);
    let checks = json["checks"].as_array().unwrap();
    assert_eq!(checks.len(), CHECK_NAMES.len());
    for (check, name) in checks.iter().zip(CHECK_NAMES) {
        let mut keys: Vec<_> = check
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["detail", "name", "status"]);
        assert_eq!(check["name"], name);
        assert_eq!(check["status"], "pass");
    }
    let mut failing = passing();
    failing.cgroup_v2 = false;
    failing.secret_service = SecretService::Activatable;
    let json = evaluate(&failing).json();
    assert_eq!(json["ok"], false);
    let status = |name: &str| {
        json["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["name"] == name)
            .unwrap()["status"]
            .clone()
    };
    assert_eq!(status("cgroup_v2"), "fail");
    assert_eq!(status("secret_service"), "warn");
}

#[test]
fn debian_12_fails_the_kernel_and_systemd_checks() {
    let root = fixture("6.1.0-27-amd64", None, Some("0"), true);
    let report = evaluate(&Observations {
        user_manager: UserManager::Reachable {
            version: "252.31-1~deb12u1".into(),
            control_group_valid: true,
        },
        ..Observations {
            memfd_exec: Err("executable preparation unavailable".into()),
            ..passing()
        }
        .with_root(root.path())
    });
    let status = statuses(&report);
    for failed in ["kernel", "memfd_noexec", "memfd_exec", "systemd_version"] {
        assert_eq!(status[failed], Status::Fail, "{failed}");
    }
    for passed in ["cgroup_v2", "user_bus", "ptrace_scope"] {
        assert_eq!(status[passed], Status::Pass, "{passed}");
    }
    assert!(!report.ok());
    assert_eq!(report.exit_code(), 1);
}

#[test]
fn each_file_backed_check_reads_its_fixture() {
    for (memfd, yama, cgroup2, failed) in [
        (Some("2"), Some("1"), true, "memfd_noexec"),
        (Some("0"), Some("2"), true, "ptrace_scope"),
        (Some("0"), Some("3"), true, "ptrace_scope"),
        (Some("0"), Some("1"), false, "cgroup_v2"),
    ] {
        let root = fixture("6.8.0", memfd, yama, cgroup2);
        let report = evaluate(&passing().with_root(root.path()));
        let failures: Vec<_> = report
            .checks
            .iter()
            .filter(|check| check.status == Status::Fail)
            .map(|check| check.name)
            .collect();
        assert_eq!(failures, [failed]);
    }
    // No Yama at all permits the exec observation.
    let root = fixture("6.8.0", Some("1"), None, true);
    assert!(evaluate(&passing().with_root(root.path())).ok());
    // An unreadable root fails closed rather than passing.
    let empty = tempfile::tempdir().unwrap();
    let status = statuses(&evaluate(&passing().with_root(empty.path())));
    assert_eq!(status["kernel"], Status::Fail);
    assert_eq!(status["memfd_noexec"], Status::Fail);
    assert_eq!(status["cgroup_v2"], Status::Fail);
}

#[test]
fn bus_secret_service_and_installation_outcomes() {
    let with = |change: &dyn Fn(&mut Observations)| {
        let mut observations = passing();
        change(&mut observations);
        statuses(&evaluate(&observations))
    };
    let status = with(&|o| o.user_manager = UserManager::Unreachable);
    assert_eq!(
        (status["user_bus"], status["systemd_version"]),
        (Status::Fail, Status::Fail)
    );
    let status = with(&|o| o.user_manager = UserManager::NoVersion);
    assert_eq!(
        (status["user_bus"], status["systemd_version"]),
        (Status::Pass, Status::Fail)
    );
    let status = with(&|o| {
        o.user_manager = UserManager::Reachable {
            version: "256".into(),
            control_group_valid: false,
        }
    });
    assert_eq!(
        (status["user_bus"], status["systemd_version"]),
        (Status::Fail, Status::Pass)
    );
    for (service, expected) in [
        (SecretService::BusUnreachable, Status::Fail),
        (SecretService::Absent, Status::Fail),
        (SecretService::Activatable, Status::Warn),
        (
            SecretService::Running {
                default_unlocked: Some(false),
            },
            Status::Warn,
        ),
        (
            SecretService::Running {
                default_unlocked: None,
            },
            Status::Warn,
        ),
        (
            SecretService::Running {
                default_unlocked: Some(true),
            },
            Status::Pass,
        ),
    ] {
        let status = with(&|o| o.secret_service = service.clone());
        assert_eq!(status["secret_service"], expected, "{service:?}");
    }
    // A warning alone keeps the host usable.
    let mut warned = passing();
    warned.secret_service = SecretService::Running {
        default_unlocked: Some(false),
    };
    assert!(evaluate(&warned).ok());
    let status = with(&|o| o.helper = Err("x: unsafe file".into()));
    assert_eq!(status["helper_installation"], Status::Fail);
    let status = with(&|o| o.runtime_directory = Err("x: unsafe location".into()));
    assert_eq!(status["runtime_directory"], Status::Fail);
}

#[test]
fn reading_a_root_changes_nothing_in_it() {
    let root = fixture("6.8.0", Some("0"), Some("1"), true);
    let snapshot = |dir: &Path| {
        let mut entries = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(path) = stack.pop() {
            let meta = std::fs::symlink_metadata(&path).unwrap();
            let modified = meta.modified().unwrap();
            if meta.is_dir() {
                for entry in std::fs::read_dir(&path).unwrap() {
                    stack.push(entry.unwrap().path());
                }
                entries.push((path, modified, Vec::new()));
            } else {
                entries.push((path.clone(), modified, std::fs::read(&path).unwrap()));
            }
        }
        entries.sort();
        entries
    };
    let before = snapshot(root.path());
    let _report = evaluate(&Observations::from_root(root.path()));
    assert_eq!(snapshot(root.path()), before);
}

#[test]
fn unsupported_platforms_report_one_failure() {
    let report = Report::unsupported("macos");
    assert!(!report.ok());
    assert_eq!(report.exit_code(), 1);
    let json = report.json();
    assert_eq!(json["platform"], "macos");
    assert_eq!(json["checks"][0]["name"], "platform");
    assert_eq!(json["checks"][0]["status"], "fail");
    #[cfg(not(target_os = "linux"))]
    assert_eq!(run(), Report::unsupported(std::env::consts::OS));
}

#[test]
fn installation_refusals_read_plainly() {
    assert!(installation_failure(ExecutionError::UnsafeSource).starts_with("unsafe file"));
    assert!(installation_failure(ExecutionError::UnsafePath).starts_with("unsafe location"));
    assert_eq!(
        installation_failure(ExecutionError::ManagerUnavailable),
        "missing or unreadable"
    );
}

impl Observations {
    /// These observations with the file-backed ones read from `root`.
    fn with_root(self, root: &Path) -> Self {
        let files = Observations::from_root(root);
        Self {
            kernel_release: files.kernel_release,
            memfd_noexec: files.memfd_noexec,
            cgroup_v2: files.cgroup_v2,
            ptrace_scope: files.ptrace_scope,
            ..self
        }
    }
}
