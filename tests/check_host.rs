//! `vaultwarden-accessd --check-host` (docs/design/linux-setup-helper.md §4.6):
//! one JSON object on stdout, exit 0 only when every check passes, and nothing
//! written anywhere it could write (its working directory, `HOME`, XDG roots).
#![cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]

use assert_cmd::Command;
use std::path::Path;

fn tree(root: &Path) -> Vec<std::path::PathBuf> {
    let mut entries = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        for entry in std::fs::read_dir(&path).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path.clone());
            }
            entries.push(path);
        }
    }
    entries.sort();
    entries
}

fn check_host(scratch: &Path) -> assert_cmd::assert::Assert {
    Command::new(assert_cmd::cargo::cargo_bin!("vaultwarden-accessd"))
        .arg("--check-host")
        .current_dir(scratch)
        .env("HOME", scratch)
        .env("XDG_CONFIG_HOME", scratch.join("config"))
        .env("XDG_DATA_HOME", scratch.join("data"))
        .env("XDG_STATE_HOME", scratch.join("state"))
        .env("XDG_CACHE_HOME", scratch.join("cache"))
        .env_remove("VAULTWARDEN_ACCESS_STATE_ROOT")
        .assert()
}

#[test]
fn prints_one_report_and_writes_nothing() {
    let scratch = tempfile::tempdir().unwrap();
    let output = check_host(scratch.path()).get_output().clone();
    let code = output.status.code().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["schema"], "vaultwarden-accessd.check-host/1");
    let ok = report["ok"].as_bool().unwrap();
    assert_eq!(code, if ok { 0 } else { 1 });
    let checks = report["checks"].as_array().unwrap();
    for check in checks {
        assert!(check["name"].is_string());
        assert!(["pass", "warn", "fail"].contains(&check["status"].as_str().unwrap()));
        assert!(!check["detail"].as_str().unwrap().is_empty());
    }
    let names: Vec<_> = checks.iter().map(|c| c["name"].as_str().unwrap()).collect();
    if cfg!(target_os = "linux") {
        assert_eq!(report["platform"], "linux");
        assert_eq!(
            names,
            vaultwarden_cli::adapters::host_check::CHECK_NAMES.to_vec()
        );
    } else {
        assert_eq!(report["platform"], "macos");
        assert_eq!(names, ["platform"]);
        assert!(!ok);
    }
    assert!(
        tree(scratch.path()).is_empty(),
        "{:?}",
        tree(scratch.path())
    );
}

#[test]
fn refuses_any_other_argument_without_checking() {
    let scratch = tempfile::tempdir().unwrap();
    for extra in [
        &["--state-root", "/nonexistent"][..],
        &["--setup-provider-tls"],
        &["--check-host"],
    ] {
        Command::new(assert_cmd::cargo::cargo_bin!("vaultwarden-accessd"))
            .arg("--check-host")
            .args(extra)
            .current_dir(scratch.path())
            .env("HOME", scratch.path())
            .assert()
            .code(2)
            .stdout("");
    }
    // `--check-host` elsewhere than alone is a usage error too, never a report.
    for args in [
        &["--backend-config", "--check-host"][..],
        &["--", "--check-host"],
        &["--state-root", "/nonexistent", "--check-host"],
    ] {
        Command::new(assert_cmd::cargo::cargo_bin!("vaultwarden-accessd"))
            .args(args)
            .current_dir(scratch.path())
            .env("HOME", scratch.path())
            .assert()
            .code(2)
            .stdout("");
    }
    assert!(tree(scratch.path()).is_empty());
}
