//! A temporary root with fake tools (`tests/fakes/tool.sh`) around the real core.

use crate::cli::{self, Process};
use crate::layout::Layout;
use serde_json::Value;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

pub const AGENTS: &str = "vw-setup-helper-agents";
pub const DISRUPTIVE: &str = "vw-setup-helper-disruptive";
pub const RECEIPT: &str = "var/lib/vaultwarden-access/setup-receipt.json";
pub const OPERATOR_TMPFILES: &str = "etc/tmpfiles.d/vaultwarden-access-operator.conf";
pub const BUILDER_SYSUSERS: &str = "etc/sysusers.d/vaultwarden-access-agent-builder.conf";
pub const BUILDER_TMPFILES: &str = "etc/tmpfiles.d/vaultwarden-access-agent-builder.conf";
pub const BUILDER_HOME: &str = "var/lib/vaultwarden-access/agents/builder";

static NEXT: AtomicU32 = AtomicU32::new(0);

/// The owner the fake systemd-tmpfiles was asked for (`.owners`: `path uid gid`).
pub fn recorded_owner(layout: &Layout, path: &str) -> Option<(u32, u32)> {
    let text = fs::read_to_string(layout.root().join(".owners")).ok()?;
    text.lines().rev().find_map(|line| {
        let mut fields = line.split(' ');
        let found = fields.next()? == path;
        let ids = (fields.next()?.parse().ok()?, fields.next()?.parse().ok()?);
        found.then_some(if ids == (0, 0) { layout.trusted() } else { ids })
    })
}

pub struct Reply {
    pub code: u8,
    pub stdout: String,
    pub stderr: String,
}

impl Reply {
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|_| panic!("{}", self.stderr))
    }

    /// The class of a refusal, from stderr.
    #[track_caller]
    pub fn refused(&self, class: &str) -> &Self {
        assert_eq!(self.code, cli::REFUSED, "{} {}", self.stdout, self.stderr);
        assert!(
            self.stderr
                .starts_with(&format!("vw-setup-helper: {class}: ")),
            "{}",
            self.stderr
        );
        self
    }

    #[track_caller]
    pub fn done(&self) -> Value {
        assert_eq!(self.code, cli::DONE, "{} {}", self.stdout, self.stderr);
        self.json()
    }
}

pub struct Machine {
    pub root: PathBuf,
    pub layout: Layout,
}

impl Drop for Machine {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.root));
    }
}

impl Machine {
    /// The package is installed; `op` (1000) and `other` (1001) are people.
    pub fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "vw-helper-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        for directory in [
            "etc/tmpfiles.d",
            "var/lib",
            "run",
            "usr/bin",
            "usr/sbin",
            "usr/lib/vaultwarden-access/1.2.3",
            "proc/1",
        ] {
            fs::create_dir_all(root.join(directory)).unwrap();
        }
        let tool = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fakes/tool.sh");
        // Links to one committed script: writing scripts here would race with other
        // tests' forks (ETXTBSY).
        for name in [
            "usr/bin/systemd-sysusers",
            "usr/bin/systemd-tmpfiles",
            "usr/bin/getent",
            "usr/sbin/usermod",
            "usr/sbin/userdel",
            "usr/sbin/groupdel",
            "usr/bin/gpasswd",
        ] {
            symlink(&tool, root.join(name)).unwrap();
        }
        fs::write(
            root.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/bash\n\
             op:x:1000:1000:Op:/home/op:/bin/bash\n\
             other:x:1001:1001:Other:/home/other:/bin/bash\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/group"),
            "root:x:0:\nop:x:1000:\nother:x:1001:\nvwagents:x:990:\n",
        )
        .unwrap();
        fs::write(
            root.join("proc/1/status"),
            "Name:\tinit\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t\n",
        )
        .unwrap();
        let owner = fs::metadata(&root).unwrap();
        let machine = Self {
            layout: Layout::testing(root.clone(), (owner.uid(), owner.gid())),
            root,
        };
        for directory in ["", "etc", "etc/tmpfiles.d", "var", "var/lib", "run"] {
            machine.chmod(directory, 0o755);
        }
        machine
    }

    /// Ready, with `op` as the operator.
    pub fn prepared() -> Self {
        let machine = Self::new();
        machine.sudo(&["agents.prepare"]).done();
        machine
    }

    pub fn with_builder() -> Self {
        let machine = Self::prepared();
        machine.sudo(&["agent.create", "--name", "builder"]).done();
        machine
    }

    pub fn path(&self, path: &str) -> PathBuf {
        self.root.join(path)
    }

    pub fn read(&self, path: &str) -> String {
        fs::read_to_string(self.path(path)).unwrap()
    }

    pub fn write(&self, path: &str, text: &str) {
        fs::write(self.path(path), text).unwrap();
    }

    pub fn exists(&self, path: &str) -> bool {
        self.path(path).symlink_metadata().is_ok()
    }

    pub fn mode(&self, path: &str) -> u32 {
        self.path(path).symlink_metadata().unwrap().mode() & 0o7777
    }

    pub fn chmod(&self, path: &str, mode: u32) {
        fs::set_permissions(self.path(path), fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Make the next runs of a fake tool fail (`exit CODE`) or misbehave.
    pub fn fail(&self, tool: &str, how: &str) {
        self.write(&format!(".fail-{tool}"), how);
    }

    pub fn repair(&self, tool: &str) {
        fs::remove_file(self.path(&format!(".fail-{tool}"))).unwrap();
    }

    pub fn directory(&self, path: &str) {
        fs::create_dir(self.path(path)).unwrap();
        self.chmod(path, 0o755);
    }

    /// Replace text that must be there.
    #[track_caller]
    pub fn edit(&self, path: &str, from: &str, to: &str) {
        let text = self.read(path);
        assert!(text.contains(from), "{from:?} is not in {path}");
        self.write(path, &text.replacen(from, to, 1));
    }

    pub fn append(&self, path: &str, line: &str) {
        self.write(path, &format!("{}{line}\n", self.read(path)));
    }

    /// A running process of `uid` in the fake /proc.
    pub fn start(&self, process: u32, uid: u32) {
        fs::create_dir(self.path(&format!("proc/{process}"))).unwrap();
        self.write(
            &format!("proc/{process}/status"),
            &format!("Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        );
    }

    pub fn end(&self, process: u32) {
        fs::remove_dir_all(self.path(&format!("proc/{process}"))).unwrap();
    }

    /// Every mutating tool call so far.
    pub fn calls(&self) -> Vec<String> {
        fs::read_to_string(self.path(".calls"))
            .unwrap_or_default()
            .replace(&format!("{}/", self.root.display()), "/")
            .lines()
            .map(str::to_owned)
            .collect()
    }

    pub fn receipt(&self) -> Value {
        serde_json::from_str(&self.read(RECEIPT)).unwrap()
    }

    /// Everything under the root but the fakes' own records.
    pub fn tree(&self) -> Vec<(String, u32, Vec<u8>)> {
        let mut found = Vec::new();
        let mut open = vec![self.root.clone()];
        while let Some(directory) = open.pop() {
            for entry in fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                let name = path
                    .strip_prefix(&self.root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                let metadata = path.symlink_metadata().unwrap();
                if name == ".calls"
                    || name.starts_with(".fail-")
                    || name.starts_with("run/vaultwarden-access-setup")
                {
                    continue;
                }
                let data = if metadata.is_file() {
                    fs::read(&path).unwrap()
                } else {
                    Vec::new()
                };
                found.push((name, metadata.mode(), data));
                if metadata.is_dir() {
                    open.push(path);
                }
            }
        }
        found.sort();
        found
    }

    pub fn run(&self, caller: &Caller<'_>, arguments: &[&str], input: &[u8]) -> Reply {
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = cli::run(
            &self.layout,
            Process {
                arguments: arguments.iter().map(ToString::to_string).collect(),
                real_uid: caller.uids.0,
                effective_uid: caller.uids.1,
                pkexec_uid: caller.pkexec.map(str::to_owned),
                sudo_uid: caller.sudo.map(str::to_owned),
                executable: self
                    .path("usr/lib/vaultwarden-access/1.2.3")
                    .join(caller.program),
                stdin: &mut &input[..],
                stdout: &mut stdout,
                stderr: &mut stderr,
            },
        );
        Reply {
            code,
            stdout: String::from_utf8(stdout).unwrap(),
            stderr: String::from_utf8(stderr).unwrap(),
        }
    }

    /// `op` under sudo, through the verb's own program.
    pub fn sudo(&self, arguments: &[&str]) -> Reply {
        self.run(&Caller::sudo("1000", program(arguments)), arguments, b"")
    }

    /// `op` through pkexec, through the verb's own program.
    pub fn pkexec(&self, verb: &str, request: &str) -> Reply {
        self.run(
            &Caller::pkexec("1000", program(&[verb])),
            &[verb],
            request.as_bytes(),
        )
    }

    pub fn status(&self) -> Reply {
        self.run(
            &Caller {
                uids: (1000, 1000),
                ..Caller::sudo("", AGENTS)
            }
            .without(),
            &["status"],
            b"",
        )
    }
}

/// How the process was started.
#[derive(Clone, Copy)]
pub struct Caller<'a> {
    pub uids: (u32, u32),
    pub pkexec: Option<&'a str>,
    pub sudo: Option<&'a str>,
    pub program: &'a str,
}

impl<'a> Caller<'a> {
    pub const fn sudo(uid: &'a str, program: &'a str) -> Self {
        Self {
            uids: (0, 0),
            pkexec: None,
            sudo: Some(uid),
            program,
        }
    }

    pub const fn pkexec(uid: &'a str, program: &'a str) -> Self {
        Self {
            uids: (0, 0),
            pkexec: Some(uid),
            sudo: None,
            program,
        }
    }

    /// Neither variable set.
    pub const fn without(self) -> Self {
        Self {
            pkexec: None,
            sudo: None,
            ..self
        }
    }
}

fn program(arguments: &[&str]) -> &'static str {
    match arguments.first() {
        Some(&("agent.disable" | "uninstall")) => DISRUPTIVE,
        _ => AGENTS,
    }
}
