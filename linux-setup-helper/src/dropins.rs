//! The sysusers.d and tmpfiles.d drop-ins (§6.3): rendering, and the rules for
//! touching one. A drop-in the receipt does not list is never adopted, and one whose
//! bytes are not what the helper wrote is never overwritten or removed.

use crate::files;
use crate::layout::{
    Layout, NOLOGIN, RUN_DIR, SYSUSERS_DIR, TMPFILES_DIR, Tool, home, operator_run_dir, socket_dir,
};
use crate::names::{GROUP, account, gecos, valid_agent};
use crate::refusal::{Refusal, Result};
use crate::tools;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_BYTES: u64 = 16 * 1024;
const HEADER: &str =
    "# Written by vw-setup-helper; do not edit (docs/design/linux-setup-helper.md).\n";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DropIn {
    pub path: String,
    pub content: String,
}

/// A drop-in as the receipt records it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Recorded {
    pub path: String,
    pub sha256: String,
    /// Only while the file is being replaced: what may still be there if the run dies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub previous: Vec<String>,
}

impl Recorded {
    fn holds(&self, hash: &str) -> bool {
        self.sha256 == hash || self.previous.iter().any(|previous| previous == hash)
    }
}

/// The drop-ins of one subject.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DropIns {
    /// None for the operator: a sysusers.d line would create a user that is missing, or
    /// not resolvable yet, at some later boot.
    sysusers: Option<DropIn>,
    tmpfiles: DropIn,
}

fn path(directory: &str, subject: &str) -> String {
    format!("{directory}/vaultwarden-access-{subject}.conf")
}

impl DropIns {
    fn new(subject: &str, sysusers: Option<&str>, tmpfiles: &str) -> Self {
        let drop_in = |directory: &str, lines: &str| DropIn {
            path: path(directory, subject),
            content: format!("{HEADER}{lines}"),
        };
        Self {
            sysusers: sysusers.map(|lines| drop_in(SYSUSERS_DIR, lines)),
            tmpfiles: drop_in(TMPFILES_DIR, tmpfiles),
        }
    }

    /// The socket directory. The operator is a number there, so nothing has to resolve
    /// the account at boot.
    pub fn operator(uid: u32) -> Self {
        Self::new(
            "operator",
            None,
            &format!(
                "d {RUN_DIR} 0755 root root -\n\
                 d {} 0755 root root -\n\
                 d {} 0750 {uid} {GROUP} -\n",
                operator_run_dir(uid),
                socket_dir(uid)
            ),
        )
    }

    /// `name` has passed `names::valid_agent`.
    pub fn agent(name: &str) -> Self {
        let (account, home) = (account(name), home(name));
        Self::new(
            &format!("agent-{name}"),
            Some(&format!(
                "u {account} - \"{}\" {home} {NOLOGIN}\nm {account} {GROUP}\n",
                gecos(name)
            )),
            &format!("d {home} 0700 {account} {account} -\n"),
        )
    }

    pub fn files(&self) -> impl Iterator<Item = &DropIn> {
        self.sysusers.iter().chain(std::iter::once(&self.tmpfiles))
    }

    pub fn recorded(&self) -> Vec<Recorded> {
        self.files()
            .map(|drop_in| Recorded {
                path: drop_in.path.clone(),
                sha256: sha256(drop_in.content.as_bytes()),
                previous: Vec::new(),
            })
            .collect()
    }

    /// `recorded`, plus the hashes `old` knows: for the receipt written before the files,
    /// because a run that dies between the two leaves the old ones in place.
    pub fn replacing(&self, old: &[Recorded]) -> Vec<Recorded> {
        let mut new = self.recorded();
        for entry in &mut new {
            entry.previous = old
                .iter()
                .filter(|known| known.path == entry.path)
                .flat_map(|known| std::iter::once(&known.sha256).chain(&known.previous))
                .filter(|hash| **hash != entry.sha256)
                .cloned()
                .collect();
        }
        new
    }

    /// Nothing the receipt does not list may already be there.
    pub fn require_absent(&self, layout: &Layout) -> Result<()> {
        for drop_in in self.files() {
            if files::entry(layout, &drop_in.path)?.is_some() {
                return Err(Refusal::Exists
                    .because(format!("{} exists and is not the helper's", drop_in.path)));
            }
        }
        Ok(())
    }

    /// Every present file is what the receipt records, or exactly what this helper
    /// would write (a later release may render one differently).
    pub fn verify(&self, layout: &Layout, recorded: &[Recorded]) -> Result<()> {
        self.complete(layout, recorded).map(drop)
    }

    /// `verify`, and whether every file is there.
    pub fn complete(&self, layout: &Layout, recorded: &[Recorded]) -> Result<bool> {
        let mut complete = true;
        for drop_in in self.files() {
            let path = &drop_in.path;
            let Some(data) = files::read(layout, path, MAX_BYTES)
                .map_err(|error| error.adding(&remedy(path)))?
            else {
                complete = false;
                continue;
            };
            let hash = sha256(&data);
            let known = recorded
                .iter()
                .any(|entry| entry.path == *path && entry.holds(&hash));
            if !known && data != drop_in.content.as_bytes() {
                return Err(Refusal::Tampered
                    .because(format!("{path} differs from what the helper wrote"))
                    .adding(&remedy(path)));
            }
        }
        Ok(complete)
    }

    /// Write the files; the receipt already records them.
    pub fn write(&self, layout: &Layout) -> Result<()> {
        for drop_in in self.files() {
            let directory = drop_in
                .path
                .rsplit_once('/')
                .map_or("/", |(parent, _)| parent);
            files::make_directory(layout, directory)?;
            files::write(layout, &drop_in.path, drop_in.content.as_bytes())?;
        }
        Ok(())
    }

    /// Have systemd-sysusers make the account.
    pub fn apply_account(&self, layout: &Layout) -> Result<()> {
        self.sysusers.as_ref().map_or(Ok(()), |drop_in| {
            tools::must(layout, Tool::Sysusers, &[&layout.text(&drop_in.path)])
        })
    }

    /// Have systemd-tmpfiles make the directories.
    pub fn apply_directories(&self, layout: &Layout) -> Result<()> {
        tools::must(
            layout,
            Tool::Tmpfiles,
            &["--create", &layout.text(&self.tmpfiles.path)],
        )
    }

    /// Remove the files, after `verify`.
    pub fn remove(&self, layout: &Layout, recorded: &[Recorded]) -> Result<()> {
        self.verify(layout, recorded)?;
        for drop_in in self.files() {
            files::remove(layout, &drop_in.path)?;
        }
        Ok(())
    }
}

fn remedy(path: &str) -> String {
    format!("look at it, then delete it (sudo rm {path}) and run this again")
}

/// Drop-ins with the helper's names that are there although no receipt is: somebody
/// deleted the receipt.
pub fn without_receipt(layout: &Layout) -> Vec<String> {
    let mut found = Vec::new();
    for directory in [SYSUSERS_DIR, TMPFILES_DIR] {
        for entry in std::fs::read_dir(layout.at(directory))
            .into_iter()
            .flatten()
            .flatten()
        {
            let name = entry.file_name().to_string_lossy().into_owned();
            let subject = name
                .strip_prefix("vaultwarden-access-")
                .and_then(|rest| rest.strip_suffix(".conf"))
                .unwrap_or_default();
            if subject == "operator" || subject.strip_prefix("agent-").is_some_and(valid_agent) {
                found.push(format!("{directory}/{name}"));
            }
        }
    }
    found.sort();
    found
}

/// What to do about them.
pub fn lost_receipt(files: &[String]) -> String {
    format!(
        "the helper's receipt is gone but its drop-ins are not: {}. Restore the receipt from a \
         backup, or look at the files and delete them (sudo rm {}); the accounts vwagent-* they \
         name stay until you remove them yourself (sudo userdel)",
        files.join(", "),
        files.join(" ")
    )
}

pub fn sha256(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 15])
        .filter_map(|digit| char::from_digit(digit.into(), 16))
        .collect()
}
