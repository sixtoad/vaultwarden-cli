//! The sysusers.d and tmpfiles.d drop-ins (§6.3): rendering, and the rules for
//! touching one. A drop-in the receipt does not list is never adopted, and one whose
//! bytes are not what the helper wrote is never overwritten or removed.

use crate::files;
use crate::layout::{
    Layout, NOLOGIN, RUN_DIR, SYSUSERS_DIR, TMPFILES_DIR, home, operator_run_dir, socket_dir,
};
use crate::names::{GROUP, account, gecos};
use crate::refusal::{Refusal, Result};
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
}

/// The two drop-ins of one subject, in the order they are applied.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pair {
    pub sysusers: DropIn,
    pub tmpfiles: DropIn,
}

impl Pair {
    fn new(subject: &str, sysusers: &str, tmpfiles: &str) -> Self {
        let drop_in = |directory: &str, lines: &str| DropIn {
            path: format!("{directory}/vaultwarden-access-{subject}.conf"),
            content: format!("{HEADER}{lines}"),
        };
        Self {
            sysusers: drop_in(SYSUSERS_DIR, sysusers),
            tmpfiles: drop_in(TMPFILES_DIR, tmpfiles),
        }
    }

    /// `name` has passed `names::valid_operator`.
    pub fn operator(name: &str, uid: u32) -> Self {
        Self::new(
            "operator",
            &format!("m {name} {GROUP}\n"),
            &format!(
                "d {RUN_DIR} 0755 root root -\n\
                 d {} 0755 root root -\n\
                 d {} 0750 {name} {GROUP} -\n",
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
            &format!(
                "u {account} - \"{}\" {home} {NOLOGIN}\nm {account} {GROUP}\n",
                gecos(name)
            ),
            &format!("d {home} 0700 {account} {account} -\n"),
        )
    }

    pub const fn both(&self) -> [&DropIn; 2] {
        [&self.sysusers, &self.tmpfiles]
    }

    pub fn recorded(&self) -> Vec<Recorded> {
        self.both()
            .map(|drop_in| Recorded {
                path: drop_in.path.clone(),
                sha256: sha256(drop_in.content.as_bytes()),
            })
            .to_vec()
    }

    /// Nothing the receipt does not list may already be there.
    pub fn require_absent(&self, layout: &Layout) -> Result<()> {
        for drop_in in self.both() {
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
        self.states(layout, recorded).map(drop)
    }

    /// Whether both files are there, after `verify`.
    pub fn complete(&self, layout: &Layout, recorded: &[Recorded]) -> Result<bool> {
        Ok(self.states(layout, recorded)? == [true, true])
    }

    fn states(&self, layout: &Layout, recorded: &[Recorded]) -> Result<[bool; 2]> {
        let mut present = [false; 2];
        for (drop_in, present) in self.both().into_iter().zip(&mut present) {
            let Some(data) = files::read(layout, &drop_in.path, MAX_BYTES)? else {
                continue;
            };
            let hash = sha256(&data);
            let known = recorded
                .iter()
                .any(|entry| entry.path == drop_in.path && entry.sha256 == hash);
            if !known && data != drop_in.content.as_bytes() {
                return Err(Refusal::Tampered.because(format!(
                    "{} differs from what the helper wrote",
                    drop_in.path
                )));
            }
            *present = true;
        }
        Ok(present)
    }

    /// Write both files; the receipt already records them.
    pub fn write(&self, layout: &Layout) -> Result<()> {
        for (directory, drop_in) in [SYSUSERS_DIR, TMPFILES_DIR].into_iter().zip(self.both()) {
            files::make_directory(layout, directory)?;
            files::write(layout, &drop_in.path, drop_in.content.as_bytes())?;
        }
        Ok(())
    }

    /// Remove both files, after `verify`.
    pub fn remove(&self, layout: &Layout, recorded: &[Recorded]) -> Result<()> {
        self.verify(layout, recorded)?;
        for drop_in in self.both() {
            files::remove(layout, &drop_in.path)?;
        }
        Ok(())
    }
}

pub fn sha256(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 15])
        .filter_map(|digit| char::from_digit(digit.into(), 16))
        .collect()
}
