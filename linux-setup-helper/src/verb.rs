//! The closed verb list and its polkit actions (§6.2, §6.3).

use crate::refusal::{Refusal, Result};
use std::path::Path;

/// One polkit action, i.e. one installed program file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Agents,
    Disruptive,
}

impl Action {
    pub const ALL: [Self; 2] = [Self::Agents, Self::Disruptive];

    pub const fn program(self) -> &'static str {
        match self {
            Self::Agents => "vw-setup-helper-agents",
            Self::Disruptive => "vw-setup-helper-disruptive",
        }
    }

    /// The action of the running program: `<install_dir>/<V>/<program>`, from the
    /// kernel's path of the executable, never from argv[0].
    pub fn of_program(executable: &Path, install_dir: &Path) -> Result<Self> {
        let name = executable.file_name();
        let version = executable.parent();
        let release = version
            .and_then(Path::file_name)
            .and_then(|name| name.to_str());
        Self::ALL
            .into_iter()
            .find(|action| name == Some(action.program().as_ref()))
            .filter(|_| {
                version.and_then(Path::parent) == Some(install_dir)
                    && release.is_some_and(is_release)
            })
            .ok_or_else(|| {
                Refusal::CallerRefused.because(format!(
                    "{} is not an installed setup helper",
                    executable.display()
                ))
            })
    }
}

/// `MAJOR.MINOR.PATCH`, the name of a release directory.
pub fn is_release(text: &str) -> bool {
    text.split('.').count() == 3
        && text
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verb {
    Status,
    AgentsPrepare,
    AgentCreate,
    AgentDisable,
    /// CLI only (§6.4): never through pkexec.
    Uninstall,
}

impl Verb {
    pub const ALL: [Self; 5] = [
        Self::Status,
        Self::AgentsPrepare,
        Self::AgentCreate,
        Self::AgentDisable,
        Self::Uninstall,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::AgentsPrepare => "agents.prepare",
            Self::AgentCreate => "agent.create",
            Self::AgentDisable => "agent.disable",
            Self::Uninstall => "uninstall",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|verb| verb.name() == text)
    }

    /// Taking access away: under sudo any administrator may, whoever set it up. Through
    /// pkexec it is the recorded operator's, like every verb.
    pub const fn any_administrator(self) -> bool {
        matches!(self, Self::AgentDisable | Self::Uninstall)
    }

    /// The only program file that runs the verb; `status` needs no right.
    pub const fn action(self) -> Option<Action> {
        match self {
            Self::Status => None,
            Self::AgentsPrepare | Self::AgentCreate => Some(Action::Agents),
            Self::AgentDisable | Self::Uninstall => Some(Action::Disruptive),
        }
    }
}
