//! The receipt (§6.4): what the helper made, and for whom. It is written before each
//! change it describes (`preparing`, `pending`), so a run that died half way is
//! recognised as the helper's own and finished by the next one.

use crate::dropins::{DropIns, Recorded};
use crate::files;
use crate::layout::{HOMES_DIR, Layout, RECEIPT, socket_dir};
use crate::names::{GROUP, valid_agent, valid_operator};
use crate::operator::Operator;
use crate::refusal::{Refusal, Result};
use serde::{Deserialize, Serialize};

pub const SCHEMA: &str = "linux-setup/1";
const MAX_BYTES: u64 = 256 * 1024;
pub const MAX_AGENTS: usize = 64;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Preparing,
    Ready,
    /// `uninstall` ran and kept agent accounts; only their record is left.
    Uninstalled,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentState {
    /// Being created: its account may or may not exist yet.
    Pending,
    Active,
    Disabled,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Agent {
    pub name: String,
    pub state: AgentState,
    /// None only while `pending`.
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub drop_ins: Vec<Recorded>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub schema: String,
    pub helper_version: String,
    pub state: State,
    pub operator: Operator,
    pub group: String,
    /// The helper put the operator into the group, so `uninstall` takes them out again;
    /// a membership it found is not its own.
    pub membership_added: bool,
    pub socket_directory: String,
    pub drop_ins: Vec<Recorded>,
    pub agents: Vec<Agent>,
}

#[derive(Deserialize)]
struct SchemaOnly {
    schema: String,
}

impl Receipt {
    pub fn new(operator: Operator) -> Self {
        Self {
            schema: SCHEMA.to_owned(),
            helper_version: crate::VERSION.to_owned(),
            state: State::Preparing,
            group: GROUP.to_owned(),
            membership_added: false,
            socket_directory: socket_dir(operator.uid),
            drop_ins: DropIns::operator(operator.uid).recorded(),
            operator,
            agents: Vec::new(),
        }
    }

    pub fn read(layout: &Layout) -> Result<Option<Self>> {
        let Some(data) = files::read(layout, RECEIPT, MAX_BYTES)? else {
            return Ok(None);
        };
        let broken = |error: &dyn std::fmt::Display| {
            Refusal::Tampered.because(format!("{RECEIPT}: {error}"))
        };
        let SchemaOnly { schema } =
            serde_json::from_slice(&data).map_err(|error| broken(&error))?;
        if schema != SCHEMA {
            return Err(Refusal::HelperTooOld
                .because(format!("{RECEIPT} has schema {schema:?}, not {SCHEMA}")));
        }
        let receipt: Self = serde_json::from_slice(&data).map_err(|error| broken(&error))?;
        if receipt.consistent() {
            Ok(Some(receipt))
        } else {
            Err(broken(&"its values do not belong together"))
        }
    }

    /// Every name is one the helper would accept and every path the one it derives, so
    /// nothing in the file can name another target.
    fn consistent(&self) -> bool {
        let paths = |recorded: &[Recorded], drop_ins: &DropIns| {
            recorded
                .iter()
                .map(|entry| &entry.path)
                .eq(drop_ins.files().map(|drop_in| &drop_in.path))
        };
        let Operator { uid, name } = &self.operator;
        *uid != 0
            && valid_operator(name)
            && self.group == GROUP
            && self.socket_directory == socket_dir(*uid)
            && paths(&self.drop_ins, &DropIns::operator(*uid))
            && self.agents.len() <= MAX_AGENTS
            && self.agents.iter().enumerate().all(|(index, agent)| {
                valid_agent(&agent.name)
                    && paths(&agent.drop_ins, &DropIns::agent(&agent.name))
                    && !self.agents[..index]
                        .iter()
                        .any(|other| other.name == agent.name)
                    && match (agent.state, agent.uid, agent.gid) {
                        (AgentState::Pending, None, None) => true,
                        (AgentState::Pending, ..) => false,
                        (_, Some(id), Some(gid)) => id != 0 && id != *uid && gid != 0,
                        _ => false,
                    }
            })
    }

    pub fn write(&mut self, layout: &Layout) -> Result<()> {
        crate::VERSION.clone_into(&mut self.helper_version);
        files::make_directory(layout, HOMES_DIR)?;
        let mut text = serde_json::to_string_pretty(self)
            .map_err(|error| Refusal::Internal.because(format!("encode the receipt: {error}")))?;
        text.push('\n');
        files::write(layout, RECEIPT, text.as_bytes())
    }

    pub fn require_operator(&self, operator: &Operator) -> Result<()> {
        if self.operator == *operator {
            return Ok(());
        }
        if self.operator.uid == operator.uid {
            return Err(Refusal::OperatorMismatch.because(format!(
                "UID {} was {} and is {} now: run agents.prepare first",
                operator.uid, self.operator.name, operator.name
            )));
        }
        Err(Refusal::OperatorMismatch.because(format!(
            "this computer is set up for {} (UID {}), not for {} (UID {})",
            self.operator.name, self.operator.uid, operator.name, operator.uid
        )))
    }

    /// §6.4: every recorded drop-in still holds what the helper wrote.
    pub fn verify_drop_ins(&self, layout: &Layout) -> Result<()> {
        DropIns::operator(self.operator.uid).verify(layout, &self.drop_ins)?;
        for agent in &self.agents {
            DropIns::agent(&agent.name).verify(layout, &agent.drop_ins)?;
        }
        Ok(())
    }

    pub fn agent(&self, name: &str) -> Option<&Agent> {
        self.agents.iter().find(|agent| agent.name == name)
    }

    pub fn agent_mut(&mut self, name: &str) -> Option<&mut Agent> {
        self.agents.iter_mut().find(|agent| agent.name == name)
    }
}
