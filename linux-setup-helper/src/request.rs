//! Requests: one JSON object on stdin through pkexec, flags under sudo. Both give the
//! same closed values.

use crate::names::valid_agent;
use crate::refusal::{Refusal, Result};
use crate::verb::Verb;
use serde::Deserialize;
use std::io::Read;

pub const MAX_BYTES: u64 = 16 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    Prepare,
    Create { name: String },
    Disable { name: String },
    Uninstall { remove_accounts: bool },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Disable {
    name: String,
    acknowledge: bool,
}

fn parse<'a, T: Deserialize<'a>>(data: &'a [u8]) -> Result<T> {
    // serde would also fill a struct from an array.
    if data.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Refusal::InvalidRequest.because("the request is not a JSON object"));
    }
    serde_json::from_slice(data)
        .map_err(|error| Refusal::InvalidRequest.because(format!("the request: {error}")))
}

fn agent_name(name: String) -> Result<String> {
    if valid_agent(&name) {
        return Ok(name);
    }
    Err(Refusal::InvalidRequest
        .because("an agent name is 1-16 lowercase letters, digits or '-', starting with a letter"))
}

impl Request {
    /// The pkexec form (§6.3): at most 16 KiB, the exact keys of the verb.
    pub fn from_json(verb: Verb, input: impl Read) -> Result<Self> {
        let mut data = Vec::new();
        input
            .take(MAX_BYTES + 1)
            .read_to_end(&mut data)
            .map_err(|error| {
                Refusal::InvalidRequest.because(format!("read the request: {error}"))
            })?;
        if data.len() as u64 > MAX_BYTES {
            return Err(
                Refusal::InvalidRequest.because(format!("the request is over {MAX_BYTES} bytes"))
            );
        }
        match verb {
            Verb::AgentsPrepare => parse::<Empty>(&data).map(|Empty {}| Self::Prepare),
            Verb::AgentCreate => Ok(Self::Create {
                name: agent_name(parse::<Create>(&data)?.name)?,
            }),
            Verb::AgentDisable => {
                let Disable { name, acknowledge } = parse(&data)?;
                if !acknowledge {
                    return Err(Refusal::InvalidRequest.because("acknowledge must be true"));
                }
                Ok(Self::Disable {
                    name: agent_name(name)?,
                })
            }
            Verb::Status | Verb::Uninstall => Err(Refusal::InvalidRequest
                .because(format!("{} is not available through pkexec", verb.name()))),
        }
    }

    /// The sudo form. `Err(text)` is a usage error.
    pub fn from_flags(verb: Verb, flags: &[String]) -> std::result::Result<Self, String> {
        let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
        let name = |name: &str| agent_name(name.to_owned()).map_err(|error| error.message);
        match (verb, flags.as_slice()) {
            (Verb::AgentsPrepare, []) => Ok(Self::Prepare),
            (Verb::AgentCreate, ["--name", agent]) => Ok(Self::Create { name: name(agent)? }),
            (
                Verb::AgentDisable,
                ["--name", agent, "--acknowledge"] | ["--acknowledge", "--name", agent],
            ) => Ok(Self::Disable { name: name(agent)? }),
            (Verb::AgentDisable, ["--name", _]) => Err(
                "agent.disable locks the account for good: no verb unlocks it, and its running programs keep running. \
                 Revoke the agent in the provider too (vw-access agent revoke). Then pass --acknowledge"
                    .to_owned(),
            ),
            (Verb::Uninstall, ["--confirm"]) => Ok(Self::Uninstall {
                remove_accounts: false,
            }),
            (
                Verb::Uninstall,
                ["--confirm", "--remove-agent-accounts"] | ["--remove-agent-accounts", "--confirm"],
            ) => Ok(Self::Uninstall {
                remove_accounts: true,
            }),
            (Verb::Uninstall, []) => Err(
                "uninstall removes the helper's drop-ins, the socket directory and your membership of vwagents if the helper added it, and keeps the agent accounts and homes. Pass --confirm"
                    .to_owned(),
            ),
            (Verb::Uninstall, ["--remove-agent-accounts"]) => Err(
                "uninstall --remove-agent-accounts deletes every agent account the helper created AND ALL FILES IN THEIR HOMES. Pass --confirm"
                    .to_owned(),
            ),
            _ => Err(format!("wrong options for {}", verb.name())),
        }
    }
}
