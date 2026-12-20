//! Agent names go into sysusers.d and tmpfiles.d lines. Both formats split on white
//! space, honour quotes and backslashes and expand `%` specifiers, so only names from a
//! closed alphabet are ever written. The operator's name is only a tool's argument.

pub const GROUP: &str = "vwagents";
pub const ACCOUNT_PREFIX: &str = "vwagent-";

/// `^[a-z][a-z0-9-]{0,15}$` (§6.3).
pub fn valid_agent(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=16).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// `^[A-Za-z_][A-Za-z0-9_-]{0,30}$`: never an option, a list or a specifier. An
/// agent account is never an operator.
pub fn valid_operator(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=31).contains(&bytes.len())
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        && !name.starts_with(ACCOUNT_PREFIX)
}

pub fn account(agent: &str) -> String {
    format!("{ACCOUNT_PREFIX}{agent}")
}

pub fn gecos(agent: &str) -> String {
    format!("Vaultwarden Access agent {agent}")
}
