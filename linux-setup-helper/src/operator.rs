//! The operator: the human who asked, named only by pkexec (`PKEXEC_UID`) or sudo
//! (`SUDO_UID`), never by a request (§6.3).

use crate::accounts;
use crate::layout::Layout;
use crate::names::valid_operator;
use crate::refusal::{Refusal, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Operator {
    pub uid: u32,
    pub name: String,
}

/// How the helper was started; pkexec requests come as JSON, sudo ones as flags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Pkexec,
    Sudo,
}

/// The caller's UID from the two variables. Both set must agree (then pkexec's rules
/// apply); neither, or anything but a plain non-zero decimal UID, is refused.
pub fn caller(pkexec: Option<&str>, sudo: Option<&str>) -> Result<(Mode, u32)> {
    let (mode, text) = match (pkexec, sudo) {
        (Some(pkexec), Some(sudo)) if pkexec != sudo => {
            return Err(Refusal::OperatorMismatch
                .because("PKEXEC_UID and SUDO_UID name different operators"));
        }
        (Some(uid), _) => (Mode::Pkexec, uid),
        (None, Some(uid)) => (Mode::Sudo, uid),
        (None, None) => {
            return Err(Refusal::OperatorMismatch.because(
                "run it with pkexec or sudo from the operator's own account: neither PKEXEC_UID nor SUDO_UID is set",
            ));
        }
    };
    parse_uid(text).map(|uid| (mode, uid)).ok_or_else(|| {
        Refusal::OperatorMismatch
            .because("the operator is not a non-zero decimal UID; a root login has no operator")
    })
}

fn parse_uid(text: &str) -> Option<u32> {
    let plain = !text.starts_with('0') && text.bytes().all(|b| b.is_ascii_digit());
    let uid: u32 = plain.then(|| text.parse().ok())??;
    (uid != u32::MAX).then_some(uid)
}

impl Operator {
    /// The account of `uid`; its name must be one that is safe in a drop-in.
    pub fn resolve(layout: &Layout, uid: u32) -> Result<Self> {
        let account = accounts::by_uid(layout, uid)?.ok_or_else(|| {
            Refusal::OperatorMismatch.because(format!("UID {uid} has no account"))
        })?;
        if !valid_operator(&account.name) {
            return Err(Refusal::CallerRefused.because(format!(
                "the account name {:?} cannot be used: systemd-sysusers accepts letters, digits, '_' and '-', at most 31, and agent accounts are not operators",
                account.name
            )));
        }
        // Two accounts may share a UID; the name must lead back to it.
        let back = accounts::by_name(layout, &account.name)?;
        if back.is_none_or(|back| back.uid != uid) {
            return Err(Refusal::CallerRefused.because(format!(
                "{} does not resolve back to UID {uid}",
                account.name
            )));
        }
        Ok(Self {
            uid,
            name: account.name,
        })
    }
}
