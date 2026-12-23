//! Account and group lookups through `getent`, so they see what the system sees (NSS),
//! without loading name service modules into this process.

use crate::layout::{Layout, Tool};
use crate::refusal::{Refusal, Result};
use crate::tools;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub gecos: String,
    pub home: String,
    pub shell: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Group {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

/// Which sources a lookup asks.
#[derive(Clone, Copy)]
enum Source {
    /// Everything nsswitch.conf names.
    Any,
    /// /etc/passwd and /etc/group alone.
    Files,
}

fn lookup(
    layout: &Layout,
    source: Source,
    database: &str,
    key: &str,
) -> Result<Option<Vec<String>>> {
    let options: &[&str] = match source {
        Source::Any => &[],
        Source::Files => &["-s", "files"],
    };
    let output = tools::run(layout, Tool::Getent, &[options, &[database, key]].concat())?;
    match output.code {
        Some(2) => Ok(None),
        Some(0) => {
            let line = output.stdout.lines().next().unwrap_or_default();
            Ok(Some(line.split(':').map(str::to_owned).collect()))
        }
        _ => Err(Refusal::Internal.because(format!(
            "getent {database} {key} failed ({})",
            tools::exit(&output)
        ))),
    }
}

fn account(fields: Option<Vec<String>>, key: &str) -> Result<Option<Account>> {
    let Some(fields) = fields else {
        return Ok(None);
    };
    let [name, _, uid, gid, gecos, home, shell] = fields.as_slice() else {
        return Err(malformed(key));
    };
    Ok(Some(Account {
        name: name.clone(),
        uid: id(uid, key)?,
        gid: id(gid, key)?,
        gecos: gecos.clone(),
        home: home.clone(),
        shell: shell.clone(),
    }))
}

fn id(text: &str, key: &str) -> Result<u32> {
    text.parse().ok().ok_or_else(|| malformed(key))
}

fn malformed(key: &str) -> crate::refusal::Error {
    Refusal::Internal.because(format!("getent gave a malformed entry for {key}"))
}

pub fn by_name(layout: &Layout, name: &str) -> Result<Option<Account>> {
    let found = account(lookup(layout, Source::Any, "passwd", name)?, name)?;
    Ok(found.filter(|account| account.name == name))
}

pub fn by_uid(layout: &Layout, uid: u32) -> Result<Option<Account>> {
    uid_in(layout, Source::Any, uid)
}

/// The account of `uid` in /etc/passwd itself: a network (LDAP, SSSD) or
/// systemd-homed account is not there.
pub fn local_by_uid(layout: &Layout, uid: u32) -> Result<Option<Account>> {
    uid_in(layout, Source::Files, uid)
}

fn uid_in(layout: &Layout, source: Source, uid: u32) -> Result<Option<Account>> {
    let key = uid.to_string();
    let found = account(lookup(layout, source, "passwd", &key)?, &key)?;
    Ok(found.filter(|account| account.uid == uid))
}

pub fn group(layout: &Layout, name: &str) -> Result<Option<Group>> {
    let Some(fields) = lookup(layout, Source::Any, "group", name)? else {
        return Ok(None);
    };
    let [found, _, gid, members] = fields.as_slice() else {
        return Err(malformed(name));
    };
    if found != name {
        return Ok(None);
    }
    Ok(Some(Group {
        name: found.clone(),
        gid: id(gid, name)?,
        members: members
            .split(',')
            .filter(|member| !member.is_empty())
            .map(str::to_owned)
            .collect(),
    }))
}
