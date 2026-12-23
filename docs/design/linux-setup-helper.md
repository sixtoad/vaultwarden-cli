# Linux guided setup, setup helper and Mac pairing (design)

Status: **design accepted (2026-12-17); L1, L2 and L3 built; checklists 1-4 pending
(§15.1-§15.3).** The owner took every
recommendation in §16, so the "Decisions at a glance" are now decisions. Issue: #110 (guided setup,
Linux). Related: #107/#105 (macOS, the model: `docs/design/macos-setup-helper.md`),
#59 (guided enrollment), #108 (local Vaultwarden), #111 (Windows), #116 (repository
move, which waits for this).

Conventions. `file:line` references are to `main` at `11ca15d`. **UV** marks a
claim about Linux, a distribution or a tool that could not be checked from this
machine (macOS, no Linux host, no builds) and must be verified on the owner's
laptop or in CI before the phase that relies on it is merged. "The macOS design"
means `docs/design/macos-setup-helper.md`; "§M.n" is its section n.

## 1. Problem and goals

Today a person sets up the Linux provider by hand: extract the desktop archive in
their home (`docs/desktop-installation.md:51-60`), then follow the seven steps of
`docs/access-mvp.md:39-96`: a private state directory, a hand-written backend JSON,
the API client secret in the Secret Service keyring (service `vaultwarden-accessd`,
account `bootstrap-client-secret`, `src/adapters/session.rs:38-39`), a loopback HTTPS
identity whose CA the user installs into the browser by hand, the user unit, the
launch file and the first unlock. Pairing a Mac companion is a further manual
procedure (`docs/companion-setup.md:128-189`): a private CA, a server certificate,
a PKCS#12 per Mac, copying a leaf fingerprint, offline enrollment.

The owner decided on 2026-12-11 (#110 comments) that the Linux laptop runs its own
provider **and** the Mac companion approves that provider's agent requests.

Goals:

- **G1.** The journey of #110 (steps 1-7) in the companion on Linux, plus pairing
  the Mac, with no hand-edited file and no copied fingerprint.
- **G2.** Keep the trust split: the companion approves, the provider enforces; only
  the package installs or replaces provider code; the setup helper never does.
- **G3.** Every root action is a fixed verb with typed inputs, an admin prompt,
  no shell, no caller-chosen path, no secret.
- **G4.** The Mac companion serves its own provider and the Linux provider at once
  (#110 comment, item 3), and the Mac's own provider keeps working.
- **G5.** Host prerequisites are checked first, with "this machine can't run the
  provider because…".

Non-goals: public-internet exposure (protocol v1, `docs/companion-protocol.md:7`),
a hardware approval key on Linux (password approval only,
`docs/implementation/desktop-approval-spec.md:235-252`), Flatpak/Snap distribution
of the provider, Windows (#111).

## 2. What Linux needs root for (verified against the code)

The issue says root is needed only for the provider-owned helper and its
ancestors, and for agent OS accounts. The code says something slightly different.

| # | Step | Root today? | Evidence |
|---|---|---|---|
| R1 | Install the code (provider, `vw-access`, `vaultwarden-access-exec`) | **No**, if it stays in the home bundle. **Yes** for a system package | the helper path is `current_exe()`'s directory + `vaultwarden-access-exec` (`src/adapters/supervisor.rs:53-58`); ancestors must be root- or provider-owned without group/other write (`src/adapters/supervisor/manager.rs:852-868`, `:857`); the helper file itself must be **owned by the provider's euid** (`:870-891`, `:885`). A home bundle satisfies this; a root-owned packaged helper is **refused** (`UnsafeSource`) today |
| R2 | The agent access group and the human's membership | **Yes** | the agent socket is `0660` with `--agent-socket-gid` (`docs/access-mvp.md:430-449`); "the provider account must be permitted to assign the socket to that group", i.e. the human must be a member of a group that root creates |
| R3 | The agent socket directory | **Yes**, in practice | it must be provider-owned `0750` with that group, its parents traversable by agents, and not inside the `0700` state (`docs/access-mvp.md:430-434`); the human's home (`0750` on Ubuntu, **UV**) is not traversable by agents, so the directory lives under a root-owned parent |
| R4 | Restricted agent OS accounts | **Yes** | the provider does no account lookup or creation (`docs/access-mvp.md:404-405`); an agent must be a different UID (`:9-10`) |
| R5 | Browser trust for the loopback CA | **No** for the user's NSS database; **yes** for the system store or Firefox enterprise policy | `docs/access-mvp.md:60-64`: the daemon never installs trust |
| R6 | User unit, `backend.json`, keyring secret, TLS files, companion enrollment | **No**: the provider runs as the human | `systemd/user/vaultwarden-accessd.service:6`; `src/bin/vaultwarden-accessd.rs:144-161` (Secret Service on Linux, files only on macOS) |
| R7 | Linger (`loginctl enable-linger` for oneself) | No, if polkit's default allows a user to set their own linger (**UV** on Ubuntu 24.04) | — |

So, against the issue text: **the helper and its ancestors need no root as the
code stands** (they need it only once the code moves into a package, R1), and the
agent group, membership and socket directory (R2, R3) need root too. Everything
the macOS helper does with credentials (§M.7: `tls.create`, `backend.install`,
`secret.store`, `companion.enroll`, `service.start/stop`) is **not** privileged on
Linux, because the provider is the human. The Linux root helper is therefore much
smaller than the macOS one: accounts, one group membership, one directory.

The provider's own checks a host must pass (G5): Linux 6.3+ with executable memfds
(`docs/access-mvp.md:758-766`, `docs/desktop-installation.md:54`), cgroup v2
(`manager.rs:362`), the user manager at `/run/user/<uid>/bus` (`:365`) with
systemd 255+ (`:349-355`), the fixed unit name `vaultwarden-accessd.service`
(`:448-450`), permitted parent/child ptrace exec-event observation
(`docs/desktop-installation.md:54`), and a reachable, unlockable Secret Service.

## 3. Decisions at a glance (accepted 2026-12-17)

| # | Decision | Section | Owner question |
|---|---|---|---|
| L-D1 | A signed `.deb` for Ubuntu 24.04 and Pop!_OS 24.04 (x86_64) installs root-owned code, the user unit, the polkit policy and a static `sysusers.d` group. It creates no per-user state and starts nothing | §4 | Q2, Q3 |
| L-D2 | The provider accepts a root-owned helper (and keeps accepting a provider-owned one) | §4.3 | Q4 |
| L-D3 | The root helper is a small Rust binary run through **`pkexec`**, one polkit action per right group; the same binary under `sudo` is the fallback | §5, §6 | Q1 |
| L-D4 | Agent accounts and the socket directory are declarative `sysusers.d`/`tmpfiles.d` drop-ins the helper writes, applied by `systemd-sysusers`/`systemd-tmpfiles` | §6 | Q6 |
| L-D5 | Unprivileged steps run as the human, by the companion, through the existing provider/`vw-access` setup commands with fixed argv | §7 | — |
| L-D6 | On Linux the provider runs in **companion mode** (mTLS listener); the Linux companion and the Mac companion both approve over it. The browser UI and its CA-trust step stay as the alternative | §8 | Q5 |
| L-D7 | A new offline **pairing mode** of the provider issues the Mac's client certificate for a CSR the Mac makes in its Keychain, authenticated by a one-time invitation and a comparison code typed on the Linux console | §9 | Q7, Q8 |
| L-D8 | The Mac companion holds several provider configurations and sessions; one merged inbox labels every request with its provider | §10 | Q9 |
| L-D9 | The provider listens on an address the user chooses; the certificate's SAN carries the IP/DNS name the user enters; the companion connects to it. How the machines reach each other is out of scope | §11 | — |

## 4. Packaging

### 4.1 Formats

| Format | Can install host pieces (polkit policy, sysusers, root-owned code)? | Role |
|---|---|---|
| `.deb` | yes | **first**: Ubuntu 24.04 is the CI/release target (`.github/workflows/release.yml:151`, `docs/desktop-installation.md:51`) |
| `.rpm` | yes | later (Fedora); same layout, separate phase (Q3) |
| AppImage | no | could carry the companion only; it would still need the `.deb` for the host pieces. Not proposed |
| Flatpak / Snap | no (sandboxed; no host services) | not proposed; the provider's own checks (cgroup, user manager, ptrace) would not hold inside the sandbox anyway (**UV** for Snap classic) |
| home tarball (today) | no | stays the development and manual path |

### 4.2 Contents of `vaultwarden-access_<V>_amd64.deb`

| Path | Owner/mode | What |
|---|---|---|
| `/usr/lib/vaultwarden-access/<V>/vaultwarden-accessd`, `vw-access`, `vaultwarden-access-exec` | root:root 0755 | provider binaries of release V, side by side (versioned: §4.5) |
| `/usr/lib/vaultwarden-access/<V>/vw-setup-helper-agents`, `vw-setup-helper-disruptive` | root:root 0755 | the root helper, one file per polkit action (§6.2); same bytes |
| `/usr/lib/vaultwarden-access/<V>/companion/…` | root:root | the Flutter companion bundle, with a `.desktop` file in `/usr/share/applications` |
| `/usr/bin/vw-access`, `/usr/bin/vaultwarden-cli` | links to `<V>` | terminal commands (Q2 discusses the home launcher) |
| `/usr/lib/systemd/user/vaultwarden-accessd.service` | 0644 | the user unit, `ExecStart=/usr/lib/vaultwarden-access/<V>/vaultwarden-accessd --state-root %h/.local/share/vaultwarden-access/provider` plus the per-user flags from a drop-in (§7) |
| `/usr/share/polkit-1/actions/dev.vaultwarden.access.setup.policy` | 0644 | §6.2 |
| `/usr/lib/sysusers.d/vaultwarden-access.conf` | 0644 | `g vwagents -` : the static agent access group |

`postinst` runs `systemd-sysusers vaultwarden-access.conf` and nothing else: no
account per user, no enabled unit, no started service (`--global enable` is not
used: the unit starts only when the user enables it, §7). `Depends:` systemd (>=
255), polkitd, pkexec (a separate package on 24.04, verified in L2), the GTK 3
runtime for the companion (`libgtk-3-0t64` on 24.04), passwd (the helper's `usermod`
and `userdel`). As built: §15.2, §15.3.

### 4.3 Root-owned code needs a provider change (L-D2)

`checked_installation` requires the helper file to be owned by the provider's
euid (`manager.rs:885`). A package cannot know that UID, and a root-owned file is
strictly harder to replace than a human-owned one (only root can). Change: accept
`uid == euid || uid == 0` for the file, as `checked_directory` already does for
ancestors (`:857`). The no-write, no-special-bit and `0500` checks stay. The doc
rules at `docs/access-mvp.md:758-760` and `docs/desktop-installation.md:58` change
with it.

Honest limit: on Linux the provider runs as the human. Root-owned code stops a
same-UID process from **modifying the binaries**, but that process can still write
a unit drop-in pointing `ExecStart` elsewhere. This matches the existing model: a
same-UID process is trusted and is not a supported boundary (`docs/access-mvp.md:8-10`).

### 4.4 Signing and distribution

| Option | Verification by the user | Updates | Cost |
|---|---|---|---|
| (a) plain `.deb` on the GitHub release, in `SHA256SUMS.txt`, with a GitHub artifact attestation (Sigstore build provenance, `gh attestation verify`) | manual, before `apt install ./file.deb`; `dpkg` itself verifies no signature of a standalone `.deb` | manual | small: one CI step |
| (b) a signed apt repository (`signed-by=` keyring, `InRelease`) | automatic on every `apt update` | automatic | a GPG key as a release secret, a hosted repository, key rotation |
| (c) both: (a) first, (b) later | | | |

Decided: (c), Q2.

### 4.5 Upgrade, rollback, uninstall

- **Upgrade.** `apt install ./vaultwarden-access_<V+1>.deb`. dpkg removes the old
  `<V>` directory. A running provider's `current_exe()` then names a deleted
  file, so its helper path no longer resolves and execution **fails closed**
  until the provider restarts (**UV**: the exact `current_exe` result for a
  deleted executable). An unversioned path would instead let an old provider
  launch the new helper, the skew `docs/access-mvp.md:270-272` forbids. A
  `postinst` cannot reliably restart every user's user unit, so the companion
  shows "Restart the provider to finish the upgrade" when `status` reports a
  running provider older than the installed package (`systemctl --user restart`,
  as the human; it locks the vault; released programs keep running). Q10.
  **Known limit (L2):** the provider fixes `Config.helper` at start
  (`<V>/vaultwarden-access-exec`), and `manager.rs` `owned()` accepts a delivery
  unit only when its `ExecStart` is exactly that helper. A delivery started under
  `<V>` that is still running when the provider restarts under `<V+1>` is
  therefore not recognised: recovery reports `CleanupUncertain` and strict
  recovery fails until that transient unit is gone. Upgrade when no delivery runs,
  or wait for it to end (`docs/desktop-installation.md`); a provider fix is open
  (§15.2).
- **Rollback.** `apt install --allow-downgrades ./<older>.deb`. The helper's
  receipt and drop-ins are versionless, so they survive.
- **Remove.** `apt remove` removes every file of the package: the code, the unit,
  the static group drop-in and the polkit policy (they live under `/usr`, so they
  are not conffiles; corrected in L2, §15.2); the helper's drop-ins, the receipt,
  the `vwagents` group, accounts and the human's provider state stay.
- **Purge.** `apt purge` removes nothing more (the package has no conffiles and no
  `postrm`). Agent accounts and their homes are removed only by
  `sudo /usr/lib/vaultwarden-access/<V>/vw-setup-helper-disruptive uninstall --confirm
  --remove-agent-accounts` (CLI only, §6.4), as on macOS (§M.3.5), **before** the
  package goes: the helper goes with it. Reinstalling brings the helper back, and the
  receipt still lets it remove what it made. Nothing under the human's home is ever deleted by the package.

### 4.6 Host prerequisite check

A new read-only provider mode, `vaultwarden-accessd --check-host`, prints one JSON
object with each check of §2 (kernel version, memfd exec and `vm.memfd_noexec`,
cgroup v2, user bus and systemd version, Yama `ptrace_scope`, Secret Service
present/unlocked, the helper's installation checks). It reuses the provider's own
predicates (`supported_version`, the cgroup and bus checks), so the companion never
re-implements them. The companion's first screen renders it; any failure ends
with "this machine can't run the provider because…". Distribution notes (**UV**):
Ubuntu 24.04 (kernel 6.8, systemd 255) passes, and so does Pop!_OS 24.04, the owner's laptop, built on it; Debian 12 (systemd 252, kernel
6.1) fails; Fedora 40+ should pass.

## 5. The privileged mechanism (L-D3)

### 5.1 What Linux can verify about a caller

There is no equivalent of the macOS team-ID code requirement (§M.5.1). Linux can
reliably give the caller's **UID** (pkexec's `PKEXEC_UID`, D-Bus
`GetConnectionUnixUser`, `SO_PEERCRED`) and, through polkit, whether the caller's
session is **local and active**. The executable path (`/proc/<pid>/exe`) is racy
and proves nothing about a same-UID process (it can `ptrace` or `LD_PRELOAD` the
companion); package ownership of that path proves only which file was mapped.
So the design does not rely on the caller's code identity at all:

- every mutating verb needs an **admin authentication** shown by the polkit agent
  with the action's text, in an active local session (`allow_any=no`,
  `allow_inactive=no`), so a same-UID process can at most cause a prompt the human
  must accept;
- every verb is closed and low-impact (§6.3): a new no-login system account, one
  group membership, one directory. None touches provider code, provider state or
  secrets.

### 5.2 Options

| | (a) D-Bus system service + polkit | (b) `pkexec` of a fixed helper | (c) copyable commands only | (d) package maintainer scripts |
|---|---|---|---|---|
| Resident root code | a bus-activated service (exits when idle) | none: runs per call | none | none at run time |
| Caller identity | bus UID; polkit subject `system-bus-name` (race-free) | `PKEXEC_UID` from the setuid `pkexec` | `SUDO_UID` | none: who is the operator? (the §M.3.3 problem) |
| Prompt per action | `CheckAuthorization` per verb | per action, by program path | sudo's | debconf/terminal only |
| Passing secrets | fd passing possible | argv/stdin | stdin | — |
| New surface | a bus policy file, an interface, activation | a policy file | none | none |
| Fits the verbs | yes, oversized for three verbs with no secret | yes | yes, but not guided | only the static group |
| Precedent | NetworkManager, firewalld, GNOME Software | gparted, many settings tools | today's docs | Docker, Tailscale (users/groups at install) |

The macOS reason for a daemon (a sandboxed app that cannot exec root code and must
pass secrets) does not hold: the Linux companion is not sandboxed, and no secret
crosses into root (R6). **Decided: (b)**, with (c) as the fallback using the same
binary under `sudo` (as §M.9, D9), and (d) only for the static group (§4.2).
pkexec's history (CVE-2021-4034) is a reason to keep its use to fixed program paths
with no environment and a strict argv parser, which is what pkexec already enforces
for the environment. To reverse: put the same core behind a D-Bus front end; the
verbs and receipt are unchanged.

## 6. The root helper

As built, with the deviations from this section: §15.3.

### 6.1 Binary and language

A new workspace member, `linux-setup-helper/` (Rust, `cfg(target_os = "linux")`),
depending only on `std`, `serde`/`serde_json` and `libc`: no network, TLS or
vault code in a root binary. The main crate is not a workspace today
(`Cargo.toml`); the phase makes it one. Rust over a port of the macOS Swift helper:
Swift is not a Linux toolchain here, the verbs barely overlap (§12), and the
provider's validators (agent label/UID rules) are Rust. Shared: the refusal class
names, the `status`/receipt shape and the wizard's position logic (§12).

### 6.2 Polkit actions (right groups)

pkexec selects the action by the executed program's path
(`org.freedesktop.policykit.exec.path`), so each right group is its own file:

| Action | Program | Defaults (any / inactive / active) | Verbs |
|---|---|---|---|
| `dev.vaultwarden.access.setup.agents` | `…/<V>/vw-setup-helper-agents` | no / no / `auth_admin_keep` | `agents.prepare`, `agent.create` |
| `dev.vaultwarden.access.setup.disruptive` | `…/<V>/vw-setup-helper-disruptive` | no / no / `auth_admin` | `agent.disable` |
| none | the helper run unprivileged | — | `status` |

`auth_admin_keep` retains the authorization for a few minutes for that subject
(**UV**: polkit's exact retention and subject for pkexec), so a wizard run prompts
about once for the agents group; disruptive verbs prompt every time (Q1 of the
macOS design, option (b), carried over). Per-verb messages use
`polkit.message` annotations; one message per action is the fallback (**UV**:
whether `org.freedesktop.policykit.exec.argv1` is honoured on 24.04).

### 6.3 Verbs

Rules as §M.7: no path, URL or command in any request; fixed absolute tools
(`/usr/bin/systemd-sysusers`, `/usr/bin/systemd-tmpfiles`, `/usr/bin/gpasswd`,
`/usr/sbin/usermod`, `/usr/bin/getent`, and `/usr/sbin/userdel` and
`/usr/sbin/groupdel` for the CLI-only removal), an empty environment, idempotent or
`exists`. The operator is `PKEXEC_UID` (or `SUDO_UID` in the CLI) and must be a local
account (`getent -s files passwd`): a network or systemd-homed account may be missing
when a boot or the helper needs it. The helper refuses real/effective UID not 0 and a
missing or zero operator UID; polkit enforces the local active session for pkexec.
Requests are one JSON object on stdin (≤ 16 KiB, exact schema), so argv is only the
verb.

**Who may run what.** Through pkexec every verb is the recorded operator's alone (UID
and name). `agents.prepare` and `agent.create` are under sudo, too. Taking access away
must not depend on one person's account: under sudo, `agent.disable` and `uninstall`
are open to any administrator, also when the recorded operator is gone, renamed or
has another UID. `agents.prepare` records a new name of the operator when the UID is
the same.

**Whose account it is.** Once an agent's UID and GID are recorded, its name, UID and
GID are its identity for taking access away; a changed home, shell or description is
reported and does not block it. Creating, and everything about an agent whose
creation never finished, needs the whole account to be as the helper writes it. An
account or home that is not provably the helper's is never deleted: the refusal names
the manual step, after which the record can be cleared.

| Verb | Right | Request | Effect |
|---|---|---|---|
| `status` | none | `{}` | JSON: package and helper versions, `--check-host` result, the receipt, whether the operator is in `vwagents` **in this login session**, the socket directory, each agent account (name, UID, GID, home present), `operator_is_caller` |
| `agents.prepare` | agents | `{}` | adds the operator to `vwagents` with `gpasswd --add` if they are not a member, and records that it did; writes `/etc/tmpfiles.d/vaultwarden-access-operator.conf` (`d /run/vaultwarden-access 0755 root root`, `d /run/vaultwarden-access/<uid> 0755 root root`, `d /run/vaultwarden-access/<uid>/agents 0750 <uid> vwagents`, the operator as a number) and applies it; gives kept active agents their drop-ins back; writes the receipt. No sysusers line names the operator: it would create a user that is missing or not resolvable yet. Replies `relogin_required` (§6.5). A second, different operator is refused `operator_mismatch` |
| `agent.create` | agents | `{"name":"builder"}` (`^[a-z][a-z0-9-]{0,15}$`) | the receipt's operator only. Writes `vaultwarden-access-agent-<name>.conf` in both directories: `u vwagent-<name> - "Vaultwarden Access agent <name>" /var/lib/vaultwarden-access/agents/<name> /usr/sbin/nologin`, `m vwagent-<name> vwagents`, and `d <home> 0700 vwagent-<name> vwagent-<name>`; applies them; refuses `exists` for an account it did not create, and `tampered` while the account of another recorded agent is missing or replaced, because systemd-sysusers could give its UID to the new one (the result is checked against every recorded UID and GID as well). Result: name, UID, primary GID and `vwagents` GID, for `vw-access agent pair --uid --gid` or a #59 invitation |
| `agent.disable` | disruptive | `{"name":…, "acknowledge":true}` | locks the account (`usermod -L`, expiry 1) and keeps its files; revocation in the provider is the human's separate `vw-access agent revoke` |

Not verbs: installing or replacing code, account deletion, purge, anything for
the provider's own state or secrets.

### 6.4 Receipt and CLI mode

`/var/lib/vaultwarden-access/setup-receipt.json`, root 0644, schema
`linux-setup/1`: operator UID and user name, the group, whether the helper added the
operator to it, the socket directory, the
agents (name, UID, the drop-in paths and their sha256), the helper version. Every
verb re-checks the drop-ins against it before writing; a hand-edited drop-in is
`exists`/`tampered`. The CLI mode is the same binary:
`sudo /usr/lib/vaultwarden-access/<V>/vw-setup-helper-agents agent.create --name builder`,
plus CLI-only `uninstall --confirm [--remove-agent-accounts]` (drop-ins, the
membership if the helper added it, receipt, accounts, homes). Exit codes as §M.3.8.

**Removing an agent**, in this order, each step repeatable: lock and expire the
account and record it; require that no process has its UID (else say so and leave it
locked); remove its crontab, its `at` jobs and its linger flag; remove the home; `userdel`; `groupdel` if the group is still there; drop the
record. The account goes last so that its UID stays taken and the record usable until
nothing of it is left.

### 6.5 The relogin problem

The provider creates its socket with the `vwagents` group, so the provider process
must carry that group. The user manager (`user@<uid>.service`) keeps the groups it
had at login, so a new membership reaches the provider only after **every session
of the user ends and the user manager stops**; with linger on it never stops, so
a reboot or `sudo systemctl restart user@<uid>` is needed (**UV**). The wizard
says so after `agents.prepare` and checks it through `status` (`id -G` of the user
manager's main process). Using the human's own primary group instead would avoid
it but give agents the home directory's group access, so it is not proposed.

## 7. The unprivileged steps (L-D5)

Run by the companion as the human, with fixed argv, binaries from the package's
`<V>` directory, stdin for secrets. They already exist except where marked:

| Step | Command | Note |
|---|---|---|
| state root | `install -d -m 0700 ~/.local/share/vaultwarden-access` (done by the companion with `mkdir` + `chmod`, checking the ancestors as `docs/access-mvp.md:41-43` requires) | — |
| provider keys | `vaultwarden-accessd --state-root S --setup-provider-tls --tls-server-ip … --tls-server-dns … ` | exists (§M.3.9 D1), but SANs are **loopback/`.local` only** (`src/bin/vaultwarden-accessd.rs:79-84`, `src/adapters/provider_tls.rs:67-88`). A non-loopback address needs the companion SAN scope of §9.4 |
| backend | `vw-access setup backend-json --cli-config /dev/stdin … --out S/backend.json` | as §M.3.9 D7, without the root rename |
| client secret | `vaultwarden-accessd --state-root S --store-bootstrap-secret`, secret on stdin | exists (`src/bin/vaultwarden-accessd.rs:354-380`); writes the Secret Service keyring, which may show its own unlock prompt |
| local companion | `vaultwarden-accessd --state-root S --companion-issue-and-enroll --companion-label …`, CSR on stdin; optional `--companion-grant-admin` | exists (§M.3.9 D3, D9-D10) |
| unit configuration | write `~/.config/systemd/user/vaultwarden-accessd.service.d/10-setup.conf` (0600) with the flags: `--backend-config`, the companion TLS files in S, `--companion-listen <addr>:<port>`, `--companion-client-ca`, and, after §6.5, `--agent-socket-dir /run/vaultwarden-access/<uid>/agents --agent-socket-gid <gid>` | new: a drop-in instead of an edited unit; the companion owns this one file |
| start | `systemctl --user daemon-reload`, `enable --now vaultwarden-accessd` | linger optional (Q11). Without a login session the keyring is locked, so the provider cannot start unattended anyway (`docs/companion-setup.md:9-10`) |

The Vaultwarden login (step 2) reuses the P5 Rust core (`companion/rust/src/setup/login.rs`,
cross-platform). P5 let Swift carry the HTTPS bytes (§M.3.10 D1); on Linux the
carrier is Dart's `HttpClient` (system trust store, no redirects, the same size
bounds), so the core still adds no HTTP client.

## 8. The companion on Linux

### 8.1 What exists

The Flutter companion builds for Linux (`companion-linux-development.tar.gz`,
`docs/desktop-installation.md:9`) and, since #50, approves over mTLS with the Rust
core transport (`companion/lib/platform/core_provider.dart:11`,
`companion/rust/src/api/desktop_provider.rs:55`), password approval only
(`docs/implementation/desktop-approval-spec.md:246`), its client identity in a 0600
file (`:91`). **This contradicts** the issue text and `docs/desktop-installation.md:24`
("Flutter provider transport/approval is unavailable"), which predate #50. Not
verified on hardware: a Linux companion approving a Linux provider end to end
(**UV**). The guided setup is macOS-only today (`companion/lib/main.dart:30`).

### 8.2 Companion mode replaces the browser UI (L-D6)

`--companion-listen` conflicts with `--ui-tls-cert` (`src/bin/vaultwarden-accessd.rs:56`),
so a provider serves either the loopback browser UI or the mTLS companion API. The
owner's goal (the Mac approves) needs companion mode, and the Linux companion can
then approve locally over the same listener. That answers #110's open question:
**yes**, on this setup the companion transport replaces the loopback browser UI,
and step 4's browser CA trust is not needed. Several enrolled companions are
normal (the enrollment registry, `docs/companion-protocol.md:12-17`).

### 8.3 The browser CA step (alternative mode only)

If the owner keeps browser mode (Q5), the CA must be trusted by the browser, and
the user approves it explicitly on a screen that names the CA, its fingerprint and
what trusting it allows:

| Store | Root | Scope | Proposed |
|---|---|---|---|
| the user's NSS database (`~/.pki/nssdb`, `certutil -A`), read by Chromium (**UV** for the snap Chromium/Firefox on Ubuntu, which use their own profiles) | no | that user's Chromium | yes |
| Firefox: per-profile import, or enterprise policy in `/etc/firefox/policies` | profile: no; policy: yes | Firefox | profile import, user-initiated |
| system store (`update-ca-certificates`) | yes | every TLS client on the host | no |

Strengthening proposed in the same phase: the loopback CA gets
`nameConstraints=critical,permitted;IP:127.0.0.1/255.255.255.255` (today the CA has
none, `src/adapters/setup_tools.rs:285`), so a trusted CA cannot vouch for any
other site even if its key leaked.

### 8.4 Wizard flow (Linux)

Position derived from facts, never a local flag (§M.8, P5 D2/D4): `--check-host`,
helper `status`, the files in S, the unit's state, the companion's own configuration.

1. **Prerequisites.** `--check-host`; refuse with the reason (G5).
2. **Terminal commands** (exists; with the package, `/usr/bin` already has them).
3. **Vaultwarden server.** Existing one (the P5 login) or local (#108; Podman
   through the same adapter).
4. **Install.** If the package is absent: "Download the package" opens the release
   page; the user installs it (their own admin prompt); the wizard polls.
5. **Keys.** Stop the unit if running (P4 D6 rule), `--setup-provider-tls` with
   SANs: loopback plus the address and/or DNS name the user enters for the Mac to
   connect to (§11; never guessed).
6. **Connect to Vaultwarden.** `backend.json`, then the secret into the keyring.
7. **This computer as approver.** Key and CSR in the companion core, enroll, offer
   "allow this computer to manage devices" (grant admin).
8. **Start.** Drop-in, `enable --now`, `status` until active.
9. **Unlock and verify** in the companion (the existing flow).
10. **Agents** (optional). `agents.prepare` (prompt), the relogin notice (§6.5),
    `agent.create` per agent (prompt kept), then pair each one through #59
    (`enroll invite` with its UID/GID) or `vw-access agent pair`.
11. **Pair a Mac** (§9).

Fallback (c): each step shows its exact command, as P5 D11 does.

## 9. Guided pairing of the Mac (L-D7)

### 9.1 What exists and what is missing

The Mac needs: the Linux server CA (DER), the exact server leaf pin, a client
identity in the Keychain whose certificate chains to the Linux companion CA, and
enrollment of that certificate (`docs/companion-protocol.md:9-17`). Today that is
manual (`docs/companion-setup.md:128-174`). #59's guided join needs a CA-valid leaf
**before** it starts (`docs/guided-enrollment.md`, phase 2 "a device needs a
CA-valid leaf"), and the first enrollment is a console operation, so #59 alone
cannot pair a new Mac. The P5 pieces carry over: a non-extractable P-256 key in the
Mac's Keychain and a CSR built in the Rust core (§M.3.10 D9), and the provider's
strict CSR reader and issuer (`src/adapters/csr.rs`, `companion_issue.rs`).

### 9.2 Options

| | (a) offline pairing mode (new) | (b) PKCS#12 bundle made on Linux | (c) manual (today) |
|---|---|---|---|
| Mac's private key | made in the Mac's Keychain, never leaves | made on Linux, transported | made anywhere |
| What crosses the channel | a one-time invitation (endpoint, server pin, 256-bit secret) | the key itself (passphrase-protected) | key, CA, pin |
| Human check | an 8-digit comparison code shown on the Mac, typed on Linux | the fingerprint, by eye | the fingerprint, by eye |
| New code | a provider mode, the Mac's joining half | an export mode, Mac import (exists) | none |

**Decided: (a).**

### 9.3 The pairing protocol

Built in L4. §15.4 corrects how the code is derived (step 4), what is returned and what the
code protects (step 5), and adds the owner's confirmation before step 6.

1. On the Linux companion, "Pair a Mac" stops the unit (the provider's state lock,
   as for every enrollment) and runs, as the human,
   `vaultwarden-accessd --state-root S --companion-pair --companion-listen <addr>:<port> --companion-label <label>`.
   It writes one line of JSON with the invitation `vwp1.<base64url(endpoint, server leaf pin, invitation id, 256-bit secret, expiry)>`,
   then serves **server-authenticated** TLS with the existing server leaf for at
   most 10 minutes and exactly one successful join, then exits; the wizard
   restarts the unit.
2. The owner brings the invitation to the Mac (Q7: copy over an existing trusted
   channel such as an SSH session, or type it from a QR/large text on the
   Linux screen). It is a secret, but its confidentiality is not what the pairing
   rests on (step 5).
3. The Mac companion parses it, connects to the endpoint, checks the server leaf
   against the pin (no CA yet), and sends `join`: the CSR (Keychain key) and an
   HMAC under `HKDF(secret, "join")`, with the #59 construction (HKDF-SHA256,
   HMAC-SHA256, a length-prefixed transcript; `docs/guided-enrollment.md:40-73`),
   domain `vaultwarden-access/pair/v1`.
4. The provider verifies the HMAC, parses the CSR with `parse_companion_csr`, and
   both sides derive an 8-digit code from the transcript (server pin, CSR public
   key, invitation id). The **Mac** shows it; the owner **types it on the Linux
   console** (the #59 direction: the joiner shows, the owner types).
5. On a match the provider issues the leaf with `companion_issue` and enrolls it
   with `enroll_stopped` (never administrator), and replies with the certificate
   and the server CA DER over the pinned channel. A mismatch, timeout or second
   join ends the mode with nothing enrolled. Because the code binds the pin and
   the Mac's key, a tampered invitation (another pin) or a stolen one (another
   CSR) produces a code the owner cannot match, and this provider enrolls nothing.
   That protects the provider only (§15.4, "What the code cannot show").
6. The Mac adds the certificate beside its key, resolves the `kSecClassIdentity`
   (the P5 path) and saves a **new** provider entry (§10).

Server-leaf renewal (397 days) changes the pin (`docs/companion-setup.md:143-146`):
the same mode with `--companion-pair --repin` (no CSR; the reply is the new CA and
pin) is a later phase, not in the #110 acceptance.

### 9.4 SANs for a non-loopback address

`--setup-provider-tls` accepts only `127.0.0.1`/`::1` and `.local`/`.localhost`
(`src/adapters/provider_tls.rs:67-88`). Proposed: a `--tls-scope companion` that also
accepts private addresses (RFC 1918, `100.64.0.0/10`, `fc00::/7`) and owner-typed DNS
names (any valid lowercase name), and keeps refusing public IPs (v1 has no public
exposure). The risk of a broad DNS SAN is small: the server CA key is discarded
after it signs this one leaf (§M.3.9 D1), and the CA is trusted only by enrolled
companions, which also pin the leaf. Q8.

## 10. The Mac companion with several providers (L-D8)

### 10.1 Confirmed: one provider today

- One global Rust session: `static SESSION: OnceLock<Mutex<ProviderSession>>`
  (`companion/rust/src/api/provider.rs:142`); `provider_configure` replaces it and
  resets the approval-key session (`:153-163`).
- One saved configuration: `configuration-v1.json` holding one `configuration`,
  one `pendingID` and one `management` (`companion/macos/Runner/ProviderSettings.swift:20-29`).
- The controller reconfigures the core whenever the loaded configuration differs
  (`companion/lib/provider/controller.dart:211-215`).

So configuring the Linux provider today would replace the Mac's own.

### 10.2 Design

- **Storage.** `providers-v2.json`: up to 4 entries `{id (random 128-bit hex), label,
  origin: "this_mac"|"paired", configuration, pendingID, management}`. On first
  launch v1 becomes entry 1 (`this_mac`); v1 is renamed `.migrated` only after v2 is
  durably written. The uncertainty rule (no replacement while a decision is
  unresolved) holds per entry.
- **Core.** A map `provider id → ProviderSession`; every provider API takes the id;
  `provider_configure(id, …)` resets only that provider's approval-key session.
  Approval keys are already per (provider, client)
  (`docs/companion-protocol.md`, "One key per (provider, approval client)").
- **UI.** One inbox polling each provider (5 s each, independent backoff). Every
  request, review header and decision button shows the provider's label and host,
  so the human always knows which machine will execute. Unlock is per provider.
  Notifications stay generic.
- **Mac's own provider.** Entry 1 keeps its loopback endpoint, its Touch ID key and
  the P5 setup; nothing in the Linux pairing touches it (acceptance, §14.2).
- Not verified: Touch ID approval v2 from the Mac against the **Linux** provider
  (the provider code is shared, **UV** on hardware); password approval is the
  baseline. The 2026-10-07 Mac→Linux acceptance used the separate Swift Approval
  Companion (`docs/companion-setup.md`), not the Flutter companion, so Flutter
  Mac→Linux has never run on hardware.

## 11. Listener address (L-D9)

Reachability is transparent to this design. The wizard asks the user for the
address and port the provider listens on (`--companion-listen`, a single
`SocketAddr`, `src/bin/vaultwarden-accessd.rs:56-57`) and for the IP and/or DNS
name the Mac will connect to; those go into the server certificate's SANs
(§9.4); the Mac connects to `https://<that name or IP>:<port>`. Nothing is
guessed and no address is assumed. The Linux companion connects to the same
listener. How the two machines reach each other is out of scope: the network is
the user's, and public-internet exposure stays excluded (protocol v1,
`docs/companion-protocol.md:7`). When the provider is unreachable, the Mac shows
it as unreachable with capped reconnect backoff, Linux requests expire on the
provider as usual, and the Mac's own provider is unaffected (separate session,
§10.2). Changing the address later means re-issuing the server certificate with
the new SAN and re-pinning (§9.3, `--repin`).

## 12. Reuse from macOS

| macOS piece | Linux | Shared code? |
|---|---|---|
| Verb list (§M.7) | only the account parts survive as root verbs (`provider.setup` → `agents.prepare`/`agent.create`); the credential verbs become unprivileged commands (§7) | no; names and refusal classes kept |
| Refusal classes (§M.8) | same words (`canceled`, `exists`, `operator_mismatch`, `relogin_required`, `busy`, `invalid_request`, `internal`, …) | Dart text table shared |
| Receipt (schema 2) | a separate `linux-setup/1`: no GeneratedUIDs, no versions (dpkg owns them) | no |
| Caller verification (§M.5) | replaced by polkit local-active admin auth (§5.1) | no |
| Rights groups and timeouts (§M.6.2) | the same idea: a kept group, a disruptive group at "every time" | — |
| Provider setup modes (P4: `--setup-provider-tls`, `--companion-issue-and-enroll`, `--companion-grant-admin`) | used directly, as the human | yes, same binary modes |
| Companion login, CSR, secret pipe (P5, Rust core) | used as is; Dart carries HTTPS | yes |
| Wizard position from facts (P5 D2/D4/D5) | same controller shape, Linux facts and steps | the controller generalised; per-OS facts/steps |
| Copyable fallback (§M.9) | same pattern, `sudo` for root verbs | Dart view shared |
| Threat model (§M.10) | §13, adapted | — |

## 13. Threat model

Assets: the provider's state and keyring entries (the human's), the provider code,
the system's accounts and groups, the pairing (who may approve). Trusted, as on
macOS: root and administrators. As today, any process of the human's UID is trusted
(`docs/access-mvp.md:8-10`): it can already read the keyring and the state.

- **Confused deputy (helper).** No verb takes a path, command or URL; names are
  validated and prefixed (`vwagent-`); the operator is the pkexec/sudo UID, never a
  request field; each verb shows its own polkit text.
- **Another local user.** Cannot get the prompt for another user's session
  (`allow_active` only, local seat); cannot be the operator once a receipt exists
  (`operator_mismatch`); cannot reach the provider's human socket or state (0700).
  An agent account cannot write `/run/vaultwarden-access/<uid>/agents` (0750,
  operator-owned) or the root-owned parent.
- **Another process of the same user.** Can trigger a prompt the human must accept
  (§5.1); a careless approval yields at most a no-login account or a group
  membership. It can also edit the unit drop-in or the provider state: existing
  model, not a new risk.
- **Replay.** pkexec has no reusable token; `auth_admin_keep` is bound to the
  subject for minutes; disruptive verbs prompt every time; verbs are idempotent or
  `exists`. The pairing invitation is single-use, expires, and the mode exits after
  one join; the comparison code binds the session.
- **Pairing attacks.** A network attacker without the invitation cannot pass the
  HMAC. With a stolen invitation it can join, but its code differs from the one on
  the owner's Mac. A tampered pin produces a mismatching code. Both protect the
  provider, which then enrolls nothing. They do not protect the Mac: an invitation
  replaced as a whole leads it to another provider, which can report an enrollment
  without any code. Against that, the Mac keeps nothing until the owner confirms that
  the Linux console itself reported the enrollment (§15.4). The pairing listener
  exists only while the owner runs it, with the service stopped.
- **Downgrade.** dpkg allows an explicit `--allow-downgrades` by an admin (trusted).
  The companion refuses a helper whose `status` protocol is older than it supports
  and shows "install the newer package"; the helper refuses a receipt schema it does
  not know.
- **Helper vs provider.** The helper never runs provider code, never reads provider
  state and never talks to its sockets. The provider gains nothing from the helper
  beyond a group and a directory. The helper never installs code; only dpkg does.
- **Network.** v1 rules unchanged: mTLS, pinned leaf, enrolled client, rate limits
  (`docs/companion-protocol.md:9-34`); bound to the address the user chose.

## 14. Test plan

### 14.1 CI, no root

- Helper: verb schemas (unknown keys, bad names, over-long input); operator rules
  (`PKEXEC_UID`/`SUDO_UID` missing, zero, mismatch); drop-in contents byte for byte;
  receipt adoption and tamper detection; all over a temporary root prefix with fake
  `systemd-sysusers`/`systemd-tmpfiles`/`usermod`, as the macOS parity harness does
  (§M.3.8). A table test: every verb has exactly one action; `status` has none.
- Provider: `--check-host` against fixture `/proc`/`/sys` roots; root-owned helper
  accepted, group-writable or foreign-owned still refused; `--tls-scope companion`
  SAN rules; `--companion-pair`: a Rust joining client in the test (HMAC, wrong
  secret, wrong code, timeout, second join), a shared fixture with the companion
  core (as `enrollment-v1.json`).
- Package: build the `.deb` in CI, `lintian`, install it in an Ubuntu 24.04
  container, check paths, modes, the polkit file (`pkaction --verbose`) and that
  nothing started.
- Companion: Linux wizard position tests; multi-provider migration (v1 → v2, crash
  between writes), per-provider sessions, merged inbox labels, reset isolation.

### 14.2 The owner's Linux laptop and Mac (recorded checklist)

1. `--check-host` passes on the laptop; record kernel, systemd, distribution.
2. The `.deb` installs, upgrades (provider restart notice) and purges as §4.5.
3. pkexec shows the agents prompt once and the disruptive prompt every time; a
   prompt from an SSH session is refused.
4. `agents.prepare`, relogin, the socket group works; `agent.create` makes a usable
   no-login account.
5. The Linux wizard ends with a running provider in companion mode, unlocked from
   the Linux companion, and one protected request approved locally.
6. Pairing: the code matches, the Mac stores a second provider; a wrong code
   enrolls nothing.
7. **#110 acceptance:** an agent request on the laptop is approved from the Mac
   companion and runs exactly once on Linux; then a request on the Mac's own
   provider is approved and runs.

## 15. Phased delivery

One PR per phase; no user-visible change until L6.

| Phase | Content | Acceptance |
|---|---|---|
| L0 | this design | owner answered §16 |
| L1 | provider: `--check-host`, root-owned helper accepted (§4.3), `--tls-scope companion` (§9.4), loopback CA name constraint (§8.3), docs | Rust tests; the home-tarball flow unchanged on the laptop (checklist 1) |
| L2 | the `.deb` in the release workflow: code, unit, polkit policy (actions present, helper files absent until L3 or a stub refusing everything), sysusers group, attestation | CI install test; the manual flow works from `/usr/lib` (checklist 2) |
| L3 | the root helper crate, the workspace, `status`, `agents.prepare`, `agent.create`, `agent.disable`, CLI mode, `uninstall` | §14.1 helper tests; checklist 3-4 |
| L4 | provider `--companion-pair` and the companion core's joining half, shared fixture | pairing tests in CI |
| L5 | Mac companion multi-provider (§10) | migration and isolation tests; the Mac's own provider still works on device |
| L6 | Linux companion wizard (§8.4 steps 1-10), Dart HTTPS carrier, drop-in writer | wizard tests; checklist 5 |
| L7 | pairing screens on both ends, the listener-address step (§11) | checklist 6-7, i.e. the #110 acceptance |

### 15.1 L1 as built (#110)

- **Shared predicates.** The host rules moved out of the Linux-only
  `supervisor/manager.rs` into `src/adapters/host_requirements.rs`
  (`supported_systemd_version`, `supported_kernel_release`,
  `memfd_noexec_permits_exec`, `ptrace_scope_permits_traceme`,
  `cgroup_v2_available`, `checked_directory`, `checked_installation`), compiled
  on every provider platform so their tests also run on macOS. The cgroup,
  systemd-version, user-manager (control group), installation and
  runtime-directory checks of `--check-host` are the provider startup's own
  predicates. `kernel`, `memfd_noexec` and `ptrace_scope` read the documented
  prerequisites: the startup does not check them (delivery fails closed on
  them), so those three rules are the report's own. The memfd probe is live.
  `checked_directory` refuses a relative path as `UnsafePath` up front.
- **Root-owned helper (§4.3).** `checked_installation` accepts a helper file owned
  by the provider's euid or by root (`trusted_owner`, the rule ancestors already
  used); the regular-file, no-link, no group/other write and no special-bit
  checks are unchanged. The provider must be able to read and execute it
  through the bits that apply: its own file needs owner `r-x` (`0500`), a
  root-owned one other `r-x` (`0555`/`0755`; group membership is never relied
  on, so a root `0500`/`0700`/`0750` helper is refused instead of failing every
  delivery with `EACCES`). Ancestors keep their rule, so Debian's `/usr/local`
  (`2775 root:staff`) is refused. **Known gap:** file capabilities on the helper
  are not checked. Docs: `docs/access-mvp.md` (protected delivery),
  `docs/desktop-installation.md`.
- **`--check-host` (§4.6).** `src/adapters/host_check.rs` plus
  `src/bin/vaultwarden_accessd_parts/check_host.rs`. It is handled before the
  argument parser (which requires `--state-root`) only when the arguments are
  exactly `--check-host`; anything else goes to the parser, where the flag is
  `exclusive` (a usage error, exit 2, nothing checked). Output: one JSON line,
  `{"schema":"vaultwarden-accessd.check-host/1","platform","ok","checks":[{"name","status","detail"}]}`,
  checks in the order `kernel`, `memfd_noexec`, `memfd_exec`, `cgroup_v2`,
  `user_bus`, `systemd_version`, `ptrace_scope`, `secret_service`,
  `helper_installation`, `runtime_directory`; status `pass`/`warn`/`fail`; exit 0
  when nothing fails, else 1. Added beyond §4.6: a `warn` status (a Secret Service
  that is installed but not running, running with its default collection
  locked, or running with no readable default collection) and
  `runtime_directory` (the provider's `/run/user/<uid>` rule). A `/proc` value
  that is present but unreadable fails with "unreadable" (never "absent", so an
  unreadable Yama cannot pass). `user_bus` fails when the bus connects but the
  manager does not answer its `Version`. The memfd probe creates and closes one
  anonymous sealed `MFD_EXEC` memfd. The Secret Service probe never activates
  the service: it connects only when every `DBUS_SESSION_BUS_ADDRESS` entry is
  `unix:` (else the check fails without connecting, so `autolaunch:` never
  starts a bus daemon), and sends `ReadAlias`/`Locked` to the unique name
  `GetNameOwner` returns, which the bus never auto-starts. The connection
  handshake uses libdbus's default timeout (about 25 s, not bounded here); each
  query 2 s. On macOS the report is one failing `platform` check, exit 1.
  Reference: `docs/access-mvp.md#host-prerequisite-check`.
- **`--tls-scope` (§9.4, Q8 (a)).** `--setup-provider-tls --tls-scope
  loopback|companion`; omitted means `loopback`, which validates exactly as
  before. `companion` accepts up to four distinct IPs, each loopback or private
  (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `fc00::/7`), and up to four
  distinct lowercase DNS names of **at least two labels** (labels
  `[a-z0-9-]{1,63}` not starting or ending in `-`, at most 253 characters, no
  wildcard, last label not all digits); it needs at least one SAN. A single
  label (`laptop`, `lan`, `com`) is refused: as a name-constraint subtree it
  would let the CA vouch for a whole top-level domain. A two-label public name
  (`example.com`) is still accepted by design (Q8: the owner types the name);
  that is acceptable because this path discards the server CA key right after
  signing, so the constraint only matters if the key leaked before that. Public, link-local, unspecified, broadcast, multicast
  and IPv4-mapped addresses are refused under both scopes.
- **Server CA name constraint (§8.3).** Broader than the §8.3 text, on purpose:
  a constraint of `IP:127.0.0.1` alone would break the `::1` and `.local` leaves
  the loopback scope already issues (an IP subtree also excludes every IPv6
  address), and would leave DNS names unconstrained. So every **server** CA,
  from `--setup-provider-tls` and from `vw-access setup tls`, gets
  `nameConstraints=critical` permitting its leaf's names and nothing outside
  them: each IP exactly (`/32` or `/128`) and each DNS name with its subdomains
  (a subtree, RFC 5280), plus a placeholder for a name form the leaf does not
  use (`DNS:invalid`, `IP:0.0.0.0/32`) so that form is closed too. `vw-access
  setup tls` keeps the CA key, so there the constraint matters most: it now
  lowercases DNS names and refuses malformed ones (an empty label, a leading,
  trailing or double dot, `_`, a wildcard, an all-digit last label), which
  would otherwise reach a critical constraint and could make even the
  provider's own leaf fail on a strict verifier; any well-formed name, single
  labels such as `localhost` included, is still accepted. The default loopback CA therefore carries
  `permitted;IP:127.0.0.1/255.255.255.255,permitted;DNS:invalid`. The companion
  client CA stays unconstrained. Existing certificates are untouched; a CA made
  before L1 keeps validating. Verified with two verifiers. **rustls/webpki**
  (the verifier of the Rust desktop companion transport, `companion/rust`): the
  provider leaf verifies, and a leaf the same CA key signs for `127.0.0.2`,
  `::1`, `example.com`, `other.local` (loopback CA), another private IPv4 or
  IPv6 address or another name (companion-shaped CA), or any IP (a CA with no
  IP SAN) does not; a subdomain of a permitted name does. **SecTrust**, as the
  macOS companion evaluates the provider (`ServerTrust.verifiedLeaf` in
  `macos/Sources/CompanionCore/Trust.swift`, the server CA as the only
  anchor): `ConstrainedCATLSTests` builds CAs from configurations a Rust test
  pins to `server_ca_config`'s exact output (loopback, a DNS-only CA with the
  IP placeholder, and a companion-shaped private IPv4 + IPv6 + LAN-name CA),
  with the provider's openssl argv and leaf extensions: every provider leaf
  verifies for each of its names, a subdomain of a permitted name verifies, and
  14 leaves the same key signs for other addresses or names are refused (all
  14 verify when the constraint is removed, so the refusal is the
  constraint's). Browsers were not tested.
- **Verified only by CI and the laptop:** the Linux bodies of the live probes
  (user manager, Secret Service with its unique-name queries and the `unix:`
  address filter on a real session bus, memfd) were type-checked and linted for
  `x86_64-unknown-linux-gnu` on macOS but never run; a root-owned `0755` helper
  under `/usr/lib` actually delivering; checklist 1 of §14.2.

### 15.2 L2 as built (#110)

- **Build.** `scripts/package-linux-deb.py build --archive
  companion-linux-development.tar.gz --output DIR` (static inputs in
  `packaging/linux/deb/`). The input is the Linux desktop release archive, not
  separate binaries: its `bundle.json` must say `linux`/`x86_64` and this
  checkout's CLI version, which is `<V>` (the `Cargo.toml` version; the Debian
  version is the same, a native package). The four commands
  (`vaultwarden-accessd`, `vw-access`, `vaultwarden-access-exec`,
  `vaultwarden-cli`) are copied to `<V>/`; the companion bundle goes to
  `<V>/companion/` complete and byte for byte, `commands/` included, because its
  `bundle.json` hashes every payload (the commands are therefore shipped twice,
  about 16 MB uncompressed in v0.7.4). `dpkg-deb --root-owner-group -Zxz`: everything root:root,
  directories `0755`, files `0755` if the archive had an execute bit, else
  `0644`; times are `SOURCE_DATE_EPOCH` or the commit time. The unit is
  `systemd/user/vaultwarden-accessd.service` with only its `ExecStart` rewritten
  to `<V>` (the build refuses if that line changes). `<V>` must be
  `MAJOR.MINOR.PATCH`. Before staging, every archive member must lie under
  `companion-linux/` (no absolute name, no `..`, no symbolic or hard link whose
  target leaves it, only files, directories and links), `companion_slice` must be
  a regular non-link executable, and the extracted tree must be exactly
  `bundle.json`'s inventory (every payload's sha256 and execute bit, every link,
  no unlisted file). `dpkg-deb` gets the same `SOURCE_DATE_EPOCH`, so one archive
  and checkout give a byte-identical `.deb`. Added beyond §4.2: the
  desktop entry `dev.vaultwarden.companionSlice.desktop` (the Flutter
  application id) and its 256 px hicolor icon (the macOS app icon), the
  copyright file (MIT, pointing at the bundle's `NOTICES.Z` and the SBOM), a
  changelog, `md5sums` and lintian overrides.
- **Helper files absent in L2 (owner choice), present since L3** (§15.3). The policy
  declares both §6.2 actions with `exec.path` at
  `/usr/lib/vaultwarden-access/<V>/vw-setup-helper-agents` and `-disruptive`. L2
  shipped neither file and no stub, so pkexec had nothing to run.
- **Maintainer scripts.** `postinst configure` runs `systemd-sysusers
  ${DPKG_ROOT:+--root="$DPKG_ROOT"} vaultwarden-access.conf` only. **Deviation from §4.5:** there is no `postrm`.
  The policy and the sysusers file are ordinary package files under `/usr`, so
  `apt remove` already deletes them; purge has nothing left to remove. The
  `vwagents` group is kept on purge (L3's agent accounts may be members, and the
  setup helper's `uninstall` owns account removal).
- **Depends** (checked with `apt-cache` in `ubuntu:24.04`): `libc6 (>= 2.39),
  libgcc-s1, libstdc++6, libdbus-1-3, libgtk-3-0t64 | libgtk-3-0, systemd (>= 255),
  polkitd, pkexec`. `pkexec` is its own package on 24.04; `libgtk-3-0` has no
  candidate on 24.04 (`libgtk-3-0t64` Provides it); `libstdc++6` is for the C++
  Flutter runner (added in review; base images have it, so only the check below
  can show it is needed). The install test installs the package alone, runs `ldd`
  on every ELF before any test tool is installed, and requires the package that
  owns each resolved library to be this one or in the `.deb`'s recursive Depends
  closure (`apt-cache depends --recurse`), so a library that only the base image
  supplies fails it.
- **Lintian.** No error, with overrides for the companion bundle only (it cannot be
  modified, above): `embedded-library` freetype/libjpeg in the upstream
  `libflutter_linux_gtk.so`, and `unstripped-binary-or-object` for
  `companion_slice`, `companion-command` and `libcompanion_core.so` (the Flutter
  runner's CMake build and `companion/rust`'s release profile do not strip).
  Remaining warnings: `no-manual-page` for the two `/usr/bin` commands and
  `shared-library-lacks-prerequisites` for Flutter's `libapp.so`.
- **Tests.** `scripts/test-linux-deb-layout.py` (no dpkg; also in
  `scripts/test-desktop-companion.sh`) stages a synthetic archive and checks the
  tree, modes, links, unit, policy, sysusers, postinst and control file.
  `scripts/test-linux-deb.sh` (root, inside a disposable container only) installs
  the package with apt in `ubuntu:24.04` and checks `ldd` against Depends (above),
  every path, owner and mode, the `/usr/bin` links and
  `--version` through them, `--check-host`'s `helper_installation` passing for a
  root-owned `0755` helper when run as `nobody`, the `vwagents` system group,
  `desktop-file-validate`, no enabled unit (no wants link or other copy of the
  unit, `systemctl --global is-enabled` disabled, `postinst` the only maintainer
  script and none calling `systemctl`/`deb-systemd-*`; the container has no
  systemd as PID 1, so a "no running provider" check would prove nothing and was
  dropped), `pkaction --verbose` for exactly the two actions and their `exec.path`
  (a system bus is started for polkitd), an upgrade to a re-versioned `<V+1>` copy
  of the same package (`<V>` removed, links, `--version` and the unit on `<V+1>`),
  then purge (every package path gone, icon and lintian overrides included; the
  group kept). Its apt fallback mirror is plain `http` (the image has no
  `ca-certificates`; apt verifies the signed indexes).
  `scripts/ci-linux-deb.sh` builds, lints (`--fail-on error`) and runs it in
  docker: CI job `linux-deb` (from the Linux `desktop-companion` artifact) and
  release job `LinuxPackage` (from the release desktop archive).
- **Release.** `LinuxPackage` needs `Desktop`, builds and tests as above, refuses a
  `.deb` whose version is not the release tag without its `v`, attests
  the `.deb` with `actions/attest-build-provenance` (the only job with
  `id-token: write` and `attestations: write`; `publish-release.yml` grants them
  to the reusable workflow as its ceiling) and uploads it; `Release` adds `*.deb`
  to the release files, so it is in `SHA256SUMS.txt`. No secret.
- **Verified** (2026-12-18, `ubuntu:24.04` container): the package built from the
  published v0.7.4 `companion-linux-development.tar.gz`, lintian clean of errors
  as above, and every `test-linux-deb.sh` check passing except `--check-host`,
  which v0.7.4 predates (L1 is unreleased; CI builds from source); the layout
  tests on macOS. After the review fixes (same day): the changed
  `test-linux-deb.sh` against a package built in the container from a synthetic
  archive whose commands are `echo`/`true` (every check passing except
  `--check-host`, which a stand-in cannot pass; the upgrade step included); the
  Depends-closure check flagging a stand-in that lacks a Depends; two builds of one
  archive byte-identical; `apt-get update` through the `http` fallback mirror. Not
  re-run with the real v0.7.4 archive or with lintian.
- **Not verified (UV):** the CI and release jobs themselves, the new Depends
  closure check and `libstdc++6` on the real binaries, and the
  `--check-host` step against a real build (first run on the PR;
  the attestation step and `gh attestation verify` only on the next release);
  checklist 2 of §14.2 on the laptop (a real install on Pop!_OS, the provider
  running from `/usr/lib` under its user unit, an upgrade with a running provider,
  §4.5's `current_exe` of a deleted file); the companion running from the
  root-owned `/usr/lib` bundle (its Settings → Desktop installation was designed
  for a home bundle); the desktop entry and icon in a real GNOME/COSMIC session.
  `docs/desktop-installation.md` says the same to users.
- **Polkit messages.** The policy ships one `<message>` per action, the §6.2
  fallback; decided to stay so in L3 (§15.3).
- **User-visible in L2 (deviation from §15).** §15 says no user-visible change until
  L6, but L2 makes the `.deb` a release file listed in `SHA256SUMS.txt`, with a
  user section in `docs/desktop-installation.md`. It ships no guided flow: the
  section points at the manual provider setup and says what is not verified.
- **Known limit: deliveries across an upgrade** (§4.5). A delivery still running
  from `<V>` when the provider restarts under `<V+1>` makes recovery
  `CleanupUncertain` until that unit ends, because `owned()` requires the exact
  helper path the provider was started with. Documented for users (upgrade when no
  delivery runs); no Rust change in L2. Open: the provider could accept the
  helper of any installed or recorded `<V>` under `/usr/lib/vaultwarden-access`.
- **Decided for L6 (owner, 2026-12-18).** A drop-in cannot append flags to
  `ExecStart`: it must reset it and restate the whole command with the versioned
  path, which an upgrade then breaks (the old `<V>` is gone). L6 makes the packaged
  unit `ExecStart=… $VAULTWARDEN_ACCESSD_ARGS`, and a drop-in sets only
  `Environment=VAULTWARDEN_ACCESSD_ARGS=…`, which survives upgrades. Until L6 the
  user edits the drop-in and runs `systemctl --user daemon-reload` after each
  upgrade (documented).
- **Owner decisions on the L2 review questions (2026-12-18).**
  - *Maintainer:* `sixtoad <sixtoad@users.noreply.github.com>` stays (the repo is
    public; the noreply address is deliberate).
  - *Unstripped companion binaries:* kept unstripped for readable crash
    backtraces, with the lintian override above. Revisit (strip, or ship a
    separate debug-symbols file) once releases are stable.
  - *CI ordering:* job `linux-deb` keeps waiting for the whole
    `desktop-companion` matrix. Split a Linux-only build job only if that wait
    becomes a problem.
- **Open for L6: companion command launchers.** Settings → Desktop installation's
  "Enable / repair user commands" writes a receipt with the absolute bundle path
  (`companion/rust/src/installation.rs`: the `Receipt.bundle` written by
  enablement, read by `launch()` and `validate_contract`), so launchers enabled
  from `/usr/lib/vaultwarden-access/<V>/companion` break at every upgrade and
  shadow `/usr/bin` while they work. L2 changes no Rust: the user guide tells
  package users not to enable commands and how to remove existing launchers. The
  companion should detect a package install and offer the `/usr/bin` links
  instead.

### 15.3 L3 as built (#110)

- **Crate.** `linux-setup-helper/`, package `vw-linux-setup-helper` (never
  published), a member of the new root workspace. `companion/rust` is excluded and
  stays its own crate with its own lock file. Dependencies: `serde`, `serde_json`,
  `libc` and `sha2` (the receipt's drop-in hashes; `Cargo.lock` already had it for
  the provider, so no third-party package is new, and a hand-written hash in a root
  program would be worse). The helper's version is the root package's, read by
  `build.rs`. The core compiles and is tested on macOS; the program runs on Linux
  only.
- **One binary, two files.** `/proc/self/exe` must be
  `/usr/lib/vaultwarden-access/<x.y.z>/vw-setup-helper-agents` or `-disruptive`, and
  the verb must belong to that file, else `caller_refused`. `uninstall` belongs to
  `-disruptive` and exists only under sudo. `status` runs from either file,
  unprivileged, and reads no stdin.
- **Caller.** Real and effective UID 0, else `denied`. The operator is `PKEXEC_UID`
  or `SUDO_UID`; missing, zero, not plain decimal, unknown, or both set and different
  is `operator_mismatch`. `PKEXEC_UID` set means the request is JSON on stdin, argv is
  the verb alone, and only the recorded operator is served; otherwise the request is
  flags. An operator who is not in /etc/passwd is `caller_refused`, and so is a user
  name that is not `[A-Za-z_][A-Za-z0-9_-]{0,30}` or starts with `vwagent-`: the name
  is an argument of gpasswd. `agent.disable` and `uninstall` without `PKEXEC_UID` take
  any root caller, a root login without `SUDO_UID` included: the operator may have been
  the only administrator.
- **Membership: gpasswd, not usermod.** Both are in `passwd` (a Depends). gpasswd can
  change only the one group it is given, and `--delete` undoes exactly `--add`. The
  receipt's `membership_added` is written before the change. `uninstall` removes only
  such a membership, only under the recorded name, and not when that name has another
  UID now; a membership that moved to a renamed account is reported with the command
  that ends it.
- **Answers.** One JSON line on stdout. Exit codes as §M.3.8: 0 done, 1 `status`
  found no complete setup, 2 refused (`vw-setup-helper: <class>: <text>` on stderr,
  and through pkexec also `{"refusal":"<class>"}` on stdout), 3 `uninstall` kept
  something it was asked to remove, 64 usage. Classes: `denied`, `caller_refused`,
  `operator_mismatch`, `invalid_request`, `exists`, `not_installed`, `tampered`,
  `helper_too_old`, `busy`, `internal`.
- **Order and recovery.** The receipt is written first (`preparing`, or the agent as
  `pending`), then the drop-ins, then the tools run on exactly those files, then the
  result is checked against the account database and the file system, then the receipt
  says `ready` or `active` with UID and GID. A run that died anywhere is finished by
  repeating the verb. When a release renders a drop-in differently, the receipt keeps
  the old hash until the new file is there. A lock
  (`/run/vaultwarden-access-setup.lock`, 0600) makes a second run `busy`.
- **A lost receipt.** Without one, the helper's drop-ins are not adopted: every verb and
  `status` name the files and what to do.
- **Files.** Every path is walked from `/` by descriptor; each directory must be
  root's, not a link, and not writable by others. Files are written as a new
  temporary file, synced and renamed, with a mode that ignores the umask. A receipt
  or drop-in that is a link, has a second hard link, or is writable by others is
  `tampered`.
- **Tools.** `systemd-sysusers`, `systemd-tmpfiles`, `gpasswd`, `usermod`, `userdel`,
  `groupdel` and `getent` by absolute path, with an empty environment, no shell, 60
  seconds and 64 KiB of output. A tool that overruns gets SIGTERM, five seconds to
  remove its lock files, then SIGKILL with its children. The caller's resource limits
  are replaced and SIGCHLD is reset at the start. Paths and tools come from one layout
  value; only tests can make another one, and no flag or variable changes it.
- **Nothing is adopted.** `agent.create` refuses `exists` when an account, a group, a
  drop-in or a home of that name is there and is not in the receipt: sysusers would
  reuse the group and tmpfiles the directory.
- **`uninstall`.** Needs `--confirm`. It removes the drop-ins, the empty socket
  directories and the membership the helper added. `--remove-agent-accounts` also
  removes the recorded accounts, in the order of §6.4. Without it, records of which
  neither account nor home is left are dropped all the same. The `vwagents` group stays.
- **What is scheduled goes with the account.** `userdel` keeps
  `/var/spool/cron/crontabs/<account>`, the account's jobs in `/var/spool/cron/atjobs` and
  `/var/lib/systemd/linger/<account>` (**UV** for 24.04; the container check prints it). A
  later agent of the same name normally gets the same UID and would run the old one's
  programs. So they are removed once no process of the agent is left to write them again,
  before `userdel`, and also when somebody already deleted the account. `agent.create`
  refuses `exists` when a crontab or linger flag of the new name is there. They are
  unlinked by descriptor rather than with `crontab -r`, `atrm` or `loginctl`: those need
  the account to exist, two of them need packages that may be absent, and an absent
  directory is simply nothing to do. Debian's cron directory is group-writable
  (root:crontab 1730) and at's is daemon's (1770), so these two last directories have an
  opener of their own: root's (or, for at, `daemon`'s) and not a link, never writable by
  others, by the group only with the sticky bit. A crontab must be a regular file of the
  recorded UID; anything else stays and the refusal names the `rm`. `at` jobs are known
  only by their owner's UID, so those of a UID that another account has now are left.
- **Linger.** polkit's default for `set-self-linger` is `yes` as far as we know (**UV**,
  §2 R7), so an agent can switch it on for itself; logind would then start a user
  manager for the next account of that name. Its units need no cleaning: they live in
  the home and in `/run/user/<uid>`, which goes with the manager, and
  `/etc/systemd/user` is root's.
- **Records of accounts somebody else changed.** Deleted by hand: the home still owned
  by the recorded UID goes with `--remove-agent-accounts`. Its UID taken by another
  account: the home is not touched, and the refusal names the `rm` command. Recreated
  with another UID or GID (a boot does that with the drop-in): the account is not
  touched, and the refusal names the `userdel`, `rm` and, for `at` jobs, `find`
  commands. After those, `uninstall --confirm` clears the record, and `agents.prepare`
  sets the rest up again.
- **Removing a home.** Every entry is addressed by descriptor, at most two levels below
  the home, whatever the depth of the tree: subdirectories are moved up and emptied
  there. Links are unlinked, never followed. A mount point is refused, a bind mount of
  the same file system included (`statx`, `STATX_ATTR_MOUNT_ROOT`), and so is a btrfs
  subvolume; the message names the path where the entry is by then. Directories are read
  1024 names at a time; one run looks at 20 million entries at most, and the next one
  goes on.
- **`status` after `uninstall` and `agents.prepare`.** `agents.prepare` gives active
  agents whose account is intact their drop-ins back. A disabled agent needs none:
  one would only make a deleted account again.
- **Package.** `scripts/package-linux-deb.py` takes a second input,
  `--setup-helper`, built by `scripts/build-linux-setup-helper.sh`. It must be a
  regular x86-64 ELF program that carries the marker `vw-setup-helper-release=<V>;`
  its build puts in. `passwd` joins Depends. CI builds the helper in `linux-deb`; the
  release builds it in its own job, `LinuxSetupHelper`, because compiling runs
  dependency build scripts and `LinuxPackage` can mint the attestation token. That job
  gives the program's sha256 as a job output and `LinuxPackage` checks the artifact
  against it before packaging.
- **Polkit messages: one per action, kept.** `auth_admin_keep` is retained per
  action, so one action per verb (`exec.argv1`) would make the wizard ask twice for
  `agents.prepare` and `agent.create`. Whether 24.04 honours `exec.argv1` was
  therefore not tested.

Deviations from §4.5 and §6:

1. `status` does not include the `--check-host` result. §13 keeps provider code out
   of a root program, and `status` may run as root; the companion runs
   `--check-host` itself.
2. The helper does not check for a local active session. Polkit does for pkexec
   (`allow_any` and `allow_inactive` are `no`); someone who may use sudo may use it
   over SSH too.
3. `uninstall` without `--remove-agent-accounts` keeps the receipt (state
   `uninstalled`) while accounts remain. Without it no later run could tell the
   helper's accounts from others, so it could neither remove nor reuse them.
4. `agent.disable` works although a drop-in, or the account's home, shell or
   description, was edited, and reports it: that must not block taking access away. It
   does not end running programs.
5. The operator's tmpfiles drop-in also declares `/run/vaultwarden-access/<uid>`
   (root, 0755), which §6.3 leaves to be created implicitly.
6. Run `uninstall` **before** `apt remove` or `apt purge`: either removes the helper, and
   nothing else removes the accounts. Reinstalling the package brings it back.
7. `userdel` is `/usr/sbin/userdel` (§6.3 first said `/usr/bin`).
8. At most 64 agent accounts are recorded; the receipt is bounded.
9. User-visible before L6, like L2 (§15.2): the helper's sudo commands are in
   `docs/desktop-installation.md`, because the package already ships the program.

- **Tests.** `cargo test -p vw-linux-setup-helper` (macOS and Linux, part of
  `cargo test --workspace`): the whole helper over a temporary root with fake tools,
  §14.1's helper bullet. `scripts/linux-setup-helper-checks.sh`, run by
  `scripts/test-linux-deb.sh` in the container, runs the packaged helper as root with
  the real tools: refusals, prepare, create, repeats, a deleted and recreated account,
  disable, existing account, group and home, a second operator and a second
  administrator, uninstall with and without account removal (a home full of links, a
  running program, a crontab, an `at` job and linger; cron and at are installed there for
  this), and receipt, drop-ins and account across an upgrade, a purge and a
  reinstall (§4.5). Real `pkexec` is refused without a session ("Not authorized") and,
  with a test rule standing in for the password, passes the caller's UID and picks the
  action by path. The container needs `--init`: pkexec refuses children of PID 1.
- **The deep tree.** An earlier version of the deep-directory test failed once in a
  remote `ubuntu:24.04` container for a reason that was not recorded, and left a tree that
  its storage driver could not delete. From the code: the walk has no path buffer,
  recursion or descriptor that grows with the depth. The old test did: it made the tree
  by creating each level inside the last, so its entries had paths beyond `PATH_MAX`,
  which a path-based security module (AppArmor, Docker's default) or a FUSE storage
  driver refuses. That is the likely cause, not a proven one. The unit test stays below
  `PATH_MAX`. A 20,000-level home runs only in GitHub CI's own container
  (`VW_DISPOSABLE_CI`), is built by moving the chain into a new directory, as an agent
  could, and prints the errno if it fails.
- **Verified** (2026-12-20, on macOS). The helper's tests on stable and Rust 1.88,
  clippy for macOS and for `x86_64-unknown-linux-gnu` (compiled, not run), the package
  layout tests and shellcheck. 98 changes that each remove or weaken a guard were tried
  in a private copy, 22 of them for scheduled jobs and their directories: 97 made a test
  fail, and one (a pkexec caller never reaches the sudo-only branch) cannot be reached
  without it either, because such a run has no parsed flags. They cover root and caller
  checks, the recorded operator, whose account it is, what `agent.create` refuses and
  checks afterwards, the removal order and its process check, what is scheduled and
  whose it is, the entry budget and batches, the device comparison for mounts, file
  ownership and links, the tools' environment, output limit, SIGTERM and SIGKILL, the
  resource limits and SIGCHLD. Not removed this way: the Linux-only bind-mount check
  (`is_mount_root`), because nothing here runs it.
- **Verified in CI** (PR #139). The `linux-deb` job built the package with the helper in
  it, installed it in an Ubuntu 24.04 container and ran
  `scripts/linux-setup-helper-checks.sh`: 181 checks pass. They include the real
  `systemd-sysusers`, `systemd-tmpfiles`, `gpasswd`, `usermod`, `userdel`, `groupdel` and
  `getent`, `pkexec` under a test polkit rule, crontabs, `at` jobs and the 20,000-level
  home.
- **Not verified (UV):** a real polkit prompt in a desktop session; a home with a bind
  mount or a btrfs subvolume in it (only the check itself has tests); and the laptop,
  §14.2 items 3 and 4: the password prompts and their retention, the refusal from an SSH
  session, the new login (`relogin_required` turning false) and the provider's socket
  group.

### 15.4 L4 as built (#110)

The wire format is in `docs/companion-protocol.md`, "Pairing mode"; the command is in
`docs/companion-setup.md`, "Pair a companion on another machine". This section has what
§9.3 left open, and where the build differs from it.

**Corrections to §9.3.** Each takes the safer reading.

1. *The code needs fresh randomness from both sides.* §9.3 derives the code from the pin,
   the joiner's key and the invitation id. Somebody who has a stolen invitation knows all
   inputs, and 8 digits are 10^8 values: standing between both ends with a changed
   invitation, they could try keys offline until the code they cause at the provider
   equals the one the real joiner shows. A nonce from one side does not help, because
   whoever speaks last can still search. So the joiner sends a commitment to its nonce
   with `pair_join`, the provider answers with its own nonce, and the joiner opens the
   commitment in every later message. The code covers both nonces. The provider asks the
   owner for the code only after the opening. An attacker now has one blind guess, 1 in
   10^8, for every time the joiner joins. The provider allows one join, but somebody in
   between can drop the joiner's and hope for a better code when it joins again. So the
   companion core refuses an invitation whose code it has shown, for as long as its process
   runs. An app that was restarted does not remember: each restart in which the owner pastes
   the same invitation again gives one more guess, within the invitation's ten minutes. This
   adds no message: the opening travels in `pair_status`.
2. *Two CAs, not one.* §9.3 step 5 returns "the certificate and the server CA". The new
   certificate is signed by the companion (client) CA, so the server CA cannot vouch for
   it. The reply has both. The joiner checks the certificate against the client CA and
   its own key, and the pinned leaf against the server CA for the invitation's host.
   There is no place for intermediate certificates, so the provider refuses to start with a
   server leaf that `server-ca.pem` did not sign itself.
3. *The server CA certificate was not in the state.* `--setup-provider-tls` printed it and
   kept nothing. It now also writes `server-ca.pem` (0600; the CA key is still discarded).
   An identity made before this has no such file; pairing then refuses with exit code 6
   and names the two ways out (`docs/companion-setup.md`).

**Decisions.**

- **Invitation.** Fixed layout, no JSON: pin (32), id (16), secret (32), expiry (8),
  endpoint (the rest). About 145 characters for an IPv4 endpoint. One spelling is
  accepted for each value. There is no checksum: a mistyped character fails as another
  pin, address or secret.
- **The invited host** is the listening address. `--companion-host` names another
  address or a DNS name of the certificate, and is required when listening on every
  address (`0.0.0.0`, `::`). The certificate must name the host, checked before anything
  is printed. A public listening address and port 0 are refused, and the joiner refuses
  an invitation that names either.
- **Before the invitation is printed** the provider also checks that the companion CA's key
  belongs to its certificate and that the registry has room (64 companions, revoked ones
  included), so that these do not fail after the owner typed the code.
- **The lock** is taken before the port is opened and held until the mode ends. A
  running provider is refused with exit code 4 and its state is not touched.
- **Ten minutes** is the whole serving time. Joining and typing end after 9 minutes 30
  seconds, so that an enrollment made at the last moment can still be collected. For both
  ends the monotonic and the wall clock count, whichever is first: the monotonic one may
  stop while the computer sleeps.
- **One code attempt.** Eight digits that are not the code end the mode. A line that is
  not eight digits is not an attempt; the fifth one ends the mode. A line that arrives
  before the code was asked for is dropped and never compared, so that it can be neither
  an attempt nor an early answer; lines still waiting to be read are dropped before the
  question. The twentieth such line ends the mode (`code_not_entered`).
- **How the code is entered.** One line on standard input, the same for a person and the
  wizard: `12345678`, `1234-5678` or `1234 5678`. A terminal also gets hints on standard
  error. The wizard waits for the `code_needed` line. The code is never an argument.
  Closing standard input before the code cancels; after it, nothing more is read.
- **Second join.** Another valid join ends the mode while nothing is enrolled. The same
  join repeated byte for byte is a lost reply and gets the same answer. After the right
  code was typed, another join is only told `already_used`: ending the mode then would
  let a second device hide the first one's enrollment.
- **Failures.** Three wrong proofs that name the invitation's id end the mode, as in #59.
  A message with another id is refused and not counted, so a stranger on the network,
  who does not know the id, cannot end it. One address holds at most three of the eight
  connections. A handshake has three seconds, and with the request five. A stranger with
  several addresses can still occupy all eight, three seconds at a time.
- **Collecting.** The enrollment is durable before the joiner can see it. The joiner
  polls, checks the certificate, asks its owner, stores it, then says `pair_received` and
  the mode ends at once. Without that message it ends 30 seconds after the certificate was
  last sent, or at ten minutes. The last line says `delivery`: `confirmed`, `sent` or `none`. After
  `none` the owner should revoke the fingerprint in the `enrolled` line and pair again;
  after `sent` too, if the companion does not show that it is paired.
- **An enrolling error** can come after the new registry is in place, when its directory
  cannot be flushed. The registry is read again: if the certificate is in it, the pairing
  goes on as enrolled. A power loss at that moment could still bring the old registry back;
  the companion is then refused and has to pair again. If the registry cannot be read, the
  error names the fingerprint to look for.
- **An ended pairing** is still served for up to 3 seconds, until the joiner itself has
  learned why. Before the mode ends, replies that are being written get up to 2 more
  seconds, and count for `delivery`.
- **Signals.** SIGINT, SIGTERM and SIGHUP cancel until issuing starts, which is
  checked again after the right code, and stop the collecting after the enrollment. The
  first one still allows the waiting above; the second ends it. A signal during issuing
  does not cancel it. But a terminal sends Ctrl-C to `openssl` too, and if that stops,
  issuing fails (exit code 1) with nothing enrolled. A kill at any moment leaves either the
  old registry or the complete new one. A kill during issuing can leave a private
  `.companion-issue-*` directory in the state, as `--companion-issue-and-enroll` can; it
  holds the request and the certificate, no key.
- **Exit codes.** 0 paired; 1, 2, 4 and 5 as the other setup modes; 6 the server identity
  cannot be used; 7 ended with nothing enrolled (the last line says why).
- **The companion core** (`companion/rust/src/pairing`). `invitation`, `joiner` and
  `transcript` are pure and build for every target. `client`, `tls` and `certificates`
  need rustls, which phones do not build yet: there `pairing_begin` answers
  `Unavailable`, and M3 only has to move the dependency. The bridge has
  `pairing_inspect`, `pairing_begin`, `pairing_poll`, `pairing_confirm`,
  `pairing_received` and `pairing_discard`; no screen uses them yet. The session
  is not locked during an exchange, so a pairing can be discarded or replaced at any time. An exchange takes at
  most five seconds, and as long as the system needs to look up a DNS name.
- **Another server's answer** (a spoofed name, a stray certificate) is reported as
  `WrongServer` and does not end the pairing on the joiner's side.
- **Clocks.** The certificate is valid from the provider's "now". The joiner accepts one
  that becomes valid within ten minutes of its own clock. A clock that is further behind is
  refused before a code is shown (`Clock`): at the start when the invitation seems good for
  longer than any can be, or else when the provider's first answer says how much time is
  really left.

**What the code cannot show.** An invitation that was replaced as a whole leads the joiner
to another provider, which can show and accept any code by itself, or report an enrollment
before any code was typed. The code protects the provider: nothing is enrolled there. On
the joiner's side only the owner can tell, by the Linux console saying `enrolled`. The core
does not leave this to the screens. After all checks `pairing_poll` answers
`EnrolledUnconfirmed`, which carries no certificate and no provider entry; only
`pairing_confirm` returns them. The L7 screen MUST ask the owner before it calls that, and
call `pairing_discard` when the owner says no.

- **Shared fixture.** `companion/fixtures/pairing-v1.json`, written by
  `companion/fixtures/pairing_v1.py`: a third implementation, so neither side is checked
  against its own output. Both sides compare the invitation, transcript, HMACs, code,
  tokens and messages with it.
- **Tests.** `access::pairing` (the state machine), `adapters::companion_pair` (the mode over
  real TLS on loopback, hostile clients, refusals) and `tests/companion_pair.rs` (the
  process: signals, kill, exit codes) on the provider side; `pairing::*` in the companion
  core. `companion/rust/tests/pairing_provider.rs` runs the core against the real
  provider binary, with SIGTERM and SIGKILL at each stage; CI's `test` job (Ubuntu 24.04,
  stable) builds and runs it.
- **Verified** (2026-12-23, on macOS arm64). Both crates' tests, clippy, the core against the
  real binary, and `flutter analyze` and `flutter test` with the regenerated bindings. The
  core also compiles with its desktop-only part switched off, which stands in for a phone
  build. The guards of this section were removed one at a time, and each time a test
  failed or never ended. No such test covers a thread that cannot be started, a registry
  that cannot be read after an enrolling error, or the wiping of secrets from memory.
- **Not verified (UV):** nothing of this ran on Linux yet; CI is the first run. The real phone
  targets were not built here. Two real machines, a firewall, a DNS name or an IPv6 address
  between them, and a computer that sleeps during a pairing were not tried.

## 16. Owner decisions

The owner accepted every recommendation below on 2026-12-17. Each question keeps its
options, so a later change can see what was weighed.

**Q1. Privileged mechanism.** (a) D-Bus system service with polkit; (b) `pkexec`
of a fixed helper per right group; (c) copyable `sudo` commands only; (d) maintainer
scripts. Trade-offs in §5.2. **Decided: (b), (c) as fallback, (d) only for the
static group.** Reverse: wrap the helper core in a D-Bus service; verbs unchanged.

**Q2. Formats and signing.** (a) plain `.deb` + checksum + Sigstore attestation;
(b) signed apt repository; (c) (a) now, (b) later. Also: `/usr/bin` links vs the
existing home command launcher. **Decided: (c), and `/usr/bin` links for the
package** (the launcher stays for the tarball). Reverse: drop the links; publish
the repository later without changing the package.

**Q3. First distribution and architecture.** The owner's laptop runs **Pop!_OS 24.04**
(owner, 2026-12-17), which is built on Ubuntu 24.04: same archive, kernel 6.8+ and
systemd 255, so the same `.deb` applies. (a) Ubuntu 24.04 and Pop!_OS 24.04, x86_64
only; (b) plus aarch64; (c) plus Fedora `.rpm`. (a) matches the release matrix
(`.github/workflows/release.yml:151`); (b)/(c) need runners and a second test
target. **Decided: (a)**, with CI testing on Ubuntu 24.04 and the real-laptop
checklist (§14.2) run on Pop!_OS 24.04. To confirm on the laptop: the architecture
(`uname -m`), and what Pop!_OS's COSMIC desktop provides where Ubuntu has GNOME: a
polkit authentication agent for the `pkexec` prompt and a Secret Service keyring
(**UV**). Reverse: add matrix rows.

**Q4. Where the code lives.** (a) root-owned in `/usr/lib` (provider change §4.3);
(b) keep the user-owned home bundle (no provider change; the package would only
carry the helper and policy). (a) protects the files from same-UID writes and gives
dpkg upgrades; (b) changes nothing in the provider. **Decided: (a).** Reverse: the
provider still accepts a user-owned helper; point the unit back at the home bundle.

**Q5. Linux human transport.** (a) companion mode only (Mac + Linux companion,
password approval locally); (b) browser UI mode (needs the CA-trust step, no Mac
approval: the flags conflict); (c) a provider change allowing both at once.
**Decided: (a)**, since the Mac must approve. Reverse: (b) needs only the drop-in
flags; (c) is a separate provider change.

**Q6. Agent accounts.** (a) `sysusers.d`/`tmpfiles.d` drop-ins (declarative,
reproducible, one receipt); (b) `useradd`/`groupadd` calls (familiar, imperative,
harder to audit and undo). Also the home location (`/var/lib/vaultwarden-access/agents/<name>`)
and the `vwagent-` prefix. **Decided: (a).** Reverse: the receipt lists accounts
either way; a later helper can switch tools.

**Q7. Pairing.** (a) offline pairing mode with Keychain key, invitation and
comparison code; (b) a PKCS#12 bundle transported to the Mac; (c) manual. And the
invitation's transport: copy over an SSH session, a QR read by the Mac, or typed.
**Decided: (a), with copy over an existing SSH session as the documented path and a
large-text display as the other.** Reverse: (b) reuses the existing PKCS#12 import.

**Q8. SAN policy for the companion scope.** (a) private IPs + any owner-typed DNS
name; (b) private IPs + only `.local`/`.home.arpa`/`.internal`; (c) any IP. (c)
invites public exposure, which v1 excludes. **Decided: (a).** Reverse: tighten the
validator; existing certificates keep working until renewal.

**Q9. Multi-provider scope.** (a) a merged inbox, up to 4 providers; (b) a
provider switcher, one visible at a time; (c) exactly two (this Mac + one paired).
(b) risks missed requests; (c) blocks a second Linux host. **Decided: (a).**
Reverse: the storage holds a list either way; the UI can switch.

**Q10. Upgrade with a running provider.** (a) versioned directories: an old
provider fails closed until restarted, the companion asks for the restart; (b) one
path: no failure, but a new helper under an old provider. **Decided: (a).** Reverse:
drop `<V>` from the paths.

**Q11. Linger.** (a) off by default, offered with the caveat that a locked keyring
stops an unattended start; (b) on by default. **Decided: (a).** Reverse:
`loginctl disable-linger`.

Not verified, to check before the phase that depends on it: §8.1 (Linux companion on
hardware), §10.2 (Flutter Mac→Linux, Touch ID v2 against Linux), §4.5
(`current_exe` of a deleted file), §6.2 (pkexec retention, `exec.argv1`), §6.5 (user
manager groups), §4.6 (distribution versions), §2 R3/R7 (Ubuntu home mode, self-linger).
