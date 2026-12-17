# macOS setup helper and signed `.pkg` (design)

Status: **design accepted (2026-12-08); P1 implemented (the signed pkg, §3.6), P2 implemented (the helper skeleton, §3.7), P3 implemented (the installer port and the first verbs, §3.8), P4 implemented (the provider TLS modes and the credential verbs, §3.9), P5 implemented (the companion wizard, §3.10), P6 implemented (the `uninstall` and `rollback` CLI, pkg-first docs, §3.11); real-Mac item 10 not yet run.** Issues: #107 (guided setup, macOS),
#105 (signed `.pkg`). Related: #59 (enrollment), #108/#109 (local Vaultwarden),
#110/#111 (Linux/Windows siblings). Owner decision 2026-12-08 on #107: option (a),
a root helper installed by the pkg; option (c), the copyable command, is the fallback.

Conventions. `file:line` references are to `main` at `a3d1289` (PR #106 merged).
**TV** marks an Apple-platform claim that could not be checked on this machine
and must be **verified on device** (macOS 27, Apple Silicon) before the phase
that relies on it is merged. Apple URLs are cited where a claim depends on them.

## 1. Problem and goals

Today a user installs the native provider by hand: a root-owned copy of the
installer made with `git archive` (`docs/desktop-installation.md:383-391`), a
hand-written plan with free IDs and GeneratedUIDs, `sudo /usr/bin/python3 -I …
install --expect-plan-sha256 … --team-id 9884BZY594`, then about seven manual
steps in `docs/macos-setup.md` (TLS at `:75-107`, `backend.json` at `:109-146`,
the client secret at `:148-172`, offline companion enrollment at `:195-210`, start
at `:212-223`, the companion import at `:225-238`). The installer itself prints
these steps (`scripts/macos-provider-install.py:1158-1194`).

Goals:

- **G1.** One admin prompt from macOS Installer for the code (the pkg). After that,
  everything happens in the companion wizard, with an admin prompt for each
  privileged step.
- **G2.** Keep the trust split: the companion approves, the provider enforces, and
  the companion never installs or replaces provider code
  (`docs/desktop-installation.md:25`, "the app itself installs nothing").
- **G3.** Every privileged action is a fixed, reviewable verb with typed inputs. There
  is no shell, no caller-chosen path, and no secret in argv or logs.
- **G4.** Keep the installer's reviewed invariants: the receipt, exact memberships,
  GeneratedUID-first account creation (`scripts/macos-provider-install.py:912-925`),
  tombstones (`:849-850`, `:1556`), and the credential start gate (`:1092`, `:1300-1311`).

Non-goals: agent accounts and operation/image policy (`docs/macos-setup.md` §8-9)
stay manual for now. Intel Macs are out of scope (`docs/desktop-installation.md:15-17`).

## 2. Decisions at a glance

| # | Decision | Section |
|---|---|---|
| D1 | A pkg-installed LaunchDaemon for the helper, not SMAppService | §4 |
| D2 | The pkg installs **code only**; accounts are created by the wizard's first helper verb, with the verified XPC caller as the operator | §3.3 |
| D3 | The helper is a Swift executable. The plan/receipt logic is ported from Python, keeping receipt schema 2 and the GeneratedUID-first rule | §3.4 |
| D4 | The Mach service name is a child of a team-prefixed app group the companion claims; the temporary exception is the fallback | §5.2 |
| D5 | The caller is checked with a code-signing requirement evaluated on the audit token (`NSXPCListener.setConnectionCodeSigningRequirement`) | §5.1 |
| D6 | The app makes a rightless `AuthorizationRef` and sends its external form; the helper calls `AuthorizationCopyRights` per verb, and that call prompts | §6 |
| D7 | TLS CAs and the provider's server identity are created **as the provider account, inside state/**. The companion key never leaves the companion: the helper enrolls a certificate issued for the companion's CSR | §7 |
| D8 | Secrets reach the provider only through a pipe file descriptor, read by the provider binary's existing stdin path | §7 |
| D9 | The fallback is the same helper binary in CLI mode under `sudo`, so commands and verbs are identical | §9 |

## 3. Packaging and signing (#105)

### 3.1 Contents

A flat product archive, `vaultwarden-access-<V>.pkg`, built by `productbuild`
from one component package (identifier `com.cantolla.vaultwarden-access.pkg`).

| Payload path | Owner/mode | What |
|---|---|---|
| `/Library/VaultwardenAccess/versions/<V>/vaultwarden-accessd`, `vw-access` | root:wheel 0755, dir 0755 | provider binaries of release V; today copied from the app's `Contents/Helpers` (`scripts/macos-provider-plan.py:55`, `:361-379`) |
| `/Library/VaultwardenAccess/libexec/<V>/vw-setup-helper` | root:wheel 0755 | the helper (Swift, arm64) |
| `/Library/VaultwardenAccess/libexec/<V>/templates/…` | root:wheel 0644 | `packaging/macos/native/*.in`, unchanged |
| `/Library/LaunchDaemons/com.cantolla.vaultwarden-access.setup-helper.plist` | root:wheel 0644 | helper daemon (§4.2) |
| `/Library/VaultwardenAccess/libexec/current` | symlink, root | points to `<V>`; the helper plist names it |

The provider plist `com.cantolla.vaultwarden-accessd.plist` is **not** a pkg
payload. It is resolved from the template with the plan's UIDs/GIDs
(`packaging/macos/native/com.cantolla.vaultwarden-accessd.plist.in:5-18`), so the
helper writes it when the accounts exist (§3.3), as the installer does today
(`scripts/macos-provider-install.py:1269-1272`). A versioned payload means an
upgrade adds `versions/<V+1>/` beside the old one, which `rollback` needs
(`command_rollback`, `:1391`).

Scripts. `preinstall` refuses a downgrade (§10.4) and an x86_64 host.
`postinstall` runs `vw-setup-helper --pkg-postinstall` (one-shot, not via XPC),
which:

1. checks code trust on its own tree, as `check_code_trust` does (`:88-113`);
2. registers the Authorization rights (§6.2);
3. if no receipt exists, stops there: accounts wait for the wizard (D2);
4. if a receipt exists, runs the **upgrade** logic (`command_upgrade`, `:1360`) to
   the new version. It verifies the new binaries against the pkg's
   `payload-manifest.json` and the team requirement, closes admission, boots out,
   switches, and starts only if `credential_status` passes (`:1092`). The
   `--acknowledge-active-work` gate (`:1294-1297`, `:1361`) becomes a sentence in the
   installer's ReadMe ("upgrading stops the service; work in progress keeps
   running"). See Q4;
5. `launchctl bootstrap system` the helper plist, or `kickstart -k` it if it is
   already loaded.

### 3.2 Signing and notarization (team 9884BZY594)

- `vw-setup-helper`: Developer ID **Application**, hardened runtime, secure
  timestamp, identifier `dev.vaultwarden.setup-helper` (the existing
  `dev.vaultwarden.<name>` scheme, `docs/desktop-installation.md:151`), no
  entitlements. Its `Info.plist` is embedded (`-sectcreate __TEXT __info_plist`)
  so `CFBundleVersion` exists for §10.4.
- Provider binaries: re-verified, not re-signed. They are the same Developer ID
  binaries as the app's `Contents/Helpers` from the same release job
  (`scripts/macos-release-signing.py`).
- The pkg: `productbuild --sign "Developer ID Installer: Sixto Cantolla
  (9884BZY594)"`, then `xcrun notarytool submit --wait`, `xcrun stapler staple`,
  and `spctl --assess --type install` must say `Notarized Developer ID`. This needs
  a **Developer ID Installer** certificate and two release secrets
  (`MACOS_DEVELOPER_ID_INSTALLER_P12_BASE64`/`_PASSWORD`, beside the existing ones
  at `.github/workflows/release.yml:181-186`). The notary key is reused.
- The release publishes the pkg next to `companion-macos-arm64-notarized.tar.gz`,
  with its hash in `SHA256SUMS.txt`. The development build makes no pkg: an ad hoc
  pkg cannot be installed through Gatekeeper, and a development helper would accept
  ad hoc callers (Q6).

### 3.3 Who is the operator (D2)

The operator's UID and GeneratedUID are part of the installed identity: they are
baked into `native-identities.json` (`packaging/macos/native/native-identities.json.in:4-5`,
`scripts/macos-provider-plan.py:228-229`) and into the receipt's `inputs`, and
"identity changes are not supported" (`scripts/macos-provider-install.py:1232`).
The provider grants the human socket to that one UID (`src/adapters/human_socket.rs:345-350`, `:646-648`)
and makes it the store administrator (`src/access/provider_store.rs:348`). A pkg
postinstall runs as root with no reliable operator: the console user may be
someone else, a remote-management install has none, and `$USER` is root.

So the pkg installs code only. The wizard's `provider.setup` verb creates the
accounts and the layout with **operator = the XPC caller's audit-token UID**,
after the admin prompt. The operator never types their UID and cannot name
another user. This also answers #105's open question "Identities": the receipt
(`/Library/VaultwardenAccess/installer-receipt.json`, `:159`) is the single
source on upgrade, and IDs are chosen once, by the helper.

### 3.4 Reuse of the plan/receipt installer (D3)

The installer is the reviewed reference, but it cannot run from a pkg as it is:

- It needs `/usr/bin/python3` (`scripts/macos-provider-install.py:31-33`). On a
  Mac without the Command Line Tools that is the stub that offers to install
  them (**TV** on macOS 27), so a postinstall or a root daemon cannot depend on it.
- It takes a plan directory and bundle that the operator reviewed
  (`--plan/--bundle/--expect-plan-sha256`, `:1704-1709`). In the pkg, the reviewed
  artifact is the signed pkg itself.

Port to Swift inside the helper, module by module, keeping the data formats and
the checks:

| Python (kept as reference until retired) | Helper |
|---|---|
| `macos-provider-plan.py` `validate_inputs`, `resolve_plist`, `resolve_identities` (`:122-250`) | `Plan` with identical outputs (byte-identical plist and identities for the same inputs: a golden test runs both) |
| ID choice: manual today | `Plan.choose()`: the lowest free UID/GID in 400-499 (provider, groups), skipping `WELL_KNOWN_NAMES` (`:73-76`); GeneratedUIDs from `uuidgen`-equivalent `SecRandomCopyBytes`; refuses UUIDs in tombstones |
| `account_actions`/`apply_accounts` (`:815-990`) | same order. **The user record is created with its GeneratedUID in the first `dscl` call** (`:918-920`); a half-created record with a foreign GeneratedUID is refused with the delete remedy (`:852-858`) |
| receipt schema 2 (`:162`, `:1196-1201`) | the same JSON. A receipt written by the Python installer is adopted unchanged, so manual installs upgrade through the pkg |
| `install_version`, `credential_status`, start/stop (`:498-538`, `:992`, `:1092`) | same checks; `launchctl` with the same fixed argv |
| `designated_requirement` (`:715`) | same requirement text for the provider binaries |
| `uninstall` (`:1493`) | **not** a helper verb (§8.3); shipped as `vw-setup-helper uninstall` CLI mode under `sudo` only |

The Python installer stays the documented manual path until the helper has
passed the real-Mac checklist (§11.2; this line said §12.2) once. Then it is
retired in a separate PR (Q3). P6 made the docs pkg-first and labels the Python
installer the manual, advanced fallback (§3.11); it is not removed yet.

### 3.5 Upgrade and uninstall

- **Upgrade:** install the new pkg (one Installer prompt). postinstall step 4
  switches versions. The helper's own upgrade is the `kickstart -k`. Old helper
  versions under `libexec/` are pruned, keeping the previous one for rollback.
- **Rollback:** `sudo vw-setup-helper rollback --to-version X` (CLI only),
  equivalent to `command_rollback`. It is not offered in the wizard.
- **Uninstall:** `sudo /Library/VaultwardenAccess/libexec/current/vw-setup-helper
  uninstall [--purge [--remove-accounts]]`, the same semantics as the installer
  (`docs/desktop-installation.md:505`). It also boots out and removes the helper
  plist, then runs `pkgutil --forget com.cantolla.vaultwarden-access.pkg`. The
  companion shows this command and never runs it.

### 3.6 P1 as built (#105)

P1 ships the pkg with the **Python** installer and no helper. Where it departs
from §3.1, the reason is the installer as it is today:

- **The provider payload is not `versions/<V>`.** The pkg puts the binaries in a
  bundle-shaped directory, `/usr/local/libexec/vw-provider-installer/provider/<V>/`
  (`Contents/Helpers/{vaultwarden-accessd,vw-access}` and a
  `Contents/Resources/bundle.json` with their hashes), which `--bundle` of
  `macos-provider-plan.py` and `macos-provider-install.py` reads unchanged
  (`check_bundle`, `scripts/macos-provider-plan.py:361-378`). Placing files in
  `/Library/VaultwardenAccess/versions/<V>/` would break the installer:
  `install_version` refuses an existing version directory that differs from the
  plan, and a pkg cannot write the resolved plist copy that directory must hold
  (it depends on the plan's IDs), so `install` and `upgrade` would refuse
  (`verify_version` and `install_version`, `scripts/macos-provider-install.py:958-1003`). And a pkg's
  Bom sets ownership and modes on every directory it lists
  (`overwrite-permissions="true"` in `PackageInfo`): re-installing a pkg would
  re-mode an active `versions/<V>` (the installer requires `0555`). `versions/<V>`
  stays installer-created; P3's helper, which writes the plist itself, may revisit
  this.
- **Install location.** One component, `com.cantolla.vaultwarden-access.pkg`,
  installs `/usr/local/libexec/vw-provider-installer` (the path the manual flow
  already used): `scripts/`, `packaging/macos/native/` from `git ls-tree` of the
  release commit (what `git archive` gave), `provider/<V>/` and `VERSION`. All
  `root:wheel`, `0755`/`0644`, no group/other write. Nothing under `/Library` and
  no LaunchDaemon is in the payload.
- **Scripts.** `preinstall` refuses a non-arm64 host and an installed `VERSION`
  newer than the pkg (§10.4, against the installer copy's version since there is
  no helper yet). `postinstall` removes inherited ACLs inside its own directory,
  then verifies the directory and every ancestor as the installer's code-trust
  check will (root owner, no group/other write, no ACL, no symbolic link) and
  fails the installation otherwise. It creates no account and starts, stops or
  loads no service. Both are POSIX `sh` (no `/usr/bin/python3`, §3.4).
- **Build.** `scripts/macos-provider-pkg.py build` (unsigned locally) and
  `release` (CI: from `companion-macos-arm64-notarized.tar.gz`, signed with
  `MACOS_INSTALLER_SIGNING_IDENTITY`, notarized with the existing API key, stapled,
  then `stapler validate`, `pkgutil --check-signature` and `spctl -a -vv -t
  install`). The provider binaries must be the Developer ID binaries of team
  9884BZY594 from the app built at the same commit as the installer sources. The
  payload's `Bom` and `Payload` are byte-reproducible for the same inputs (file
  times are the commit time); the xar container stamps its own time. A build host
  whose files carry extended attributes (`com.apple.provenance` in a sandboxed
  shell) gets AppleDouble `._` entries in the payload; the build reports them and
  `ditto -x` folds them back, as Installer does (**TV** for Installer itself).
- **Secrets.** `MACOS_DEVELOPER_ID_INSTALLER_P12_BASE64` and
  `MACOS_DEVELOPER_ID_INSTALLER_P12_PASSWORD` (`docs/desktop-installation.md`,
  "Release workflow secrets"). With `MACOS_REQUIRE_DEVELOPER_ID=true` a release
  fails until both exist.
- **Minimum macOS** in the Distribution: 14.0 (Q7).

### 3.7 P2 as built (#107)

P2 ships the helper skeleton: `macos-setup-helper/`, a Swift package (macOS 14,
Q7) with `SetupHelperCore` (every decision, tested with fakes), `vw-setup-helper`
(the binding to XPC, Security.framework and os_log) and `vw-setup-probe` (a
client for the owner's [device checks](../macos-setup-helper-device-checks.md),
§11.2 items 2-4). Where the design left a choice open:

- **Package.** A second component, `com.cantolla.vaultwarden-access.setup-helper.pkg`,
  install location `/Library`, placed **before** the installer component:
  `VaultwardenAccess/libexec/<V>/vw-setup-helper` and the §4.2 plist. Its Bom
  directories (`/Library`, `LaunchDaemons`, `VaultwardenAccess`, `libexec`) are
  `root:wheel 0755`, what macOS and the installer already use. It has no
  postinstall of its own and shares the preinstall (run twice, idempotent), which
  now also refuses a newer installed helper (`libexec/current`, §10.4). The
  installer component's postinstall finishes both: the same code-trust checks on
  the helper tree and plist, then `libexec/current` → `<V>` (a link the script
  makes, not a payload entry), `vw-setup-helper --pkg-postinstall`, then
  `launchctl bootstrap`, or `kickstart -k` when loaded. A failed rights
  registration fails the installation; a read-back that differs, or a launchctl
  failure, only warns (the helper then refuses guarded verbs `rights_tampered`,
  or is absent and the companion falls back, §9).
  Old `libexec/<V>` directories are not pruned yet (P3). The helper's version is
  `Cargo.toml`'s, embedded with its Info.plist by `scripts/build-setup-helper.sh`.
- **Verbs.** The closed list holds every §7 verb with its §6.2 right; only
  `status` runs. Every other verb is authorized with its right (so item 3 can be
  checked against the real rights) and then refused `not_implemented`; its exact
  schema arrives with it (P3/P4), and until then only "a JSON object ≤ 16 KiB"
  is checked. `status` requires exactly `{}`. A secret fd is never read: it is
  closed, and refused (`invalid_request`) on a verb that takes none.
- **Refusal classes.** Added to §8: `caller_refused` (the per-message re-check or
  the console-session check failed; the connection is then invalidated),
  `denied` (authd refused the credentials) and `not_implemented`.
- **`hello`** checks only the code identity (requirement, team, identifier), not
  the version floor or the session, so an old or remote companion can still read
  the versions; a failure invalidates the connection without a reply. Every
  `call` checks everything.
- **Caller checks.** The audit token comes from `NSXPCConnection`'s `auditToken`
  (KVC; **TV**, §5.1). The console-session check is: the caller's audit session
  (`SessionGetInfo` on `audit_token_to_asid`) has graphic access and is not
  remote, and the console user (`SCDynamicStoreCopyConsoleUser`) is the caller's
  euid (**TV**). `MIN_COMPANION_VERSION` is `0.1.0`, the current companion; P5
  raises it to the first companion with the wizard.
- **Rights.** Prompt texts: "Vaultwarden Access wants to create its service
  accounts." (provision), "… install its keys and credentials." (credentials),
  "… start its service." (service), "… stop its service, replace its keys or grant
  device management." (disruptive). At start the helper reads the four rights back; a missing
  or different one (class, group, shared, timeout or prompt) refuses every
  guarded verb `rights_tampered`, while `hello` and `status` still answer.
- **`status`** reports the helper and protocol versions, the implemented verbs
  and the receipt (`absent`/`present`/`unreadable`, schema, status, active and
  previous version, `operator_is_caller`). Accounts, memberships, sockets,
  credential files and launchd state come with the P3 port.
- **`busy`.** Calls run off the connection's queue, so a second call on the same
  connection is refused `busy` rather than queued. The `/Library` installer
  `flock` is not taken: no P2 verb writes.
- **Logging.** The log record has no field for request content at all (stronger
  than `%{private}`); unknown verb strings are logged as `unknown`.
- Not in P2: the CLI mode (§9), the installer port, every mutating verb, the
  companion side (entitlement, XPC client, wizard).

### 3.8 P3 as built (#107)

P3 ports the installer to Swift (Q3) and makes the helper carry out
`provider.setup`, `operator.add`, `service.start` and `service.stop` over XPC and
in the CLI mode (§9), plus the postinstall upgrade (§3.1 step 4). The port lives
in `SetupHelperCore/Install/`, one concern per file (plan values, template
resolution, receipt, directory service, accounts, versions, credentials, launchd,
status, ID choice, the verbs). Where the design left a choice open, or was wrong:

- **Where the binaries come from (correction).** §3.4 and §7 say the active
  version comes "from the pkg's `versions/<V>`". The pkg does not place
  `versions/<V>` (§3.6): it places the provider bundle at
  `/usr/local/libexec/vw-provider-installer/provider/<V>`. The helper reads that
  copy exactly as `check_bundle` reads a `--bundle`: `bundle.json` (macOS, arm64,
  protected provider, `cli_version` = the helper's version), each binary's
  sha256, one hard link, the bytes hashed are the bytes written. Every file and
  ancestor of that copy must be root-owned, without group/other write, ACL or
  symbolic link (`check_code_trust`). `versions/<V>` is then made by the helper,
  as by `install_version`: staging, verification, rename.
- **No plan directory.** The plan values come from `Plan.choose()` (first
  install) or from the receipt (every later run); the two templates are compiled
  into the signed helper, and a test keeps them byte-identical to
  `packaging/macos/native/*.in`. The plan digest pin is replaced by the pkg's
  signature (§3.4).
- **`Plan.choose()`.** Names are fixed: `_vwaccess` (account and primary group),
  `_vwhuman`, `_vwagent`. The provider UID is the lowest number in 400-499 free
  both as a UID and as a GID, and its primary GID equals it; the human and agent
  GIDs are the lowest free GIDs left in 400-499. The provider's GeneratedUID is 16
  bytes from `SecRandomCopyBytes` (version 4 layout), drawn again (at most 8
  times) when an account or a tombstone already uses it. The operator is the
  caller: the audit token's UID over XPC, `SUDO_UID` in the CLI, with its
  GeneratedUID read from the directory. With a receipt, its identity is reused
  (re-run = repair); a caller who is not its operator is refused
  `operator_mismatch`.
- **Signature policy.** Always the release team (`9884BZY594`). Ad hoc
  development builds keep using the Python installer with
  `--allow-development-signature`.
- **Requests.** `provider.setup` accepts exactly `{"agent_account": false}`
  (`true` is `invalid_request`: agent accounts stay manual, §1). `service.stop`
  accepts exactly `{"acknowledge_active_work": true}`. `operator.add` and
  `service.start` accept exactly `{}`.
- **Refusals.** Two classes are added: `not_installed` (no installed receipt)
  and `credentials_incomplete` (`service.start` before the state files, the
  stored secret and the enrolled companion verify). An existing identity or
  version that differs is `exists`, an operator problem is `operator_mismatch`,
  the installer lock is `busy`, and every other installer refusal is `internal`.
  The reply carries only the class. The installer's message (account names,
  paths, versions, never request content) goes to os_log and, in the CLI, to
  stderr. `relogin_required` is a success field, not a refusal: the membership
  change succeeded.
- **The verbs** are the installer's commands with the same checks and the same
  order of tool calls: `provider.setup` is `install --no-start` (accounts with the
  GeneratedUID in the first `dscl` call, layout, version, identities, provider
  plist, admission closed; a provider that is already loaded is left running);
  `operator.add` is the membership part of `apply_accounts`, for the receipt's
  operator only (UID and GeneratedUID); `service.start` is `start`; and
  `service.stop` is `stop` (admission closed, `bootout`; released programs keep
  running, `AbandonProcessGroup`).
- **Postinstall upgrade, Q4 (a).** With an installed receipt whose active version
  is not the pkg's, `--pkg-postinstall` runs `upgrade` with
  `--acknowledge-active-work`: it stops the provider, switches, and starts it again
  when the credentials verify, as the ReadMe now says. Without a receipt it does
  nothing (D2: no account before the wizard). At the same version it only finishes
  an interrupted switch. A pkg older than the active provider is refused (§10.4;
  the preinstall already refuses an older pkg than the installed copy). The
  helper exits 3 when the rights are registered but the upgrade did not complete;
  the shell postinstall then still loads the helper (so `status` can explain) and
  exits 1, so Installer reports the failure. The task brief for P3 described Q4
  (a) as "refuse an upgrade while the provider has active work". The design's P1
  finding (§13) is what was built: there is no way to see active work from
  outside the provider, so the upgrade stops the provider unconditionally and the
  ReadMe says so before installing.
- **Pruning (§3.5).** After the rights, the postinstall removes older helper
  versions under `libexec/`, keeping this version and the newest older one.
  Removal opens every directory with no-follow. `current`, links, unknown names
  and newer versions are never removed.
- **Lock.** Every mutating verb, over XPC or from the CLI, takes the installer's
  non-blocking `flock` on `/Library`, so the helper and the Python installer
  exclude each other.
- **CLI mode (§9).** `vw-setup-helper provider.setup | operator.add |
  service.start | service.stop --acknowledge-active-work | status`. A mutating
  verb needs both the real and the effective UID to be 0, and a numeric, non-zero
  `SUDO_UID` (that account is the operator). `status` runs without root (what root
  alone can read is reported as unreadable). The exit codes are 0 (done), 1
  (`status`: not installed or problems), 2 (refused: `vw-setup-helper: <class>:
  <message>` on stderr) and 64 (usage). The binary has no test seams; the tests
  drive `CLI.run` with an injected context.
- **`status`** keeps P2's body and adds `installation`: the installer's status as
  data (receipt, accounts and memberships, version checks, identities and plist
  copies, credential files by path only, sockets, launchd state, problems).
- **Not ported in P3:** dry run, `--adopt-existing-accounts`, `rollback` and
  `uninstall` (ported in P6 as root CLI modes, §3.11), the plan generator's CLI,
  and agent accounts. Still not ported after P6: dry run,
  `--adopt-existing-accounts`, the plan generator's CLI, agent accounts, and
  the Python installer's own `upgrade`/`start`/`stop` commands (the pkg's
  postinstall and `service.start`/`service.stop` cover them).
- **Parity, not a second reference.** `scripts/test-macos-installer-parity.py`
  runs each scenario twice over temporary roots with the fake tools of
  `scripts/test-macos-provider-install.py` (imported, not copied): once with the
  Python installer, once with the Swift core through the test-only
  `InstallerParityDriver` target (not a product, never shipped). It compares the
  mutating `dscl`/`dseditgroup`/`launchctl` calls in order, the users, groups and
  launchd state, and the tree (mode, owner, sha256 of every file, so the receipt,
  identities and plist match byte for byte). The scenarios mix the two (a receipt
  written by one and continued by the other) and add checks of the Swift-only
  paths (`operator.add`, the postinstall decisions, `busy`). The Python installer
  and its tests are unchanged. The installer stays the reference until the
  helper passes the device checks (items 5 and 7:
  [device checks](../macos-setup-helper-device-checks.md#4-item-5-providersetup-on-macos-27)).

### 3.9 P4 as built (#107, #59)

P4 adds the two provider modes of §7.1 and the five credential verbs, over XPC and
in the CLI mode. The companion does not call them yet (P5), so nothing changes for
a user. Provider side: `src/adapters/provider_tls.rs`, `companion_issue.rs`,
`csr.rs`, `provider_setup.rs` and `src/bin/vaultwarden_accessd_parts/setup_modes.rs`.
Helper side: `SetupHelperCore/CredentialRequests.swift` (schemas),
`CLIRequests.swift` (CLI flags), `Install/CredentialVerbs.swift` (the verbs),
`Install/CredentialHost.swift` (the installation they touch),
`Install/ProviderRunner.swift` and the C target `CProviderSpawn` (the spawn). Each
decision below gives the context, the options, the choice and the reason.

- **D1. Where the keys are made.** Context: §7.1 asks for provider-made keys.
  Options: (a) reuse `setup_tools::tls_bundle` as is, writing into a scratch
  directory and copying; (b) a provider mode that writes straight into state.
  Choice: (b). `vaultwarden-accessd --setup-provider-tls` runs openssl
  (`/usr/bin/openssl`, the same steps and `CA_CONFIG` as `tls_bundle`, now shared
  through `run_openssl`) in a 0700 scratch directory inside state, then installs
  `provider-key.pem`, `provider-cert.pem`, `companion-ca.key` and
  `companion-ca.pem` (0600, fsync, rename). The server CA key stays in the scratch
  directory, which is removed: it never reaches state. Reason: no key ever exists
  outside the provider's state, and the files are owned by the provider because
  the provider wrote them. `vw-access setup tls` is unchanged.
- **D2. `tls.create` and existing files.** Without `replace` the mode refuses
  `exists` when any of the four files is present. With `replace` it issues a new
  server CA and leaf and keeps an existing companion CA (pem and key), so enrolled
  companions keep working; the companion then pins the new `server_ca_der`. A
  companion CA whose pem was removed is made again. Options considered: replacing
  everything (would orphan every enrolled companion), or a separate verb for the
  companion CA (not needed until revocation exists). Validity: the leaf takes
  `days` (1-825, CLI default 397); the CAs get 3650 days.
- **D3. Where the CSR is checked.** Context: §7 puts CSR validation on the verb.
  Options: parse the CSR in the root helper, or in the provider running
  unprivileged. Choice: the provider (`csr.rs`, a strict DER reader over `ring`,
  which is already a dependency: RSA-3072 or P-256, one CN of 1-64 printable
  characters, no attributes, so no requested extensions, and the signature
  verifies). The helper checks only canonical base64, at most 8 KiB, and the label.
  Reason: the smallest root-side parser. The issued leaf has `CA:FALSE`,
  `digitalSignature`, `clientAuth` and 825 days; it is enrolled through the same
  code as `--companion-enroll-cert` (`enroll_stopped`) and is never an
  administrator.
- **D4. The modes' contract.** Both modes print one JSON line on success and exit
  2 (invalid request), 3 (exists), 4 (the provider is running: the state lock is
  held), 5 (no companion CA key) or 1 (anything else). The helper maps them to
  `invalid_request`, `exists`, `service_running`, `credentials_incomplete` and
  `internal`. A refusal's message (os_log `detail`, CLI stderr) names the program,
  the mode and the exit code only; the child's stdout and stderr are never logged,
  since they could echo request content.
- **D5. Spawning as the provider (§7).** `posix_spawn` cannot change the UID and
  Swift cannot fork, so a 40-line C target does fork, then in the child only
  async-signal-safe calls: the three descriptors moved into 0-2, every other
  descriptor closed, `setgroups` (the account's groups, from `getgrouplist`
  before the fork, at most 16), `setgid`, `setuid`, a check that root cannot be
  regained, `chdir("/")`, `umask(077)`, `execve` with `TOOL_ENV` and no PATH
  lookup. A child that fails any step exits 127 before running anything. Not root
  (tests), it runs only as the caller's own UID. Stdout is a pipe bounded at
  64 KiB; stderr is the helper's own (`/dev/null` for the LaunchDaemon, the
  operator's terminal in the CLI); 120 s, then `SIGKILL`. Before every spawn the
  active version is re-verified (`verifyVersion`: hashes against the receipt and
  `codesign` against the recorded team). The version directory is root-owned
  0555, so only root could swap a binary between the check and the exec.
- **D6. Every P4 verb needs a stopped provider.** §7 says so for
  `companion.enroll`. Options: only where the provider's own lock demands it, or
  for all five. Choice: all five refuse `service_running` while launchd has the
  provider loaded, before anything is spawned. Reason: one rule; the provider's
  offline modes take its state lock anyway, and in the wizard the service is
  stopped until `service.start` (provider.setup leaves it disabled). Every verb
  holds the installer lock.
- **D7. `backend.install` (correction of the staging path).** The fields go to
  `vw-access setup backend-json --cli-config /dev/stdin --kdf pbkdf2
  --kdf-iterations N --out <state>/.backend.json.staged` on stdin, never in argv
  (§7 said `--server …` flags; they are not secrets, but argv is visible to every
  process). The provider writes the staged file (0600, its own validation), the
  helper renames it with `RENAME_EXCL` to `backend.json` and checks it against the
  plan. A stale staged file is removed first (no-follow). The same fields again
  reply `unchanged`; different fields refuse `exists` (no replace in P4; P5 may
  add one with `disruptive`). The helper's schema is stricter than the provider's:
  `kdf` exactly `pbkdf2`, iterations 100000-2000000, `org_keys` at most 32
  entries of hex/dash ids. A provider refusal is `invalid_request`. The CLI has no
  `org_keys` flag (the companion sends them; the manual path keeps
  `vw-access setup backend-json`).
- **D8. `secret.store`.** The descriptor is the child's stdin; the helper never
  reads it, and the session closes it after the call whatever the outcome. The
  CLI hands over its own stdin, so a terminal gets the provider's no-echo prompt
  and a pipe works as in `docs/macos-setup.md`. Afterwards the helper checks the
  record as `credential_status` does (`state/secrets` 0700, the record 0600,
  provider-owned). A request without a descriptor is `invalid_request`.
- **D9. `companion.enroll`.** The CSR goes on stdin, the label in argv
  (`--companion-label`; it is not a secret and the provider checks it again). The
  helper checks that the returned `fingerprint_sha256` is the SHA-256 of the
  returned `certificate_der`. Result: both, and `administrator: false`.
- **D10. `companion.grant-admin`.** `--companion-list` first; a fingerprint that
  is not enrolled is `invalid_request` and nothing is granted. Then
  `--companion-grant-admin`. The right is `disruptive` (timeout 0, §6.2).
- **D11. Rights and decoding order.** Every request is decoded against its exact
  schema before any prompt, so a malformed request never prompts. `tls.create`
  with `replace` asks `credentials`, then `disruptive` (two authd calls; the
  first refusal stops). The session hands each verb a typed request
  (`VerbRequest`).
- **D12. Finding: a never-started state root.** The installer creates `state/`
  empty; the provider's lock and state file were made only by its first start,
  so an offline mode before the first start had no lock to take. The setup modes
  now initialise an existing empty root the way the first start would
  (`initialize_existing_root`). A partial root (one of the two files) is left
  as it is, and the mode refuses.
- **D13. Probe and device checks (correction).** The P3 device checks expected a
  prompt for `authorize provider.setup` and `authorize service.stop`, but the probe
  sends `{}`, which those schemas refuse before any prompt. The probe now sends a
  decodable, harmless request for `tls.create` and `companion.grant-admin`, and
  items 3a and 3e use `operator.add` and `companion.grant-admin`, which are
  refused `not_installed` before section 4.
- **D14. Item 9 needs the companion.** §11.2 item 9 (a `kSecClassIdentity` from a
  Keychain-generated key plus a certificate) needs the companion's key generation
  and CSR (§7.2), which come with P5. The device checks add the parts P4 makes
  possible: the provider and helper side of `tls.create`, `companion.enroll` and
  `companion.grant-admin` with a throwaway openssl CSR, and an approximation of
  the identity step with `security`. The sandboxed, non-extractable key remains
  **TV** until P5.
- **No new dependency.** `ring`, `base64` and `sha2` were already direct
  dependencies. The helper adds no package.

### 3.10 P5 as built (#107)

P5 is the companion side: the guided setup of §8, the copyable commands of §9 and
the entitlement of D4. Companion files: `companion/lib/setup/` (Dart: facts,
position, texts, fallback commands, controller, views),
`companion/rust/src/setup/` and `companion/rust/src/api/setup.rs` (Rust: the
Vaultwarden login, the CSR, the secret pipe),
`companion/macos/Runner/SetupHelperContract.swift` (the pure wire rules, tested by
`swift test --package-path companion`), `SetupHelperBridge.swift` (XPC, the
Authorization reference, the pipe, HTTPS) and `SetupIdentity.swift` (the Keychain
key). Helper side: `status` gains `installation.credential_files` and the
companion floor becomes 0.2.0. Settings > "Guided provider setup" opens it, on
macOS only; the other platforms and the existing development setup are unchanged.
Each decision gives the context, the options, the choice and the reason.

- **D1. Who speaks HTTPS for the login.** Context: §8 step 2 puts the
  client-credentials login in the Rust core, but the core has no HTTP client and
  no web-PKI trust store (it speaks only pinned mTLS to the provider). Options:
  (a) add an HTTP client and the webpki roots to the core (new dependencies, and
  a second trust store beside the system's); (b) the core builds every request
  and reads every reply, the platform only carries the bytes; (c) do the login in
  Swift. Choice: (b). `login.rs` builds the token request (`grant_type
  client_credentials`, `scope api`, `deviceType 14`), reads `Kdf`,
  `KdfIterations`, `Key` and `PrivateKey`, refuses Argon2id (`Kdf` 1) with the
  existing text and any iteration count outside 100,000-2,000,000, then builds
  the profile request. The bridge's `fetch` takes only https, GET or a form POST,
  no redirect, an ephemeral session without cookies or cache, 16 KiB out and
  1 MiB back, system trust. Reason: no new dependency, the policy stays in Rust
  and is unit-tested there. Cost: the token request's body (with the secret)
  crosses Dart and Swift once, as bytes; the user typed it into Flutter anyway.
  The secret itself is then held only by the core (`Zeroizing`), and the token
  and the access token are zeroized on drop.
- **D1b. Organization keys.** Context: the provider decrypts organization items
  with the account's organization keys. Options: `GET /api/sync` (megabytes for
  a large vault) or `GET /api/accounts/profile` (the `organizations[].key`
  values). Choice: the profile; at most 32, ids lowercase hex/dash. The email of
  the profile must equal the email typed (case-insensitive), so an API key of
  another account is refused before anything reaches the helper.
- **D2. The position comes from facts the helper reports.** Context: §8 forbids a
  local position flag, and the P4 `status` reported credential problems only as
  text. Options: parse the problem strings, or add a structured field. Choice:
  `installation.credential_files {tls, backend, secret, companions}`, each true
  when the files of that step are present and safe. A helper without it is
  `helper_too_old` (no protocol bump: the field is additive).
- **D3. The companion floor.** `MIN_COMPANION_VERSION` becomes 0.2.0 and the
  companion's version is 0.2.0+2, so a P4-era companion (0.1.0, no wizard) is
  refused `companion_too_old` by a P5 helper, and a P5 companion meets a P4 helper
  as `helper_too_old` once the accounts exist (D2). The probe of the device checks now declares 0.2.0.
- **D4. The order of the steps.** `derivePosition` (`position.dart`) checks, in
  order: the Mac (Apple silicon, macOS 14, Q7), `hello`, `status`, the receipt
  (accounts), the caller being the operator, `credential_files`, then the steps.
  Step 2 (sign in) is placed after step 5 (keys) and only when `backend.install`
  or `secret.store` still need it: it is the only step whose result lives in
  memory, so it is asked for as late as possible. A backend already saved needs
  the login again only for its secret; `backend.install` with the same fields
  answers `unchanged`, with other fields `exists` (not overwritten).
- **D5. Resumable by construction.** Every action ends by reading `hello`,
  `status`, the saved configuration and the core's login again; the wizard holds
  only what the helper cannot report: the login (in Rust), the `tls.create`
  result and the prepared enrollment. Leaving the wizard discards the login
  (zeroized), frees the Authorization reference and deletes an unused key.
- **D6. An interruption between keys and enrollment.** Context: the server CA and
  pin are read only from `tls.create`'s reply, and are saved with the identity at
  enrollment. Options: keep them in the app's preferences early (a configuration
  without an identity, which `ProviderSettings` cannot represent), have the helper
  report the CA (a new read verb), or recreate. Choice: recreate. When the
  companion must enroll and holds no CA, the position is "keys" with
  `tls_not_held`, and the action runs `tls.create` with `replace` (P4 D2: a new
  server CA and leaf, the companion CA kept, so enrolled devices keep their
  certificates; their pins must be refreshed, which the text says).
- **D7. One Authorization reference per wizard.** `AuthorizationCreate` with no
  rights, made on the first verb and freed when the wizard closes, so each right
  is asked once per 300 s window (§6.2) and `service.stop`/`companion.grant-admin`
  every time (timeout 0).
- **D8. The entitlement, and builds without it.** `Release.entitlements` claims
  `com.apple.security.application-groups = ["9884BZY594.dev.vaultwarden.companion"]`
  (§5.2 option (a)); `DebugProfile.entitlements` does not. The release signing
  (`scripts/macos-release-signing.py`) accepts only groups of the signing team
  (D14: the team, not the profile, authorizes them). CI and development builds are
  not signed with a profile, so they build and test as before; their sandbox denies the
  lookup, `hello` fails like a missing helper, and the wizard shows step 3 and
  the commands (§9). No temporary-exception entitlement is added.
- **D9. The companion's key.** `SecKeyCreateRandomKey`, P-256, permanent, not
  extractable, tagged `dev.vaultwarden.companionSlice.setup-identity.<uuid>`, in
  the login Keychain, like the identity `SecPKCS12Import` makes today. The
  certificate the helper returns is added beside it, must carry the same public
  key, and is resolved with `kSecClassIdentity` to a persistent reference that
  `ProviderSettings` saves exactly as the PKCS#12 path does, so `PinnedTransport`
  is unchanged. §7.2 named the data-protection keychain and the app's access
  group; that was not taken because the existing identity path is proven on the
  file-based keychain and a mixed lookup is untested (item 9 decides; the
  fallback is §7.2's PKCS#12 over a pipe). The CSR is built in Rust
  (`setup/csr.rs`: the CertificationRequestInfo, then the signature the Keychain
  made); a committed fixture (`companion/fixtures/setup-csr-p256.der`) is parsed
  by the provider's `parse_companion_csr` in its tests, so the two stay in step.
- **D10. The secret pipe.** The bridge makes a pipe (both ends close-on-exec),
  keeps the read end under a token and hands the write end's descriptor to the
  core, which writes the secret and a newline and closes it; the core's copy is
  zeroized whatever the outcome. The read end goes to the helper as the
  `FileHandle` of `secret.store` and is closed after the reply.
- **D11. Fallback.** Each step shows its exact command (`vw-setup-helper` under
  `sudo`), a copy button, and for `tls.create` and `companion.enroll` a field for
  the command's JSON output, which carries no secret. `backend.install` is filled
  in from the login (an encrypted key is not a secret); the CLI has no
  organization-key flag, which the note says. `secret.store` prompts for itself.
  The commands are expanded when `hello` fails or a verb answers `internal`. The
  wizard polls `status` (every 5 s) while it waits on something outside the app.
- **D12. Notices that do not block.** `relogin_required` after `provider.setup`
  or `operator.add` is shown but the wizard continues: the companion talks to the
  provider over mTLS, not the human socket, so the new group is needed only for
  the Terminal commands. `service_running` (P4 D6) offers "Stop the provider"
  (`service.stop`, its own prompt) in place.
- **D13. Unlock and verify.** The last step returns to the provider page: unlock
  and the first protected request use the existing approval flow; the wizard adds
  no unlock path of its own.
- **D14. No portal step: the team authorizes the group.** On 2026-12-16 the
  developer portal refused to register `9884BZY594.dev.vaultwarden.companion`: its
  App Group form prepends `group.`, so no Developer ID profile can list a
  team-prefixed (macOS-style) group. Following DTS, such a group is authorized by
  the team ID of the signature, not by the profile, so `app_entitlements` accepts
  any group that starts with the signing team (`9884BZY594.`) and needs no profile
  grant; another team's group or a `group.` group is refused. The release keeps the
  current Developer ID profile, and the `MACOS_COMPANION_PROFILE_BASE64` secret is
  unchanged. **TV:** whether macOS 15+ then shows an "access data from other apps"
  consent; device checks 2c and section 7 record it. If it does, the fallback is a
  `group.dev.vaultwarden.companion` group registered in the portal and granted by a
  regenerated profile (the group name changes on both sides), or §5.2 option (b).
- **Not in P5.** Uninstall from the app, the Python installer's retirement (P6),
  #108/#109's local Vaultwarden, and Linux/Windows (#110/#111). A server
  certificate replaced after enrollment (by hand) leaves the companion's pin
  stale; the wizard does not detect it (the provider page's connection error
  does).
- **No new dependency.** The Rust core uses `p256`, `sha2`, `serde_json`,
  `zeroize` and `libc`, already its dependencies; Dart and Swift add none.

### 3.11 P6 as built (#107, #105)

P6 ports the installer's last two root commands and makes the docs pkg-first
(Q3 (a)). Both commands are CLI modes of `vw-setup-helper`, run as root from
Terminal only: they are not `Verb`s, need no Authorization right, are never sent
over XPC and are never run by the companion (§3.4, §8.3).

- **Commands.** `sudo vw-setup-helper uninstall [--purge [--remove-accounts]]
  --acknowledge-active-work` and `sudo vw-setup-helper rollback [--to-version V]
  --confirm-state-compatible --acknowledge-active-work`
  (`Sources/SetupHelperCore/Maintenance.swift`, `Install/Uninstall.swift`,
  `Install/Rollback.swift`, `Install/SetupHelperRemoval.swift`). The CLI parses
  them first (a repeated or unknown flag, a `--to-version` without a value: usage,
  64), then requires a real and effective UID of 0 (`denied`, 2; no `SUDO_UID`
  needed, no operator is involved), then runs them under the installer lock
  (`busy`). Exit codes: 0 done, 2 refused (`vw-setup-helper: <class>: <message>`),
  3 incomplete removal, 64 usage. Each prints the installer's progress lines and
  a JSON summary on standard output.
- **The provider part is the Python installer's, line for line.**
  `Installer.uninstall` follows `command_uninstall` (`:1493`) and
  `Installer.rollback` follows `command_rollback` (`:1391`): the same refusal
  texts and order (no receipt, `--remove-accounts` without `--purge`, the
  missing acknowledgement or confirmation), the same retention rules (an
  unrecorded or changed LaunchDaemon plist, a version that fails verification,
  changed identities, non-empty directories), tombstones before account removal,
  the receipt kept unless everything went, and `rollback`'s resume of a pending
  rollback and its choice of a failed upgrade's `from`. `recordSwitch` gained the
  `source` the Python `record_switch(source=)` has. Refusal classes:
  `not_installed` (no receipt), `invalid_request` (the missing flags,
  `--remove-accounts` without `--purge`); the other installer refusals (no
  previous version, an unknown or already active version, a failed
  verification, a missing LaunchDaemon plist) print `internal`, as the ported
  installer's refusals already do in `provider.setup`.
- **D1. Exit 3 for an incomplete removal.** The task listed 0/1/2/64; the Python
  installer exits 3 (`EXIT_INCOMPLETE`) when it retains something, and the
  postinstall already uses 3. Options: map it to 2 (a refusal, but something did
  change), to 1 (`status`'s "problems"), or keep 3. Chosen: 3, so scripts that
  wrap either tool see the same code. Reverse: change `CLI.exitIncomplete`.
- **D2. The acknowledgement flags stay required.** §3.5 writes the commands
  without `--acknowledge-active-work`/`--confirm-state-compatible`. Options: drop
  them (the operator typed `sudo` already) or keep the installer's. Chosen: keep
  them, refused as `invalid_request` (2) in the installer's order, not as usage
  errors, so the parity scenarios compare the same exit code and message.
- **D3. The helper's own removal (§3.5).** After a complete provider removal the
  CLI, in this order: (1) checks the helper's LaunchDaemon plist: only a regular
  file whose bytes equal the package's (compiled into the helper;
  `MaintenanceTests` pins it to `packaging/macos/pkg/helper/`) will be removed;
  anything else (other bytes, a symbolic link, an unsafe ancestor) is retained and
  nothing further runs: the helper is not booted out and both receipts stay;
  (2) when `launchctl print system/com.cantolla.vaultwarden-access.setup-helper`
  answers, `bootout`s it and checks with `print` again, as the provider's `stop()`
  does; a failed bootout, or a job still loaded, is retained and the plist and
  receipts are kept; (3) removes the plist; (4) for each package component runs
  `pkgutil --volume <root> --pkg-info` and, when it answers, `--forget`. Only
  `--pkg-info` exiting 1 with "No receipt for" counts as absent; any other
  failure of `--pkg-info` or `--forget` is retained. **Both** components are
  forgotten: `com.cantolla.vaultwarden-access.pkg` and
  `com.cantolla.vaultwarden-access.setup-helper.pkg` (§3.5 names only the first;
  P2 added the second). A step that cannot be done is reported in
  `setup_helper.retained`, never thrown: the provider part is already done, so the
  JSON summary (with the provider part) is still printed and the command exits 3.
  With an incomplete provider removal (exit 3) the helper part does not run at
  all, so the same command can be repeated. The installer lock is held throughout.
  `setup_helper.launchd` is `booted_out`, `not_loaded` or `kept`;
  `setup_helper.plist` is `removed`, `absent`, `retained` or `kept`.
- **D3a. A retained item is cleared by hand, not by a re-run.** As in the Python
  installer (`:1513`, `:1541`), an incomplete removal still saves the receipt with
  `versions` empty, so the recorded LaunchDaemon plist hashes are gone: once an
  item is retained, re-running the same command retains it again even after its
  original bytes are restored. Review the retained item, delete it by hand, then
  re-run; the parity scenarios cover both (a restored plist stays retained; a
  deleted one completes). Kept for parity with the Python installer.
- **D4. What stays.** Options: also delete `libexec/` and
  `/usr/local/libexec/vw-provider-installer`, or leave them. Chosen: leave them,
  listed as `left_in_place` in the JSON and in the docs with the manual `rm`:
  the running helper is under `libexec/`, a later `uninstall --purge` after a
  plain `uninstall` needs it, and §3.5 does not ask for it. The four
  Authorization rights also stay (inert without the helper; the next pkg install
  re-registers them); the docs give the `security authorizationdb remove` loop.
  Consequence: the pkg's preinstall still refuses a package older than the
  `libexec/current` left behind; remove `libexec/` to install an older one.
- **D5. A pkg that never set up a provider.** With no receipt and no tombstones
  the installer refuses `not_installed`. The CLI instead reports
  `"provider": "not_installed"` and removes the helper (exit 0), so `uninstall`
  also removes a package that was only installed. `Installer.uninstall` and the
  parity driver keep the installer's refusal.
- **D5a. The install root is checked before any change (Swift only).** Beyond
  the Python installer, `uninstall` and `rollback` refuse, after the flag checks
  and before their first deletion or switch, when a component of
  `/Library/VaultwardenAccess` below the root prefix is a symbolic link or when
  the install root is not a real directory owned by root and unwritable by group
  and others (`checkInstallRoot`). The removal helpers open parents following
  symbolic links (`removeTree`), so this closes a redirect through the install
  root. The refusal prints `internal` and changes nothing. A Swift-only parity
  check pins it.
- **D6. `pkgutil --volume`.** Every `pkgutil` call names the volume (the root
  prefix, `/` in production), so a test root can never forget the real receipts.
  **TV:** `pkgutil --volume / --pkg-info|--forget` on macOS 27 (item 10).
- **Tests.** `scripts/test-macos-installer-parity.py` adds uninstall (plain,
  `--purge`, `--purge --remove-accounts`, after an upgrade, a second removal,
  every refusal, the two incomplete cases) and rollback (after an upgrade, the
  no-op re-run, `--to-version` back again, an interrupted upgrade or rollback
  resumed, every refusal) scenarios, run by both tools and mixed (one installs or
  upgrades, the other removes or rolls back). It now compares exit codes exactly.
  Its Swift-only checks drive the `uninstall-package` driver verb with fake
  `launchctl`/`pkgutil` for the helper part: removal, a pkg never set up, the
  helper kept after an incomplete removal, a foreign helper plist.
  `MaintenanceTests` covers parsing, the root check, the exit codes, the missing
  receipt and the helper removal with a recording tool runner.
- **Docs (Q3 (a)).** `docs/desktop-installation.md` and `docs/macos-setup.md` lead
  with the pkg and the companion's guided setup; the helper's Terminal commands,
  `rollback` and `uninstall` are documented there. The Python installer's
  sections stay, moved under "Manual installer (advanced fallback)". The Python
  installer, its tests and its copy in the pkg are unchanged; removing that copy
  from the payload is a later cleanup, after item 10.
- **Not in P6.** Uninstall from the companion (it only shows the command), the
  Authorization rights' removal, pruning `libexec/`, and the Python installer's
  retirement (after the device checks, Q3). Item 10 is a recorded checklist
  ([device checks](../macos-setup-helper-device-checks.md)), not run.

## 4. Helper registration (D1)

### 4.1 SMAppService vs a pkg LaunchDaemon

| | `SMAppService.daemon(plistName:)` | pkg-installed LaunchDaemon |
|---|---|---|
| Where the root code lives | inside the app bundle (`Contents/Library/LaunchDaemons`, `BundleProgram`) ([SMAppService](https://developer.apple.com/documentation/servicemanagement/smappservice)) | root-owned `/Library/VaultwardenAccess/libexec/` |
| Who can replace the root code | whoever can replace the app bundle: an app update, the user dragging another copy into place | only a signed pkg (admin) |
| Registration | from the app, then the user approves in Login Items ([register()](https://developer.apple.com/documentation/servicemanagement/smappservice/register())) | postinstall, already admin-approved by Installer |
| Sandboxed caller | whether a sandboxed app may register a daemon: **TV** | not needed |
| App moved/renamed | the service follows the bundle; a moved app breaks it (#105, "Alternative") | unaffected |

**Choice: the pkg LaunchDaemon.** With SMAppService, the code that runs as root
ships in, and is updated with, the companion. A companion update would then
replace root code, which breaks G2 in substance: the helper's verbs are fixed, but
the binary that implements them would not be. #105 already rejected SMAppService
for the provider for the same reasons (`docs/native-macos-plan.md:48` asked
for that comparison).

Reverse: ship the helper as `Contents/Library/LaunchDaemons` in the app and
register it with SMAppService. The verbs and the XPC protocol are unchanged; only
§3.1 and §10.4 change.

### 4.2 The helper's plist

```
Label                     com.cantolla.vaultwarden-access.setup-helper
Program                   /Library/VaultwardenAccess/libexec/current/vw-setup-helper
ProgramArguments          [<Program>, "--xpc"]
MachServices              { "9884BZY594.dev.vaultwarden.companion.setup": true }
AssociatedBundleIdentifiers [ "dev.vaultwarden.companionSlice" ]
ProcessType Interactive; no RunAtLoad, no KeepAlive (launch on demand, exit after 60 s idle)
StandardOutPath/StandardErrorPath /dev/null   (logs go to os_log, §7.4)
```

`AssociatedBundleIdentifiers` attributes the item to the companion in System
Settings → Login Items ("Allow in the Background"), instead of an unknown
developer item (**TV**). If the user turns it off there, the lookup fails and the
wizard falls back (§9).

## 5. IPC and caller verification

### 5.1 Verifying the caller (D5)

The helper uses `NSXPCListener(machServiceName:)`. Before resuming a connection:

1. **The code-signing requirement on the audit token.** On macOS 13 and later,
   `listener.setConnectionCodeSigningRequirement(R)` makes the system check every
   peer against `R` from its audit token, not its PID
   ([NSXPCListener](https://developer.apple.com/documentation/foundation/nsxpclistener)).
   `R` is:
   ```
   anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists
   and certificate leaf[field.1.2.840.113635.100.6.1.13] exists
   and certificate leaf[subject.OU] = "9884BZY594"
   and identifier "dev.vaultwarden.companionSlice"
   ```
   This is the installer's Developer ID requirement
   (`docs/desktop-installation.md:395-399`) plus the app's identifier
   (`companion/macos/Runner/Configs/AppInfo.xcconfig:11`).
2. **A belt-and-braces re-check per message.** Take the audit token
   (`xpc_connection_get_audit_token`, or the private-but-stable `auditToken` on
   `NSXPCConnection`; **TV** which one is usable without private API), then
   `SecCodeCopyGuestWithAttributes(kSecGuestAttributeAudit)` and
   `SecCodeCheckValidity(code, kSecCSStrictValidate, R)`. It also reads
   `CFBundleShortVersionString` from the signing info and refuses companions
   below `MIN_COMPANION_VERSION` (§10.4).
3. **The caller's identity for D2.** `audit_token_to_euid` gives the operator UID.
   `audit_token_to_asid` must equal the console session (`SCDynamicStoreCopyConsoleUser`
   plus `SessionGetInfo`) so a companion launched over SSH or by another user's
   session cannot claim a GUI admin prompt (**TV**).
4. The connection is invalidated on any refusal. The reply carries only the
   refusal class (§8).

The PID is never used: it can be reused between the check and the use, which is
the classic confused-deputy race ([Apple DTS: "use the audit token"](https://developer.apple.com/forums/thread/797913)).

### 5.2 Can the sandboxed companion look up the Mach service? (D4)

The companion is sandboxed (`companion/macos/Runner/Release.entitlements:5-6`) and
has no XPC code today: it reaches the provider only over mTLS HTTPS to
`127.0.0.1:8443` (`docs/companion-protocol.md:11`,
`packaging/macos/native/com.cantolla.vaultwarden-accessd.plist.in:11`). Options:

- **(a) App-group child name (chosen).** The sandbox profile allows `mach-lookup`
  of global names prefixed with an application group the app claims, followed by a
  dot. Apple DTS recommends this for daemon endpoints
  ([forum 734128](https://developer.apple.com/forums/thread/734128),
  [forum 808940](https://developer.apple.com/forums/thread/808940)). Add
  `com.apple.security.application-groups = ["9884BZY594.dev.vaultwarden.companion"]`
  to `Release.entitlements`. The Developer ID provisioning profile already embedded
  for `keychain-access-groups` (`docs/desktop-installation.md:155-165`) cannot
  list it (the portal registers only `group.` groups, §3.10 D14); the signing
  team authorizes it. Whether macOS 15+ shows an "access data from other apps"
  consent is **TV**. The packaging check
  that compares entitlements to `Release.entitlements` must accept the new key.
- **(b) `com.apple.security.temporary-exception.mach-lookup.global-name`** with
  the exact name (no wildcards). It is allowed for Developer ID distribution, but
  DTS calls it a hole in the sandbox, and App Store review would reject it. This is
  the fallback if (a) fails on device.
- **(c) An embedded, non-sandboxed XPC service** inside the app, which talks to
  the daemon (Apple's EvenBetterAuthorizationSample, sandboxed variant:
  [Read Me](https://developer.apple.com/library/archive/samplecode/EvenBetterAuthorizationSample/Listings/Read_Me_About_EvenBetterAuthorizationSample_txt.html)).
  This is the fallback if the Authorization prompt (§6) does not work from the
  sandbox. The caller requirement then names the XPC service's identifier, not the
  app's.

To verify on device (phase 2 gate): the lookup from the notarized, sandboxed app
under (a), the system-domain daemon reached from the GUI session, error 159 under
a wrong prefix, and the profile consent behaviour.

### 5.3 Protocol

One `@objc protocol VWSetupHelper`, versioned:

```
hello(reply: (helperVersion, protocolVersion, minCompanionVersion))
call(verb: String, request: Data /*JSON ≤ 16 KiB*/, authorization: Data /*32 B external form*/,
     secret: FileHandle? /*read end of a pipe, or nil*/,
     reply: (Data /*JSON result*/, String? /*refusal class*/))
```

The JSON request is decoded with an exact schema per verb: unknown keys are
refused, and so are missing keys and over-long strings. `verb` comes from a closed
enum. A second `call` on the same connection while one is running is refused
(`busy`). The global installer lock is the `flock` on `/Library`
(`scripts/macos-provider-install.py:1758-1763`), kept so the CLI and the helper
exclude each other.

## 6. Authorization (D6)

### 6.1 Flow

1. The companion calls `AuthorizationCreate(nil, nil, [], &ref)` with **no
   rights** (no prompt), then `AuthorizationMakeExternalForm`. Whether this works
   inside App Sandbox is **TV**. If not, §5.2 (c) moves it into the XPC service.
2. For each call, the helper runs `AuthorizationCreateFromExternalForm`, then
   `AuthorizationCopyRights(ref, {verb's right}, nil, [.interactionAllowed,
   .extendRights], nil)`. authd shows the admin prompt in the security session
   that created `ref`, which is the user's GUI session (EvenBetterAuthorizationSample
   pattern). The prompt's text is the right's localized `description` (§6.2), so
   it names the action ("Vaultwarden Access wants to create its service accounts").
3. A cancel returns `errAuthorizationCanceled`, which maps to the `canceled` refusal.
   The wizard keeps the step retryable.

### 6.2 Rights

Registered by postinstall (`AuthorizationRightSet`, as root) and re-checked on
every helper start (if the definition differs from the built-in one, the
helper refuses with `rights_tampered`; root/admin can always change them, and
admin compromise is out of scope, `docs/native-macos-plan.md:39`).

| Right | Rule | Timeout | Verbs |
|---|---|---|---|
| `com.cantolla.vaultwarden-access.setup.provision` | `class user, group admin, shared false` | 300 s | `provider.setup`, `operator.add` |
| `com.cantolla.vaultwarden-access.setup.credentials` | same | 300 s | `tls.create`, `backend.install`, `secret.store`, `companion.enroll` |
| `com.cantolla.vaultwarden-access.setup.service` | same | 300 s | `service.start` |
| `com.cantolla.vaultwarden-access.setup.disruptive` | same | **0** (every time) | `service.stop`, `tls.create{replace:true}`, `companion.grant-admin` |
| none | — | — | `status`, `hello` |

`shared false` keeps the credential out of the session's shared pool, so no
other app gains anything from the user's prompt. The 300 s timeout applies only
to the companion's `ref`, so a wizard run normally prompts once per group, about
three times (Q1).

## 7. Verbs

The rules apply to every verb (as built in P3 and P4: §3.8, §3.9):

- No path in any request. Every path is a constant under `/Library/VaultwardenAccess`
  or `/Library/LaunchDaemons`, from the plan.
- No shell. Child processes are `posix_spawn` with fixed argv, `TOOL_ENV`
  (`scripts/macos-provider-install.py:184`) and absolute tools (`:173-182`). The
  only binaries executed are system tools and the active version's
  `vaultwarden-accessd`/`vw-access`. Before each exec they are re-hashed against
  the receipt and checked against the team requirement.
- Provider-owned files are written **by the provider binary running as the
  provider account** (spawned with `initgroups/setgid/setuid` to the receipt's
  account, cwd `/`, umask 077), so ownership and modes come from the provider's
  own checks, not from root `chown`.
- Secrets come only through `secret: FileHandle`: the read end of a pipe the app
  created, passed as the child's stdin and closed in the helper. The helper never
  reads it, so it is never in a helper buffer, argv, env or a log.
- Every verb is idempotent or refuses when its target exists (`exists`). Every
  result is JSON with no secrets.

| Verb | Right | Request (exact keys) | Validation | Effect |
|---|---|---|---|---|
| `status` | none | `{}` | — | the installer `status` report (`:1634`) as JSON: receipt version, accounts, memberships, sockets, credential files present/safe (names only), launchd state, helper and provider versions, `operator_is_caller` |
| `provider.setup` | provision | `{"agent_account": false}` | no receipt yet, or a receipt whose identity equals the computed one (re-run = repair) | `Plan.choose()` with operator = caller (§3.3), then accounts, layout, the active version (from the pkg's `versions/<V>`), `native-identities.json`, provider plist, service **disabled** (`close_admission`, `:498`) |
| `operator.add` | provision | `{}` | the caller **is** the receipt's operator (UID and GeneratedUID); otherwise `operator_mismatch` (a second operator would be an identity change) | re-adds the operator to `_vwhuman` if missing, `dsmemberutil flushcache`, verify (`:936-943`). Replies `relogin_required` when the caller's current session lacks the group |
| `tls.create` | credentials (+disruptive if `replace`) | `{"server_ips":["127.0.0.1"], "server_dns":[], "days":397, "replace":false}` | IPs: loopback only (`127.0.0.1`, `::1`); DNS: at most 4 names, each matching `^[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})*$` and ending in `.local` or `.localhost`; days 1-825 (`docs/macos-setup.md:104`) | spawns, as the provider, a **new** provider command `vaultwarden-accessd --state-root S --setup-provider-tls …`, which writes `provider-cert.pem`, `provider-key.pem` and `companion-ca.pem` into state and the companion CA key as `state/companion-ca.key` 0600. The server CA key is discarded. Result: `server_ca_der` (base64) and `server_leaf_sha256` |
| `backend.install` | credentials | `{"server":…, "email":…, "client_id":…, "encrypted_key":…, "kdf":"pbkdf2", "kdf_iterations":N, "encrypted_private_key"?:…, "org_keys"?:…}` | the same rules as `setup_tools::backend_json` (`src/adapters/setup_tools.rs:97-…`): https origin, PBKDF2 only, Argon2 refused, iterations ≥ 100000 | spawns `vw-access setup backend-json --server … --out <state>/.staging/backend.json` as the provider (these fields are not secrets, `docs/macos-setup.md:134-137`), then an atomic rename to `state/backend.json` 0600 |
| `secret.store` | credentials | `{"record":"bootstrap-client-secret"}` (closed enum of one) + `secret` fd | fd present; at most 4096 bytes (the provider's own bound, `src/bin/vaultwarden-accessd.rs:325`) | spawns `vaultwarden-accessd --state-root S --store-bootstrap-secret` as the provider with stdin = fd; its non-terminal path reads one line (`:313-341`) |
| `companion.enroll` | credentials | `{"csr_der": base64 ≤ 8 KiB, "label": ≤ 64 printable}` | CSR: an RSA-3072 or P-256 key, the signature verifies, no extensions requested | service must be stopped (refuses `service_running`). A **new** provider command `--companion-issue-and-enroll` signs a clientAuth leaf with `state/companion-ca.key` and enrolls it exactly as `--companion-enroll-cert` does (`src/bin/vaultwarden-accessd.rs:137`). Result: `certificate_der`, `fingerprint_sha256` |
| `companion.grant-admin` | disruptive | `{"fingerprint_sha256": 64 hex}` | must be an enrolled companion | `--companion-grant-admin` as the provider (`:133`) |
| `service.start` | service | `{}` | `credential_status` complete (`scripts/macos-provider-install.py:1092`) | `command_start` (`:1445`) |
| `service.stop` | disruptive | `{"acknowledge_active_work": true}` | must be `true`; the UI shows the consequence first (`:1294-1297`) | `command_stop` (`:1436`) |

What is deliberately **not** a verb: installing, upgrading or rolling back a
version, uninstall, purge, account removal, agent accounts, revocation, and
anything that takes a path, a command or a URL.

### 7.1 Provider-side additions (needed by `tls.create`/`companion.enroll`)

Both are small CLI modes of `vaultwarden-accessd`, reusing `setup_tools::tls_bundle`
code (`src/adapters/setup_tools.rs:290`), so the CA keys and the server key are
created by the provider, in the provider's state, never in the operator's home.
That is stronger than today, where `setup tls` writes every key, CA keys
included, into `~/vw-setup/tls` (`docs/macos-setup.md:91-97`).
`vw-access setup tls` stays for Linux and the manual path.

### 7.2 The companion's identity without PKCS#12

The companion generates its client key in its Keychain (`SecKeyCreateRandomKey`,
permanent, not extractable, access group `9884BZY594.dev.vaultwarden.companionSlice`),
builds a CSR in the Rust core, and receives back the certificate. It stores the
certificate so `kSecClassIdentity` resolves to a `SecIdentity` for `PinnedTransport`
(`docs/companion-setup.md:110-114`). Today the identity comes only from
`SecPKCS12Import` (`macos/Sources/CompanionCore/Trust.swift:29-56`). Whether an
identity built from a generated key plus an added certificate resolves through
`kSecClassIdentity` for URLSession client auth inside the sandbox is **TV**. The
fallback is a provider-made PKCS#12 returned over a pipe, imported with a
passphrase the user types once.

### 7.3 The first companion and #59

Guided enrollment needs an administrator companion to invite others
(`docs/guided-enrollment.md:270-286`), and the first one can only be enrolled
offline (`:7-11`; the admin-only commands, `:278-286`). `companion.enroll` is exactly that offline first step, run by the
helper with the service stopped. Granting admin is a separate verb with its own
prompt, keeping `--companion-grant-admin` an explicit step
(`docs/guided-enrollment.md:35-37`). Every later device uses #59 phase 2, not
the helper.

### 7.4 Logging

`os_log` subsystem `com.cantolla.vaultwarden-access.setup-helper`: verb, caller
UID, the hash of the caller's cdhash, the result class, and durations. Every
request field is logged `%{private}`. Secret fds never reach a log. The helper
keeps no audit file of its own: the receipt records structural changes, as today.

## 8. Wizard flow in the companion (#107)

Each screen says what it changes, is retryable, and resumes from `status` (the
wizard derives its position from `status`, never from a local flag). Refusals map
to text: `canceled`, `exists`, `service_running`, `relogin_required`,
`operator_mismatch`, `helper_missing`, `helper_too_old`, `companion_too_old`,
`invalid_request`, `rights_tampered`, `busy`, `internal`.

1. **Prerequisites.** Apple Silicon, macOS version (minimum Q7), command folder
   (exists today). `hello` to the helper: missing means step 3, too old means
   "install the newer pkg".
2. **Vaultwarden server.** Existing: URL, email, API key `client_id`/`client_secret`
   typed by the user. The Rust core does the client-credentials token request and
   reads `Kdf`/`KdfIterations` and `Key` from the response, so the user no longer
   reads them from the web vault (`docs/macos-setup.md:118-123`). Argon2id is
   refused with the existing message (`src/adapters/setup_tools.rs:91-92`). Local:
   hands off to #108/#109 (see Q8 on whether `container` needs the helper). The
   `client_secret` stays in Rust memory (zeroized) until step 6.
3. **Install the service.** Explains what is added. "Download installer" opens
   the release page in the browser (the app downloads and installs nothing). The
   user runs the pkg (Installer's admin prompt). The wizard polls `hello`.
4. **Accounts.** `provider.setup` (prompt). It shows the created names and IDs,
   then `relogin_required` when the operator must log out and in for `_vwhuman`.
5. **Keys and certificates.** `tls.create` (prompt, if the 300 s window ran out),
   then the pin and CA are stored in the companion's configuration automatically.
   No pasting.
6. **Connect provider to Vaultwarden.** `backend.install` with the fields from
   step 2, then `secret.store`: the app writes the client secret into a pipe and
   passes the read end; the Rust copy is zeroized after the write.
7. **Enroll this Mac.** The key is generated, then `companion.enroll` runs and the
   fingerprint is shown. Optionally "Allow this Mac to manage devices":
   `companion.grant-admin` (its own prompt).
8. **Start.** `service.start`, then `status` until running.
9. **Unlock and verify.** The normal unlock screen: the user types the master
   password into the existing approval flow. It goes to the provider over mTLS and
   is never stored by the app. Then a `status`/history round trip over mTLS.

## 9. Fallback: copyable commands (option c, D9)

The helper binary also has a CLI mode with the same verbs:
`sudo /Library/VaultwardenAccess/libexec/current/vw-setup-helper <verb> [flags]`.
Under `sudo` (euid 0, uid from `SUDO_UID`), the operator is `SUDO_UID` and the
Authorization step is skipped: sudo was the authorization. Secrets are prompted
without echo. The wizard shows the exact command for the current step when:

- `hello` fails: the pkg is not installed or the helper is disabled in Login Items.
  The first command is then "install the pkg", and the CLI commands follow;
- a verb fails with `internal`, or the Mach lookup is sandbox-denied (D4 not yet
  working on a machine);
- the user picks "Show the commands".

The command never embeds a secret. The app copies it to the clipboard on request
and polls `status` to continue. If the pkg cannot be installed at all, the wizard
links to the existing manual documents (`docs/macos-setup.md`).

## 10. Threat model

Assets: provider state (backend, TLS keys, client secret, the enrollment
registry), the provider code, and the operator/admin boundary. Trusted, as in
`docs/native-macos-plan.md:39`: administrators, root, and OS services.

### 10.1 Confused deputy

- **Risk:** a legitimate companion is tricked into calling a verb with
  attacker-chosen inputs.
- **Defences:** no verb takes a path, URL to fetch, command, or account name. The
  operator comes from the audit token. TLS SANs are limited to loopback/local
  names. Each verb prompts with its own description. The helper fetches nothing
  from the network (the Vaultwarden URL in `backend.install` is only written,
  never contacted by the helper).

### 10.2 A malicious app on the same Mac

- A non-team app is refused by the code requirement (§5.1). It cannot even look up
  the Mach name if it is sandboxed without the group.
- A team-signed app with another identifier is refused by `identifier`.
- An older, vulnerable companion is refused by `MIN_COMPANION_VERSION`.
- **Code injection into the companion:** hardened runtime with no DYLD or
  library-validation exceptions (`docs/desktop-installation.md:164-165`), checked
  per message with `kSecCSStrictValidate`.
- **A process that steals the 32-byte external form:** it still needs a connection
  that passes §5.1. The rights are `shared false`, so the form grants nothing
  outside this helper.
- **Residual:** a same-user process with debugging rights over the companion,
  which hardened runtime prevents for non-root, or a root process (out of scope).

### 10.3 Replay

- XPC messages are bound to a verified connection; nothing is accepted from
  disk or the network.
- An Authorization grant lives 300 s at most (0 for disruptive verbs).
- The verbs are idempotent or refuse `exists`/`service_running`, so a repeated
  message cannot re-key TLS (`replace` needs the timeout-0 right) or re-enroll a
  revoked companion. Enrollment refuses a fingerprint that is already enrolled or
  revoked (the registry rule, `docs/guided-enrollment.md:214`).

### 10.4 Downgrade

- `preinstall` refuses a pkg whose version is lower than the receipt's
  `active_version` or than the installed helper's `CFBundleVersion`. Rollback stays
  the explicit CLI verb.
- The helper refuses companions below `MIN_COMPANION_VERSION`. The companion
  refuses helpers below its own `MIN_HELPER_PROTOCOL`, or shows "install the newer
  pkg".
- An old **signed** pkg is still installable by an admin through Installer if
  preinstall is bypassed (for example `installer -pkg` with a modified copy:
  modifying it breaks the signature). This is accepted: admin is trusted.

### 10.5 The helper vs the provider

- The helper can write provider credentials and start or stop the service. It
  cannot change provider code: no verb installs a version, and the helper never
  reads code from the app bundle. Only the pkg's payload, verified against the
  receipt hashes and the team requirement, is ever executed.
- The provider gains nothing from the helper. The helper never talks to the
  provider's sockets or HTTPS port and never trusts provider output beyond exit
  codes and the specified JSON result of the two new commands.
- The provider stays non-root. Option (b) on #107 (setup verbs on the provider
  socket) stays rejected.
- A compromised helper is root. That is why it is small, verb-closed, Swift with no
  dynamic loading, and on the same reviewed path as the installer. The companion
  never gains the ability to replace it (D1).

## 11. Test plan

### 11.1 Unit tests with fakes (CI, no root)

- **Port parity:** the Python installer's scenarios (`scripts/test-macos-provider-install.py`,
  80 tests: fake `dscl`/`dseditgroup`/`dsmemberutil`/`launchctl`/`chown`/`stat`/`codesign`/`lipo`,
  a `--root` prefix, `VW_PROVIDER_INSTALLER_FAKE_TOOLS`, `:1-8`,
  `scripts/macos-provider-install.py:238-246`) are re-expressed as a table that
  both the Python installer and the Swift port run against the same fake tools.
  This includes the macOS 27 fake that assigns a random GeneratedUID to a bare
  record and refuses changes (PR #106), and the stranded-install refusal.
- **Golden:** `Plan` and `macos-provider-plan.py` produce byte-identical plist and
  identities for the same inputs.
- **Receipt compatibility:** a Python-written receipt is adopted, and upgrade
  works from it.
- **Verb schemas:** each verb refuses unknown keys, wrong types, over-long
  strings, non-loopback IPs, DNS outside the allowed suffixes, Argon2/low
  iterations, and a CSR with extensions or the wrong key type.
- **Caller check:** an injected `CallerVerifier` fake covers the team, the
  identifier, the version floor, a non-console session and the UID mapping.
- **Authorization:** an injected `Authorizer` fake covers canceled, denied,
  granted, and the right per verb (a table test: every verb has exactly one right,
  and `status` has none).
- **Secret path:** the fake spawner asserts that the fd is the child's stdin,
  that the helper never reads it, and that argv/env/log captures contain no secret
  bytes (a canary value).
- **Provider additions:** Rust tests for `--setup-provider-tls` and
  `--companion-issue-and-enroll` in temporary state roots, the way
  `setup_tools` tests do (`src/adapters/setup_tools.rs:866`, `:904`).
- **Companion:** Dart/Rust tests for the wizard state machine derived from
  `status`, and refusal mapping.

### 11.2 Needs a real Mac (owner, recorded checklist)

1. The pkg installs from a download with Gatekeeper (`spctl` notarized).
   preinstall refuses a downgrade.
2. The sandboxed notarized companion looks up the Mach service (D4), and a
   non-team binary is refused.
3. Authorization from the sandbox: the prompt appears, shows the right's
   description, and cancel/timeout behave (§6.1 **TV**).
4. The audit-session check refuses a companion started over SSH.
5. `provider.setup` on macOS 27 creates accounts with the planned GeneratedUIDs.
6. The full wizard ends with a running provider, unlock, and a protected request.
7. A pkg upgrade switches versions with a running provider; the helper restarts.
8. The Login Items entry shows as the companion's. Disabling it leads to the
   fallback.
9. The `kSecClassIdentity` from a generated key plus certificate works for mTLS
   (§7.2).
10. Uninstall CLI, including `pkgutil --forget` (P6: recorded checklist in the
    [device checks](../macos-setup-helper-device-checks.md), not yet run).

## 12. Phased delivery

Each phase is one PR, with no live behaviour change until P5.

| Phase | Issue | Content | Acceptance |
|---|---|---|---|
| P0 | #107 | this design | owner answered §13 (2026-12-08) |
| P1 | #105 | pkg build, signing and notarization in the release workflow. Payload: the provider of release V plus the **Python** installer as a root-owned copy at `/usr/local/libexec/vw-provider-installer` (replacing the `git archive` step, `docs/desktop-installation.md:383-391`). No helper yet; postinstall only places files. As built, the provider is `provider/<V>` inside that copy, not `versions/<V>` (§3.6) | notarized and stapled pkg in a release; `spctl` passes; the documented manual flow works from the pkg-installed copy; docs updated |
| P2 | #107 | the helper skeleton: XPC listener, §5 caller verification, §6 rights, `hello`, `status`; its plist in the pkg. As built: §3.7 | §11.1 caller/authorization tests; real-Mac items 2-4 recorded ([checklist](../macos-setup-helper-device-checks.md)) |
| P3 | #105/#107 | the Swift port of plan/receipt/accounts: `provider.setup`, `operator.add`, `service.start/stop`, postinstall upgrade, CLI mode (§9) | port parity and golden tests green; real-Mac items 5, 7 |
| P4 | #107, #59 | provider additions (§7.1), then `tls.create`, `backend.install`, `secret.store`, `companion.enroll`, `companion.grant-admin`. As built: §3.9 | verb and secret-path tests; Rust tests; real-Mac item 9 |
| P5 | #107 | the companion wizard (§8), fallback screens (§9), entitlement and profile change (D4). As built: §3.10 | wizard state-machine tests; real-Mac items 1, 6, 8 |
| P6 | #105 | retire the Python installer as the primary path (Q3); uninstall docs. As built: §3.11 (`uninstall` and `rollback` CLI modes) | real-Mac item 10; docs say pkg-first |

#108/#109 plug into step 2 independently. #110/#111 reuse §7's verb list and
§10 as their contract (polkit actions on Linux, an elevated helper on Windows).

## 13. Owner decisions

The owner accepted every recommendation below on 2026-12-08 (#112). Each
question keeps its options so a later change can see what was weighed.

**Q1. How often to prompt.**
- (a) One prompt per verb (timeout 0): about 7 prompts in a wizard run. Safest,
  but tiring.
- (b) A 300 s window per right group, with disruptive verbs at 0. About 3 prompts.
- (c) One right for everything at 300 s. One prompt.

**Decided: (b).** To reverse, change the `timeout` in the rights table; it
is re-registered at the next pkg install.

**Q2. Mach lookup route (D4).**
- (a) A team-prefixed app group, authorized by the signing team (the portal
  cannot put it in a profile, §3.10 D14).
- (b) A temporary exception: no profile change, but a sandbox hole.

**Decided: (a).** Fall back to (b) only if device checks fail. To reverse,
swap the entitlement and the Mach name (one constant on each side).

**Q3. Python installer fate.**
- (a) Port to Swift and retire the Python installer after P6.
- (b) Keep Python as the engine and require the Command Line Tools.
- (c) Write the root logic in Rust, inside the provider workspace, behind the
  Swift XPC front end.

(b) fails on clean Macs. (c) shares crates with the provider, at the cost of two
languages in root code. **Decided: (a).** To reverse, keep the Python
installer documented beside the helper; the receipt format is shared, so both can
manage the same install.

**Q4. Upgrade with work in progress.**
- (a) The pkg upgrade stops the service unconditionally; the ReadMe says so.
- (b) postinstall refuses while the provider reports active work, and the user
  stops it in the companion first.

**Decided: (b)** if the provider can expose an active-work flag cheaply,
else (a); P1 settles which one applies and records it here. To reverse, switch postinstall's branch.

**P1 finding (2026-12-08): (a) applies.** The provider cannot report active work
cheaply, and the work `--acknowledge-active-work` refers to is outside what it
observes by design:

- The "active work" is the consumers the provider already released. The
  LaunchDaemon sets `AbandonProcessGroup`
  (`packaging/macos/native/com.cantolla.vaultwarden-accessd.plist.in:26`), and the
  execution owner, not the provider, owns those programs
  (`docs/secret-access-boundary.md`, `AGENTS.md`). The provider keeps no record of
  whether they still run; adding one means tracking consumer lifetime, the
  responsibility the owner rejected on 2026-10-28.
- What the provider does know is its lock state (`SessionStatus`,
  `src/access/application.rs:2085`) and the operator's pending requests
  (`pending_direct_ids`, `src/access/provider.rs:656`). Both are served only on
  the human socket to the operator's UID (`authenticate_peer`,
  `src/adapters/human_socket.rs:340-351`); a root postinstall is refused, so even
  that would need a new root-readable endpoint.
- A stop costs the unlocked session (the provider restarts locked) and needs a
  fresh approval per new request (§3.5, `docs/desktop-installation.md`, Upgrade);
  released programs keep running. That is what (a)'s ReadMe sentence says, and
  the P1 pkg's ReadMe already says it.

**P1 installs never stop or start anything**: the postinstall only verifies the
files it placed, and an `upgrade` stays the operator's explicit installer verb
with `--acknowledge-active-work`. Q4 therefore has no effect until P3, when
postinstall step 4 (§3.1) runs the upgrade itself; P3 implements (a). Reverse:
a later provider version that exposes a root-readable "pending requests" count
could gate (b) on that, without claiming to know about released programs.

**Q5. The companion CA key on the provider host.**
- (a) Keep it in state, provider-owned 0600, so `companion.enroll` and future
  re-issues work.
- (b) Discard it after the first issuance; every new companion then goes through
  #59 with a CA-valid leaf from elsewhere.

(a) puts a key root can read next to the TLS key, which is the same trust level.
**Decided: (a).** To reverse, delete the key in a later version;
enrollment falls back to #59.

**Q6. Development builds.**
- (a) No pkg or helper for ad hoc builds; development keeps the manual flow.
- (b) A development helper that accepts ad hoc callers.

(b) makes a root service accept any ad hoc binary. **Decided: (a).** To
reverse, add a build flavour whose requirement names the cdhash of the dev
companion.

**Q7. Minimum macOS.** The code-signing requirement APIs need macOS 13 or later,
and `container` needs 26. **Decided:** macOS 14 or later for the helper (the
CI and the owner run 26 and 27). Lowering it later means a PID-free fallback
through `SecCodeCopyGuestWithAttributes` only.

**Q8. #109 via the helper.**
- (a) The companion drives the `container` CLI itself, if the sandbox permits.
- (b) Add helper verbs for the local server.

(b) widens the root surface, and `container` runs per user, not as root.
**Decided: (a)**, and if the sandbox blocks it, an embedded non-sandboxed
XPC service, not the root helper. To reverse, add verbs under a new right.
