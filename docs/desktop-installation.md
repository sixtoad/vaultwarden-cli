# Desktop bundle installation and terminal commands

This package contains the existing Flutter `companion_slice` application and
applicable command-line tools. It does not rename the product or replace the
separately supported Swift Approval Companion. Build one bundle with
`scripts/build-desktop-bundle.sh /absolute/private/evidence` on the target OS.
Flutter 3.47.7, the locked Rust toolchain dependencies and native build tools are
required. The CI desktop matrix performs the full native gates before packaging.
The release workflow publishes the same coherent **development** archives:
`companion-linux-development.tar.gz`, `companion-windows-development.tar.gz`,
and `companion-macos-arm64-development.tar.gz` (Apple Silicon, with the protected
commands), plus the Linux package `vaultwarden-access_<V>_amd64.deb` built from
the Linux archive ([Linux package](#linux-package-deb-110)), all listed in the
release `SHA256SUMS.txt`. Once the owner sets the
Developer ID secrets, the macOS archive is instead
`companion-macos-arm64-notarized.tar.gz` (Developer ID signed, notarized and
stapled; see [Developer ID signing and notarization](#developer-id-signing-and-notarization-macos-62)). Intel (x86_64) macOS is no
longer supported or built (owner decision 2026-11-10): there is no Intel macOS
archive, and the packaging helper refuses an x86_64 macOS build.
Without signing material the helper builds the development bundle and refuses
to replace a non-ad-hoc signature with development signing.
Do not bypass Gatekeeper, remove quarantine or modify an installed application.

| Platform | Bundled tools | Request / approve / execute capability |
| --- | --- | --- |
| Linux | `vaultwarden-cli`, `vw-access`, `vaultwarden-accessd`, `vaultwarden-access-exec`, command launcher | `vw-access` requests protected work; provider/helper implement approved Linux delivery. Flutter provider transport/approval is unavailable. |
| macOS, Apple Silicon (arm64) | `vaultwarden-cli`, `vw-access`, `vaultwarden-accessd`, command launcher | Vault CLI works. `vw-access` and the native provider are bundled in `Contents/Helpers` and advertised. An administrator installs the signed `vaultwarden-access-<V>.pkg`, then sets the provider up in `/Library/VaultwardenAccess` with the companion's guided setup, which asks the package's setup helper for each privileged step (see below); the app never installs or replaces provider code. The root-owned `scripts/macos-provider-install.py` with a plan reviewed with `scripts/macos-provider-plan.py` remains the manual fallback. Development (ad hoc) or Developer ID signed, team 9884BZY594 (#62). The provider verifies production Touch ID approval v2; the companion's approval settings list the approval methods the installed app version offers. Guided enrollment and notifications are not available (#59, #61). |
| macOS, Intel (x86_64) | none: not supported or built | Intel Macs are no longer supported. No Intel macOS bundle or CLI binary is published, and the packaging helper refuses to build one. The native provider also rejects Intel and Rosetta at runtime. |
| Windows | `vaultwarden-cli.exe`, command launcher | Vault CLI works. Protected requesting/provider execution and Flutter approval transport are unavailable. |

The manifest records the actual app, core and CLI versions separately: currently
0.1.0+1, 0.1.0 and 0.7.4. Equal version strings are not the compatibility rule.
Bundle schema 1, launcher ABI 1, the expected runtime platform/architecture and
running app/core versions are checked. Old ABI-1 command launchers can select
new compatible app/core versions. A bundle records its host command architecture;
the macOS app, its core library and its commands are all arm64: `companion/macos/Runner/Configs` sets `ARCHS = arm64` for every target, `scripts/build-companion-macos-core.sh` refuses an x86_64 slice, and the bundler checks every executable with `lipo`. The `vaultwarden-access-exec` helper is Linux's systemd helper and is not shipped on macOS: the native provider does not use it.

The CI and release desktop matrices build the macOS bundle once, on an Apple Silicon runner (`macos-26`), giving the arm64 archive with `Contents/Helpers/vw-access` and `Contents/Helpers/vaultwarden-accessd`. Each job sets `DESKTOP_EXPECTED_ARCHITECTURE`, and packaging fails if the bundle's architecture or its helper set differs from it, so a runner change cannot publish another architecture as the arm64 one; an expected or actual x86_64 macOS architecture is refused outright. Without the Developer ID secrets the archive is development-signed (ad hoc); with them it is Developer ID signed and notarized (#62, below). A command folder enabled from an earlier macOS arm64 bundle (which listed only `vaultwarden-cli`) is reported as an incompatible command setup by the new bundle: enable commands in a new empty user folder, as for any command-set change.

`bundle.json` (macOS: `Contents/Resources/bundle.json`) binds every regular
payload, required runtime libraries, command paths, supported roles and internal
framework links. Only closed command names and relative paths are admitted.
The macOS executable's outer signature binds the manifest, so its own hash is
recorded in the external `artifact.json` after signing rather than introducing a
circular signature. The complete extracted archive inventory, modes and hashes
must match. Runtime validation also verifies the macOS signature with the fixed
system `codesign` executable. A manifest hash detects damage; on unsigned platforms
it is not proof of publisher identity. Verify the release checksum through the
trusted release channel before opening an archive.

## First installation

Extract the archive into a fresh folder inside your home. Preserve the complete
app structure, libraries, executable modes and links. Linux desktop CI/release archives target Ubuntu 24.04 with its GTK 3 and glibc runtime (the Flutter engine/AOT library and ICU data are bundled). Other distributions require matching native runtime compatibility; the package does not install desktop OS libraries. Protected provider operation has additional, source-enforced prerequisites:

- Linux **6.3+**, permitted executable memfds with WRITE/GROW/SHRINK/EXEC/SEAL support, and permitted parent/child ptrace exec-event observation.
- Unified **cgroup v2**, **systemd 255+**, and the provider user's D-Bus user-manager connection at `/run/user/<uid>/bus`. There is no separately enforced minimum D-Bus daemon version.
- The supplied `vaultwarden-accessd.service` user unit and independently authorized provider setup. An arbitrary shell-launched daemon is not an authorized provider instance.
- A native little-endian x86-64 or AArch64 reviewed self-contained ELF64 ET_EXEC operation image under the existing policy; scripts, dynamic executables and static PIE are not admitted by that profile.
- A provider- or root-owned helper (a root-owned one readable and executable by others, e.g. `0755`) and root/provider-owned installation ancestors with the required modes (Debian's `2775 root:staff` `/usr/local` is refused); restricted agents run under separate OS principals. `vaultwarden-accessd --check-host` reports the kernel release, `vm.memfd_noexec`, a live executable-memfd probe, cgroup v2, the user manager and its systemd version, Yama `ptrace_scope`, the Secret Service, the helper installation and `/run/user/<uid>`; it does not check the unit, the setup authorization, the operation image profile, file capabilities on the helper, or the agents' OS principals. See [the current protected-access contract](access-mvp.md#supported-platform) and its executable/runtime sections. These are delivery prerequisites, not a promise to supervise or terminate consumers.

 Installation does not start or configure a privileged service.
Windows ships the app-local MSVC runtime with Flutter and statically links the CRT
for copied Rust command launchers/tools. macOS preserves the app sandbox. Explicit folder selection grants only user-selected read/write and executable-file access. Apple's [sandbox file-access documentation](https://developer.apple.com/documentation/security/accessing-files-from-the-macos-app-sandbox) requires the `com.apple.security.files.user-selected.executable` entitlement for this executable-publication flow; packaging checks it in the actual signed bundle alongside the sandbox/read-write entitlements. NSOpenPanel starts the selected scope, which is released after activation; no extra unbalanced scope is opened.

Open the normal application, then Settings → Desktop installation. Inspection
shows the bundled tool path and version separately from terminal PATH resolution.
It never executes a PATH candidate to discover its version. Missing, damaged,
incompatible and conflicting installations give repair/update guidance.

Choose **Enable / repair user commands**. On macOS a native folder chooser grants
write access to the selected directory for this operation only; select or create
a bin directory inside your home. Linux/Windows show the exact destination and
create the selected user directory on the explicit action. Directories outside
your account home, unsafe links and unrelated commands are refused. Every directory from the account home to the destination must be owned by you and not writable by other users on Unix. Windows validates owner/DACL permissions, allowing writes only by the account, SYSTEM or Administrators. Reparse points and complex unsupported access rules fail closed.

The operation publishes native command launchers and one activation receipt. Unix publication is relative to opened, no-follow directory descriptors; Windows pins all directory ancestors against renaming. Unix launchers replace themselves with the CLI so PID, signals and terminal job control remain intact.
The launchers select only the complete validated bundle; Linux provider/helper
binaries remain adjacent inside it. No shell wrapper is used, so spaces, Unicode
paths and arguments do not undergo shell interpolation. Add the displayed
directory to your **user** PATH using your shell profile or Windows user
Environment Variables UI if it is absent, then open a new terminal. Settings uses
the application's inherited PATH; restart the app after changing PATH. No PATH is
silently edited, and no system-level installation is offered.

Installing a command grants no enrollment, approval, secret access, credential
migration or service authority. Android/iOS never display these controls;
a narrow desktop window still does.

## Upgrade, moved app and recovery

1. Retain the previous complete bundle. Extract the new archive into a new folder;
   never merge the files of two versions and never mutate a running bundle.
2. Verify the checksum/signature and open the new app. Its Settings inspection
   must succeed before enabling its commands.
3. Enable/repair the same user directory. A kernel lock serializes activation.
   Fully written/synced temporary files are published without overwriting an
   unrelated command; one atomic receipt replacement activates the whole bundle.
   The prior receipt is preserved as `.vaultwarden-commands.previous.json`.
4. If staging or activation fails, the prior receipt remains active. Reopen the
   retained old application and repair its commands to roll back. Keep its bundle
   until the new commands have been checked. A moved app is repaired from its new
   location. If an old managed launcher is missing and its bytes differ from the
   new launcher, enable a fresh user directory; do not overwrite an unidentified
   executable. A damaged bundle requires complete replacement, not file patching.

Kernel locks release on process death. An interrupted first activation can leave
inactive launcher files or uniquely named staging files; rerunning enablement
accepts only byte-identical launchers and never treats a stage as authority.
Recovery does not execute or delete unrelated files. Retained ABI-1 launchers are compatible with newer component versions on the same architecture. Retention requires either byte identity with the current bundled launcher or full validation of the recorded original bundle/manifest and its launcher payload hash; a receipt alone cannot bless a discovered executable. Keep that original proof bundle if retaining its different launcher bytes. If it is missing or damaged, preserve the current setup and enable a fresh user folder. An architecture change requires a fresh user command directory, preserving the previous setup. A future launcher ABI requires a separately qualified migration. Lost executable permissions are repaired by replacing only the verified managed directory entry; permissions of unrelated hard links are never changed.

If the active command setup is malformed but the saved previous setup and managed launchers validate, explicit Repair retains the unexplained bytes in a uniquely named `.vaultwarden-quarantine-*` file and recovers safely. Without a valid previous setup, preserve the folder and enable a new empty user folder; the error states this recovery path. Payloads, final modes and directory entries are synchronized before activation. If the final durability confirmation fails after switching, Settings reports that the new setup is active but storage durability is uncertain, rather than falsely claiming the old setup remains selected.

## Reproducible isolated verification

Run `cargo test --locked --manifest-path companion/rust/Cargo.toml`, then
`flutter analyze` and `flutter test` from `companion/`. Filesystem unit tests use
private temporary homes and synthetic inert payloads; they explicitly do not
prove native signing. They cover missing/damaged components, omitted required
libraries, unknown ABI, independent versions, path escape, extra payloads,
conflicts, hostile/stale links, lost executable modes, repeat activation, moves,
failed upgrades and interrupted publication. Widget tests prove actual platform
exclusion and truthful unsupported roles.

Run `python3 scripts/test-desktop-bundle.py` and
`python3 scripts/test-desktop-companion-artifact.py`. A complete
`scripts/test-desktop-companion.sh /absolute/private/evidence` runs native and
security gates, the release AOT smoke, rebuilds **lib/main.dart**, then packages.
Packaging extracts the archive and explicitly runs the ignored Rust
`installation::tests::packaged_bundle_command_invocation` test with
`COMPANION_TEST_BUNDLE` pointing to that extracted bundle. It installs production
launchers in an isolated temporary home, checks repeated repair and invokes each
applicable command's `--version` with empty PATH and unrelated cwd. Those launcher
processes use production integrity/signature validation. No production vault,
trust store, installed app or service is touched.

`source-before.json` and `source-after.json` preserve exact porcelain status,
tracked diffs, all tracked/untracked input paths, file/link kinds, modes and hashes. Packaging refuses
if any source input changes during build, recording `source-changed-paths.json`.
The historic PR #52 Windows artifact did not retain changed paths. Instrumented Windows CI run **40867575316**, job **123426118530**, on this slice's first commit reproduced the report and refused packaging. Exactly seven Flutter-generated registrant/CMake files changed from checkout CRLF bytes to generator LF bytes. Each before hash equals the committed LF bytes converted to CRLF; each after hash equals the exact committed LF bytes. Those seven LF hashes also match PR #52 commit `93431e6460f5a73c1d0f2e8d8fd087bade4e2f54`, so the reproduction uses the exact historical inputs rather than inferring a cause from the old boolean alone. Git's normalized diff was empty despite seven modified status entries. The narrow `.gitattributes` rules fix checkout normalization for those exact seven files only. A regression checks `core.autocrlf=true` checkout and regeneration without source drift. Final matching Windows CI must still show clean provenance; no flag is forced false and no files are discarded or ignored.

## Developer ID signing and notarization (macOS, #62)

The release publisher is the Developer ID Application identity of team
**9884BZY594**. When signing material is configured, `scripts/desktop-bundle.py`
signs the arm64 bundle with it (`scripts/macos-release-signing.py`); otherwise it
builds the development (ad hoc) bundle exactly as before and prints that it did.

What a Developer ID bundle carries:

| Component | Signature | Entitlements |
| --- | --- | --- |
| `Contents/Helpers/vw-access`, `vaultwarden-accessd`, `vaultwarden-cli`, `companion-command` | Developer ID, hardened runtime, secure timestamp, identifier `dev.vaultwarden.<name>` | none |
| `Contents/Frameworks/libcompanion_core.dylib`, `FlutterMacOS.framework`, `App.framework` (and any other nested Mach-O) | Developer ID, hardened runtime, secure timestamp | none |
| `companion_slice.app` | Developer ID, hardened runtime, secure timestamp | `companion/macos/Runner/Release.entitlements` (sandbox, network client, user-selected read/write and executable) plus `com.apple.application-identifier` = `9884BZY594.dev.vaultwarden.companionSlice`, `com.apple.developer.team-identifier` and `keychain-access-groups` = `[9884BZY594.dev.vaultwarden.companionSlice]` |

`keychain-access-groups` is a restricted entitlement: the companion's Secure
Enclave approval key lives in the data-protection Keychain, so the app embeds
the Developer ID provisioning profile `Vaultwarden_companion.provisionprofile`
(app id `9884BZY594.dev.vaultwarden.companionSlice`) as
`Contents/embedded.provisionprofile`. Before signing, the profile is checked: a
macOS profile of team 9884BZY594 that provisions all devices (Developer ID, not a
development profile), unexpired, for exactly this app id, without
`get-task-allow`, and granting the keychain group. Xcode's ad hoc build adds
`get-task-allow`; it is dropped, and any other difference from
`Release.entitlements` refuses the build. No component carries
`get-task-allow`, JIT, unsigned memory, library-validation or DYLD exceptions.
The second profile, `Approval_Companion_Provider_Developer_ID.provisionprofile`
(`9884BZY594.dev.vaultwarden.ApprovalCompanion.ProviderBridge`), matches no
artifact built today: the Swift Approval Companion is `dev.vaultwarden.ApprovalCompanion`
and is not part of this bundle. It is not used.

Every signature exists before `bundle.json` hashes the payloads (the embedded
profile is a recorded payload); the app is sealed last. The bundle is then
verified: `codesign --verify --deep --strict -R '=<Developer ID requirement of
9884BZY594>'` on the app and the same requirement, the team identifier, the
hardened-runtime flag, a timestamp and the entitlements for every component.

With notary credentials, the app is submitted (`xcrun notarytool submit --wait
--timeout 30m`), the ticket is stapled (`xcrun stapler staple`, `stapler
validate`) and Gatekeeper must report `source=Notarized Developer ID`
(`spctl --assess --type execute`). A rejected submission saves and prints the
notary log and fails the build. The stapled ticket (`Contents/CodeResources`)
is written after the final signature, so the manifest cannot list it; the
companion's runtime inventory treats exactly that path as signature metadata on
macOS, like `_CodeSignature`, and `codesign --verify --deep --strict` still
covers the bundle. Archive names and `artifact.json` say which build
you have:

| Archive | Meaning |
| --- | --- |
| `companion-macos-arm64-notarized.tar.gz` | Developer ID signed, notarized and stapled; `artifact.json` `signing` = `{"kind": "developer-id", "team_id": "9884BZY594", "notarized": true}` |
| `companion-macos-arm64-signed.tar.gz` | Developer ID signed, NOT notarized (no notary credentials); Gatekeeper refuses it after download |
| `companion-macos-arm64-development.tar.gz` | ad hoc development build (no signing material) |

The native provider recognizes the release publisher: its image trust
(`src/adapters/native/image.rs`) admits Apple, the release team's Developer ID
(`RELEASE_TEAM_ID`, the same requirement as the installer's `--team-id
9884BZY594`) and other teams' Developer ID images, all with the Developer ID
intermediate; anything else (ad hoc, Apple Development, other chains) is
rejected, and the native slices of one image must share one publisher. Operator
images signed by another team's Developer ID stay trusted, as before (the
provider runs operator-registered images, not the bundle's helpers); the
classification names the release publisher and enforces one publisher per image. Install
a Developer ID bundle with `--team-id 9884BZY594`; the installer refuses it
under `--allow-development-signature`, and refuses a development build under
`--team-id`.

### Release workflow secrets (owner, one time)

The release workflow (`.github/workflows/release.yml`, which receives exactly
these eight secrets from `publish-release.yml`) builds everything first, then runs
`scripts/ci-macos-signing.sh setup` and only then the package step that signs,
notarizes and archives, then the provider package step
(`scripts/macos-provider-pkg.py release`, #105), so no build script or dependency
runs while the signing material exists. Setup imports the identity into a temporary keychain under
`$RUNNER_TEMP` with a non-extractable private key; cleanup deletes the keychain,
profile and API key in an `always()` step. With no secrets (forks, pull
requests) the macOS archive stays the development build and the job prints a
notice; a partial set fails the job. After setting the secrets, set the
repository **variable** `MACOS_REQUIRE_DEVELOPER_ID` to `true`: from then on a
release fails instead of publishing an unsigned or unnotarized macOS archive
(`gh variable set MACOS_REQUIRE_DEVELOPER_ID --body true --repo
sixtoad/vaultwarden-cli`). The variable is `true` today, so a release now also
fails until the two `MACOS_DEVELOPER_ID_INSTALLER_*` secrets exist (the setup
step names every missing secret). Set these repository Actions secrets:

| Secret | Value |
| --- | --- |
| `MACOS_DEVELOPER_ID_P12_BASE64` | base64 of a `.p12` holding only the "Developer ID Application: Sixto Cantolla (9884BZY594)" certificate and its private key |
| `MACOS_DEVELOPER_ID_P12_PASSWORD` | the `.p12` export password |
| `MACOS_COMPANION_PROFILE_BASE64` | base64 of `Vaultwarden_companion.provisionprofile` |
| `APPLE_NOTARY_API_KEY_P8_BASE64` | base64 of the App Store Connect API key `AuthKey_<KEYID>.p8` (Developer role) |
| `APPLE_NOTARY_API_KEY_ID` | its key id |
| `APPLE_NOTARY_API_ISSUER_ID` | its issuer id |
| `MACOS_DEVELOPER_ID_INSTALLER_P12_BASE64` | base64 of a `.p12` holding only the "Developer ID Installer: Sixto Cantolla (9884BZY594)" certificate and its private key (signs `vaultwarden-access-<V>.pkg`, #105) |
| `MACOS_DEVELOPER_ID_INSTALLER_P12_PASSWORD` | that `.p12`'s export password |

One-time commands (run by the owner; nothing here is automated):

```bash
# 1. Export the Developer ID identity: Keychain Access > login > My Certificates >
#    "Developer ID Application: Sixto Cantolla (9884BZY594)" > Export... > .p12 with a
#    strong password, saved as ~/developer-id.p12 (only that identity, not all of them).
# 2. Store the secrets (gh reads each value from standard input; nothing in shell history):
gh secret set MACOS_DEVELOPER_ID_P12_BASE64 --repo sixtoad/vaultwarden-cli < <(base64 -i ~/developer-id.p12)
gh secret set MACOS_DEVELOPER_ID_P12_PASSWORD --repo sixtoad/vaultwarden-cli   # paste the password at the prompt
gh secret set MACOS_COMPANION_PROFILE_BASE64 --repo sixtoad/vaultwarden-cli \
  < <(base64 -i ~/Downloads/Vaultwarden_companion.provisionprofile)
gh secret set APPLE_NOTARY_API_KEY_P8_BASE64 --repo sixtoad/vaultwarden-cli < <(base64 -i ~/AuthKey_<KEYID>.p8)
gh secret set APPLE_NOTARY_API_KEY_ID --repo sixtoad/vaultwarden-cli       # paste the key id
gh secret set APPLE_NOTARY_API_ISSUER_ID --repo sixtoad/vaultwarden-cli    # paste the issuer id
# 3. Remove the exported files.
rm -P ~/developer-id.p12
```

The **Developer ID Installer** certificate is a separate certificate from the
Application one (only the team's Account Holder can create it), and the provider
package needs it:

```bash
# 1. Keychain Access > Certificate Assistant > Request a Certificate From a Certificate
#    Authority...: your email, "Saved to disk" (a new 2048-bit RSA key in the login keychain).
# 2. developer.apple.com > Certificates, IDs & Profiles > Certificates > + >
#    "Developer ID Installer" (G2 Sub-CA), upload the request, download
#    developerID_installer.cer and double-click it (login keychain).
# 3. Keychain Access > login > My Certificates >
#    "Developer ID Installer: Sixto Cantolla (9884BZY594)" > Export... > .p12 with a strong
#    password, saved as ~/developer-id-installer.p12 (only that identity).
# 4. Store the two secrets:
gh secret set MACOS_DEVELOPER_ID_INSTALLER_P12_BASE64 --repo sixtoad/vaultwarden-cli \
  < <(base64 -i ~/developer-id-installer.p12)
gh secret set MACOS_DEVELOPER_ID_INSTALLER_P12_PASSWORD --repo sixtoad/vaultwarden-cli   # paste the password
# 5. Remove the exported file.
rm -P ~/developer-id-installer.p12
```

The setup step imports it into the same temporary keychain and exports its name
as `MACOS_INSTALLER_SIGNING_IDENTITY`; the package step signs with `productbuild
--sign … --timestamp`, notarizes with the same API key, staples, and requires
`xcrun stapler validate`, `pkgutil --check-signature` (Developer ID Installer of
the team) and `spctl -a -vv -t install` (`source=Notarized Developer ID`). The
release job publishes the package beside the companion archive, in
`SHA256SUMS.txt`. Without the two secrets (and with `MACOS_REQUIRE_DEVELOPER_ID`
not `true`) the step skips with a notice and the release has no package.

The API key is created in App Store Connect > Users and Access > Integrations >
App Store Connect API (Team Keys, role Developer); the `.p8` downloads once.

### Local signed build

`scripts/release-macos-desktop-bundle.sh EVIDENCE-DIR` builds the same bundle on
the owner's Apple Silicon Mac. It signs with the one valid "Developer ID
Application: … (9884BZY594)" identity in the login Keychain (by SHA-1), embeds
`.signing/Vaultwarden_companion.provisionprofile` (gitignored; copy the profile
there, or pass `--profile FILE`) and notarizes with the notarytool keychain
profile `vaultwarden-notary` (`--notary-profile NAME` to change, `--no-notarize`
to skip). It installs nothing and changes no Keychain item. The keychain profile
is created once by the owner:

```bash
xcrun notarytool store-credentials vaultwarden-notary \
  --key ~/AuthKey_<KEYID>.p8 --key-id <KEYID> --issuer <ISSUER-ID>
# or, with an app-specific password:
xcrun notarytool store-credentials vaultwarden-notary --apple-id <apple id> --team-id 9884BZY594
```

`python3 scripts/macos-release-signing.py status` says what the environment
configures (never a value); `verify APP` re-checks a built bundle and
`notarize APP` notarizes an already signed one.

The release-publisher acceptance tests of the provider need a release-signed
binary, which CI cannot make. Run them on the owner's Mac:

```bash
mkdir -p ~/.vwtmp/release-fixture && cd ~/.vwtmp/release-fixture
printf 'int main(void){return 0;}\n' > f.c && clang -arch arm64 f.c -o release-fixture
codesign --sign "Developer ID Application: Sixto Cantolla (9884BZY594)" --options runtime --timestamp release-fixture
cd <checkout> && TMPDIR=$HOME/.vwtmp VW_RELEASE_SIGNED_FIXTURE=$HOME/.vwtmp/release-fixture/release-fixture \
  cargo test -j 4 --lib adapters::native::image -- --include-ignored
```

Windows code signing is out of scope (#62): Windows archives stay unsigned
development builds.

### Upgrade, rollback and uninstall rehearsal (with the owner, not yet run)

On the owner's Apple Silicon Mac, from a notarized archive downloaded through a
browser (so it carries quarantine):

1. Verify the checksum against the release `SHA256SUMS.txt`, extract into a new
   folder in your home, and confirm `spctl -a -vv -t exec companion_slice.app`
   reports `source=Notarized Developer ID` and `xcrun stapler validate` passes.
   Open the app: no Gatekeeper override is offered or needed.
2. `codesign -dvv` on every `Contents/Helpers/*` shows team 9884BZY594 and
   `flags=0x10000(runtime)`.
3. Install `vaultwarden-access-<V>.pkg` downloaded the same way (`spctl -a -vv
   -t install` reports `source=Notarized Developer ID`; Installer asks for one
   admin password; `/var/log/install.log` shows the postinstall's "No account
   was created" line; under `/Library/VaultwardenAccess` only `libexec/` appears, and
   the setup helper is loaded: `sudo launchctl print
   system/com.cantolla.vaultwarden-access.setup-helper`). Confirm an older
   package is refused. The setup helper's own device checks are in
   [macos-setup-helper-device-checks.md](macos-setup-helper-device-checks.md). Then set
   the provider up with the companion's guided setup (or, as the manual fallback,
   plan and install from that copy with `--bundle
   /usr/local/libexec/vw-provider-installer/provider/<V>` and `--team-id
   9884BZY594`, sections below, and confirm the installer refuses the same bundle
   with `--allow-development-signature`).
4. Install the next release's package while the provider runs: its postinstall
   stops the provider, switches to the new version and starts it again (design
   §3.8, Q4 (a)); confirm `vw-setup-helper status`, the launchd service
   (`launchctl print system/com.cantolla.vaultwarden-accessd`) and that the
   service-account secret store and the companion's Keychain approval key survive.
5. `sudo vw-setup-helper rollback --confirm-state-compatible
   --acknowledge-active-work` to the previous version, then install the newer
   package again (it switches forward).
6. `sudo vw-setup-helper uninstall --acknowledge-active-work` (keeps state and
   accounts), confirm the provider's LaunchDaemon and versions are gone and state
   is kept; then `uninstall --purge --remove-accounts --acknowledge-active-work`
   on the disposable setup only, and confirm the companion's data-protection
   Keychain item is removed with the app (`security` cannot list it;
   re-enrollment creates a new key). Device check item 10 records the helper's
   part of this step.

Record each step's output as evidence before closing #62.

## Linux package (.deb, #110)

The release's `vaultwarden-access_<V>_amd64.deb` targets Ubuntu 24.04 and
Pop!_OS 24.04 on x86_64, as an alternative to the home archive. It holds the
same release's files, root-owned, under `/usr/lib/vaultwarden-access/<V>/`: the
provider `vaultwarden-accessd` with its helper `vaultwarden-access-exec`,
`vw-access` and `vaultwarden-cli`, and the complete companion bundle in
`companion/` (with a desktop entry, **Vaultwarden Access**). `/usr/bin/vw-access`
and `/usr/bin/vaultwarden-cli` link into `<V>`. It also installs the user unit
`/usr/lib/systemd/user/vaultwarden-accessd.service` (`ExecStart` is
`/usr/lib/vaultwarden-access/<V>/vaultwarden-accessd --state-root
%h/.local/share/vaultwarden-access/provider`), the polkit policy of the setup
helper (below) and the static group `vwagents` (`/usr/lib/sysusers.d/vaultwarden-access.conf`).
Installing creates that group and nothing else: no account, no enabled or started
unit. Design: [Linux setup helper](design/linux-setup-helper.md) §4.

**Not verified yet.** The package is built, linted and install-tested in an
`ubuntu:24.04` container in CI. Not verified yet: installing it on Pop!_OS 24.04
(or on any real desktop), the provider running from `/usr/lib` under its user
unit, the companion running from the root-owned bundle (its Settings → Desktop
installation was designed for a bundle in your home), and the desktop entry and
icon in a real GNOME or COSMIC session, and the setup helper behind a real
password prompt and login session. The `.deb` and its attestation are release
files only from the first release that includes this package; earlier releases
have only the home archive.

Verify before installing. `dpkg` does not check a standalone `.deb`'s origin, so
check the checksum and the GitHub artifact attestation (Sigstore build
provenance of the release workflow) in the download directory:

```bash
sha256sum --ignore-missing -c SHA256SUMS.txt
gh attestation verify vaultwarden-access_<V>_amd64.deb --repo sixtoad/vaultwarden-cli
sudo apt install ./vaultwarden-access_<V>_amd64.deb
```

**Coming from the home archive.** If you set the provider up by hand from the
home archive, your own `~/.config/systemd/user/vaultwarden-accessd.service`
overrides the package's unit (a user unit file wins over
`/usr/lib/systemd/user`), and copies in `~/.local/bin` (or elsewhere early in
your `PATH`) shadow `/usr/bin/vw-access` and `/usr/bin/vaultwarden-cli`. To move
to the package, keep your provider state directory, setup JSON, TLS files and
keyring entries as they are, and remove only the copied code and unit. Do it
when no protected delivery is running (`systemctl --user list-units 'vw-access-*'`
lists none), for the reason given under **Upgrade** below: the packaged provider
cannot clean up a delivery the home-archive provider started.

```bash
systemctl --user list-units 'vw-access-*'   # must list none
systemctl --user disable --now vaultwarden-accessd
# Keep your flags (state root, backend config, TLS paths) for the drop-in below.
cat ~/.config/systemd/user/vaultwarden-accessd.service
rm ~/.config/systemd/user/vaultwarden-accessd.service
rm ~/.local/bin/vaultwarden-accessd ~/.local/bin/vaultwarden-access-exec \
   ~/.local/bin/vw-access ~/.local/bin/vaultwarden-cli   # only the copies you made
systemctl --user daemon-reload
hash -r; command -v vw-access vaultwarden-cli   # must print /usr/bin/...
```

Commands enabled from the companion's Settings (launchers with a
`.vaultwarden-commands.json` receipt) also shadow `/usr/bin`, and with the
package they break at the next upgrade: the receipt records the absolute bundle
path, `/usr/lib/vaultwarden-access/<V>/companion`, which the upgrade removes.
**Do not enable commands from the companion when you use the package**; the
`/usr/bin` links replace them. To remove launchers you enabled earlier, delete
`vw-access`, `vaultwarden-cli`, `.vaultwarden-commands.json` and
`.vaultwarden-commands.previous.json` from that folder (it is the folder
Settings shows; delete nothing else there), and drop it from your `PATH` if
nothing else lives in it.

The guided setup (the companion's Linux wizard) arrives in a later phase. Until
then use the setup helper below for agent accounts, and follow the manual provider setup of
[the protected-access contract](access-mvp.md#human-setup-and-launch) with the
package's binaries. Run `systemctl --user edit vaultwarden-accessd` and write a
drop-in with an empty `ExecStart=` line (it clears the package's command) and
then the whole command with the versioned path and your flags:

```ini
[Service]
ExecStart=
ExecStart=/usr/lib/vaultwarden-access/<V>/vaultwarden-accessd --state-root %h/.local/share/vaultwarden-access/provider --backend-config <private-setup.json> --ui-tls-cert <private-server-chain.pem> --ui-tls-key <private-server-key.pem>
```

Then `systemctl --user enable --now vaultwarden-accessd`.
`/usr/lib/vaultwarden-access/<V>/vaultwarden-accessd --check-host` reports the
host prerequisites, including the root-owned helper.

**Agent accounts (setup helper).** The package's root helper prepares the socket
directory and the restricted accounts your agents run as. Run it with `sudo` from
your own account; it uses that account as the operator and refuses a second one. The
account must be a local one (in `/etc/passwd`), not a network or systemd-homed account.

1. Prepare, and create an account for each agent:

   ```bash
   cd /usr/lib/vaultwarden-access/<V>
   sudo ./vw-setup-helper-agents agents.prepare                # you join vwagents
   sudo ./vw-setup-helper-agents agent.create --name builder   # makes vwagent-builder
   ```

   `agent.create` prints the account's `uid` and `gid`, and `agents_gid`, the group of
   the agent socket. The account has no password and no login shell; its home is
   `/var/lib/vaultwarden-access/agents/<name>`. Names are up to 16 lower-case letters,
   digits and `-`, starting with a letter; at most 64 accounts.
2. Log out of every session and in again, so that the provider gets the new group.
3. `./vw-setup-helper-agents status` (no `sudo`) must now say
   `"relogin_required":false`. If it is still `true`, something kept your old session
   manager running (lingering, for example): reboot, and check again.
4. Let the provider listen for agents. Run `systemctl --user edit vaultwarden-accessd`
   and add both flags to the end of the `ExecStart=/usr/lib/…` line, with your own UID
   (`id -u`) and the `agents_gid` from step 1:

   ```text
   --agent-socket-dir /run/vaultwarden-access/<uid>/agents --agent-socket-gid <agents_gid>
   ```

   Then `systemctl --user daemon-reload` and
   `systemctl --user restart vaultwarden-accessd` (it locks the vault).
5. Pair each agent's key with the printed `uid` and `gid`
   ([restricted agent identities](access-mvp.md#restricted-agent-identities-story-21)).

The helper never takes over an account, group, home or drop-in it did not create
(`exists`). If somebody edited one of its files it stops (`tampered`) and names the file:
look at it, delete it, and run the command again.

**Disable one agent.** This locks and expires the account for good and keeps its files.
It does not end its running programs. Revoke its key in the provider as well:

```bash
sudo ./vw-setup-helper-disruptive agent.disable --name builder --acknowledge
vw-access agent list                  # shows the binding ID
vw-access agent revoke <binding-id>
```

Under `sudo`, any administrator can disable agents and uninstall, also when the account
that set it up no longer exists.

**Remove the agent setup.** Do this before `apt remove` or `apt purge`, because either
removes the helper too, and before you delete or rename your own account. (If the
package is already gone, reinstall it: the helper finds its records again.)

1. Revoke every agent you remove: `vw-access agent list`, then
   `vw-access agent revoke <binding-id>` for each.
2. Stop the provider: `systemctl --user stop vaultwarden-accessd`. If you keep using it
   without agents, remove `--agent-socket-dir` and `--agent-socket-gid` from your
   drop-in (`systemctl --user edit vaultwarden-accessd`), run
   `systemctl --user daemon-reload` and start it again: without the directory it would
   not start.
3. Run **one** of these in `/usr/lib/vaultwarden-access/<V>`:

   ```bash
   sudo ./vw-setup-helper-disruptive uninstall --confirm                           # keeps accounts and homes
   sudo ./vw-setup-helper-disruptive uninstall --confirm --remove-agent-accounts   # deletes both, for good
   ```

   Both remove the helper's files in `/etc`, the socket directory, and your membership of
   `vwagents` if the helper added it. The second permanently deletes the accounts the
   helper created, everything in their homes, and their crontabs, `at` jobs and linger
   setting. If you deleted such an account yourself with `userdel`, run `uninstall` all the
   same: `userdel` leaves its crontab in `/var/spool/cron/crontabs`, and a new agent of the
   same name would run it. Read `kept_accounts` in the answer: it
   says what was kept and which command to run. An account that still runs programs is
   locked and kept (exit code 3); end the programs and run the command again.
4. To remove the package as well, go on with **Remove and purge** below.

**Upgrade.** Upgrade when no protected delivery is running
(`systemctl --user list-units 'vw-access-*'` lists none), or wait for it to end:
a running delivery's unit names the old `<V>` helper, and the restarted provider
does not recognise it as its own, so its recovery stops with an uncertain
cleanup until that unit is gone. Then:

1. `sudo apt install ./vaultwarden-access_<V+1>_amd64.deb`. dpkg removes the
   old `<V>` directory, so a running provider can no longer start its helper and
   protected delivery fails closed until you restart it.
2. Your drop-in still names `/usr/lib/vaultwarden-access/<V>/vaultwarden-accessd`,
   which no longer exists: `systemctl --user edit vaultwarden-accessd` and change
   `<V>` to `<V+1>` in its `ExecStart=` line.
3. `systemctl --user daemon-reload`: the user manager keeps the old unit in
   memory although dpkg replaced the file (`systemctl --user edit` reloads too;
   run it anyway if you edited the drop-in file directly).
4. `systemctl --user restart vaultwarden-accessd` (it locks the vault; released
   programs keep running).

Downgrade the same way with `sudo apt install --allow-downgrades ./<older>.deb`,
changing the drop-in back to the older `<V>`.

**Remove and purge.** If you made agent accounts, remove the agent setup first (above).
Stop and disable your unit (`systemctl --user disable --now vaultwarden-accessd`).
`sudo apt remove vaultwarden-access` removes every file of the package (code,
unit, policy, sysusers file). `sudo apt purge vaultwarden-access` removes nothing
more: the `vwagents` group, the agent accounts, their homes and the setup helper's
files in `/etc/sysusers.d`, `/etc/tmpfiles.d` and `/var/lib/vaultwarden-access` stay if
you did not run `uninstall`, and nothing under your home (provider state, keyring entry, unit drop-ins) is ever touched.

## macOS provider installer plan (review material, installs nothing)

Manual fallback only: the package and the guided setup (next section) choose the
plan values themselves and need no plan directory.
`scripts/macos-provider-plan.py` resolves
`packaging/macos/native/com.cantolla.vaultwarden-accessd.plist.in` and
`native-identities.json.in` from explicit inputs into a new or empty output
directory you choose. Run it, like the installer, with the isolated system Python
from the root-owned copy (the release package, or a copy of the reviewed commit,
as shown in the next section's manual installer; it needs no root itself):

```bash
/usr/bin/python3 -I /usr/local/libexec/vw-provider-installer/scripts/macos-provider-plan.py --output ~/vw-provider-plan \
  --version 0.5.4 --provider-account _vwaccess --provider-group _vwaccess \
  --provider-uid 491 --provider-uuid <GeneratedUID> \
  --operator-uid 501 --operator-uuid <GeneratedUID> \
  --human-gid 600 --agent-gid 601 \
  [--provider-gid 491] [--human-group _vwhuman] [--agent-group _vwagent] \
  [--agent-account _vwagent1 --agent-uid 602 --agent-uuid <GeneratedUID>] \
  --bundle /usr/local/libexec/vw-provider-installer/provider/0.5.4
```

`--bundle` is the release package's `provider/<V>` (next section), or a built
`companion_slice.app` for a development build.

Every input is validated (decimal non-zero IDs, distinct provider/operator/agent
UIDs and UUIDs, distinct provider/human/agent GIDs and group names, short
account/group names that are not well-known system names such as `staff` or
`admin`, `MAJOR.MINOR.PATCH[-pre]` version), and any `@PLACEHOLDER@` left after
resolution is an error. A GeneratedUID may be given as 32 hex digits or in the
uppercase dashed form `dscl` prints; it is recorded as 32 lowercase hex digits.
The provider primary GID defaults to the provider UID. Choose a free provider
UID/GID pair and two free GIDs, 500 or above for any group you may have to adopt
(`dscl . -list /Users UniqueID`, `dscl . -list /Groups PrimaryGroupID`); generate
GeneratedUIDs with `uuidgen`, and read the operator's with `dscl . -read
/Users/$USER GeneratedUID`. The optional agent account (one for now) is a
restricted identity whose primary group is the agent group.
The resolved plist has exactly the reviewed keys (no `Program`, sockets or
environment), keeps `AbandonProcessGroup`, zero core limits and `/dev/null`
standard streams (the provider requirements discard them; there is no log file),
and runs `/Library/VaultwardenAccess/versions/<version>/vaultwarden-accessd`, the
bundle's `Contents/Helpers/vaultwarden-accessd` at the bundle's `cli_version`;
`--bundle` checks that version and records the payload hashes (the installer
requires them). `plan.json` (schema 2) lists the accounts, the exact group
memberships, the forbidden ones and every directory and file of
[the native provider installation surface](implementation/issue-49-native-provider.md#concrete-installation-approval-surface)
with owner, group, numeric IDs, mode, link count and who creates it
(`installer`, `bundle`, or `operator` for credentials). The generator runs no
command, writes only into the output directory, refuses system locations, never
overwrites, and prints the `plan.json` SHA-256 you pin when installing.

## macOS provider installation, upgrade and removal

**The supported path is the signed package and the companion's guided setup**
(#105, #107). Install `vaultwarden-access-<V>.pkg` (one administrator prompt),
then open the companion and choose Settings > "Guided provider setup". The wizard
asks the setup helper the package installed for each privileged step, with an
administrator prompt for each, and shows the step's `vw-setup-helper` command
when it cannot reach the helper
([design §3.10](design/macos-setup-helper.md#310-p5-as-built-107)). An upgrade
is a newer package; a rollback and the removal are the helper's Terminal
commands below. The Python installer (`scripts/macos-provider-install.py`) is
kept as the [manual, advanced fallback](#manual-installer-advanced-fallback): it
reads and writes the same receipt, so either can continue what the other did.

### The release package (#105)

Each release publishes `vaultwarden-access-<V>.pkg` next to
`companion-macos-arm64-notarized.tar.gz` (hash in `SHA256SUMS.txt`), signed with
the team's Developer ID Installer certificate, notarized and stapled. It
installs `/usr/local/libexec/vw-provider-installer`, root-owned with nothing
group- or other-writable: the provider binaries of release `<V>` (the same
Developer ID binaries as the companion's `Contents/Helpers`) with their hashes in
`provider/<V>/Contents/Resources/bundle.json`, `VERSION`, and the Python
installer and its templates exactly as `git archive` of the release commit gave
them (for the manual fallback). It also installs (#107, design P2) the setup
helper, `/Library/VaultwardenAccess/libexec/<V>/vw-setup-helper` (Developer ID,
identifier `dev.vaultwarden.setup-helper`), and its on-demand LaunchDaemon
`/Library/LaunchDaemons/com.cantolla.vaultwarden-access.setup-helper.plist`. Its
postinstall checks both trees and every ancestor directory as the installer's
code-trust check will (root owner, no group/other write, no ACL, no symbolic
link) and fails the installation otherwise, points `libexec/current` at `<V>`,
registers the helper's four Authorization rights
(`com.cantolla.vaultwarden-access.setup.*`) and loads the daemon. The helper
answers only the team-signed companion over XPC, and root from Terminal.

```bash
V=0.6.2   # the release you downloaded
shasum -a 256 vaultwarden-access-$V.pkg              # compare with SHA256SUMS.txt
spctl -a -vv -t install vaultwarden-access-$V.pkg    # accepted, source=Notarized Developer ID,
                                                     # origin=Developer ID Installer: ... (9884BZY594)
xcrun stapler validate vaultwarden-access-$V.pkg
sudo installer -pkg vaultwarden-access-$V.pkg -target /   # or open it in Finder: one admin prompt
I=/usr/local/libexec/vw-provider-installer/scripts/macos-provider-install.py
B=/usr/local/libexec/vw-provider-installer/provider/$V   # the --bundle of plan, install and upgrade
pkgutil --files com.cantolla.vaultwarden-access.pkg      # what the package placed
pkgutil --files com.cantolla.vaultwarden-access.setup-helper.pkg   # the setup helper (relative to /Library)
```

The package itself creates **no** account and touches nothing else under
`/Library/VaultwardenAccess` on a Mac without a provider. **On a Mac where the
provider is installed, the package upgrades it** to its version: it stops the
provider while it switches and starts it again once its credentials verify
(programs it already released keep running; the provider restarts locked); the
same version changes nothing. A package older than the active provider refuses
to switch (use the helper's `rollback`, below). Its preinstall refuses Intel and
Rosetta and an older package than the one already installed. The installed
package never reads the companion app.

`scripts/build-setup-helper.sh <dir>` then `scripts/macos-provider-pkg.py build
--app <companion_slice.app> --helper <dir>/vw-setup-helper --output <dir>
--allow-development-signature` builds the same package unsigned from a local
build (for inspection only: Gatekeeper refuses an unsigned package);
`python3 scripts/test-macos-provider-pkg.py` (Python 3.10 or later) covers the build, the
payload, both package scripts and the release step with fakes, and runs the
documented plan and bundle checks from an extracted payload;
`scripts/test-macos-setup-helper.sh` covers the helper. 
### The setup helper from Terminal

Every step of the wizard is also a command (design P3/P4,
[as built](design/macos-setup-helper.md#38-p3-as-built-107)); the wizard shows
the same commands when it cannot reach the helper:

```bash
H=/Library/VaultwardenAccess/libexec/current/vw-setup-helper
sudo $H provider.setup     # accounts, layout and this version; the service stays disabled
sudo $H operator.add       # re-add yourself to _vwhuman (then log out and in)
sudo $H service.start      # once the credentials (next section) are in place
sudo $H service.stop --acknowledge-active-work
$H status                  # read-only; sudo shows the credential files too
# root maintenance, Terminal only (never offered by the companion, never over XPC):
sudo $H rollback [--to-version V] --confirm-state-compatible --acknowledge-active-work
sudo $H uninstall [--purge [--remove-accounts]] --acknowledge-active-work
```

`provider.setup` is the manual installer's `install --no-start` with the IDs
chosen for you (the lowest free in 400-499) and you, the account that ran `sudo`,
as the operator; it writes the same receipt. The helper's exit codes are 0
(done), 1 (`status`: not installed or problems), 2 (refused: `vw-setup-helper:
<class>: <message>` on standard error, nothing else changed), 3 (`uninstall`:
incomplete, see below) and 64 (usage).

**Rollback** (design §3.5, P6). `sudo $H rollback --confirm-state-compatible
--acknowledge-active-work` switches the provider back to the previous recorded
version (or `--to-version V`), with the manual installer's rules, checks and
order on the same receipt ([Rollback](#manual-installer-advanced-fallback),
below): the target is re-verified against its stored plist copy and the
receipt's hashes, admission is closed, the service is booted out, the plist and
the receipt switch, and the provider starts again locked once its credentials
verify. Confirm first that the target understands the current native profile,
account UUIDs and consumed-request schema; consumed approvals are never
reactivated and no state backup is restored. An interrupted rollback is resumed
by re-running the command; a completed one is a no-op without `--to-version`.
The helper stays at the package's version. **Installing a package again switches
the provider forward to that package's version** (its postinstall upgrades an
installed provider), so after a rollback do not re-install the same or a newer
package until the problem is solved.

**Removal** (design §3.5, P6):

```bash
sudo $H uninstall --acknowledge-active-work                                   # keeps state/, its secrets and the accounts
sudo $H uninstall --purge --acknowledge-active-work                           # also state/ (credentials, secret store, audit history)
sudo $H uninstall --purge --remove-accounts --acknowledge-active-work         # also the accounts and groups it created
```

The provider part is the manual installer's `uninstall` with the same flags and
rules on the same receipt ([Uninstall](#manual-installer-advanced-fallback),
below): it closes admission, boots the provider out (released programs keep
running), removes only unchanged installer-owned files, and retains, lists and
exits 3 for anything changed. Only when nothing was retained does it then remove
the setup helper: it checks that its LaunchDaemon plist has the package's bytes
(otherwise it is retained and the helper stays loaded), runs `launchctl bootout
system/com.cantolla.vaultwarden-access.setup-helper`, removes the plist, and
runs `pkgutil --forget` for both package components,
`com.cantolla.vaultwarden-access.pkg` and
`com.cantolla.vaultwarden-access.setup-helper.pkg`. A step that fails (the job
still loaded, `pkgutil` failing) is retained too and exits 3. With an
incomplete removal the helper and both package receipts are kept. On a Mac where
the package was installed but the provider never set up (no receipt), only the
helper part runs. The output ends with a JSON summary (`provider`, `retained`,
`setup_helper`).

**A retained item is not cleared by running the command again**: review it and
delete it by hand, then re-run. The first run already removed the recorded
versions from the receipt, so even a provider LaunchDaemon plist restored to its
original bytes stays retained. Before any change, both commands also refuse an
install root that is a symbolic link, or not owned by root.

Left in place on purpose: the helper binaries under
`/Library/VaultwardenAccess/libexec` (the command that is running, and the one a
later `uninstall --purge` needs after a plain `uninstall`), the installer copy
`/usr/local/libexec/vw-provider-installer`, and the helper's four Authorization
rights (inert without the helper; a package install registers them again). With
`--purge --remove-accounts` the receipt goes too and
`/Library/VaultwardenAccess/account-tombstones.json` stays (a later install never
reuses a removed GeneratedUID). Once nothing else needs them:

```bash
sudo rm -R /Library/VaultwardenAccess/libexec /usr/local/libexec/vw-provider-installer
for right in provision credentials service disruptive; do
  sudo security authorizationdb remove com.cantolla.vaultwarden-access.setup.$right
done
```

The companion has no removal button: it shows these commands and never runs them.
Not yet hardware-verified: [device check item 10](macos-setup-helper-device-checks.md).

### Manual installer (advanced fallback)

Use the Python installer when the package or the helper cannot be used: a
development build signed ad hoc (the release makes no package for those, design
Q6), another reviewed commit, or a helper that fails its device checks. It is the
reference the Swift helper is tested against (`scripts/test-macos-installer-parity.py`).
It needs the Command Line Tools' `/usr/bin/python3`.

`scripts/macos-provider-install.py` executes exactly a reviewed plan directory
and the same bundle. Run it with the system Python under sudo on an Apple Silicon
Mac; it refuses Intel, Rosetta and other systems, and every mutating command
refuses without root.

**What is pinned.** The plan directory and the bundle may sit in your home: you
review `plan.json` and pass its digest with `--expect-plan-sha256`, and the
installer refuses any other plan. The digest covers the resolved plist, the
identity record and every binary's SHA-256; the installer also rebuilds the plan
from its own inputs and refuses any edited file. The code that runs as root
cannot be pinned that way, so mutating commands refuse unless the installer
script, `macos-provider-plan.py`, the templates and every ancestor directory are
root-owned and not group- or other-writable; this check runs for every run as
root (a dry run and `status` included) and before the plan module is executed.
Every code file and ancestor directory must also carry no access control list
(checked with `/bin/ls -led`; remove one with `chmod -N`). Always run
`/usr/bin/python3 -I` on the root-owned copy, never `python3` on a checkout
(`-I` keeps the environment and the current directory out of the import path;
the script also drops its own directory and the current directory from it
before importing anything).

**The root-owned copy.** The release package installs it at
`/usr/local/libexec/vw-provider-installer`; its `provider/<V>` is the `--bundle`
of every command below (`B` in the package block above).

The package replaces (and is a drop-in for) a copy made by hand. Without a
release package, for a development build signed ad hoc (the release makes no
package for those) or another reviewed commit, make the root-owned copy yourself
and keep passing the app as `--bundle`:

```bash
sudo install -d -o root -g wheel -m 0755 /usr/local/libexec/vw-provider-installer
git archive <reviewed commit> scripts/macos-provider-install.py scripts/macos-provider-plan.py packaging/macos/native \
  | sudo tar -x -C /usr/local/libexec/vw-provider-installer
sudo chown -R root:wheel /usr/local/libexec/vw-provider-installer
sudo chmod -R go-w /usr/local/libexec/vw-provider-installer
I=/usr/local/libexec/vw-provider-installer/scripts/macos-provider-install.py
```

Removing a hand-made copy: `sudo rm -R /usr/local/libexec/vw-provider-installer`
(after `uninstall`, which needs it); with the package, use the helper's
`uninstall` above.

Choose the signature policy: `--team-id TEAMID` requires an Apple-issued
Developer ID signature of that team (`codesign --verify --strict -R '=anchor
apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and
certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate
leaf[subject.OU] = "TEAMID"'`: the Developer ID intermediate and a Developer ID
Application leaf; TEAMID is 10 uppercase letters or digits; required whenever
the binaries carry a team identifier); `--allow-development-signature` accepts ad-hoc development
builds only. Every binary must also be an arm64-only Mach-O (`lipo -archs`),
whatever `bundle.json` says. The policy is recorded per version and reused by
`status`, `rollback` and `uninstall`.

```bash
# Dry run (also the default with no subcommand): prints every action and the plan digest, changes nothing.
/usr/bin/python3 -I $I plan --plan ~/vw-provider-plan --bundle $B
sudo /usr/bin/python3 -I $I install --plan ~/vw-provider-plan --bundle $B \
  --expect-plan-sha256 <reviewed digest> --team-id 9884BZY594
sudo /usr/bin/python3 -I $I status
```

(`$B` is the package's `provider/<V>`; with a hand-made copy and a development
build it is `/path/to/companion_slice.app` with `--allow-development-signature`.)

`install` creates the provider group, the human and agent socket groups
(`dseditgroup`), the hidden provider account and the optional agent account
(`dscl`: fixed UID, primary GID, plan GeneratedUID, shell `/usr/bin/false`, home
`/var/empty`, no password, hidden), adds the provider to both socket groups and
the operator to the human group. Group membership must be exactly the plan's;
the agent account belongs to the agent group only through its primary GID and
never to the human, provider or `admin` groups. Memberships are verified with
`dsmemberutil checkmembership` after `dsmemberutil flushcache`. A record without
an attribute reads as no values (real `dscl . -read` exits 0 with `No such key:`
on stderr). It then creates the empty layout, copies the
binaries into a new `versions/<version>/` through a staging directory and a
rename (with the resolved plist as
`versions/<version>/com.cantolla.vaultwarden-accessd.plist`), writes
`native-identities.json`, `installer-receipt.json` and the LaunchDaemon. Any UID,
GID, name or GeneratedUID collision refuses before the first write. Each account
record is created together with its GeneratedUID: macOS 27 assigns one to a record
created without it and then refuses to change it (`eDSPermissionError`). An install
by 0.6.1 or earlier stops there with a half-created provider account; the next run
refuses it and names the remedy, `sudo dscl . -delete /Users/<provider account>`,
after which `install` completes. An account or
group that exactly matches the plan but was not created by this installer is
refused unless you pass `--adopt-existing-accounts` after reviewing it; a group
below GID 500 or with a well-known name is never adopted, and adopted accounts are
never removed. An existing version directory is never overwritten: an identical
one is accepted, a different one refuses. The receipt is written before every
mutation it records, so a re-run after an interruption at any step converges.

The installer never generates or copies credentials (only `uninstall --purge`
deletes them). Until `state/backend.json`, `provider-cert.pem`,
`provider-key.pem` and `companion-ca.pem` exist (provider-owned, `0600`, one
link), the provider has stored its API client secret in its file store
(`state/secrets/`, provider-owned `0700`, with
`vaultwarden-accessd.bootstrap-client-secret` provider-owned `0600`, one link)
and a companion is enrolled (`state/companion-identities.json`, written by the
provider's `--companion-enroll-cert`, provider-owned `0600`, one link; without it
the provider refuses to bind its companion listener and launchd would restart it
in a loop), the service stays disabled (`launchctl disable`) and the installer
prints the manual steps (see the next section and [macos-setup.md](macos-setup.md)).
The order is: install the state files, store the secret, enroll the companion
with the service stopped, and only then run `start` (or re-run the same
`install` command): it changes nothing else and starts the service (`launchctl
enable`, `bootstrap`), then waits for launchd to report `state = running` and
otherwise reports the last exit code.
The provider runs as the provider account, never root, and always starts locked.
`stop --acknowledge-active-work` closes admission and boots the service out;
`start` verifies the active version and credentials and starts it. `status`
shows the launchd state, PID and last exit code, the accounts and memberships,
the sockets in `run/human` and `run/agent`, the credential files, the secret
store and the companion registry (naming each missing or wrong one), and any
pending switch. A receipt or tombstone file that is not the
documented structure is refused with a clean error naming the file.

**Upgrade (manual installer).** With the package, installing the newer package
upgrades the provider (above); this command is for a hand-made copy, or to finish
an upgrade by hand. Generate and review a plan for the new version with the same
identity inputs, then:

```bash
sudo /usr/bin/python3 -I $I upgrade --plan ~/vw-provider-plan-0.6.0 \
  --bundle /usr/local/libexec/vw-provider-installer/provider/0.6.0 \
  --expect-plan-sha256 <reviewed digest> --team-id 9884BZY594 --acknowledge-active-work
```

The order is fixed: install and verify the complete new version and record it in
the receipt, close admission (`launchctl disable`), `launchctl bootout` (the
plist keeps `AbandonProcessGroup`, so released consumers keep running; the
installer never signals them), switch the LaunchDaemon plist and the receipt,
then `enable` and `bootstrap`; the provider restarts locked and every new request
needs a fresh approval. `--acknowledge-active-work` records that you notified the
execution owner of active work. Failed verification leaves the current version
active. A re-run of an interrupted upgrade finishes it. State (secrets included)
is untouched. Identity changes (accounts, IDs, groups) are not an upgrade and are
refused.

**Rollback (manual installer; the helper's `rollback` does the same).** `rollback [--to-version V] --confirm-state-compatible
--acknowledge-active-work` switches back to a recorded version in the same order,
after re-verifying it against its stored plist copy and the receipt's hashes (not
against the checkout's templates, which may have changed). Confirm first that the
target understands the current native profile, account UUIDs and consumed-request
schema; consumed approvals are never reactivated and no state backup is restored.

Interrupted switches converge. Before the plist changes, the receipt records the
switch (`switching`: from, to, and whether an upgrade or a rollback started it);
the marker stays until the target's service is verified running (or deliberately
left stopped because credentials are incomplete), and `status` reports it as a
problem meanwhile. Re-running the same `rollback` command with a rollback
pending resumes it towards its recorded target, even when the receipt already
names that target active; it never flips back to the version it left. Once a
rollback completed, re-running it is a no-op that only makes sure the service
runs; pass `--to-version V` to switch again. A failed upgrade's pending switch
does not capture `rollback`: without `--to-version` it switches back to the
version that upgrade left (the marker's `from`), even when the upgrade was
interrupted after the plist write but before the receipt named the new version
active, never to an older `previous_version`.

**Uninstall (manual installer; the helper's `uninstall` does the same, then
removes the helper).** `uninstall --acknowledge-active-work` closes admission, boots the
service out, then removes only installer-owned, unchanged files: the
LaunchDaemon plist, verified version directories, `native-identities.json` and
empty `run/` directories, and clears the label's `launchctl disable` override.
State (including the `state/secrets/` file store) and the accounts are
preserved and the receipt is kept so a later install recognizes them. Anything changed or non-empty is retained, listed,
and the command exits 3 (incomplete removal). `--purge` also removes `state/`
(credentials, the provider secret file store, consumed-request tombstones and
audit history) without following any link. `--purge --remove-accounts` also
removes the
accounts and groups this installer created and its memberships, but only when
nothing provider-owned was retained. Their GeneratedUIDs are first written to the
root-owned `/Library/VaultwardenAccess/account-tombstones.json`, which stays
after removal: a later install refuses a removed GeneratedUID, so a recreated
account can never revive old enrollment. The operator account is never touched.

`/usr/bin/python3 -I scripts/test-macos-provider-install.py` exercises all of this under a
temporary root prefix with fake `dscl`, `dseditgroup`, `dsmemberutil`,
`launchctl`, `chown`, `stat`, `codesign` and `lipo`, including a crash after
every single step of install, upgrade, rollback and full removal; no test uses sudo,
creates an account, writes to `/Library` or talks to launchd. A real installation
on a Mac has not been performed.

## macOS provider credentials and companion enrollment

The complete post-install sequence (certificates, `backend.json`, the API client
secret, enrollment, the companion app, an agent account and key) is
[macos-setup.md](macos-setup.md). The installer prints a summary; this is the
reference for what it checks. Each state file is provider-owned, mode `0600`,
one link:
`sudo install -o _vwaccess -g _vwaccess -m 0600 <file> /Library/VaultwardenAccess/state/<name>`.

- `provider-cert.pem` / `provider-key.pem` / `companion-ca.pem`: generated by
  `vw-access setup tls` (as the operator). The server certificate carries
  **subjectAltName IP:127.0.0.1** with server-auth usage, and its server CA a
  critical name constraint permitting only the certificate's addresses and names
  (DNS names with their subdomains); `companion-ca.pem` is
  the **client** CA that verifies companion client certificates, not the server
  CA. The companion app itself needs the server CA (DER), the server leaf pin and
  its own client PKCS#12.
- `backend.json`: written by `vw-access setup backend-json --from-cli-login --kdf
  pbkdf2 --kdf-iterations N` (N is the account's PBKDF2 iteration count, shown in
  the web vault under Settings > Security > Keys; both flags are required and
  Argon2id accounts are refused) with the account setup fields described in [access-mvp.md](access-mvp.md#human-setup-and-launch):
  `server` (an HTTPS origin), `client_id`, `email`, `encrypted_key` and
  `kdf_iterations`, plus `encrypted_private_key` and `org_keys` for organization
  bindings. No secrets.
- The API client secret: a file store under `state/secrets/` (provider-owned
  `0700`; each record a provider-owned `0600` single-link file), written by the
  provider itself, prompted without echo:
  `cd / && sudo -u _vwaccess /Library/VaultwardenAccess/versions/<version>/vaultwarden-accessd --state-root /Library/VaultwardenAccess/state --store-bootstrap-secret`.
  The installer requires `secrets/` and
  `vaultwarden-accessd.bootstrap-client-secret` with that owner and mode before it
  starts the service: without the secret the provider fails closed and launchd
  would restart it in a loop.
- The companion registry `state/companion-identities.json`: written by the
  provider's `--companion-enroll-cert` (below), provider-owned `0600`, one link.
  The installer requires it before it starts the service, for the same reason.

After storing the secret, enroll the companion client certificate with the
service stopped (after a fresh install it has never started; `stop` is then
harmless), and only then start it. The client PEM must be provider-owned `0600`
with one link, so copy it in rather than pointing at your own file:

```bash
sudo /usr/bin/python3 -I $I stop --acknowledge-active-work
sudo install -o _vwaccess -g _vwaccess -m 0600 ~/vw-setup/tls/companion-client.pem /Library/VaultwardenAccess/state/companion-client.pem
cd / && sudo -u _vwaccess /Library/VaultwardenAccess/versions/<version>/vaultwarden-accessd \
  --state-root /Library/VaultwardenAccess/state \
  --companion-enroll-cert /Library/VaultwardenAccess/state/companion-client.pem \
  --companion-client-ca /Library/VaultwardenAccess/state/companion-ca.pem --companion-label "Mac operator"
sudo rm /Library/VaultwardenAccess/state/companion-client.pem
sudo /usr/bin/python3 -I $I start
```

The administrative CLI is `/Library/VaultwardenAccess/versions/<version>/vw-access`
(its default state root is the human endpoint `/Library/VaultwardenAccess/run/human`),
reachable by the operator through the human group. Restricted agents create their
key with `vw-access setup agent-key` and use
`/Library/VaultwardenAccess/run/agent/agent.sock` with their own UID and the agent
GID. The provider always starts locked: unlock with a fresh password approval in
the companion.
