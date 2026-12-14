# macOS setup helper: device checks for P2 and P3 (owner)

The checks of [design §11.2](design/macos-setup-helper.md#112-needs-a-real-mac-owner-recorded-checklist)
items 2-4 that the P2 skeleton (#107) makes possible, and items 5 and 7 that P3
adds (sections 4 and 5). They need a real Apple Silicon Mac on macOS 27, an
administrator account, the team's Developer ID identity and its provisioning
profile, so CI cannot run them. Sections 0-3 create no account and do not touch
the provider; sections 4 and 5 do, and say so. Run sections 1-3 before section
4: once a provider is installed, `authorize service.start` with an administrator
password really starts it. Record each result (pass, fail, or what macOS did
instead) in #107; a **TV** claim of the design that fails moves to
its stated fallback.

## 0. Prepare

1. **Install a package that carries the helper.** A release (or a dispatched
   release workflow run) of this branch or later: `sudo installer -pkg
   vaultwarden-access-<V>.pkg -target /`. Then:
   ```bash
   sudo launchctl print system/com.cantolla.vaultwarden-access.setup-helper | head -20
   readlink /Library/VaultwardenAccess/libexec/current          # <V>
   security authorizationdb read com.cantolla.vaultwarden-access.setup.provision
   security authorizationdb read com.cantolla.vaultwarden-access.setup.disruptive
   ```
   Expect the service listed (on demand, not running), `class user`, `group
   admin`, `shared false`, `timeout 300` (`0` for `disruptive`) and the prompt
   text under `default-prompt`.
   Watch the helper while testing:
   `log stream --level info --predicate 'subsystem == "com.cantolla.vaultwarden-access.setup-helper"'`.
   A `rights_tampered` line at start means the read-back differs from the
   built-in definition (record the `authorizationdb read` output).
2. **Build the probe as the companion.** The helper accepts only code that
   satisfies `anchor apple generic … certificate leaf[subject.OU] =
   "9884BZY594" and identifier "dev.vaultwarden.companionSlice"`, from a version
   ≥ 0.1.0, in the console user's GUI session. `vw-setup-probe` is a client of
   the helper with no other function; sign it like the companion:
   ```bash
   swift build --package-path macos-setup-helper -c release --product vw-setup-probe
   P=~/vw-probe/Probe.app; mkdir -p "$P/Contents/MacOS"
   cp "$(swift build --package-path macos-setup-helper -c release --show-bin-path)/vw-setup-probe" "$P/Contents/MacOS/"
   plutil -create xml1 "$P/Contents/Info.plist"
   for e in CFBundleIdentifier:dev.vaultwarden.companionSlice CFBundleExecutable:vw-setup-probe \
            CFBundlePackageType:APPL CFBundleShortVersionString:0.1.0 CFBundleVersion:1; do
     plutil -insert "${e%%:*}" -string "${e#*:}" "$P/Contents/Info.plist"; done
   cp <regenerated companion profile with the app group (Q2)> "$P/Contents/embedded.provisionprofile"
   cat > ~/vw-probe/probe.entitlements <<'EOF'
   <?xml version="1.0" encoding="UTF-8"?>
   <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
   <plist version="1.0"><dict>
     <key>com.apple.security.app-sandbox</key><true/>
     <key>com.apple.security.application-groups</key><array><string>9884BZY594.dev.vaultwarden.companion</string></array>
     <key>com.apple.application-identifier</key><string>9884BZY594.dev.vaultwarden.companionSlice</string>
     <key>com.apple.developer.team-identifier</key><string>9884BZY594</string>
   </dict></plist>
   EOF
   codesign --force --options runtime --timestamp --entitlements ~/vw-probe/probe.entitlements \
     --sign "Developer ID Application: Sixto Cantolla (9884BZY594)" "$P"
   codesign --verify --strict -R='identifier "dev.vaultwarden.companionSlice"' "$P" && echo signed
   PROBE="$P/Contents/MacOS/vw-setup-probe"
   ```
   Run it from Terminal in your own logged-in session unless a step says
   otherwise. `hello` and `status` need no password; `authorize VERB` asks authd
   for that verb's right and sends `{}`. The P3 verbs then answer: `operator.add`
   and `service.start` carry out the verb (refused `not_installed` before item 5),
   `provider.setup` and `service.stop` are refused `invalid_request` (their
   requests are not `{}`), and the P4 verbs are refused `not_implemented`. Each is
   still authorized first, which is what items 3a-3g check.

## 1. Item 2: the sandboxed caller reaches the Mach service (D4), others do not

| # | Do | Expect |
|---|---|---|
| 2a | `$PROBE hello` | `helper <V>, protocol 1, minimum companion 0.1.0` |
| 2b | `$PROBE status` | JSON with `helper_version`, `receipt` (`present`/`absent`), `operator_is_caller` `true` when you are the receipt's operator |
| 2c | First launch of the probe | whether macOS 15+ shows an "access data from other apps" consent for the group; with the regenerated profile it should not (record either way) |
| 2d | Re-sign a copy **without** `application-groups` (same identity, same identifier), run `hello` | the lookup is denied by the sandbox: `connection invalidated …`, and `log show --last 2m --predicate 'eventMessage CONTAINS "mach-lookup"'` shows a deny for `9884BZY594.dev.vaultwarden.companion.setup` |
| 2e | Re-sign a copy ad hoc (`codesign --force --sign - --entitlements … "$P"`), run `hello` | `connection invalidated …`; the helper's log shows no `hello ok` |
| 2f | Re-sign a copy with the Developer ID identity but identifier `dev.vaultwarden.setupProbe` (Info.plist and `codesign --identifier`), run `hello` | `connection invalidated …` |
| 2g | An unsandboxed, unsigned build: `$(swift build … --show-bin-path)/vw-setup-probe hello` | `connection invalidated …` |

If 2a fails while 2e-2g behave, the app-group route (Q2 a) does not work on this
macOS: try the temporary exception (`com.apple.security.temporary-exception.mach-lookup.global-name`
= `9884BZY594.dev.vaultwarden.companion.setup`, Q2 b) instead of `application-groups`
and record the result.

## 2. Item 3: Authorization from the sandbox (§6.1)

| # | Do | Expect |
|---|---|---|
| 3a | `$PROBE authorize provider.setup` | an administrator prompt from authd whose text is "Vaultwarden Access wants to create its service accounts."; after a correct admin password: `refused: invalid_request` (P3: the probe sends `{}`) |
| 3b | Within 300 s: `$PROBE authorize operator.add` | **a new prompt** (each probe run makes a new AuthorizationRef, so the 300 s window does not carry over between processes; the companion keeps one reference per wizard run) — record whether it prompts |
| 3c | `$PROBE authorize service.start`, press Cancel | `refused: canceled` |
| 3d | `$PROBE authorize tls.create`, give a standard (non-admin) user's password | `refused: denied`, or authd asks again until Cancel (`canceled`): record which |
| 3e | `$PROBE authorize service.stop` | a prompt naming "stop its service, replace its keys or grant device management", and again on every run (timeout 0) |
| 3f | `$PROBE authorize provider.setup`, leave the prompt open | record what happens (authd's own timeout, or the probe's 300 s "no reply") |
| 3g | If the probe prints `AuthorizationCreate/MakeExternalForm failed in this process` | the rightless reference cannot be made inside App Sandbox: the design's fallback is an embedded non-sandboxed XPC service (§5.2 c); record the OSStatus |

The prompt must appear in your GUI session, attributed to the Vaultwarden Access
right, never to `vw-setup-helper` as a path.

## 3. Item 4: the console-session check (§5.1 step 3)

| # | Do | Expect |
|---|---|---|
| 4a | `ssh` into the Mac as the same operator, run `$PROBE status` | `refused: caller_refused`, then `connection invalidated …`; the helper's log shows `result=caller_refused` |
| 4b | Same SSH session: `$PROBE authorize provider.setup` | `refused: caller_refused`, **no** prompt on the Mac's screen |
| 4c | Same SSH session: `$PROBE hello` | answers (P2 choice: `hello` checks only the code identity so a companion can report versions; every verb checks the session) |
| 4d | (optional) Fast user switching: another user runs `$PROBE status` in their GUI session while you are the console user, or vice versa | `refused: caller_refused` for the session that is not the console's |

## 4. Item 5: `provider.setup` on macOS 27

P3 (design §3.8). This item **creates the provider's accounts and installs the
provider** on the Mac it runs on; run it on a Mac where that is wanted (or one
you can reset), with no provider installed by the Python installer yet. It uses
the CLI mode, which needs only the pkg; the companion's wizard (P5) will call
the same code over XPC. Keep the output of every step for #107.

```bash
H=/Library/VaultwardenAccess/libexec/current/vw-setup-helper
$H --version                                   # the pkg's version
$H status; echo "exit $?"                      # {"receipt": "absent"}, exit 1
dscl . -list /Users UniqueID | awk '$2 >= 400 && $2 < 500'      # before: note what is there
dscl . -list /Groups PrimaryGroupID | awk '$2 >= 400 && $2 < 500'
```

| # | Do | Expect |
|---|---|---|
| 5a | `$H provider.setup` without sudo | `vw-setup-helper: denied: provider.setup must run as root …`, exit 2, nothing changed |
| 5b | `sudo $H provider.setup` | progress lines, then JSON with `"operator": "<you>"`, the provider UID/GID (the lowest number in 400-499 free as both), `_vwhuman`/`_vwagent` GIDs, `"credentials": "incomplete"`, `"service": "disabled"`, `"relogin_required": true` |
| 5c | `dscl . -read /Users/_vwaccess GeneratedUID UniqueID PrimaryGroupID UserShell IsHidden` | `GeneratedUID` equals the receipt's `provider_uuid` (in `/Library/VaultwardenAccess/installer-receipt.json`, compare case-insensitively without dashes), `UserShell /usr/bin/false`, `IsHidden 1`. **This is the macOS 27 check**: the GeneratedUID must be the planned one, not one macOS assigned |
| 5d | `dscl . -read /Groups/_vwhuman GroupMembership` and `dsmemberutil checkmembership -U <you> -G _vwhuman` | `_vwaccess <you>`; "user is a member of the group" |
| 5e | `sudo launchctl print-disabled system \| grep vaultwarden-accessd` and `sudo launchctl print system/com.cantolla.vaultwarden-accessd` | `=> disabled`; "Could not find service" (the plist is in place, not loaded) |
| 5f | `sudo $H status; echo "exit $?"` | `"receipt_status": "installed"`, `"problems": []`, `"credentials": "incomplete"` with the missing files by path, exit 0 |
| 5g | `sudo $H provider.setup` again | the same JSON, `"relogin_required": false`; `log show --last 5m --predicate 'subsystem == "com.cantolla.vaultwarden-access.setup-helper"'` shows nothing refused |
| 5h | `sudo /usr/bin/python3 -I /usr/local/libexec/vw-provider-installer/scripts/macos-provider-install.py status` | the Python installer reads the helper's receipt: the same accounts and version, no problem except the credentials |
| 5i | `sudo dseditgroup -o edit -d <you> -t user _vwhuman`, then `sudo $H operator.add` | `"membership": "added"`, `"relogin_required": true`; 5d holds again |
| 5j | From another admin account (or `sudo -u <other admin> sudo …`): `sudo $H operator.add` | `vw-setup-helper: operator_mismatch: …`, exit 2 |
| 5k | `sudo $H service.start` | `vw-setup-helper: credentials_incomplete: …` until the credentials of [macos-setup.md](macos-setup.md) are in place; then `{"service": "running"}` and the provider starts locked |
| 5l | `sudo $H service.stop` | refused (usage, exit 64) without `--acknowledge-active-work`; with it, `{"service": "stopped"}` and `print-disabled` shows `disabled` again |

Log out and in after 5b and 5i before using the provider's human socket: the
new group reaches your session only at login.

## 5. Item 7: a pkg upgrade with a running provider

Needs two signed pkgs, the installed one (`A`, from item 5) and a newer one
(`B`), and a provider that is **running** (5k). The upgrade stops the provider;
programs it already released keep running (`AbandonProcessGroup`), and the
provider restarts locked.

```bash
sudo launchctl print system/com.cantolla.vaultwarden-accessd | grep -E 'state|pid|program'
cat /Library/VaultwardenAccess/installer-receipt.json | python3 -m json.tool | grep -E '"(active|previous)_version"'
ls /Library/VaultwardenAccess/libexec
sudo installer -pkg vaultwarden-access-B.pkg -target /
```

| # | Do | Expect |
|---|---|---|
| 7a | Before installing B, start a long consumer the provider released (any `vw-access run …` that sleeps) | it keeps running through 7b-7c (record its PID before and after) |
| 7b | Install B | `/var/log/install.log` shows `provider: upgraded A -> B (stopped while switching; …)` and the postinstall's `No account was created` line; Installer reports success |
| 7c | `sudo launchctl print system/com.cantolla.vaultwarden-accessd` | `state = running`, `program = /Library/VaultwardenAccess/versions/B/vaultwarden-accessd`, a new PID |
| 7d | The receipt | `active_version` B, `previous_version` A, no `switching` key, `last_switch` from A to B by `upgrade` |
| 7e | `sudo launchctl print system/com.cantolla.vaultwarden-access.setup-helper` and `$H --version` | the helper was restarted (`kickstart -k`) and reports B |
| 7f | `ls /Library/VaultwardenAccess/libexec` | `A`, `B`, `current -> B`; with a third pkg C later, only `B`, `C` and `current` remain |
| 7g | Re-install B | `provider: B is already the active version; nothing was stopped or started`; the provider's PID is unchanged |
| 7h | (optional) Make the upgrade fail: before installing a newer pkg, `sudo chmod 0700 /Library/VaultwardenAccess/versions` | Installer reports a failure; install.log shows `the provider upgrade did not complete` and the helper still loaded; `sudo $H status` names the problem. Restore with `sudo chmod 0755 …` and reinstall the pkg |
| 7i | Unlock the provider again in the companion | a fresh password approval is needed (the provider restarted locked) |

## 6. Afterwards

Sections 0-3: nothing to undo for the provider. Sections 4 and 5 leave an
installed provider; remove it with the installer's `uninstall` (with
`--purge --remove-accounts` to also remove its state and the accounts
`provider.setup` created), [desktop-installation.md](desktop-installation.md).
To remove the helper itself, see
[desktop-installation.md](desktop-installation.md) ("Removing the setup
helper"). Delete `~/vw-probe`; it carries the companion's identifier and must
not be kept beside a real companion.
