# macOS setup helper: device checks for P2-P6 (owner)

The checks of [design §11.2](design/macos-setup-helper.md#112-needs-a-real-mac-owner-recorded-checklist)
items 2-4 that the P2 skeleton (#107) makes possible, items 5 and 7 that P3
adds (sections 4 and 5), the parts of item 9 that P4 adds (section 6), items 1, 6, 8 and the rest of 9 that the P5 wizard adds (section 7), and item 10, the P6 `uninstall` and `rollback` CLI (section 8; not yet run). They need a real Apple Silicon Mac on macOS 27, an
administrator account, the team's Developer ID identity and its provisioning
profile, so CI cannot run them. Sections 0-3 create no account and do not touch
the provider; sections 4-8 do, and say so. Section 8 removes the provider and the helper: run it last. Run sections 1-3 before section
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
   ≥ 0.2.0 (the floor since P5, design §3.10 D3), in the console user's GUI session. `vw-setup-probe` is a client of
   the helper with no other function; sign it like the companion:
   ```bash
   swift build --package-path macos-setup-helper -c release --product vw-setup-probe
   P=~/vw-probe/Probe.app; mkdir -p "$P/Contents/MacOS"
   cp "$(swift build --package-path macos-setup-helper -c release --show-bin-path)/vw-setup-probe" "$P/Contents/MacOS/"
   plutil -create xml1 "$P/Contents/Info.plist"
   for e in CFBundleIdentifier:dev.vaultwarden.companionSlice CFBundleExecutable:vw-setup-probe \
            CFBundlePackageType:APPL CFBundleShortVersionString:0.2.0 CFBundleVersion:2; do
     plutil -insert "${e%%:*}" -string "${e#*:}" "$P/Contents/Info.plist"; done
   cp <the companion's Developer ID profile> "$P/Contents/embedded.provisionprofile"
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
   for that verb's right and sends `{}` (for `tls.create` a non-replacing
   loopback request, for `companion.grant-admin` an all-zero fingerprint). Every
   request is decoded before any prompt (design §3.9 D11), so `provider.setup`,
   `service.stop`, `backend.install`, `secret.store` and `companion.enroll` are
   refused `invalid_request` **without** a prompt. `operator.add`, `service.start`,
   `tls.create` and `companion.grant-admin` prompt and then run: before section 4
   each is refused `not_installed`, which is what items 3a-3g check.

## 1. Item 2: the sandboxed caller reaches the Mach service (D4), others do not

| # | Do | Expect |
|---|---|---|
| 2a | `$PROBE hello` | `helper <V>, protocol 1, minimum companion 0.1.0` |
| 2b | `$PROBE status` | JSON with `helper_version`, `receipt` (`present`/`absent`), `operator_is_caller` `true` when you are the receipt's operator |
| 2c | First launch of the probe | whether macOS 15+ shows an "access data from other apps" consent for the group (record either way; design §3.10 D14) |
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
| 3a | `$PROBE authorize operator.add` | an administrator prompt from authd whose text is "Vaultwarden Access wants to create its service accounts."; after a correct admin password: `refused: not_installed` (the `provision` right; `authorize provider.setup` is refused `invalid_request` before any prompt, §3.9 D13) |
| 3b | Within 300 s: `$PROBE authorize operator.add` | **a new prompt** (each probe run makes a new AuthorizationRef, so the 300 s window does not carry over between processes; the companion keeps one reference per wizard run) — record whether it prompts |
| 3c | `$PROBE authorize service.start`, press Cancel | `refused: canceled` |
| 3d | `$PROBE authorize tls.create`, give a standard (non-admin) user's password | `refused: denied`, or authd asks again until Cancel (`canceled`): record which |
| 3e | `$PROBE authorize companion.grant-admin` | a prompt naming "stop its service, replace its keys or grant device management", and again on every run (timeout 0) |
| 3f | `$PROBE authorize operator.add`, leave the prompt open | record what happens (authd's own timeout, or the probe's 300 s "no reply") |
| 3g | If the probe prints `AuthorizationCreate/MakeExternalForm failed in this process` | the rightless reference cannot be made inside App Sandbox: the design's fallback is an embedded non-sandboxed XPC service (§5.2 c); record the OSStatus |

The prompt must appear in your GUI session, attributed to the Vaultwarden Access
right, never to `vw-setup-helper` as a path.

## 3. Item 4: the console-session check (§5.1 step 3)

| # | Do | Expect |
|---|---|---|
| 4a | `ssh` into the Mac as the same operator, run `$PROBE status` | `refused: caller_refused`, then `connection invalidated …`; the helper's log shows `result=caller_refused` |
| 4b | Same SSH session: `$PROBE authorize operator.add` | `refused: caller_refused`, **no** prompt on the Mac's screen |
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

## 6. Item 9 (P4): the credential verbs and the companion identity

P4 (design §3.9). This puts the provider's credentials in place through the
helper instead of the manual steps of [macos-setup.md](macos-setup.md): it
**writes TLS keys, `backend.json`, the API client secret and an enrolled
companion into the installed provider's state**. Run it after section 4 on the
same Mac, with the provider stopped. The companion is a throwaway openssl key
made for this check, never a real companion's; it is granted administration in
6h, so remove it afterwards (section 8). The verbs run in the CLI mode (sudo is
the authorization); 6l checks the XPC path.

```bash
H=/Library/VaultwardenAccess/libexec/current/vw-setup-helper
S=/Library/VaultwardenAccess/state
sudo $H service.stop --acknowledge-active-work 2>/dev/null; sudo launchctl print system/com.cantolla.vaultwarden-accessd 2>&1 | head -1
mkdir -m 700 ~/vw-p4 && cd ~/vw-p4
openssl ecparam -name prime256v1 -genkey -noout -out companion.key
openssl req -new -key companion.key -subj "/CN=Device check" -outform DER -out companion.csr.der
ls -la ~ | grep -c vw-setup                     # 0: nothing is written in your home by the helper
```

| # | Do | Expect |
|---|---|---|
| 6a | `sudo $H tls.create --server-dns "$(scutil --get LocalHostName | tr A-Z a-z).local"` | JSON: `"tls": "created"`, `"companion_ca": "created"`, `server_ca_der` and `server_leaf_sha256` |
| 6b | `sudo ls -le $S` | `provider-cert.pem`, `provider-key.pem`, `server-ca.pem`, `companion-ca.pem`, `companion-ca.key`, `.provider-state.lock`, `provider-state.json`: each `-rw-------`, owner `_vwaccess`, no ACL line; **no** server CA key anywhere (`sudo find $S -name '*ca*key*'` lists only `companion-ca.key`); no `.tls-*` scratch directory left |
| 6c | `sudo $H tls.create` again | `vw-setup-helper: exists: vaultwarden-accessd --setup-provider-tls exited 3`, exit 2, nothing changed (`sudo shasum $S/*.pem` before and after) |
| 6d | `sudo shasum $S/*.pem`, `sudo $H tls.create --replace`, `sudo shasum $S/*.pem` | `"tls": "replaced"`, `"companion_ca": "kept"`; `provider-cert.pem`/`provider-key.pem` changed, `companion-ca.pem` unchanged |
| 6e | `sudo $H backend.install --server https://<your vault> --email <account email> --client-id <user.… from the web vault> --encrypted-key '<2.… from your vaultwarden-cli login>' --kdf pbkdf2 --kdf-iterations <N>` (the values of [macos-setup.md](macos-setup.md) step 3; none is a secret) | `{"backend": "installed"}`; `sudo ls -le $S/backend.json` is `-rw-------` `_vwaccess`; the same command again gives `"unchanged"`; one value changed gives `exists` and the file is untouched |
| 6f | `sudo $H secret.store`, type the API client secret at `API client secret:` | the prompt does not echo; `{"record": "bootstrap-client-secret", "secret": "stored"}`. While the prompt waits, `ps -axo pid,command \| grep -e vaultwarden-accessd -e vw-setup-helper` shows only flags, and `sudo ls -le $S/secrets` afterwards shows the record `-rw-------` `_vwaccess` |
| 6g | `sudo $H companion.enroll --csr-base64 "$(base64 -i companion.csr.der)" --label "Device check" \| tee enroll.json` | `"administrator": false`, a `fingerprint_sha256` and a `certificate_der`. `python3 -c 'import json,base64;open("companion.der","wb").write(base64.b64decode(json.load(open("enroll.json"))["certificate_der"]))'`, then `openssl x509 -inform DER -in companion.der -noout -subject -ext extendedKeyUsage,basicConstraints` shows `CN=Device check`, `TLS Web Client Authentication`, `CA:FALSE`; `shasum -a 256 companion.der` equals the fingerprint |
| 6h | `sudo $H companion.grant-admin --fingerprint $(printf '0%.0s' {1..64})`, then with the fingerprint of 6g | the first: `invalid_request` (not enrolled); the second: `"administrator": true`. `(cd / && sudo -u _vwaccess /Library/VaultwardenAccess/versions/$(readlink /Library/VaultwardenAccess/libexec/current)/vaultwarden-accessd --state-root $S --companion-list)` lists `Device check` |
| 6i | `sudo $H status` | `"credentials": "complete"`, no problem; then `sudo $H service.start` gives `{"service": "running"}` |
| 6j | `sudo $H tls.create --replace` while it runs | `service_running`, nothing changed; stop it again (`sudo $H service.stop --acknowledge-active-work`) for 6l |
| 6k | The identity, approximately (§7.2, **TV**): `security create-keychain vw-p4.keychain`, `security import companion.key -k vw-p4.keychain`, `security import companion.der -k vw-p4.keychain`, `security find-identity -v -p ssl-client vw-p4.keychain` | one valid identity named `Device check`. This checks that a key plus a separately added certificate resolve as an identity; the real item 9 (a non-extractable key made by the sandboxed companion, used by `PinnedTransport`) needs the P5 companion. Record what macOS shows |
| 6l | XPC (the companion's path): `$PROBE authorize tls.create`, then `$PROBE authorize companion.grant-admin` | the `credentials` prompt, then `refused: exists` (6a's files are there); the `disruptive` prompt, then `refused: invalid_request` (the probe's all-zero fingerprint is not enrolled). The helper's log has `tls.create … result=exists` and the exit-code detail, no request value |
| 6m | `log show --last 30m --predicate 'subsystem == "com.cantolla.vaultwarden-access.setup-helper"' \| grep -i -e '<your email>' -e 'BEGIN' -e '2\.'` | nothing: no request field, key or secret is logged |

## 7. Items 1, 6, 8 and 9 (P5): the guided setup in the companion

P5 (design §3.10). The released companion drives the helper itself. This
**creates the provider accounts, its keys, connects it to your Vaultwarden
account, enrolls this Mac and starts the provider**: run it on a Mac without
an installed provider (after section 8's removal, or on another Mac), with a
Vaultwarden account you may use for testing (PBKDF2, with a personal API key).

Prerequisite: the release's app claims the app group
`9884BZY594.dev.vaultwarden.companion` (design §3.10 D14: the signing team
authorizes it; the profile does not list it). Check it first:

```bash
A="/Applications/Vaultwarden Access.app"   # where you put the release's app
codesign -d --entitlements - "$A" 2>/dev/null | grep -A2 application-groups
codesign -dv "$A" 2>&1 | grep TeamIdentifier
```

The first lists `9884BZY594.dev.vaultwarden.companion`; the second is
`TeamIdentifier=9884BZY594`. A build from source (debug, or
an unsigned release) has no app group: its wizard reaches step 3 with "The setup
service is not reachable" and shows the commands; that is expected (§3.10 D8).

| # | Do | Expect |
|---|---|---|
| 7a | Item 1. Download the release's `vaultwarden-access-<V>.pkg` in Safari, then `spctl -a -vv -t install ~/Downloads/vaultwarden-access-<V>.pkg` and `xattr -p com.apple.quarantine ~/Downloads/vaultwarden-access-<V>.pkg` | `accepted`, `source=Notarized Developer ID`; the quarantine attribute is present. Open it in Finder: Installer runs it after its admin prompt, with no Gatekeeper warning |
| 7b | Item 1. With `<V>` installed, open an older release's pkg (or `sudo installer -pkg <older>.pkg -target /`) | Installer stops in preinstall with the downgrade message; `readlink /Library/VaultwardenAccess/libexec/current` is still `<V>` |
| 7c | Item 8. System Settings > General > Login Items & Extensions, "Allow in the Background" | one entry for the setup helper, shown with the companion's name and icon (not "Unknown developer"). Record exactly what is shown |
| 7d | Item 8. Turn that entry off, open the companion, Settings > Guided provider setup | step 3 with "The setup service is not reachable…", the commands expanded, `…/vw-setup-helper status` among them. Turn the entry on, press "Check again": the wizard moves on without a restart |
| 7e | Item 6. Open the companion from `/Applications`, Settings > Guided provider setup, and follow each step: Create accounts (prompt), Create keys and certificates (prompt, or none within 300 s), Sign in (server, email, API key `client_id` and `client_secret`), Connect the provider (prompt), Enroll this Mac (prompt), Start the provider (prompt) | each prompt names its right (`…setup.provision`, `…credentials`, `…service`); after "Create accounts" the notice to log out and in. After each step the wizard shows the next one; quitting and reopening the app at any point resumes at the same step (recreating the server certificate if it quits between "keys" and "enroll", D6). The last step is "Unlock and verify" |
| 7f | Item 6. While the wizard waits at "Sign in", `ps -axo pid,command \| grep -i -e secret -e companion_slice` and, after "Connect", `log show --last 10m --predicate 'subsystem == "com.cantolla.vaultwarden-access.setup-helper"' \| grep -c -e '<the client secret>'` | no secret on a command line; `0` |
| 7g | Item 6. An Argon2id test account at "Sign in" | the Argon2id text; nothing was sent to the helper (`log show … \| grep backend.install` is empty) |
| 7h | Item 6 and item 9. "Go to unlock", unlock with the master password, then run a protected request from Terminal (`vw-access list` or the documented one) and approve it in the companion with Touch ID or the password | the request appears, approval works, the item is returned. `security find-identity -v -p ssl-client` lists the identity named after the wizard's label; `security find-key -l "Vaultwarden Access companion"` (or Keychain Access) shows the key as not extractable. This is item 9: the generated key plus the added certificate works for mTLS from the sandbox |
| 7i | Optional: "Allow this Mac to manage devices" on the last step | the `disruptive` prompt, then "This Mac can manage devices."; Devices lists this Mac as administrator |

Record in #107 which steps prompted, the Login Items text (7c), and whether
macOS showed an "access data from other apps" consent at any point (design
§5.2 **TV**, §3.10 D14).

## 8. Item 10 (P6): `rollback` and `uninstall` from Terminal

Not yet run. Needs an installed provider from sections 4-7 (with two versions
recorded for 8a, i.e. after section 5's upgrade) and destroys it at the end: run
it last, on the disposable setup. `H=/Library/VaultwardenAccess/libexec/current/vw-setup-helper`.
Keep each command's full output (standard output ends with a JSON summary) and
its exit code (`echo $?`).

| # | Do | Expect |
|---|---|---|
| 8a | `$H rollback --confirm-state-compatible --acknowledge-active-work` as yourself (no sudo), then `sudo $H rollback --to-version` | `vw-setup-helper: denied: rollback must run as root: …`, exit 2; then a usage line and exit 64. Nothing changed (`$H status`) |
| 8b | `sudo $H rollback --confirm-state-compatible --acknowledge-active-work` | the switch lines, then `{"from": <new>, "rollback": "switched", "to": <old>}`, exit 0. `sudo launchctl print system/com.cantolla.vaultwarden-accessd` runs `versions/<old>/vaultwarden-accessd`; the provider is locked; the companion unlocks it. Run it again: "Already rolled back to <old>", `already_rolled_back`, exit 0 |
| 8c | `sudo /usr/bin/python3 -I /usr/local/libexec/vw-provider-installer/scripts/macos-provider-install.py status` | the Python installer reads the receipt the helper wrote: active `<old>`, previous `<new>`, no problem. Then `sudo $H rollback --to-version <new> --confirm-state-compatible --acknowledge-active-work` switches forward again |
| 8d | `sudo $H uninstall` (no acknowledgement) | `vw-setup-helper: invalid_request: stopping the provider closes admission; …`, exit 2; the provider still runs |
| 8e | Change one byte of the provider's LaunchDaemon plist (`sudo sh -c 'echo "<!-- edited -->" >> /Library/LaunchDaemons/com.cantolla.vaultwarden-accessd.plist'`), then `sudo $H uninstall --acknowledge-active-work` | the provider is stopped and its versions removed; `/Library/LaunchDaemons/com.cantolla.vaultwarden-accessd.plist (not written by this installer)` is listed as retained, `"provider": "incomplete"`, no `setup_helper` key, exit 3. `sudo launchctl print system/com.cantolla.vaultwarden-access.setup-helper` still prints (the helper stays) and `pkgutil --pkgs \| grep cantolla` still lists both components. Run the same command again: exit 3 again with the same retained line (the receipt no longer records the plist, so restoring the original bytes would not clear it either). Remove the retained plist by hand: `sudo rm /Library/LaunchDaemons/com.cantolla.vaultwarden-accessd.plist` |
| 8f | `sudo $H uninstall --acknowledge-active-work` | (after 8e's hand removal) "cleared the launchd disable override for com.cantolla.vaultwarden-accessd", nothing retained, exit 0, `"provider": "uninstalled"`, `"retained": []`, `"setup_helper"` with `"launchd": "booted_out"`, `"plist": "removed"` and both package ids under `pkg_receipts_forgotten`. Then: `launchctl print system/com.cantolla.vaultwarden-accessd` and `…setup-helper` both fail; `/Library/LaunchDaemons/com.cantolla.vaultwarden-access*.plist` are gone; `pkgutil --pkgs \| grep cantolla` prints nothing; `/Library/VaultwardenAccess/versions` and `run` are gone; `state/` (with `secrets/`), the receipt (`"status": "uninstalled"`) and the accounts (`dscl . -read /Users/_vwaccess`) remain; `libexec/` and `/usr/local/libexec/vw-provider-installer` remain (`left_in_place`) |
| 8g | `sudo $H uninstall --purge --remove-accounts --acknowledge-active-work` (the helper binary under `libexec/` still runs with its daemon gone) | exit 0: `state/` is gone, the accounts and groups `provider.setup` created are gone (`dscl . -read /Users/_vwaccess` fails), your own account and `admin` membership are untouched, `/Library/VaultwardenAccess/account-tombstones.json` lists the removed GeneratedUIDs, the receipt is gone, `"setup_helper"` reports `"launchd": "not_loaded"`, `"plist": "absent"`, no receipts forgotten and `"retained": []` |
| 8h | The manual cleanup of [desktop-installation.md](desktop-installation.md#the-setup-helper-from-terminal): `sudo rm -R /Library/VaultwardenAccess/libexec /usr/local/libexec/vw-provider-installer` and the `security authorizationdb remove` loop | `security authorizationdb read com.cantolla.vaultwarden-access.setup.provision` fails. Optional: reinstalling the pkg works (it re-registers the rights and loads the helper) |

Record in #107 the exit codes, the JSON of 8b, 8e, 8f and 8g, and whether
`pkgutil --volume / --forget` behaved as on a normal volume (design §3.11 D6
**TV**). A failure moves item 10 back to the Python installer's `uninstall`
(still documented) until it is fixed.

## 9. Afterwards

Sections 0-3: nothing to undo for the provider. Section 7: remove the provider as below; the wizard's key and certificate are in your login Keychain (`Vaultwarden Access companion`), delete both. Section 6: revoke the
throwaway companion (`sudo -u _vwaccess …/vaultwarden-accessd --state-root
/Library/VaultwardenAccess/state --companion-revoke <fingerprint>` with the
service stopped), `security delete-keychain vw-p4.keychain`, and delete
`~/vw-p4`. Sections 4-7 leave an installed provider; section 8 removes it with the
helper's `uninstall` (or use the Python installer's `uninstall`, still
documented as the manual fallback in
[desktop-installation.md](desktop-installation.md)). Delete `~/vw-probe`; it carries the companion's identifier and must
not be kept beside a real companion.
