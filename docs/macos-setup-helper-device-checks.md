# macOS setup helper: device checks for P2 (owner)

The checks of [design §11.2](design/macos-setup-helper.md#112-needs-a-real-mac-owner-recorded-checklist)
items 2-4 that the P2 skeleton (#107) makes possible. They need a real Apple
Silicon Mac on macOS 27, an administrator account, the team's Developer ID
identity and its provisioning profile, so CI cannot run them. Nothing here
creates an account or touches the provider. Record each result (pass, fail, or
what macOS did instead) in #107; a **TV** claim of the design that fails moves to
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
   for that verb's right, and P2 then refuses the verb `not_implemented`.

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
| 3a | `$PROBE authorize provider.setup` | an administrator prompt from authd whose text is "Vaultwarden Access wants to create its service accounts."; after a correct admin password: `refused: not_implemented` |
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

## 4. Afterwards

Nothing to undo for the provider. To remove the helper itself, see
[desktop-installation.md](desktop-installation.md) ("Removing the setup
helper"). Delete `~/vw-probe`; it carries the companion's identifier and must
not be kept beside a real companion.
