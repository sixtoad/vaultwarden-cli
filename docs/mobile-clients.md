# Mobile approval clients: the platform contract (issue 60)

Android and iOS approval clients reuse the companion's Flutter UI, its Rust
core (`companion/rust`) and its Dart channel clients. What each platform adds
is **native code that implements the same method channels as macOS**, with
the same methods, arguments, closed reply schemas and error behaviour. The
macOS Runner (`companion/macos/Runner`) is the reference implementation.

Nothing a native side returns grants authority. Rust builds and checks every
transcript, and the provider verifies every signature. A native side that
cannot do something exactly as specified returns an error (or `unavailable`),
never a partial or synthesized success.

## Dart side (shared, already selected per platform)

| Dart (`companion/lib/platform/`) | Channel | Notes |
|---|---|---|
| `ProviderPlatform` / `NativeProviderPlatform` (`provider.dart`) | `dev.vaultwarden.companionSlice/provider` | pinned mTLS transport |
| `ApprovalKeyPlatform`, `UserVerificationPlatform` / `NativeApprovalKeyPlatform` (`approval_key.dart`) | `dev.vaultwarden.companionSlice/approvalKey` | hardware approval key |
| `ReviewNotificationPlatform` / `NativeReviewNotificationPlatform` (`notifications.dart`) | `dev.vaultwarden.companionSlice/notifications` | notification entry |
| `DeviceSignalPlatform` / `NativeDeviceSignalPlatform` (`approval_client.dart`) | `dev.vaultwarden.companionSlice/lifecycle` | lock/interruption signals (mobile only) |
| `initializePackagedCore` / `packagedCorePath` (`core_loader.dart`) | — | Rust core loader |

`approvalClientSystems` (`macos`, `android`, `ios`) decides where the native
channel clients are live. Linux and Windows have no native channels: their
transport and approval key are the Rust core (`coreTransportSystems`,
`CoreProviderPlatform`, `CoreApprovalKeyPlatform`), with the same methods,
closed replies and limits; see "Windows and Linux" below.
`mobileSystems` (`android`, `ios`) decides what a phone never shows: desktop
installation controls (`DeviceCapabilities.cliInstall` is false there).

The synthetic Touch ID demonstration (`signer.dart`, channel `.../signer`) and
the disposable pilot (`setupDisposablePilotV1`) are macOS-only and are **not**
part of the mobile contract.

## 1. Provider transport (`.../provider`)

The client identity (private key + leaf certificate) and the CA/pin live only
in platform secure storage: the iOS Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`,
never synchronizable) or the Android Keystore (non-exportable key; the leaf and
pin in storage only the app can read). Neither the private key nor a PKCS#12
ever crosses into Dart or Rust.

| Method | Arguments | Reply |
|---|---|---|
| `configuration` | none | `{configured:false}` or `{configured:true, endpoint, pin, fingerprint, uncertainId[, managementRecovery]}` (see `NativeProviderPlatform._parse`) |
| `setup` | `{endpoint, pin, passphrase}` | same as `configuration`; a phone that has no file-based import returns `FlutterError(code: "unsupported")` |
| `send` | `Uint8List` body, ≤ 16 KiB | `Uint8List` response, ≤ 1 MiB |
| `settle` | request id (43 base64url chars) | `null` |

Native → Dart: `invalidate` whenever the app leaves the foreground or the
provider session must be retired. The argument is a reason: `close` or
`inactive` (phones and macOS), and on macOS also `sleep` (system sleep). Dart
treats every reason alike (it retires the provider session); a phone sends
`close` or `inactive`.

Transport rules, identical to macOS `PinnedTransport`:

- HTTPS only; the server leaf DER SHA-256 must equal `pin` (64 lowercase hex).
  No system trust fallback, no user-installed CA, no proxy-supplied certificate.
- The client presents exactly the stored identity; `fingerprint` is the SHA-256
  of its leaf DER and is the `approval_client` of every transcript.
- Before a body is sent, persist its uncertain id (`beforeSend` on macOS) so a
  process kill during the exchange reports `uncertainId` on the next
  `configuration`; `settle` clears it.
- One exchange at a time (overlap is an error). Errors carry only a code
  (`provider_unavailable`, ...), never bodies, paths, passwords or OS text.

A phone is normally configured by pairing (`docs/design/mobile-guided-pairing.md`)
rather than by `setup`. Its key is generated on the phone; these provider-channel
methods (Android and iOS only, Dart `NativePhoneIdentityPlatform`, driven by
`requestPhoneCertificate` and the `PhoneIdentityAttempt` it returns) carry the
rest.
`pairingId` is 32 lowercase hex chosen by Dart; one attempt is open at a time,
in memory only.

| Method | Arguments | Reply |
|---|---|---|
| `identityCreate` | `{pairingId}` | `{publicKey}`: the 65-byte SEC1 point of a new P-256 key. Android: StrongBox, else the TEE, no user authentication; a key whose reported level is not StrongBox or TEE (software, unknown, unknown-secure) is deleted, a refused StrongBox key gets one TEE try. iOS (a) builds: the Secure Enclave, `WhenUnlockedThisDeviceOnly`, `.privateKeyUsage` only; (b) builds (`COMPANION_IDENTITY_KEYCHAIN_KEY`): a Keychain software key, this device only. Refused unless the app is in the foreground, no `setup`/`send`/install is in flight and no request is pending |
| `identitySign` | `{pairingId, info}` (≤ 4 KiB DER) | `{signature}`: DER ECDSA-SHA256 over `info`, the request info `setup_csr_info` built |
| `identityInstall` | `{pairingId, certificate, ca, endpoint, pin, label}` | the `configuration` reply; the leaf must certify exactly this key and is stored with it (Android: same Keystore entry; iOS: the Keychain identity whose leaf is that certificate, by persistent reference). The CA, route and pin are checked before the key entry changes |
| `identityDiscard` | `{pairingId}` | `null`; deletes the attempt's key (no-op when none is open) |

**Attempt lifecycle (both platforms).** `identityCreate` opens the attempt; a
failed create ends it (Android: only if it still holds that key). Sign and
install use it. `identityInstall` ends it **immediately after the
configuration is saved**, before the reply is read back, so from then on
`identityDiscard` is a no-op and can never delete the key that configuration
names. If that read-back then fails, the reply is its error code
(`provider_configuration_*` or `provider_identity_unavailable`) although the
configuration was saved. Any other install failure leaves the attempt open.
`identityDiscard` is refused (`provider_unavailable`) while a create, sign or
install for the attempt is in flight (Android; on iOS every identity call runs
to completion on the main actor, so none overlaps). Natively nothing else ends
an open attempt: while one is open every new `identityCreate` is refused, until
`identityDiscard` or a process restart (the leftover key is then the reinstall
sweep's, M3). There is no native "discard whatever is open".

**Dart owns the attempt.** `requestPhoneCertificate` discards after ANY failure
from the create on, a reply it refuses included, and otherwise returns a
`PhoneIdentityAttempt` (the pairing id and the request to send). The caller
must end it on every exit: `install(certificate, ca)`, or `discard()` on any
other path (the request could not be sent, no answer, the user cancelled; a
`finally` is the simple form, since a discard after a successful install is a
no-op and a discard during an install waits for it). `install` runs once; any
failure discards the native attempt (a refused discard leaves `open` true for
the caller's `discard()` to retry). Because a failure after the save carries an
ordinary code, `install` reads `configuration` before the install and again
after a native failure: a configuration for another route or pin, or one
unchanged since before (the same provider paired earlier), rethrows the
failure (nothing of this attempt was saved, the pairing restarts from a new
key); a configured route and pin for this target that changed is the saved
install and is returned as success; otherwise (the read after fails, or the
read before failed and the configuration now names this target) it refuses
with Dart's own `provider_install_uncertain`: a configuration naming the new
key may be saved, so read `configuration` and do not restart pairing blindly.
Dart checks the endpoint, pin and label (`PhoneProviderTarget`) before the
create, and the certificate and CA sizes before the install. Dart's endpoint
rule is applied to the raw text and is at least as strict as both native rules
(exact `https://`; an IPv4 literal, bracketed IPv6 literal or ASCII LDH name;
port 1-65535; raw path `''`, `/` or `/v1/companion`; no user info, query,
fragment or `%`), so a target it admits is never refused natively for its
route. Natively a refused CA, route or pin at install is
`provider_configuration_invalid`.

Errors are codes only (`phoneIdentityCodes`): `provider_unavailable` (bad
arguments, an attempt already open or busy, not in the foreground, another call
in flight, a pending recovery), `provider_identity_unavailable` (the key could
not be made, read, used or certified), `provider_identity_unsafe` (no secure
key storage: Android has only a software or unknown-level key, or an iOS (a)
build has no Secure Enclave), `provider_configuration_invalid` (also Dart's own
checks) and `provider_configuration_unreadable`. Until multi-provider storage
(M2) the install replaces the single configuration and the `label` is
validated but not stored.

**UV before M1 merges** (design §10.1): on iOS, that URLSession client
authentication works with a Secure Enclave key (checklist item 5; if it does
not, builds switch to (b), whose non-extractability is itself unverified); on
Android, that StrongBox accepts the `NONE`/`SHA-256` digests TLS client
authentication needs (else keys land in the TEE) and that the Keystore key
authenticates TLS against the provider.

### Phone identity device test

The `identity*` methods have no caller in the app until M3. This test runs them
on a real phone, against a throwaway provider on your computer. Use it for the
device checks in `docs/design/mobile-guided-pairing.md` §10.1. Android is
described here; for the iPhone see `docs/ios-approval-client.md`.

You need an arm64 phone with Android 11 or later, a USB cable, `adb`, Rust and
Python 3. The Android SDK is not needed.

1. Turn on USB debugging on the phone, connect it, and accept the computer.
2. Check out the commit you want to test. Download the test app from the
   "Android approval client" job of that commit's CI run (kept 5 days):
   `gh run download <run-id> --name phone-identity-test-apk --dir <new-folder>`
3. Run `scripts/phone-identity-test-android.sh <new-folder>/phone-identity-test.apk`
   and tap Run in the test app each time the script asks (three times).

The script restarts the test app after the first pass and reinstalls it after
the second. At the end it removes the test app and prints the path of a results
file. The app says which commit it was built from. The run stops if that is not
your checkout's commit. For a pull request, CI builds that commit merged with
`main`.

**When an attempt fails,** the terminal says so. Tap Run on the phone to try
again. A failure can also be the true answer: press Ctrl-C to keep it. The
results then end with `result: FAILED in phase <phase>`. `NOT FINISHED` means
that no attempt gave an answer. The server waits one hour for the phone.

In the results file:

- `strongbox_spec` answers whether StrongBox takes the product's key
  parameters. The app makes one extra key with exactly these parameters and
  deletes it. `accepted` and `refused` are answers. `unavailable` means that the
  phone has no StrongBox: the question is then **not answered**, and the file
  says so. `phone_strongbox` is what the phone itself says.
- `key_level` is where the product's own key is: `strongbox` or `tee`. Android
  11 (API 30) cannot tell them apart and gives `secure_hardware`.
- `mtls_exchange` is one `session` request through the product's `send`. The
  `server:` lines give the certificate fingerprint that authenticated.
- `reinstalled_app_sees_keys` is `none` or `left-<n>`. Android keeps Keystore
  entries per app UID, so read it with the `app_uid` lines. With the same UID,
  the app would see a key that was left. With another UID, `none` shows only
  that the new app cannot see the old keys. That Android deletes them at the
  uninstall is its documented behaviour; this test does not prove it.
- `clock_skew_seconds` is the phone's clock minus the computer's. The script
  warns above 30 seconds, because the test certificates are new.

**What the results do not prove.** They are not authenticated. On Android the
helper port is loopback through `adb reverse` with a fixed word, so another
program on the computer, or another app on the phone, could use it during the
run. Do not run the test beside software you do not trust.

How it is built:

- **Server:** `src/adapters/companion/phone_identity_device.rs`, an ignored
  library test. It runs the provider's own TLS setup, CSR parser, certificate
  issue and companion listener, with a new CA in a private temporary directory
  that is deleted at the end. No Vaultwarden and no provider state are used.
  Port 18443 is the provider. Port 18444 is a plain HTTP helper that carries
  only public values and results. For Android both listen on loopback, through
  `adb reverse`.
- **App:** `companion/integration_test/phone_identity_device.dart`, with the
  application id `dev.vaultwarden.companionSlice.identitytest`. Android keeps
  its Keystore entries and files apart from the companion app's.
- **Without a phone:** `companion/test/phone_identity_live_test.dart` runs the
  app's steps with a software key against the real test server. It is skipped
  unless a rehearsal sets its variables.
- **Native helper:** it reports the key level, counts this app's keys and makes
  the StrongBox test key. It is compiled only with the Gradle property `phoneIdentityTest` (Android) or the
  Swift condition `COMPANION_IDENTITY_DEVICE_TEST` (iOS). CI checks that the
  default builds do not contain it.

## 2. Approval key (`.../approvalKey`)

One key per **(provider, client)**: per `KeyBinding(providerIdentity,
approvalClient)`, both 64 lowercase hex. macOS names it with the tag
`dev.vaultwarden.companion.approval-v2.key.<sha256(providerIdentity || approvalClient) hex>`;
mobile uses the same derivation for its alias.

Key attributes (all required):

- ECDSA **P-256**, generated in hardware: the Secure Enclave on iOS; on Android
  the Keystore with StrongBox when present, otherwise the TEE. A software key
  is `unsafe`, never used. Android checks the level after generation (and on
  every `read`) with `KeyInfo.getSecurityLevel()` (API 31+;
  `KeyInfo.isInsideSecureHardware()` before): only
  `SECURITY_LEVEL_STRONGBOX` or `SECURITY_LEVEL_TRUSTED_ENVIRONMENT` is used;
  anything else (`SOFTWARE`, `UNKNOWN_SECURE`, `UNKNOWN`) is `unsafe`.
- Non-exportable, this device only, never backed up or synchronized.
- **Biometric user verification for every signature**, with no reuse window
  and **no passcode-only approval**:
  - Android: `setUserAuthenticationRequired(true)`,
    `setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)`
    (Class 3 biometrics only, never `AUTH_DEVICE_CREDENTIAL`), auth per use
    through a `BiometricPrompt` `CryptoObject` with
    `setAllowedAuthenticators(BIOMETRIC_STRONG)`.
  - iOS: `SecAccessControl` with `.privateKeyUsage` and `.biometryCurrentSet`
    (never `.userPresence` or `.devicePasscode`, which accept the passcode and
    survive an enrollment change), and a fresh `LAContext` per signature.
- Invalidated by a biometric enrollment change (Android
  `setInvalidatedByBiometricEnrollment(true)`, iOS `.biometryCurrentSet`);
  `read` then reports `invalidated`.

**Decision (#60): no passcode-only approval on phones.** macOS has no passcode
fallback for its approval key (Touch ID only), and a key that the device
passcode alone unlocks would also outlive a biometric enrollment change, which
contradicts the invalidation rule above. Phones therefore never accept the
device credential as the approval verification: `availability` never replies
`deviceCredential` (Dart parses it as `unavailable` on every system), and a
device without enrolled strong biometrics approves with the **provider
password**, which is always offered.

| Method | Arguments | Reply |
|---|---|---|
| `availability` | none | macOS `touchID`; iOS `touchID` or `faceID`; Android `biometric`; otherwise `unavailable` (no biometrics enrolled, locked out, hardware missing) |
| `read`, `create`, `delete` | `{providerIdentity, approvalClient}` | key reply |
| `sign` | `{providerIdentity, approvalClient, session, token, purpose, transcript}` | key reply |
| `cancel` | `{session, token}` | `null` |

Dart accepts only its own system's `availability` values
(`verificationReplies`); macOS stays exactly as strict as before. The reply
also names the verification in the approval messages
(`VerificationWording`: "Face ID", "biometrics", "this device"); macOS keeps
"Touch ID" and "this Mac".

**Key reply** (closed schema, `parseKeyReply`): exactly
`{outcome, publicKey, signature}`. `outcome` is one of `KeyOutcome`
(`present absent created deleted signed invalidated cancelled unavailable
refused failed unsafe`). `publicKey` is empty or the 65-byte SEC1 uncompressed
point; `signature` is non-empty only for `signed` and is the **ASN.1 DER
ECDSA-SHA256** signature (8–72 bytes) over the transcript bytes as given
(the platform hashes; Dart sends the message, not a digest), exactly as
`SecKeyCreateSignature(.ecdsaSignatureMessageX962SHA256)` produces it. The
native side returns the signature as the platform made it and does not check
or verify it: the Rust core checks the DER encoding, that SHA-256 of
`publicKey` is the review's key id, and that the signature verifies over the
transcript with `publicKey` before any proof is built
(`provider_biometric_begin(handle, publicKey, signature)`; a refusal sends
nothing and keeps the review). See
`docs/implementation/shared-approval-checks-spec.md` S-3.

### Bound to the exact request

"Bound to the exact request" means all of the following, and the native side
enforces the parts it can see:

1. The transcript is the v2 transcript of `docs/companion-protocol.md`
   ("Approval transcript"; enrollment uses the proof-of-possession transcript),
   built by Rust from the provider's own review response for one request id,
   one ticket and one generation. Dart never edits it.
2. Before showing the prompt the native side parses the length-prefixed fields
   and refuses (`refused`) unless: field 0 is the domain for `purpose`, the
   provider identity and approval client equal the key's binding, and (approve)
   the key id equals SHA-256 of this key's public point, with the fixed field
   sizes (`ProductionApprovalContract.admits`). This guard is deliberately
   native, independent of Dart and Rust, and every platform's copy must give
   the Rust reference's verdict on the shared vectors
   (`companion/fixtures/approval-v2-admission.json`;
   `shared-approval-checks-spec.md` S-1, S-2).
3. One prompt is one signature over that one transcript; it is never cached,
   reused or replayed. `session` (32 lowercase hex) and `token` (strictly
   increasing within a session) identify the attempt; an overlapping or
   out-of-order `sign` is an error and `cancel` acts only on the open
   `(session, token)`.
4. The prompt is cancelled (reply `cancelled`) when the app is backgrounded,
   the screen locks, or `cancel` arrives. A prompt never outlives the unlocked
   foreground session.
5. Dart discards any signature that returns after the attempt was retired
   (see Lifecycle), and Rust refuses a signature whose prepared handle is not
   the current review's (`StaleHandle`).

## 3. Notifications (`.../notifications`)

Same methods as macOS: `status`, `armAuthorization`, `requestAuthorization`,
`enabled`, `setEnabled`, `post {token}`, `withdraw {tokens}`, `watching`,
`listen`; native → Dart `open` with a 22-character base64url token. The native
side owns the only notification text ("A request needs your review."); no
request detail is ever placed in a notification. Permission is asked only after
`armAuthorization` (the Settings toggle), never at launch. On a phone, opening
a notification brings the app forward and Dart loads a fresh review; the
notification itself carries no authority. Remote push transport is #61.

## 4. Lifecycle signals (`.../lifecycle`, mobile only)

Flutter's `AppLifecycleState` arrives on every platform. Mobile also sends
`signal` with `locked` (screen lock / protected data unavailable) or
`interrupted` (a system surface took over without a lifecycle change). Unknown
signals are ignored. macOS sends none: its native signer already cancels on
sleep, lock, session switch and close.

## 5. Rust core

`companion/rust` builds `cdylib` (Android: `jniLibs/<abi>/libcompanion_core.so`,
loaded by bare name), `staticlib` (iOS: linked into the Runner, loaded with
`ExternalLibrary.process`) and `rlib`. Targets: `aarch64-linux-android`,
`aarch64-apple-ios` (and `aarch64-apple-ios-sim` for the simulator). The
desktop installation module compiles on every target but phones never call it.
CI job `mobile-rust-core` checks and builds all three targets.

iOS: `ExternalLibrary.process` looks the bridge symbols up in the running
process at run time, and nothing in the Runner references them at link time,
so the linker drops an ordinary static library. The Runner keeps them with
`-force_load $(BUILT_PRODUCTS_DIR)/libcompanion_core.a` (the build phase puts
the archive of the SDK being built there) plus `-Wl,-export_dynamic` in
`OTHER_LDFLAGS` for every configuration: `-force_load` alone loads the
objects, but a Release executable's `-dead_strip` still removes globals that
only `dlsym` reaches. Without both the app builds and fails at the first Rust
call with a missing-symbol error. A Debug build (Xcode 16+,
`ENABLE_DEBUG_DYLIB`) links the app code and the core into
`Runner.app/Runner.debug.dylib`, not the `Runner` stub; `dlsym` finds them
there, and `scripts/test-ios-companion.sh` checks that image in Debug and
`Runner` in Release.

## Windows and Linux (desktop-approval-spec)

[`docs/implementation/desktop-approval-spec.md`](implementation/desktop-approval-spec.md)
records the decisions (D-1 to D-10). In short:

- **Transport** (`companion/rust/src/desktop/`): pinned mutual TLS in Rust
  (`rustls`, the provider's TLS stack), the same endpoint, status/body,
  recovery-marker and management-gate rules as macOS and Android. Setup
  reads the CA (DER) and the PKCS#12 by absolute path; Dart never holds
  them. **Desktop identity at rest:** Windows keeps the PKCS#8 key under
  DPAPI (current user), Linux in a 0600 file under `$XDG_CONFIG_HOME`; any
  process of the same user can use either, as with an unlocked keyring. The
  identity is an mTLS credential, not an approval factor.
- **Windows approval key:** a Windows Hello WebAuthn platform credential
  (ES256, user verification required, device-bound) per binding. Its proof
  is the provider's `windows_hello` key class: the signature covers the
  authenticator data and the fixed client data built from the v2
  transcript. The provider records such an approval as `windows_hello`,
  never `biometric`, because Windows Hello also accepts its PIN.
  `availability` replies `windowsHello`.
- **Linux:** no approval key (`unavailable`); approval is by the provider
  password.
- **Lifecycle:** Flutter's lifecycle drives invalidation: leaving `resumed`
  discards prepared administrative tickets; `hidden`, `paused` and
  `detached` retire the provider session. `inactive` alone does not (the
  Windows Hello prompt deactivates the window).

## Lifecycle rules (shared Dart, every platform)

See `companion/lib/provider/approval_attempts.dart`. In short:

- A pending authorization is retired on background, lock, interruption,
  navigation, selecting another request, or any provider invalidation.
- A biometric completion is attributed only to the attempt that started it, and
  only while that attempt is still the current, unretired attempt for the same
  request id; anything else sends nothing.
- An approval's result message is shown as-is only with its own request's
  review; on any other review it is prefixed `Earlier request (<operation>,
  <first 8 id characters>…): ` (`TouchIdController.messageFor`), the way the
  request list shows it. It is shown with the first other review loaded after
  the approval ended and cleared by the next review load.
- On return to the foreground a phone re-loads the open request's review from
  the provider; nothing from before the interruption is reused. (Desktop keeps
  its existing behaviour: the retired review asks for an explicit reload.)
- `locked` and `interrupted` retire the attempt and the review at once. A
  `locked` that arrives while Flutter reports the app out of the foreground
  keeps the client suspended until the next `resumed`, including a `resumed`
  that arrives while a system prompt defers lifecycle handling. A `locked`
  that arrives while Flutter still reports `resumed` (the signal raced ahead
  of the lifecycle, or came late after an unlock) is handled like
  `interrupted`: the client resumes at once with a fresh review if it is in
  the foreground. A real lock always takes the app out of `resumed`, which
  suspends it, so the lock still fails closed; latching such a signal could
  leave the phone suspended after an unlock that already happened.
- Phones never show desktop installation controls in Settings
  (`ProviderSettings.installationControls`).

Tests: `companion/test/approval_lifecycle_test.dart` (macOS, Android and iOS
variants of each rule).
