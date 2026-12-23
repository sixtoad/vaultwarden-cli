# Guided pairing of the Android and iOS approval apps with several providers (design)

Status: **design accepted (2026-12-17); M1 built (§10.1), awaiting its device check.** The owner took every
recommendation in §11.
Issues: #60 (native phone clients), #59 phase 3 (phone enrollment with QR), #61
(notifications). Related: #110 and its accepted design `docs/design/linux-setup-helper.md`
("the Linux design", "§L.n"), #107 and `docs/design/macos-setup-helper.md` ("the macOS
design", "§M.n"), #50.

**Owner intent (2026-12-17):** the Android and iOS
apps get "a helper too", meaning a guided setup on the phone that pairs it with **both**
of the owner's providers (the Mac's and the Pop!_OS 24.04 laptop's), so the phone can
review and approve their agent requests. Phones never run a provider or a privileged
helper and never install a desktop CLI; they are approval clients (#60).

Conventions. `file:line` references are to `design/110-linux-setup-helper` at
`14787f4`. **UV** marks a claim that could not be checked from this machine (no device,
no builds) and must be verified on a device or in CI before the phase that relies on it
is merged.

## 1. Problem and goals

Today a phone is configured only by a development path: the user picks the provider CA
(DER) and a PKCS#12 client identity in the Files picker / Storage Access Framework and
types its passphrase (`companion/ios/Runner/MobileProviderAdapter.swift:54-67`,
`companion/android/app/src/main/kotlin/dev/vaultwarden/companionslice/ProviderChannel.kt:92-152`).
Someone has to make that PKCS#12 on another machine, carry the private key to the phone,
and copy a 64-hex pin. A phone holds one provider.

Goals:

- **P-G1.** From a screen on the provider host to a paired phone with no file, no
  copied fingerprint and no private key leaving the phone.
- **P-G2.** The same journey for the Linux provider and the Mac provider; the phone ends
  with both in one inbox.
- **P-G3.** Reuse the Linux design's offline pairing mode (§L.9.3, L-D7) and multi-provider
  model (§L.10, L-D8) unchanged where possible; list exactly what a phone changes.
- **P-G4.** Every request on the phone names the provider that will execute it.
- **P-G5.** Losing a phone is recoverable from each provider without the phone.

Non-goals: reachability (the network is the user's; no VPN/WireGuard design; the user
types the address the phone connects to), public-internet exposure (protocol v1,
`docs/companion-protocol.md:7`), remote push (#61 transport), a provider or helper on a
phone, administrator rights for a phone.

## 2. Current state of the phone clients (verified)

| Area | Android | iOS | Evidence |
|---|---|---|---|
| Project | Flutter platform project, `minSdk 30` | Flutter platform project, iOS 16.0 | `companion/android/app/build.gradle.kts:25`; `companion/ios/Runner.xcodeproj/project.pbxproj:440` |
| Transport | pinned mTLS in Kotlin (`PinnedTransport`, `PinnedTrustManager(ca, pin)`) | the macOS `PinnedTransport` compiled for iOS: private CA, hostname, validity, leaf pin | `ProviderChannel.kt:178-181`; `docs/ios-approval-client.md:68-75` |
| Client identity | PKCS#12 imported into AndroidKeyStore, StrongBox then TEE, software refused, no user auth | PKCS#12 imported into the app Keychain, `WhenUnlockedThisDeviceOnly`; **not** in the Secure Enclave | `ClientIdentity.kt:26-87`; `macos/Sources/CompanionCore/Trust.swift:58`; `docs/ios-approval-client.md:70-73` |
| Approval key | P-256, StrongBox/TEE, Class 3 biometrics per signature, invalidated on enrollment change | P-256 Secure Enclave, `.biometryCurrentSet`, fresh `LAContext` | `docs/mobile-clients.md:74-101`; `macos/Runner/ProductionApprovalKey.swift:122-130` |
| No passcode approval | device credential never approves; provider password is the fallback | same | `docs/mobile-clients.md:103-110` |
| Notifications | local only, generic text, `VISIBILITY_PRIVATE` | local only, generic text, while the app runs | `ReviewNotifications.kt:43-45,128-136`; `docs/ios-approval-client.md:112-118` |
| Screen privacy | `FLAG_SECURE` (no screenshots, recordings, Recents) | **nothing** found for the app-switcher snapshot | `MainActivity.kt:38-40`; no `ignoreSnapshot`/privacy view in `companion/ios/Runner` |
| Backup | `allowBackup=false`, data-extraction rules exclude everything; config in `noBackupFilesDir` | config in Application Support (`configuration-v1.json`); **no backup exclusion found** | `AndroidManifest.xml:11-13`; `res/xml/data_extraction_rules.xml`; `ProviderSettings.kt:12-20`; `companion/macos/Runner/ProviderSettings.swift:26-29` |
| Camera / local network | no camera permission | no `NSCameraUsageDescription`, no `NSLocalNetworkUsageDescription`; `NSAllowsArbitraryLoads` set | `AndroidManifest.xml:2-6`; `companion/ios/Runner/Info.plist:27,35` |
| Setup wizard | none (macOS only) | none | `companion/lib/main.dart:30` |
| #59 guided join | the Dart/Rust joining half exists on every platform, but it rides the configured transport, so it needs a CA-valid leaf first | same | `docs/guided-enrollment.md:305-311`; `companion/lib/provider/enrollment_flow.dart:17-25` |

**One provider per phone today.** Android keeps one `configuration-v1.json` with one
endpoint, CA, pin, identity alias and recovery marker (`ProviderSettings.kt:18-20`); iOS
uses the shared `ProviderSettings` with one `configuration` (`companion/macos/Runner/ProviderSettings.swift:20-29`);
the Rust core has one global session (`companion/rust/src/api/provider.rs:141-144`) and
`provider_configure` replaces it and resets the approval-key session (`:153-166`); the
controller reconfigures whenever the loaded configuration differs
(`companion/lib/provider/controller.dart:211-215`). The approval key is already per
(provider, client) (`docs/mobile-clients.md:74-77`), so keys are not the obstacle.

What the phone can reuse: the CSR builder is in the Rust core and not platform-gated
(`companion/rust/src/api/setup.rs:168-176`, `companion/rust/src/setup/csr.rs:54,118`);
the provider's strict CSR reader and issuer (`src/adapters/csr.rs`, `companion_issue.rs`,
§L.9.1). What it cannot reuse: the Rust desktop transport and rustls are compiled only
for Windows, Linux and macOS (`companion/rust/src/lib.rs:2-3`, `companion/rust/Cargo.toml:30-35`).

## 3. Decisions at a glance (accepted 2026-12-17)

| # | Decision | Section | Question |
|---|---|---|---|
| P-D1 | The phone pairs through the Linux design's offline pairing mode (`--companion-pair`) on each provider; the phone is the joiner, shows the 8-digit code, the owner types it on the provider host | §4 | — (reuses Q7) |
| P-D2 | The invitation reaches the phone as a QR code shown on the provider host and scanned **inside** the app; a typed form is the accessible fallback | §4.2 | MQ1, MQ2 |
| P-D3 | A fresh mTLS key per provider, generated in hardware on the phone, non-exportable, this device only | §4.3 | MQ4 |
| P-D4 | The pairing exchange (server-authenticated, pin-only) runs in the Rust core on phones too | §4.4 | MQ5 |
| P-D5 | The Mac provider gains a companion listener on a user-entered private address (plus loopback) and three helper verbs to run pairing as the provider account | §5 | MQ6, MQ7 |
| P-D6 | Phones store up to 4 provider entries and show one merged, labelled inbox, as §L.10 | §6 | MQ8 |
| P-D7 | Lost phone: revoke on each provider from its owner's companion; the phone holds nothing that outlives revocation | §7 | MQ9 |

## 4. The phone pairing journey

### 4.1 Steps (same for both providers)

| # | Provider host (Linux companion or Mac companion) | Phone |
|---|---|---|
| 1 | "Add a phone" (Devices & agents). The owner enters the phone's label. The address the phone will use is the one already in the server certificate (§L.11, §5.1); nothing is guessed | "Add a provider" (empty state on first launch) |
| 2 | Stops the provider and starts pairing mode for at most 10 minutes and one successful join (§L.9.3 step 1). On Linux the companion runs it as the human; on the Mac through the helper (§5.3) | — |
| 3 | Shows the invitation as a QR code, with "Show as text" below it | "Scan the code on your computer": in-app camera |
| 4 | — | Parses `vwp1.…`, shows "Pair with `<host>:<port>`?" and the expiry; asks for this provider's name (prefilled with the host) |
| 5 | — | Generates the mTLS key in hardware (§4.3), builds the CSR in Rust, connects pin-only (§4.4), sends `join` (CSR + HMAC, §L.9.3 step 3) |
| 6 | "Type the code shown on the phone" | Shows the 8-digit code large, with the remaining time |
| 7 | The owner types the code; the provider issues and enrolls the leaf (`enroll_stopped`, never administrator), replies certificate + server CA DER | Polls status until a final state |
| 8 | Restarts the provider; shows "Phone `<label>` added" and its fingerprint in the device list | Installs the certificate beside its key, saves a new provider entry (§6), then offers "Use Face ID / biometrics to approve" (the existing `biometric_enroll`, password required, `docs/companion-protocol.md`, approval key management) |

The owner repeats this on the other provider host. Each pairing is independent: a
failed or cancelled pairing with one provider does not touch the other entry.

### 4.2 Carrying the invitation to the phone

The Linux design chose SSH copy (and large text) for a Mac (Q7). A phone has no SSH
session and typing ~120 base64url characters on a phone keyboard is error-prone.

| Channel | Works for | Leak surface | Effort | Verdict |
|---|---|---|---|---|
| **QR on the provider host, scanned in-app** | both phones, both hosts | anyone who sees the screen (camera, screen share) during ≤10 min | QR render in Flutter on Linux/macOS; a scanner on each phone | **proposed** |
| Typed text | every phone, accessible | shoulder-surfing | text field, chunked display | fallback (MQ2) |
| System camera + URL scheme / universal link | both | any app can claim a custom scheme and receive the invitation | low | **refused**: hands the secret to whichever app claims the scheme |
| Clipboard / AirDrop / share sheet | Mac→iPhone only | Universal Clipboard reaches every device on the Apple ID; share targets are other apps | low | not proposed |
| SSH (Linux design) | none | — | — | not applicable |

The invitation's confidentiality is not what pairing rests on (§L.9.3 step 2): a stolen
invitation lets another key join, but its comparison code differs from the one on the
owner's phone, and the owner types the code read on their phone. So the QR's exposure
is bounded by the code check, the 10-minute expiry and the one-join limit. The QR content
is the bare `vwp1.` string, never a URL, so the system camera offers no app to open it.

### 4.3 The phone's key and certificate

- **Android.** `KeyPairGenerator("EC", "AndroidKeyStore")`, P-256, `PURPOSE_SIGN`,
  StrongBox first, TEE second, then the same post-generation level check as
  `ClientIdentity.hardwareBacked` (`ClientIdentity.kt:78-87`): a software key is deleted
  and pairing fails with "this phone has no secure key storage". No user authentication
  (it is the mTLS credential, not an approval factor, as today: `ClientIdentity.kt:74`).
  Alias `dev.vaultwarden.companion.client-identity.<random>`; the issued leaf is stored
  in the same entry with `setKeyEntry`/certificate chain, so `FixedKeyManager`
  (`ClientIdentity.kt:89-94`) is unchanged. Whether StrongBox accepts the digests TLS
  client auth needs (`DIGEST_NONE` today, `:68-69`) is **UV**; TEE is the fallback.
- **iOS.** Decided: a Secure Enclave P-256 key (`kSecAttrTokenIDSecureEnclave`,
  `WhenUnlockedThisDeviceOnly`, `.privateKeyUsage`, no biometry), the issued certificate
  added to the Keychain, the `kSecClassIdentity` resolved to a persistent reference,
  which `ProviderSettings` saves as it does for the PKCS#12 identity. Whether URLSession
  client auth works with a Secure Enclave key through such an identity is **UV** (the
  macOS design left the same question for the login keychain, §M.7.2, §M.3.10 D9). The
  fallback is a Keychain software key with the same accessibility (MQ4); whether iOS honours
  its `kSecAttrIsExtractable = false` is UV (§10.1).
- **CSR.** `setup_csr_info(public_key, label)` → native signs the info → `setup_csr_assemble`
  (`companion/rust/src/api/setup.rs:168-176`), already parsed by the provider's
  `parse_companion_csr` in tests (§M.3.10 D9). The private key never crosses into Dart or
  Rust (`docs/mobile-clients.md:38-42`).
- **One key per provider.** Each provider issues from its own companion CA; a fresh key
  per pairing keeps revocation independent and gives the two providers no common
  identifier for the phone.
- New native channel methods (provider channel): `identityCreate {pairingId}` →
  `{publicKey}`, `identitySign {pairingId, info}` → `{signature}`, `identityInstall
  {pairingId, certificate, ca, endpoint, pin, label}` → configuration, `identityDiscard
  {pairingId}`. Closed schemas, same error rules as `docs/mobile-clients.md:57-67`.
  `setup` (PKCS#12) stays as the development path.

### 4.4 The pairing connection on a phone

During pairing the phone has the pin but no CA and no client certificate, so the
configured transport (CA + pin + identity) cannot carry it. Two ways:

| | (a) Rust core, rustls, pin-only server auth | (b) native Kotlin/Swift pin-only transport |
|---|---|---|
| Code | one client for Mac, Linux, Windows and phones (the L4 "companion core's joining half", §L.15) | two new native transports beside the existing ones |
| Mobile build | adds rustls (+ring) to the Android/iOS core; today it is desktop-only (`Cargo.toml:30-35`) | no core change |
| Keys | none: the connection is server-authenticated only; the CSR is data | none |
| iOS networking | a raw socket from Rust; whether it triggers the local-network prompt like URLSession is **UV** | URLSession, the documented path |

Decided (a), MQ5. Either way: the pin must equal the server leaf DER SHA-256, no
system trust, the host as typed in the invitation.

Phone-specific requirements on the L4 pairing mode (to fold into L4, not a new mode):

- **Polling, not a held connection.** The phone keeps the protocol's one POST per
  connection (`docs/companion-protocol.md:22-24`) and polls `pair_status` with a token
  derived from the HMAC key, so a brief background (iOS suspends the app) does not lose
  the pairing; the phone reconnects on `resumed` while the mode is still open. As in #59,
  the joining session survives inactivity (`docs/guided-enrollment.md:337-338`) but not
  a provider change.
- **Second join refused.** A second `join` (another app, another phone) ends the mode
  with nothing enrolled (§L.9.3 step 5), so a race is a denial of service, never an
  enrollment.

### 4.5 What changes for a phone, compared with the Mac joining Linux

| Linux design (Mac joins) | Phone |
|---|---|
| invitation by SSH copy or large text | QR scanned in-app; typed fallback |
| key in the Mac's Keychain | key in StrongBox/TEE or the Secure Enclave (§4.3) |
| joining transport on the Mac (core) | Rust core on mobile targets (MQ5) or native |
| no OS permission | iOS: camera and local-network usage strings and prompts; Android: `CAMERA` runtime permission |
| the Mac also approves its own provider | every provider entry is `paired`; there is no `this_mac` entry |
| Touch ID / password | Face ID / Touch ID / Class 3 biometrics, else the provider password (`docs/mobile-clients.md:103-110`) |

## 5. The Mac provider side

### 5.1 What the Mac provider lacks

| Need | Today | Change |
|---|---|---|
| A non-loopback listener | the LaunchDaemon template is compiled into the helper with `--companion-listen 127.0.0.1:8443` (`macos-setup-helper/Sources/SetupHelperCore/Install/Templates.swift:18`); the provider takes one `SocketAddr` (`src/bin/vaultwarden-accessd.rs:57`) | MQ7 |
| Server certificate names for that address | `tls.create` accepts loopback IPs and `.local`/`.localhost` only, in the helper (`macos-setup-helper/Sources/SetupHelperCore/CredentialRequests.swift:67-69`) and in the provider (`src/adapters/provider_tls.rs:67-88`) | the L1 `--tls-scope companion` with the Q8 policy (private IPs, owner-typed DNS, no public IP), mirrored in the helper's validator |
| Running pairing mode | the provider runs as the provider account under launchd with root-owned state (§M.7); the companion cannot run `--companion-pair` itself | helper verbs, §5.3 |
| A QR and code-entry screen | none | the Mac companion's "Add a phone" (shared Dart view with Linux, L7) |

Changing the SANs issues a new server leaf, so every client re-pins, the Mac companion's
own entry included (`--repin`, §L.9.3, a later phase).

### 5.2 Listener options (MQ7)

| | (a) loopback + one private address | (b) one user-chosen address only | (c) wildcard `0.0.0.0`/`[::]` |
|---|---|---|---|
| Provider change | accept `--companion-listen` twice (at most 2) | none | none |
| Mac companion | keeps `https://127.0.0.1:8443` | must re-point to the LAN address; breaks when the address changes | keeps loopback |
| Exposure | exactly the address the user typed | same | every interface, including any public one: against v1 |
| Linux consistency | Linux keeps one (L-D9); could adopt two later | same as Linux | — |

macOS application-firewall and local-network-privacy prompts for a launchd daemon
listening, and for the Mac companion connecting to its own LAN address, are **UV**.

### 5.3 Helper verbs (§M.7 additions)

| Verb | Right | Request | Effect |
|---|---|---|---|
| `listen.set` | disruptive | `{"address": "<private IP>", "port": 1024-65535}` | rewrites the provider plist from the reviewed template with the extra `--companion-listen` (MQ7 (a)); refuses a public or loopback address; restarts the service |
| `companion.pair.begin` | credentials | `{"label": ≤64 printable}` | service must be stopped (`service_running` otherwise, as `companion.enroll`); spawns `vaultwarden-accessd --companion-pair` as the provider account (same spawn rules as §M.7); returns the invitation string; the helper holds the child for ≤10 min |
| `companion.pair.code` | none beyond the open session (same XPC connection, same caller) | `{"code": "12345678"}` | writes the code to the child's stdin; returns `enrolled` with the fingerprint, or `code_mismatch`, `expired`, `duplicate_join` |
| `companion.pair.cancel` | none | `{}` | ends the child; nothing enrolled |

`tls.create` keeps its name and right; its validator follows Q8. No verb takes a path.
The macOS design's rule "every later device uses #59 phase 2, not the helper" (§M.7.3)
does not hold for phones: #59 needs a CA-valid leaf before it starts, which a phone
cannot obtain without this mode. Pairing and the code are new refusal-class words in
the shared Dart table (§L.12).

These verbs touch the helper that `../setup-helper-p6` is changing (macOS P6); the Mac
phase (M5, §10) starts after P6 merges.

## 6. Several providers on the phone

- **Storage.** `providers-v2.json` on both phones: up to 4 entries `{id (random 128-bit
  hex), label, endpoint, ca, pin, identity reference/alias, pendingID, management}`,
  `origin: "paired"`. A v1 file (the development PKCS#12 path) becomes entry 1 on first
  launch; v1 is renamed `.migrated` only after v2 is durably written (§L.10.2). The
  uncertainty rule (no replacement or removal while a decision is unresolved) holds per
  entry. Android keeps `noBackupFilesDir` and `AtomicFile`; iOS adds
  `isExcludedFromBackup` to the directory (§7).
- **Native channels.** `configuration`, `send`, `settle` and `invalidate` take or name the
  provider id; one exchange at a time **per provider** (the overlap rule,
  `docs/mobile-clients.md:66`, becomes per entry). Approval keys keep their binding
  `(providerIdentity, approvalClient)`, already distinct per entry.
- **Core and inbox.** The phone uses the L5 core map `provider id → ProviderSession` and
  the merged inbox (§L.10.2): every request row, review header and decision button shows
  the provider's label and host; unlock is per provider; independent 5 s polling and
  backoff; an unreachable provider shows as unreachable and does not block the other.
  On a compact layout the label is a fixed first line of every row, never truncated
  away.
- **Foreground only.** Polling and local notifications run only while the app runs
  (`docs/ios-approval-client.md:114-116`); a request that arrives while the phone app is
  closed is seen at the next open. Remote push is #61, out of scope.
- **Remove a provider.** Allowed only with no unresolved decision for that entry; deletes
  the entry, its mTLS key and its approval key; tells the user to revoke the phone on
  that provider too (the phone cannot revoke itself after deleting its key). **Re-pair**
  is remove + pair; a new key, a new fingerprint.

## 7. Phone-specific threats

Assets: the phone's mTLS keys (one per provider), its approval keys, the pairing
invitation, the review content on screen. Trusted as before: the provider owner at the
provider host. The phone never holds the provider password beyond one typed attempt.

| Threat | Today | Design |
|---|---|---|
| **Lost or stolen phone, locked** | keys are `WhenUnlocked…ThisDeviceOnly` / Keystore; no approval without biometrics or password | revoke on each provider: Devices & agents on the Mac companion (Mac provider) and the Linux companion (Linux provider) list the phone by label and fingerprint; online `identity_revoke` (administrator companion) or offline `companion revoke` (`docs/companion-protocol.md:289-292`). A device checklist entry "revoke on every provider" (§9.2) |
| **Stolen phone, unlocked** | the attacker can read reviews; approving needs the owner's biometrics or the provider password (always offered, `docs/mobile-clients.md:109-110`) | same; per-provider password rate limit (5/60 s, `docs/companion-protocol.md:27-28`). Whether to allow a "biometric only" policy per phone is MQ10 |
| **Screen capture of the QR** | — | bounded by the code check, expiry and one join (§4.2). The provider host hides the QR when the pairing ends or the window loses focus; on macOS the window uses `sharingType = .none` while the QR shows (**UV** that this blocks screen sharing); Linux/Wayland has no equivalent (**UV**) |
| **A malicious app scans the QR** | — | it can join with its own key only if it wins the race; the owner types the code from the genuine app, so a code shown by another app is the residual risk (an owner who types a code a fake app showed enrolls that app's key). Impact is bounded: never administrator, no biometric key without the provider password, every approval still needs the password or an enrolled biometric key. The in-app scanner and the non-URL payload keep the system from routing the invitation to another app |
| **Backups** | Android excludes everything (`AndroidManifest.xml:11-13`); iOS config is in Application Support with no exclusion found; keys are `ThisDeviceOnly` and are not restored | iOS: set `isExcludedFromBackup` on the provider directory, so a restored phone starts with no entry instead of an entry whose key is missing (`provider_identity_unavailable`); keys stay `ThisDeviceOnly`, never synchronizable |
| **App reinstall** | Android documents that it removes Keystore entries and app files with the app (the device test shows only whether the reinstalled app sees old keys, §10.1 item 3); iOS keeps Keychain items across reinstall (`docs/ios-approval-client.md:26-27`) | iOS: on a launch with no provider file, delete this app's keys with our tag prefixes (client identity and `approval-v2`); the old fingerprints stay enrolled on the providers until revoked, so the reinstall screen says "revoke the old phone entry on each provider" |
| **Biometric enrollment change** | approval keys invalidate (`docs/mobile-clients.md:99-101`) | per provider: the entry shows "biometrics changed, enroll again" (`biometric_enroll` with the password re-binds; the old key id is retired atomically, `docs/companion-protocol.md`, `biometric_enroll`). The mTLS keys have no biometry and are unaffected |
| **Lock-screen notifications** | generic title and body, no request detail; Android `VISIBILITY_PRIVATE` | unchanged; the provider label is **not** added to the notification (it names a machine). Tapping loads a fresh review on the right provider |
| **App switcher / screenshots** | Android `FLAG_SECURE`; iOS nothing | iOS: a privacy cover on `willResignActive`, removed on `didBecomeActive`; it must not cancel the Face ID sheet (resign-active is also the biometric sheet, `docs/ios-approval-client.md:104-107`) |
| **Wrong provider executes** | — | the decision is sent only on the entry's own transport and bound by its pin in the v2 transcript (`docs/mobile-clients.md:146-158`); the label is on every decision button (§6) |
| **Network attacker during pairing** | — | as §L.13: no invitation, no HMAC; tampered pin or relayed join gives a mismatching code |

## 8. Test plan

### 8.1 CI with fakes (no device)

- **Dart** (`companion/test/`): pairing flow state machine with a fake platform and a
  fake core (scan, parse, refused payloads such as a URL or `vwe1.`, expiry, code shown,
  every final state); typed fallback parsing; multi-provider storage migration v1 → v2
  for Android and iOS channel replies; per-provider overlap rule; merged inbox labels on
  compact layouts (goldens); remove refused while a decision is uncertain; channel
  contract tests extended (`android_channel_contract_test.dart`, `ios_approval_client_test.dart`).
- **Kotlin** (`companion/android/app/src/test/…`): settings v2 read/write and migration;
  the identity key policy (software level refused); closed method schemas.
- **Swift host** (`companion/mobile_native_tests`, `swift test`): settings v2; Keychain
  query construction for the generated identity and the reinstall sweep; backup
  exclusion attribute; privacy-cover lifecycle rules. `ios/RunnerTests` on the simulator
  for the channel registration (no Secure Enclave there, as today).
- **Rust**: the phone pairing client (if MQ5 (a)) against the provider's `--companion-pair`
  through the shared fixture (as `enrollment-v1.json`): HMAC, wrong secret, wrong code,
  timeout, second join, status polling after a reconnect. `mobile-rust-core` keeps
  building the three mobile targets with the added dependency.
- **macOS helper**: `listen.set` validation and plist rendering byte for byte;
  `companion.pair.*` with a fake provider child (begin, code, mismatch, cancel, timeout,
  service running), as the P3/P4 parity harness does.

### 8.2 Real devices (owner, recorded checklist)

On an iPhone and an Android phone, each paired with both providers:

1. Pair with the Linux provider by QR: code matches, the Linux companion lists the phone
   by label; a deliberately wrong code enrolls nothing.
2. Pair with the Mac provider by QR through the helper prompts; the Mac companion's own
   approvals still work afterwards (its loopback entry).
3. Typed fallback once per phone.
4. iOS: the local-network and camera prompts appear once; denying local network shows a
   clear error. Android: camera permission prompt; key level is StrongBox or TEE.
5. iOS Secure Enclave mTLS identity works (or record the fallback taken, MQ4).
6. **Acceptance:** an agent request on the Linux laptop is approved from the phone and
   runs exactly once on Linux; an agent request on the Mac is approved from the same
   phone and runs exactly once on the Mac; each review showed the right provider label.
7. Background the app during pairing for 30 s, return: pairing completes or ends
   cleanly.
8. Change biometrics: both entries ask to re-enroll; password approval still works.
9. Remove the Linux entry on the phone and revoke it on Linux; the Mac entry keeps
   working. Re-pair.
10. Reinstall the app (iOS): no stale entry; the sweep removed the old keys; revoke the
    old entries on both providers.
11. Lock screen: notifications show only the generic text.

## 9. Dependencies

| This design needs | From |
|---|---|
| `--tls-scope companion` (Q8 SANs) | L1 |
| `--companion-pair` and the core joining half, plus the polling and second-join rules of §4.4 | L4 |
| the core map of provider sessions and the merged inbox | L5 |
| pairing screens on the provider hosts | L7 (this design adds the QR rendering to them) |
| macOS helper stable after P6 | `docs/design/macos-setup-helper.md` P6 |
| `biometric_enroll` on phones | exists (#60 phases 1-2) |
| remote push | #61, not needed |
| #59 phase 3 ("phone journey, QR") | this design delivers it through the pairing mode instead of `vwe1.` |

## 10. Phased delivery

One PR each; no user-visible change on phones until M4.

| Phase | Content | Depends on | Acceptance |
|---|---|---|---|
| M0 | this design | — | owner answered §11 |
| M1 | phone identity: hardware key generation, CSR via the core, certificate install, `identity*` methods; development `setup` kept | — | §8.1 Kotlin/Swift/Dart tests; checklist 5 (iOS identity) on device before merge |
| M2 | phone multi-provider: `providers-v2.json`, migration, per-provider channels, core map, labelled inbox, remove | L5 | migration and isolation tests; the existing single-provider dev path still works on device |
| M3 | phone joining: pairing client on mobile targets (MQ5), in-app QR scanner (MQ3), typed fallback, iOS usage strings, backup exclusion, reinstall sweep, privacy cover | L4, M1, M2 | pairing tests in CI; checklist 1, 3, 4, 7 against Linux |
| M4 | provider-host "Add a phone" with QR on the Linux companion | L7, M3 | checklist 1 and the Linux half of 6 |
| M5 | Mac provider: second listener (MQ7), helper `listen.set` and `companion.pair.*`, `tls.create` Q8 validator, Mac companion "Add a phone" | L1, L4, macOS P6, M3 | helper tests; checklist 2 and the full 6 |
| M6 | docs (`docs/mobile-clients.md`, `docs/ios-approval-client.md`, `docs/guided-enrollment.md` phase 3), lost-phone guidance in Devices & agents | M5 | checklist 8-11 recorded |

### 10.1 M1 as built

- **Android** (`ClientIdentityRules.kt`, `IdentityRequests.kt`, `PhoneIdentity.kt`,
  `PhoneIdentityMethods.kt`, dispatched by `ProviderChannel.kt`):
  `KeyPairGenerator("EC", "AndroidKeyStore")`, P-256, `PURPOSE_SIGN`, digests `NONE` and
  `SHA-256`, no user authentication, StrongBox then TEE; after generation the same level
  check as the approval key (`KeyInfo`). A key the policy refuses is deleted; a refused
  StrongBox key (or a StrongBox that cannot generate the spec) gets one TEE try, and only a
  refused TEE key is `provider_identity_unsafe`. `SECURITY_LEVEL_UNKNOWN_SECURE` (-1) and
  `SECURITY_LEVEL_UNKNOWN` (-2) are refused (neither shows StrongBox or the TEE). Alias
  `client-identity.<32 random hex>`; the issued leaf replaces the placeholder certificate on
  the same entry (`setKeyEntry`), so `FixedKeyManager` and `send` are unchanged. The digests
  stay `NONE` + `SHA-256` even for StrongBox, whose EC keys documentedly support SHA-256
  only: TLS client authentication signs through Conscrypt's `NONEwithECDSA` upcall, so a
  SHA-256-only key would break it; whether StrongBox accepts the spec is UV item 2 (a refusal
  lands the key in the TEE). The `KeyGenParameterSpec` mapping is
  `ClientIdentitySpec.applyTo`, pinned on the JVM by `ClientIdentityRulesTest`.
- **iOS** (`MobileIdentityContract.swift`, `MobileIdentityKeychain.swift`,
  `MobileProviderAdapter.swift`): MQ4 is a **build-time** choice. The default build is (a),
  a Secure Enclave key (`kSecAttrTokenIDSecureEnclave`, access control
  `WhenUnlockedThisDeviceOnly` + `.privateKeyUsage`); the Swift condition
  `COMPANION_IDENTITY_KEYCHAIN_KEY` builds (b), a Keychain software key, this device only,
  created with `kSecAttrIsExtractable = false`. iOS is not known to enforce that attribute for
  a software key, so (b) is not claimed non-extractable (UV, checked on a device). Select (b)
  on the `xcodebuild` command line, `SWIFT_ACTIVE_COMPILATION_CONDITIONS='$(inherited)
  COMPANION_IDENTITY_KEYCHAIN_KEY'`, after `flutter build ios --config-only`
  (`docs/ios-approval-client.md`; the Runner target sets no condition of its own; verified
  2026-12-18: the setting resolves to the condition and the Runner builds). There is no
  run-time fallback: an (a) build where `SecureEnclave.isAvailable` is false (a simulator, an
  old device) refuses with `provider_identity_unsafe`; any other creation failure is
  `provider_identity_unavailable`. The leaf is added `WhenUnlockedThisDeviceOnly`; the install
  lists every identity of the key (`kSecAttrPublicKeyHash`, `kSecMatchLimitAll`) and saves the
  one whose leaf is exactly the issued certificate, also after a duplicate add (iOS has no
  `SecIdentityCreateWithCertificate`), before `ProviderSettings.installGenerated`.
- **Dart** (`lib/platform/phone_identity.dart`, `lib/platform/provider_endpoint.dart`,
  `lib/provider/phone_identity_request.dart`, `lib/provider/phone_provider_target.dart`):
  closed replies (`publicKey` 65 bytes, `signature` 8-72 bytes DER, a configured
  `configuration` with the given route and pin), unknown native codes become
  `provider_unavailable`. `PhoneProviderTarget` checks the endpoint, pin and label before any
  key exists (the server CA arrives with the certificate, so it is checked at install, again
  natively). `requestPhoneCertificate` runs create → `setup_csr_info` → sign →
  `setup_csr_assemble` and returns a `PhoneIdentityAttempt`, which the caller must end on every
  exit with `install` (checks the certificate and CA sizes and installs, once) or `discard`
  (no answer, cancel, a failed send; a no-op after a successful install). Both discard the
  native attempt after ANY failure, a refused create reply included. The endpoint rule runs on
  the raw text and is at least as strict as both native rules. The
  install reply's fingerprint is not recomputed in Dart (`crypto` is a test-only dependency;
  both native sides check that the saved identity's leaf is the given certificate). Nothing
  calls these yet (M3).
- **Attempt lifecycle** (one rule, `docs/mobile-clients.md`): a failed create ends the attempt
  (Android: only while it still holds that alias); an install ends it right after the
  configuration is saved, before the metadata read, so a later failure never leads to deleting
  the key the configuration names (the reply is then the read's error code; `install` compares
  `configuration` read before and after: a changed configuration for this target is success,
  an unchanged or foreign one the original failure, anything unreadable
  `provider_install_uncertain`, which must not restart pairing blindly); nothing natively ends
  an open attempt but `identityDiscard`, so a new `identityCreate` is refused until Dart
  discards; `identityDiscard` is refused while a call on the attempt is in flight
  (Android `PendingIdentity`; iOS runs every identity call to completion on the main actor).
  `identityCreate` is refused, like `setup`, outside the foreground, while `setup`/`send`/an
  install is in flight, or while a request is pending.
- **Issuer not checked (deviation).** Neither platform verifies the issued leaf's signature:
  it is issued by the provider's companion CA, which the phone is never given (`ca` is the
  provider's server CA, the trust anchor for the server leaf). Install checks only that the
  leaf certifies exactly this key and that the saved identity resolves to it; the provider
  checks the chain at every handshake.
- **Tests.** Kotlin: `ClientIdentityRulesTest` (spec, `applyTo`, level policy) and
  `IdentityRequestsTest` (schemas, lifecycle), JVM, CI only. Swift:
  `MobileIdentityContractTests` (`swift test`, host) and a `RunnerTests` simulator case
  (an (a) build without a Secure Enclave refuses `provider_identity_unsafe`). Dart:
  `test/phone_identity_test.dart` (native sources' methods, key sets and every error code a
  call can return; the platform client) and `test/phone_identity_request_test.dart`
  (request and install wrappers), run by the desktop-companion job's `flutter test`.
- **Rust**: unchanged. `setup_csr_info`/`setup_csr_assemble` were never platform-gated, so the
  mobile core already exports them and the bridge bindings are unchanged. The provider's
  `parse_companion_csr` already reads the core's committed request
  (`companion/fixtures/setup-csr-p256.der`, `src/adapters/csr_tests.rs`), whose signature has
  the same DER form AndroidKeyStore and `SecKeyCreateSignature` produce; no new Rust test.
- **Not in M1, by design:** the `label` is validated but not stored, and an install replaces
  the single v1 configuration (M2); a key whose process died between `identityCreate` and
  `identityInstall` stays until the reinstall/orphan sweep (M3); no UI.

**UV, for the owner's device check before M1 merges.** Nothing in the app calls these
methods yet, so a separate test app does, against a throwaway provider on the owner's
computer: `scripts/phone-identity-test-android.sh` (`docs/mobile-clients.md`, "Phone
identity device test") and `scripts/phone-identity-test-ios.sh`
(`docs/ios-approval-client.md`). Each writes a results file that answers:

1. Checklist item 5 on an iPhone: a Secure Enclave identity created by `identityCreate`,
   certified by a provider and installed by `identityInstall` authenticates URLSession mTLS
   against the provider. If it fails, record the failure, switch the build to
   `COMPANION_IDENTITY_KEYCHAIN_KEY` (MQ4 (b)) and repeat; record which class the build uses.
   For a (b) build also record whether `SecKeyCopyExternalRepresentation` on its private key
   is refused (whether `kSecAttrIsExtractable = false` holds on iOS).
2. Android: on a StrongBox phone, whether StrongBox accepts the `NONE`/`SHA-256` digest spec
   (else the key lands in the TEE). The test makes one throwaway key with exactly the
   product's StrongBox parameters: `strongbox_spec` is `accepted` or `refused`;
   `unavailable` (no StrongBox) leaves this open. Also that TLS client authentication
   through the Keystore key succeeds against the provider. The reported level is
   `secure_hardware` on Android 11, which cannot tell StrongBox from the TEE.
3. Android: whether the app, installed again after an uninstall, sees its old Keystore
   entries or saved provider (`reinstalled_app_sees_keys`, §7). Entries belong to the app's
   UID, so with a new UID this does not show that they were deleted; the deletion itself
   rests on Android's documented behaviour.

## 11. Owner decisions

The owner accepted every recommendation below on 2026-12-17. Each question keeps its
options, the trade-off and how to reverse it, so a later change can see what was weighed.

**MQ1. Invitation channel to the phone.** (a) QR on the provider host, scanned in-app,
typed fallback; (b) typed only; (c) system camera with a URL scheme or universal link;
(d) clipboard/AirDrop. (b) is slow and error-prone; (c) lets another app claim the
invitation; (d) is Apple-only and syncs to other devices. **Decided: (a).**
Reverse: hide the QR; the typed path remains.

**MQ2. Typed fallback format.** (a) the full `vwp1.` string, displayed in groups of 4,
with a checksum group; (b) a short form without the pin (endpoint typed separately,
invitation id and a 128-bit secret), relying on the comparison code, which binds the
server pin the phone saw; (c) no typed fallback. (a) needs no protocol variant but is
~120 characters; (b) is about half that but is a second invitation format to review; (c)
fails #59's accessibility requirement. **Decided: (a)**, (b) later if typing
proves impractical. Reverse: add the short form as `vwp2`.

**MQ3. QR scanner.** iOS: (a) AVFoundation metadata output (no dependency) or (b)
VisionKit `DataScannerViewController` (iOS 16+, already the deployment target). Android:
(c) CameraX + ZXing core (no network, no Play services), (d) ML Kit bundled model, (e)
Google Code Scanner (no camera permission, but the image is handled by Play services),
or (f) one Flutter plugin for both (`mobile_scanner`, ML Kit underneath). **Decided:
(a) and (c)**: no new process sees the invitation, no Play services dependency. Reverse:
the scanner is behind one native method; swap the implementation.

**MQ4. Where the phone's mTLS key lives.** Android: StrongBox, else TEE, software refused
(no real alternative proposed). iOS: (a) Secure Enclave key; (b) non-extractable Keychain
software key, `ThisDeviceOnly` (as built, non-extractability is UV on iOS, §10.1); (c) keep a provider-made PKCS#12 (key made off the phone).
(a) is strongest but its use for URLSession client auth is UV; (b) is the identity class
iOS uses today for imported keys; (c) breaks P-G1. **Decided: (a) if checklist 5
passes, else (b)**, recorded per build. Reverse: new pairings use the other class;
existing entries keep theirs.

**MQ5. Pairing connection on the phone.** (a) the Rust core with rustls, pin-only, shared
with the Mac/Linux joining half; (b) native pin-only transports in Kotlin and Swift.
(a) is one implementation and one fixture but adds rustls to the mobile core and its iOS
local-network behaviour is UV; (b) keeps the mobile core small and uses URLSession, at
the cost of two more transports to keep in step. **Decided: (a).** Reverse: the
exchange is message bytes in Rust either way; only the carrier moves to native (b).

**MQ6. How the Mac provider runs pairing.** (a) helper verbs that run the offline pairing
mode as the provider account (§5.3), service stopped for ≤10 min; (b) online pairing on
the running listener, started from the administrator Mac companion with a new
`enroll_issue` command and a server-authenticated-only join endpoint; (c) the phone
cannot pair with the Mac. (a) reuses L4 exactly and adds no permanent unauthenticated
surface, but stops the Mac provider during pairing and adds verbs; (b) keeps the service
running but makes the always-on listener accept clients without a certificate; (c) fails
the owner intent. **Decided: (a).** Reverse: (b) can be added later; the phone
side is the same join.

**MQ7. Mac listener.** (a) loopback plus one user-entered private address (provider
accepts two `--companion-listen`); (b) one user-chosen address, and the Mac companion
re-points to it; (c) wildcard. Trade-offs in §5.2. **Decided: (a).** Reverse:
`listen.set` back to loopback only; phone entries then show unreachable.

**MQ8. Providers per phone.** (a) merged inbox, up to 4 (as Linux Q9); (b) a switcher, one
visible at a time; (c) exactly two. (b) risks a missed request; (c) blocks a third host.
**Decided: (a).** Reverse: the storage is a list either way.

**MQ9. Lost-phone revocation.** (a) per provider, from that provider's own companion
(administrator) or console, with a checklist naming every provider the phone was paired
with; (b) additionally, a "revoke everywhere" from one companion. (b) needs one companion
to be administrator on every provider, which pairing never grants (§L.9.3 step 5).
**Decided: (a).** Reverse: (b) once an administrator role across providers exists.

**MQ10. Password approval on a phone.** (a) keep the provider password always offered
(the current #60 decision, `docs/mobile-clients.md:103-110`); (b) a per-device provider
policy "biometric only" for phones that have an enrolled key. (b) protects an unlocked
stolen phone against a shoulder-surfed password but locks the owner out after a
biometric change until re-enrollment (which itself needs the password). **Decided:
(a)** in this work; (b) as a separate provider change if wanted. Reverse: add the policy;
the phone already handles `biometric_allowed` (`docs/companion-protocol.md`, review
`biometric_allowed`).

Not verified, to check before the phase that depends on it: §4.3 (StrongBox digests; iOS
Secure Enclave mTLS identity), §4.4 (iOS local-network prompt for a Rust socket), §5.2
(macOS firewall and local-network prompts), §7 (Android key removal on uninstall, which a device test cannot show directly;
`sharingType = .none`; Wayland screen capture).

## 12. Findings that contradict the issues or docs

- **#60** says `companion/android` and `companion/ios` do not exist and approval transport
  is macOS-only; both projects exist with native transports and approval keys
  (`docs/mobile-clients.md`, `docs/ios-approval-client.md`), and Linux/Windows use the Rust
  core transport. #60 also lists "biometric/device-credential authentication"; the
  recorded decision is no device-credential approval (`docs/mobile-clients.md:103-110`).
- **#61** says the Flutter companion has no notifications; the notifications channel
  exists on macOS, Android and iOS (`docs/mobile-clients.md:171-180`).
- **`docs/companion-protocol.md:3-6`** still speaks of "enrolled Macs" and "the Linux
  provider" as the only verifier; there is now a macOS provider and phone and Windows
  clients.
- **macOS design §M.7.3** ("every later device uses #59 phase 2") does not cover phones:
  #59 needs a CA-valid leaf first (`docs/guided-enrollment.md:305-311`).
- **#59 phase 3** plans a QR of the `vwe1.` code plus the pin
  (`docs/guided-enrollment.md:369-373`); with the pairing mode, the phone's QR carries
  `vwp1.` instead, and `vwe1.` stays for devices that already hold a leaf.
- **iOS** has no backup exclusion for the provider configuration and no app-switcher
  privacy cover, while Android excludes backups and sets `FLAG_SECURE` (§2).
