import 'dart:async';
import 'dart:math';
import 'dart:typed_data';

import '../platform/phone_identity.dart';
import '../platform/provider.dart';
import '../platform/provider_endpoint.dart';
import '../src/rust/api/setup.dart' as core;
import 'phone_provider_target.dart';

export 'phone_provider_target.dart';

/// The Rust core's certificate request builder
/// (`companion/rust/src/api/setup.rs`), the same on every platform.
abstract interface class CsrCore {
  Future<Uint8List> csrInfo(Uint8List publicKey, String label);
  Future<Uint8List> csrAssemble(Uint8List info, Uint8List signature);
}

/// [CsrCore] through the packaged core (flutter_rust_bridge).
class PackagedCsrCore implements CsrCore {
  const PackagedCsrCore();

  @override
  Future<Uint8List> csrInfo(Uint8List publicKey, String label) =>
      core.setupCsrInfo(publicKey: publicKey, label: label);

  @override
  Future<Uint8List> csrAssemble(Uint8List info, Uint8List signature) =>
      core.setupCsrAssemble(info: info, signature: signature);
}

/// A fresh pairing id: 128 random bits as 32 lowercase hex.
String newPairingId([Random? random]) {
  final source = random ?? Random.secure();
  return [
    for (var i = 0; i < 16; i++)
      source.nextInt(256).toRadixString(16).padLeft(2, '0'),
  ].join();
}

/// Ends the attempt [pairingId], keeping [error] as the failure to report.
Future<Never> _discardAndRethrow(
  PhoneIdentityPlatform platform,
  String pairingId,
  Object error,
  StackTrace stack,
) async {
  try {
    await platform.discard(pairingId);
  } on Object {
    // The original failure is the one to report.
  }
  Error.throwWithStackTrace(error, stack);
}

/// Generates the phone's key for a pairing with [target] and builds its
/// request (design §4.3): the core builds the request info for the key's
/// public point, the native key signs it, the core assembles the request.
/// The private key never reaches Dart or Rust. Any failure from the create
/// on, its reply's validation included, discards the attempt before the
/// error is rethrown (a no-op when the native side never opened it or already
/// ended it), so a failed request leaves no key behind (a process kill is the
/// reinstall sweep's, M3).
///
/// On success the returned [PhoneIdentityAttempt] owns the open native
/// attempt: the caller MUST end it on every exit, by [PhoneIdentityAttempt.
/// install] or, on any other path (the request could not be sent, no answer,
/// the user cancelled, an error), by [PhoneIdentityAttempt.discard] (for
/// example in a `finally`; a discard after a successful install is a no-op).
/// While it is open the native side refuses every new `identityCreate`.
Future<PhoneIdentityAttempt> requestPhoneCertificate({
  required PhoneIdentityPlatform platform,
  required CsrCore core,
  required PhoneProviderTarget target,
  String? pairingId,
}) async {
  final id = pairingId ?? newPairingId();
  try {
    final publicKey = await platform.create(id);
    final info = await core.csrInfo(publicKey, target.label);
    final signature = await platform.sign(id, info);
    final csr = await core.csrAssemble(info, signature);
    return PhoneIdentityAttempt._(platform, target, id, csr);
  } catch (error, stack) {
    return _discardAndRethrow(platform, id, error, stack);
  }
}

/// One open pairing attempt: its native key and DER certificate request
/// ([csr], to send to the provider). Ends with [install] or [discard]; see
/// [requestPhoneCertificate] for the caller's duty.
class PhoneIdentityAttempt {
  PhoneIdentityAttempt._(
    this._platform,
    this._target,
    this.pairingId,
    this.csr,
  );
  final PhoneIdentityPlatform _platform;
  final PhoneProviderTarget _target;
  final String pairingId;
  final Uint8List csr;
  bool _open = true;
  Future<void>? _installing;

  /// Whether this attempt may still hold a native key that [discard] deletes.
  bool get open => _open;

  /// Installs the certificate the provider issued for [csr] with the server
  /// [ca] it sent, saving the provider configuration, and closes the attempt.
  /// Once only: a second call, or one after [discard], is refused
  /// (`provider_unavailable`) without a native call.
  ///
  /// Any failure discards the native attempt (the pairing restarts from a new
  /// key); a discard that fails leaves [open] true for the caller's own
  /// [discard]. A native side closes the attempt as soon as it has saved a
  /// configuration naming the key, so that discard never deletes it
  /// (`docs/mobile-clients.md`). Because a failure after that save (the
  /// metadata read-back) carries an ordinary code, a native failure is
  /// followed by a `configuration` read compared with one taken before the
  /// install. A configuration for another route or pin, or one unchanged
  /// since before (the same provider paired earlier), rethrows the failure:
  /// nothing of this attempt was saved. A configured route and pin for this
  /// target that changed is the saved install and is returned as success.
  /// Otherwise (the read after fails, or the read before failed and the
  /// configuration now names this target) the result is
  /// [installUncertainCode]: a configuration naming the new key may be
  /// saved, so the caller must read it and must not restart pairing blindly.
  /// The fingerprint is not compared with [certificate] (no SHA-256 in Dart);
  /// both native sides check that the saved identity's leaf is it.
  Future<ProviderConfiguration> install({
    required Uint8List certificate,
    required Uint8List ca,
  }) async {
    if (!_open || _installing != null) {
      throw const PhoneIdentityRefusal('provider_unavailable');
    }
    final done = Completer<void>();
    _installing = done.future;
    try {
      return await _install(certificate, ca);
    } finally {
      done.complete();
    }
  }

  Future<ProviderConfiguration> _install(
    Uint8List certificate,
    Uint8List ca,
  ) async {
    if (certificate.isEmpty ||
        certificate.length > 16384 ||
        certificate[0] != 0x30 ||
        ca.isEmpty ||
        ca.length > 65536 ||
        ca[0] != 0x30) {
      await _endAfterFailure();
      throw const PhoneIdentityRefusal('provider_configuration_invalid');
    }
    ProviderConfiguration? before;
    try {
      before = await _platform.configuration();
    } on Object {
      before = null;
    }
    try {
      final saved = await _platform.install(
        pairingId: pairingId,
        certificate: certificate,
        ca: ca,
        endpoint: _target.endpoint,
        pin: _target.pin,
        label: _target.label,
      );
      _open = false;
      return saved;
    } catch (error, stack) {
      await _endAfterFailure();
      final ProviderConfiguration after;
      try {
        after = await _platform.configuration();
      } on Object {
        throw const PhoneIdentityRefusal(installUncertainCode);
      }
      // A saved install names exactly this route and pin.
      if (!_matches(after) || (before != null && _same(before, after))) {
        Error.throwWithStackTrace(error, stack);
      }
      if (before != null) return after;
      throw const PhoneIdentityRefusal(installUncertainCode);
    }
  }

  bool _matches(ProviderConfiguration saved) =>
      saved.configured &&
      saved.pin == _target.pin &&
      sameProviderEndpoint(_target.endpoint, saved.endpoint);

  static bool _same(ProviderConfiguration a, ProviderConfiguration b) =>
      a.configured == b.configured &&
      a.endpoint == b.endpoint &&
      a.pin == b.pin &&
      a.fingerprint == b.fingerprint;

  Future<void> _endAfterFailure() async {
    try {
      await _platform.discard(pairingId);
      _open = false;
    } on Object {
      // Left open: the caller's discard retries it.
    }
  }

  /// Deletes the attempt's key unless an install saved it; waits for an
  /// install in flight first. Idempotent: a no-op once the attempt is closed.
  /// A native refusal is rethrown and leaves [open] true (retry it).
  Future<void> discard() async {
    final installing = _installing;
    if (installing != null) await installing;
    if (!_open) return;
    await _platform.discard(pairingId);
    _open = false;
  }
}
