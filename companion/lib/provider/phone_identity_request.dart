import 'dart:math';
import 'dart:typed_data';

import '../platform/phone_identity.dart';
import '../platform/provider.dart';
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

/// One pairing's key and its DER certificate request.
class PhoneCertificateRequest {
  const PhoneCertificateRequest(this.pairingId, this.csr);
  final String pairingId;
  final Uint8List csr;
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
/// ended it), so an abandoned attempt leaves no key behind (a process kill is
/// the reinstall sweep's, M3).
Future<PhoneCertificateRequest> requestPhoneCertificate({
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
    return PhoneCertificateRequest(id, await core.csrAssemble(info, signature));
  } catch (error, stack) {
    return _discardAndRethrow(platform, id, error, stack);
  }
}

/// Installs the certificate the provider issued for [request] with the
/// server [ca] it sent, saving the provider configuration. Any failure ends
/// the attempt (discard; the pairing restarts from a new key). Once a native
/// side has saved a configuration naming the key it has already closed the
/// attempt, so this discard is then a no-op and never deletes that key
/// (`docs/mobile-clients.md`); call `configuration` to see what was saved.
Future<ProviderConfiguration> installPhoneCertificate({
  required PhoneIdentityPlatform platform,
  required PhoneCertificateRequest request,
  required PhoneProviderTarget target,
  required Uint8List certificate,
  required Uint8List ca,
}) async {
  try {
    if (certificate.isEmpty ||
        certificate.length > 16384 ||
        certificate[0] != 0x30 ||
        ca.isEmpty ||
        ca.length > 65536 ||
        ca[0] != 0x30) {
      throw const PhoneIdentityRefusal('provider_configuration_invalid');
    }
    return await platform.install(
      pairingId: request.pairingId,
      certificate: certificate,
      ca: ca,
      endpoint: target.endpoint,
      pin: target.pin,
      label: target.label,
    );
  } catch (error, stack) {
    return _discardAndRethrow(platform, request.pairingId, error, stack);
  }
}
