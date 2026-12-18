import 'dart:math';
import 'dart:typed_data';

import '../platform/phone_identity.dart';
import '../src/rust/api/setup.dart' as core;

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

/// Generates the phone's key for a pairing with the provider named [label]
/// and builds its request (design §4.3): the core builds the request info for
/// the key's public point, the native key signs it, the core assembles the
/// request. The private key never reaches Dart or Rust. Any failure after
/// the key exists discards it before the error is rethrown, so an abandoned
/// attempt leaves no key behind (a process kill is the reinstall sweep's, M3).
Future<PhoneCertificateRequest> requestPhoneCertificate({
  required PhoneIdentityPlatform platform,
  required CsrCore core,
  required String label,
  String? pairingId,
}) async {
  final id = pairingId ?? newPairingId();
  final publicKey = await platform.create(id);
  try {
    final info = await core.csrInfo(publicKey, label);
    final signature = await platform.sign(id, info);
    return PhoneCertificateRequest(id, await core.csrAssemble(info, signature));
  } catch (_) {
    try {
      await platform.discard(id);
    } on Object {
      // The original failure is the one to report.
    }
    rethrow;
  }
}
