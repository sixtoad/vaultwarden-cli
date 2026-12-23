import 'dart:convert';
import 'dart:io';

import 'package:companion_slice/platform/provider.dart';
import 'package:companion_slice/provider/phone_identity_request.dart';
import 'package:companion_slice/src/rust/frb_generated.dart';
import 'package:crypto/crypto.dart' show sha256;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import '../integration_test/phone_identity/run.dart';
import 'p256_test_key.dart';
import 'phone_identity_fakes.dart';

/// One tap on Run in the phone identity device test, without a phone: the
/// app's own steps, HTTP client and Rust core against the real test server
/// (`src/adapters/companion/phone_identity_device.rs`), with a software key.
/// Skipped unless a rehearsal sets VW_IDENTITY_LIVE_STATE, a directory that
/// stands for the phone's storage; each run is a new process of the app.
/// The other VW_IDENTITY_LIVE_* values stand for the app's build-time values.
String _value(String name, [String missing = '']) =>
    Platform.environment['VW_IDENTITY_LIVE_$name'] ?? missing;

String _pem(String label, List<int> der) =>
    '-----BEGIN $label-----\n${base64.encode(der)}\n-----END $label-----\n';

class LivePhone extends FakeIdentity
    implements ProviderPlatform, IdentityProbe {
  LivePhone(this.file, super.key, {super.saved, this.certificate, this.ca});
  final File file;
  Uint8List? certificate, ca;

  static LivePhone open(File file) {
    if (!file.existsSync()) {
      final seed = sha256.convert(utf8.encode(newPairingId())).toString();
      return LivePhone(file, TestP256Key(BigInt.parse(seed, radix: 16) >> 1));
    }
    final stored = jsonDecode(file.readAsStringSync()) as Map;
    return LivePhone(
      file,
      TestP256Key(BigInt.parse(stored['key'] as String, radix: 16)),
      certificate: base64.decode(stored['certificate'] as String),
      ca: base64.decode(stored['ca'] as String),
      saved: ProviderConfiguration(
        configured: true,
        endpoint: stored['endpoint'] as String,
        pin: stored['pin'] as String,
        fingerprint: stored['fingerprint'] as String,
      ),
    );
  }

  @override
  Future<ProviderConfiguration> install({
    required String pairingId,
    required Uint8List certificate,
    required Uint8List ca,
    required String endpoint,
    required String pin,
    required String label,
  }) async {
    this.certificate = certificate;
    this.ca = ca;
    saved = ProviderConfiguration(
      configured: true,
      endpoint: '$endpoint/v1/companion',
      pin: pin,
      fingerprint: sha256.convert(certificate).toString(),
    );
    final scalar = [for (final b in key.privateKey.sublist(7, 39)) b]
        .map((b) => b.toRadixString(16).padLeft(2, '0'))
        .join();
    file.writeAsStringSync(
      jsonEncode({
        'key': scalar,
        'certificate': base64.encode(certificate),
        'ca': base64.encode(ca),
        'endpoint': saved.endpoint,
        'pin': pin,
        'fingerprint': saved.fingerprint,
      }),
    );
    return saved;
  }

  /// The product's transport in Dart: the private CA, the pinned leaf, the
  /// stored key.
  @override
  Future<Uint8List> send(Uint8List body) async {
    final context = SecurityContext(withTrustedRoots: false)
      ..setTrustedCertificatesBytes(utf8.encode(_pem('CERTIFICATE', ca!)))
      ..useCertificateChainBytes(utf8.encode(_pem('CERTIFICATE', certificate!)))
      ..usePrivateKeyBytes(utf8.encode(_pem('EC PRIVATE KEY', key.privateKey)));
    final client = HttpClient(context: context);
    try {
      final request = await client.postUrl(Uri.parse(saved.endpoint));
      // Exactly this, as the phones send it: the listener takes no charset.
      request.headers.set('content-type', 'application/json');
      request.contentLength = body.length;
      request.add(body);
      final response = await request.close();
      final leaf = response.certificate!.der;
      if (response.statusCode != 200 ||
          sha256.convert(leaf).toString() != saved.pin) {
        throw PlatformException(code: 'provider_unavailable');
      }
      return Uint8List.fromList([await for (final part in response) ...part]);
    } on IOException {
      throw PlatformException(code: 'provider_unavailable');
    } finally {
      client.close(force: true);
    }
  }

  @override
  Future<int> reset() async {
    if (!file.existsSync()) return 0;
    file.deleteSync();
    return 1;
  }

  @override
  Future<KeyReport> report() async => file.existsSync()
      ? KeyReport(
          keys: 1,
          level: _value('LEVEL', 'tee'),
          export: _value('EXPORT'),
        )
      : const KeyReport(keys: 0, level: 'none');

  @override
  Future<String> strongBoxSpec() async => _value('STRONGBOX', 'unavailable');

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  final state = _value('STATE');
  test('one tap against the real test server', () async {
    HttpOverrides.global = null;
    await RustLib.init();
    final phone = LivePhone.open(File('$state/phone.json'));
    final iphone = _value('PIN').isNotEmpty;
    final result = await PhoneIdentityRun(
      server: HttpTestServer(
        Uri.parse(_value('SERVER', 'http://127.0.0.1:18444')),
        _value('TOKEN', 'usb-loopback'),
        commit: _value('COMMIT'),
      ),
      identity: phone,
      provider: phone,
      core: const PackagedCsrCore(),
      probe: phone,
      expected: iphone
          ? ExpectedServer(
              endpoint: _value('ENDPOINT'),
              pin: _value('PIN'),
              caSha256: _value('CA_SHA256'),
            )
          : null,
      builtClass: iphone ? _value('KEY_CLASS') : null,
      android: !iphone,
    ).run();
    File('$state/steps.txt').writeAsStringSync(
      [
        for (final step in result.steps)
          '${step.outcome.name} ${step.name} ${step.code}\n',
        'next ${result.next}\n',
      ].join(),
      mode: FileMode.append,
    );
  }, skip: state.isEmpty ? 'a rehearsal sets VW_IDENTITY_LIVE_STATE' : false);
}
