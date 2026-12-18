import 'package:companion_slice/platform/phone_identity.dart';
import 'package:companion_slice/provider/phone_identity_request.dart';
import 'package:companion_slice/src/rust/frb_generated.dart';
import 'package:flutter/foundation.dart' show listEquals;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'p256_test_key.dart';
import 'phone_identity_fakes.dart';

/// `requestPhoneCertificate` and `installPhoneCertificate` (design
/// `docs/design/mobile-guided-pairing.md` §4.3, `docs/mobile-clients.md`):
/// the request built around the native signature, the checks before any key
/// exists, and the discard after any failure.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const id = '0123456789abcdef0123456789abcdef';
  const pin =
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  final target = PhoneProviderTarget(
    endpoint: 'https://192.168.1.10:8443',
    pin: pin,
    label: 'Pixel',
  );

  group('requestPhoneCertificate', () {
    final key = TestP256Key(BigInt.from(0x5eed) << 128 | BigInt.from(5));

    test('pairing ids are 128 random bits in lowercase hex', () {
      final ids = {for (var i = 0; i < 32; i++) newPairingId()};
      expect(ids.length, 32);
      expect(ids.every(validPairingId), true);
    });

    test(
      'the core builds the info and the request around the native signature',
      () async {
        final platform = FakeIdentity(key);
        final core = RecordingCore();
        final request = await requestPhoneCertificate(
          platform: platform,
          core: core,
          target: target,
          pairingId: id,
        );
        expect(request.pairingId, id);
        expect(platform.calls, ['create', 'sign']);
        expect(core.calls, ['info', 'assemble']);
        expect(core.publicKey, key.publicKey);
        expect(core.label, 'Pixel');
        expect(platform.signed, core.info);
        expect(core.signature, platform.signature);
      },
    );

    for (final failing in ['info', 'sign', 'assemble']) {
      test('a failure at $failing discards the key and rethrows', () async {
        final platform = FakeIdentity(key, failSign: failing == 'sign');
        final core = RecordingCore(fail: failing);
        await expectLater(
          requestPhoneCertificate(
            platform: platform,
            core: core,
            target: target,
            pairingId: id,
          ),
          throwsA(anything),
        );
        expect(platform.calls.last, 'discard');
      });
    }

    test('a failed create still discards (a no-op natively)', () async {
      final platform = FakeIdentity(key, failCreate: true);
      await expectLater(
        requestPhoneCertificate(
          platform: platform,
          core: RecordingCore(),
          target: target,
        ),
        throwsA(
          isA<PhoneIdentityRefusal>().having(
            (r) => r.code,
            'code',
            'provider_identity_unsafe',
          ),
        ),
      );
      expect(platform.calls, ['create', 'discard']);
    });

    test('the endpoint, pin and label are checked before any key exists', () {
      for (final (endpoint, pin_, label) in [
        ('http://192.168.1.10:8443', pin, 'Pixel'),
        ('https://u@h', pin, 'Pixel'),
        ('https://h/other', pin, 'Pixel'),
        ('https://h?x=1', pin, 'Pixel'),
        ('https://h', pin.toUpperCase(), 'Pixel'),
        ('https://h', pin.substring(1), 'Pixel'),
        ('https://h', pin, ''),
        ('https://h', pin, ' Pixel'),
        ('https://h', pin, 'L' * 65),
        ('https://h', pin, 'café'),
      ]) {
        expect(
          () =>
              PhoneProviderTarget(endpoint: endpoint, pin: pin_, label: label),
          throwsA(
            isA<PhoneIdentityRefusal>().having(
              (r) => r.code,
              'code',
              'provider_configuration_invalid',
            ),
          ),
          reason: '$endpoint $label',
        );
      }
      expect(
        PhoneProviderTarget(
          endpoint: 'https://h/v1/companion',
          pin: pin,
          label: 'L' * 64,
        ).label,
        'L' * 64,
      );
    });

    group('installPhoneCertificate', () {
      final request = PhoneCertificateRequest(id, Uint8List.fromList([0x30]));
      final der = Uint8List.fromList([0x30, 0]);

      test('installs with the target and keeps the attempt', () async {
        final platform = FakeIdentity(key);
        final saved = await installPhoneCertificate(
          platform: platform,
          request: request,
          target: target,
          certificate: der,
          ca: der,
        );
        expect(saved.configured, true);
        expect(platform.calls, ['install']);
        expect(platform.installed, {
          'endpoint': target.endpoint,
          'pin': pin,
          'label': 'Pixel',
        });
      });

      test('any install failure discards the attempt', () async {
        final platform = FakeIdentity(key, failInstall: true);
        await expectLater(
          installPhoneCertificate(
            platform: platform,
            request: request,
            target: target,
            certificate: der,
            ca: der,
          ),
          throwsA(
            isA<PhoneIdentityRefusal>().having(
              (r) => r.code,
              'code',
              'provider_identity_unavailable',
            ),
          ),
        );
        expect(platform.calls, ['install', 'discard']);
      });

      test('a malformed certificate or CA is refused before native', () async {
        for (final (certificate, ca) in [
          (Uint8List(0), der),
          (der, Uint8List(0)),
          (Uint8List.fromList([0x31, 0]), der),
          (der, Uint8List(65537)..[0] = 0x30),
          (Uint8List(16385)..[0] = 0x30, der),
        ]) {
          final platform = FakeIdentity(key);
          await expectLater(
            installPhoneCertificate(
              platform: platform,
              request: request,
              target: target,
              certificate: certificate,
              ca: ca,
            ),
            throwsA(
              isA<PhoneIdentityRefusal>().having(
                (r) => r.code,
                'code',
                'provider_configuration_invalid',
              ),
            ),
          );
          expect(platform.calls, ['discard']);
        }
      });
    });

    test(
      'with the real core, the request carries the info and the signature',
      () async {
        await RustLib.init();
        final platform = FakeIdentity(key);
        final request = await requestPhoneCertificate(
          platform: platform,
          core: const PackagedCsrCore(),
          target: PhoneProviderTarget(
            endpoint: 'https://h',
            pin: pin,
            label: 'Pixel 9',
          ),
          pairingId: id,
        );
        final csr = request.csr;
        final info = platform.signed!;
        final signature = platform.signature!;
        // SEQUENCE { info, SEQUENCE { ecdsa-with-SHA256 }, BIT STRING { 0, signature } }
        expect(csr.first, 0x30);
        final header = csr[1] < 0x80 ? 2 : 2 + (csr[1] & 0x7f);
        expect(
          listEquals(csr.sublist(header, header + info.length), info),
          true,
        );
        expect(
          listEquals(csr.sublist(csr.length - signature.length), signature),
          true,
        );
        // The info names the label and carries the native key's public point.
        expect(containsBytes(info, 'Pixel 9'.codeUnits), true);
        expect(containsBytes(info, key.publicKey), true);
        // The core refuses a request whose signature is not DER.
        await expectLater(
          const PackagedCsrCore().csrAssemble(info, Uint8List.fromList([1, 2])),
          throwsA(anything),
        );
      },
    );
  });
}
