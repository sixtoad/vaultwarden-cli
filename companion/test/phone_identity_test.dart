import 'dart:io';

import 'package:companion_slice/platform/phone_identity.dart';
import 'package:companion_slice/platform/provider.dart';
import 'package:companion_slice/provider/phone_identity_request.dart';
import 'package:companion_slice/src/rust/frb_generated.dart';
import 'package:flutter/foundation.dart' show listEquals;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'p256_test_key.dart';

/// The phones' pairing identity (design `docs/design/mobile-guided-pairing.md`
/// §4.3, §8.1): `identityCreate`, `identitySign`, `identityInstall` and
/// `identityDiscard` on the provider channel. The Kotlin and Swift handlers
/// cannot run here, so (a) their sources are read for the method names,
/// argument key sets, error codes and the key tag prefix, and (b) the Dart
/// client is driven against a fake native side that applies the same closed
/// schemas, with a software P-256 key standing in for StrongBox / the
/// Secure Enclave.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  const kotlinDir =
      'android/app/src/main/kotlin/dev/vaultwarden/companionslice';
  String kotlin(String file) => File('$kotlinDir/$file').readAsStringSync();
  String swift(String file) => File('ios/Runner/$file').readAsStringSync();
  const methods = [
    'identityCreate',
    'identitySign',
    'identityInstall',
    'identityDiscard',
  ];
  const id = '0123456789abcdef0123456789abcdef';
  const pin =
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  const fingerprint =
      'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

  group('Kotlin and Swift sources agree with the Dart client', () {
    test('both native sides handle exactly the four methods', () {
      final channel = kotlin('ProviderChannel.kt');
      final adapter = swift('MobileProviderAdapter.swift');
      for (final method in methods) {
        expect(channel, contains('"$method" -> '), reason: method);
        expect(adapter, contains('case "$method":'), reason: method);
      }
    });

    test('argument key sets are the ones Dart sends', () {
      final rules = kotlin('ClientIdentityRules.kt');
      final contract = swift('MobileIdentityContract.swift');
      expect(rules, contains('setOf("pairingId")'));
      expect(rules, contains('setOf("pairingId", "info")'));
      expect(
        rules,
        contains(
          'setOf("pairingId", "certificate", "ca", "endpoint", "pin", "label")',
        ),
      );
      expect(contract, contains('Set(map.keys) == ["pairingId"]'));
      expect(contract, contains('Set(map.keys) == ["pairingId", "info"]'));
      expect(
        contract,
        contains(
          'Set(map.keys) == ["pairingId", "certificate", "ca", "endpoint", "pin", "label"]',
        ),
      );
      expect(
        kotlin('ProviderChannel.kt'),
        contains('mapOf("publicKey" to it)'),
      );
      expect(
        kotlin('ProviderChannel.kt'),
        contains('mapOf("signature" to it)'),
      );
      expect(swift('MobileProviderAdapter.swift'), contains('["publicKey": '));
      expect(swift('MobileProviderAdapter.swift'), contains('["signature": '));
    });

    test('every identity error code is one Dart accepts', () {
      final sources = [
        kotlin('PhoneIdentity.kt'),
        kotlin('ProviderChannel.kt'),
        swift('MobileIdentityContract.swift'),
      ].join('\n');
      final codes = RegExp(r'"(provider_[a-z_]+)"')
          .allMatches(sources)
          .map((m) => m.group(1)!)
          .toSet();
      expect(codes, containsAll(['provider_identity_unsafe']));
      expect(phoneIdentityCodes, containsAll(codes));
    });

    test('Android and iOS share the client identity key prefix', () {
      final prefix = RegExp(r'const val ALIAS_PREFIX = "([^"]+)"')
          .firstMatch(kotlin('ClientIdentity.kt'))!
          .group(1)!;
      expect(prefix, 'dev.vaultwarden.companion.client-identity.');
      expect(
        swift('MobileIdentityContract.swift'),
        contains('static let tagPrefix = "$prefix"'),
      );
    });

    test('the mTLS key never requires biometry or a passcode', () {
      expect(
        kotlin('ClientIdentityRules.kt'),
        contains('val userAuthenticationRequired: Boolean = false'),
      );
      final contract = swift('MobileIdentityContract.swift');
      expect(
        contract,
        contains(
          'accessControlFlags: SecAccessControlCreateFlags = [.privateKeyUsage]',
        ),
      );
      expect(contract, isNot(contains('.biometryCurrentSet')));
      expect(
        contract,
        contains('kSecAttrAccessibleWhenUnlockedThisDeviceOnly'),
      );
    });
  });

  group('NativePhoneIdentityPlatform', () {
    const channel = MethodChannel('dev.vaultwarden.companionSlice/provider');
    final key = TestP256Key(BigInt.from(0x5eed) << 128 | BigInt.from(3));
    late Map<String, Object?> Function(MethodCall) reply;
    final calls = <MethodCall>[];
    final platform = NativePhoneIdentityPlatform(mobile: true);

    /// The native handlers' schemas (`IdentityRequests` /
    /// `MobileIdentity.*Request`).
    bool admitted(MethodCall call) {
      final args = call.arguments;
      if (args is! Map || args['pairingId'] != id) return false;
      return switch (call.method) {
        'identityCreate' || 'identityDiscard' => args.length == 1,
        'identitySign' => args.length == 2 && args['info'] is Uint8List,
        'identityInstall' =>
          args.keys.toSet().containsAll({
                'certificate',
                'ca',
                'endpoint',
                'pin',
                'label',
              }) &&
              args.length == 6 &&
              args['certificate'] is Uint8List &&
              args['ca'] is Uint8List,
        _ => false,
      };
    }

    setUp(() {
      calls.clear();
      reply = (call) => switch (call.method) {
        'identityCreate' => {'publicKey': key.publicKey},
        'identitySign' => {
          'signature': key.sign((call.arguments as Map)['info'] as Uint8List),
        },
        'identityInstall' => {
          'configured': true,
          'endpoint': 'https://192.168.1.10:8443/v1/companion',
          'pin': pin,
          'fingerprint': fingerprint,
          'uncertainId': '',
          'managementRecovery': '',
        },
        _ => {},
      };
      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call);
        if (!admitted(call)) {
          throw PlatformException(code: 'provider_unavailable');
        }
        if (call.method == 'identityDiscard') return null;
        return reply(call);
      });
    });
    tearDown(() => messenger.setMockMethodCallHandler(channel, null));

    test('create, sign, install and discard use the closed schemas', () async {
      expect(await platform.create(id), key.publicKey);
      final info = Uint8List.fromList([0x30, 3, 2, 1, 0]);
      final signature = await platform.sign(id, info);
      expect(signature.first, 0x30);
      final saved = await platform.install(
        pairingId: id,
        certificate: Uint8List.fromList([0x30, 0]),
        ca: Uint8List.fromList([0x30, 0]),
        endpoint: 'https://192.168.1.10:8443',
        pin: pin,
        label: 'Linux laptop',
      );
      expect(saved.configured, true);
      expect(saved.fingerprint, fingerprint);
      await platform.discard(id);
      expect(calls.map((c) => c.method), methods);
    });

    test('malformed replies are refused', () async {
      Future<void> refused(Future<Object?> Function() run) => expectLater(
        run(),
        throwsA(
          isA<PhoneIdentityRefusal>().having(
            (r) => r.code,
            'code',
            'provider_unavailable',
          ),
        ),
      );
      reply = (_) => {'publicKey': key.publicKey.sublist(1)};
      await refused(() => platform.create(id));
      reply = (_) => {'publicKey': key.publicKey, 'extra': 1};
      await refused(() => platform.create(id));
      reply = (_) => {'signature': Uint8List(4)};
      await refused(() => platform.sign(id, Uint8List.fromList([0x30, 0])));
      reply = (_) => {'configured': false};
      await refused(
        () => platform.install(
          pairingId: id,
          certificate: Uint8List(1),
          ca: Uint8List(1),
          endpoint: 'https://h',
          pin: pin,
          label: 'L',
        ),
      );
      reply = (_) => {
        'configured': true,
        'endpoint': 'https://h/v1/companion',
        'pin': fingerprint,
        'fingerprint': fingerprint,
        'uncertainId': '',
      };
      await refused(
        () => platform.install(
          pairingId: id,
          certificate: Uint8List(1),
          ca: Uint8List(1),
          endpoint: 'https://h',
          pin: pin,
          label: 'L',
        ),
      );
    });

    test('native codes pass through only when known', () async {
      for (final (native, seen) in [
        ('provider_identity_unsafe', 'provider_identity_unsafe'),
        ('provider_identity_unavailable', 'provider_identity_unavailable'),
        ('some_os_error', 'provider_unavailable'),
      ]) {
        messenger.setMockMethodCallHandler(
          channel,
          (_) async =>
              throw PlatformException(code: native, message: 'OS text'),
        );
        await expectLater(
          platform.create(id),
          throwsA(
            isA<PhoneIdentityRefusal>().having((r) => r.code, 'code', seen),
          ),
        );
      }
    });

    test(
      'an invalid pairing id or an unavailable system calls nothing',
      () async {
        await expectLater(
          platform.create(id.toUpperCase()),
          throwsA(isA<PhoneIdentityRefusal>()),
        );
        await expectLater(
          NativePhoneIdentityPlatform(mobile: false).create(id),
          throwsA(isA<PhoneIdentityRefusal>()),
        );
        expect(calls, isEmpty);
      },
    );
  });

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
        final platform = _FakeIdentity(key);
        final core = _RecordingCore();
        final request = await requestPhoneCertificate(
          platform: platform,
          core: core,
          label: 'Pixel',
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
        final platform = _FakeIdentity(key, failSign: failing == 'sign');
        final core = _RecordingCore(fail: failing);
        await expectLater(
          requestPhoneCertificate(
            platform: platform,
            core: core,
            label: 'Pixel',
            pairingId: id,
          ),
          throwsA(anything),
        );
        expect(platform.calls.last, 'discard');
      });
    }

    test('a failed create discards nothing (there is no key)', () async {
      final platform = _FakeIdentity(key, failCreate: true);
      await expectLater(
        requestPhoneCertificate(
          platform: platform,
          core: _RecordingCore(),
          label: 'Pixel',
        ),
        throwsA(isA<PhoneIdentityRefusal>()),
      );
      expect(platform.calls, ['create']);
    });

    test(
      'with the real core, the request carries the info and the signature',
      () async {
        await RustLib.init();
        final platform = _FakeIdentity(key);
        final request = await requestPhoneCertificate(
          platform: platform,
          core: const PackagedCsrCore(),
          label: 'Pixel 9',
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
        expect(_contains(info, 'Pixel 9'.codeUnits), true);
        expect(_contains(info, key.publicKey), true);
        // The core refuses a request whose signature is not DER.
        await expectLater(
          const PackagedCsrCore().csrAssemble(info, Uint8List.fromList([1, 2])),
          throwsA(anything),
        );
      },
    );
  });
}

bool _contains(List<int> haystack, List<int> needle) {
  for (var i = 0; i + needle.length <= haystack.length; i++) {
    if (listEquals(haystack.sublist(i, i + needle.length), needle)) return true;
  }
  return false;
}

class _FakeIdentity implements PhoneIdentityPlatform {
  _FakeIdentity(this.key, {this.failCreate = false, this.failSign = false});
  final TestP256Key key;
  final bool failCreate, failSign;
  final calls = <String>[];
  Uint8List? signed, signature;

  @override
  bool get available => true;

  @override
  Future<Uint8List> create(String pairingId) async {
    calls.add('create');
    if (failCreate) {
      throw const PhoneIdentityRefusal('provider_identity_unsafe');
    }
    return key.publicKey;
  }

  @override
  Future<Uint8List> sign(String pairingId, Uint8List info) async {
    calls.add('sign');
    if (failSign) {
      throw const PhoneIdentityRefusal('provider_identity_unavailable');
    }
    signed = info;
    return signature = key.sign(info);
  }

  @override
  Future<ProviderConfiguration> install({
    required String pairingId,
    required Uint8List certificate,
    required Uint8List ca,
    required String endpoint,
    required String pin,
    required String label,
  }) => throw UnimplementedError();

  @override
  Future<void> discard(String pairingId) async => calls.add('discard');
}

class _RecordingCore implements CsrCore {
  _RecordingCore({this.fail = ''});
  final String fail;
  final calls = <String>[];
  Uint8List? publicKey, info, signature;
  String? label;

  @override
  Future<Uint8List> csrInfo(Uint8List publicKey, String label) async {
    calls.add('info');
    if (fail == 'info') throw StateError('label');
    this.publicKey = publicKey;
    this.label = label;
    return info = Uint8List.fromList([0x30, 1, 0]);
  }

  @override
  Future<Uint8List> csrAssemble(Uint8List info, Uint8List signature) async {
    calls.add('assemble');
    if (fail == 'assemble') throw StateError('signature');
    this.signature = signature;
    return Uint8List.fromList([0x30, 0]);
  }
}
