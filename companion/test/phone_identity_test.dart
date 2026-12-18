import 'dart:io';

import 'package:companion_slice/platform/phone_identity.dart';
import 'package:companion_slice/platform/provider_endpoint.dart';
import 'package:companion_slice/provider/phone_identity_request.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'p256_test_key.dart';
import 'phone_identity_fakes.dart';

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
  final target = PhoneProviderTarget(
    endpoint: 'https://192.168.1.10:8443',
    pin: pin,
    label: 'Pixel',
  );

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
      final rules = kotlin('IdentityRequests.kt');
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
        kotlin('PhoneIdentityMethods.kt'),
        contains('mapOf("publicKey" to it)'),
      );
      expect(
        kotlin('PhoneIdentityMethods.kt'),
        contains('mapOf("signature" to it)'),
      );
      expect(swift('MobileProviderAdapter.swift'), contains('["publicKey": '));
      expect(swift('MobileProviderAdapter.swift'), contains('["signature": '));
    });

    test('every identity error code is one Dart accepts', () {
      // Every file an identity call's error can come from: the key code, the
      // handlers, the settings they save and read, and each side's fallback.
      final codeFiles = [
        kotlin('PhoneIdentity.kt'),
        kotlin('PhoneIdentityMethods.kt'),
        kotlin('ProviderSettings.kt'),
      ];
      final codes = <String>{
        for (final source in codeFiles)
          ...RegExp(r'SettingsException\("([a-z_]+)"\)')
              .allMatches(source)
              .map((m) => m.group(1)!),
        for (final source in [
          ...codeFiles,
          kotlin('ProviderChannel.kt'),
          swift('MobileIdentityContract.swift'),
          swift('MobileIdentityKeychain.swift'),
          swift('MobileProviderAdapter.swift'),
          File('macos/Runner/ProviderSettings.swift').readAsStringSync(),
        ])
          ...RegExp(r'"(provider_[a-z_]+)"')
              .allMatches(source)
              .map((m) => m.group(1)!),
      };
      expect(
        codes,
        containsAll([
          'provider_unavailable',
          'provider_identity_unavailable',
          'provider_identity_unsafe',
          'provider_configuration_invalid',
          'provider_configuration_unreadable',
        ]),
      );
      expect(phoneIdentityCodes, containsAll(codes));
      // Each side's catch-all for anything else is `provider_unavailable`.
      expect(
        kotlin('ProviderChannel.kt'),
        contains('?: "provider_unavailable"'),
      );
      expect(
        swift('MobileProviderAdapter.swift'),
        contains('FlutterError(code: "provider_unavailable"'),
      );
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
      expect(
        kotlin('PhoneIdentity.kt'),
        isNot(contains('setUserAuthenticationRequired(true)')),
      );
      final contract = swift('MobileIdentityContract.swift');
      expect(
        contract,
        contains(
          'accessControlFlags: SecAccessControlCreateFlags = [.privateKeyUsage]',
        ),
      );
      // No user-presence, passcode or biometry flag anywhere in the identity code.
      for (final source in [contract, swift('MobileIdentityKeychain.swift')]) {
        for (final flag in [
          '.biometryAny',
          '.biometryCurrentSet',
          '.userPresence',
          '.devicePasscode',
          '.applicationPassword',
          'kSecUseAuthenticationContext',
        ]) {
          expect(source, isNot(contains(flag)), reason: flag);
        }
      }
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
      if (call.method == 'configuration') return args == null;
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

    test('configuration reads the closed reply through the channel', () async {
      reply = (_) => {
        'configured': true,
        'endpoint': 'https://h/v1/companion',
        'pin': pin,
        'fingerprint': fingerprint,
        'uncertainId': '',
        'managementRecovery': '',
      };
      final saved = await platform.configuration();
      expect(saved.endpoint, 'https://h/v1/companion');
      expect(calls.single.method, 'configuration');
      reply = (_) => {'configured': 'yes'};
      await expectLater(
        platform.configuration(),
        throwsA(
          isA<PhoneIdentityRefusal>().having(
            (r) => r.code,
            'code',
            'provider_unavailable',
          ),
        ),
      );
      messenger.setMockMethodCallHandler(
        channel,
        (_) async =>
            throw PlatformException(code: 'provider_configuration_unreadable'),
      );
      await expectLater(
        platform.configuration(),
        throwsA(
          isA<PhoneIdentityRefusal>().having(
            (r) => r.code,
            'code',
            'provider_configuration_unreadable',
          ),
        ),
      );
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

    test('an install reply for another route is refused', () async {
      reply = (_) => {
        'configured': true,
        'endpoint': 'https://192.168.1.11:8443/v1/companion',
        'pin': pin,
        'fingerprint': fingerprint,
        'uncertainId': '',
      };
      await expectLater(
        platform.install(
          pairingId: id,
          certificate: Uint8List(1),
          ca: Uint8List(1),
          endpoint: 'https://192.168.1.10:8443',
          pin: pin,
          label: 'L',
        ),
        throwsA(isA<PhoneIdentityRefusal>()),
      );
      expect(
        sameProviderEndpoint('https://H:8443/', 'https://h:8443/v1/companion'),
        true,
      );
      expect(
        sameProviderEndpoint('https://h', 'https://h:443/v1/companion'),
        true,
      );
      expect(
        sameProviderEndpoint('https://h:8443', 'https://h:8444/v1/companion'),
        false,
      );
      expect(sameProviderEndpoint('https://h', 'https://h/'), false);
      expect(sameProviderEndpoint('http://h', 'http://h/v1/companion'), false);
    });

    test(
      'a create reply that fails validation still discards the key',
      () async {
        reply = (_) => {'publicKey': key.publicKey.sublist(1)};
        await expectLater(
          requestPhoneCertificate(
            platform: platform,
            core: RecordingCore(),
            target: target,
            pairingId: id,
          ),
          throwsA(isA<PhoneIdentityRefusal>()),
        );
        expect(calls.map((c) => c.method), [
          'identityCreate',
          'identityDiscard',
        ]);
      },
    );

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
}
