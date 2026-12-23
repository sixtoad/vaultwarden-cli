import 'dart:convert';
import 'dart:io';

import 'package:companion_slice/platform/provider.dart';
import 'package:crypto/crypto.dart' show sha256;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import '../integration_test/phone_identity/run.dart';
import 'p256_test_key.dart';
import 'phone_identity_fakes.dart';

/// The phone identity device test (design §10.1), without a phone: its steps
/// against fakes, its helper client against a local server, and the sources
/// that keep its native helper out of every ordinary build.
const pin = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

class FakeServer implements TestServer {
  FakeServer(this.next);
  String next;
  bool sees = true;
  bool iphone = false;
  final reports = <(String, List<Step>)>[];

  @override
  Future<ServerParameters> parameters() async {
    return ServerParameters(
      endpoint: 'https://127.0.0.1:18443',
      pin: pin,
      ca: Uint8List.fromList([0x30, 0]),
      next: next,
    );
  }

  @override
  Future<Uint8List> issue(Uint8List csr) async =>
      Uint8List.fromList([0x30, 1, 0]);

  @override
  Future<String?> report(String phase, List<Step> steps) async {
    reports.add((phase, steps));
    if (!sees || steps.any((s) => s.outcome == Outcome.fail)) return null;
    return next = switch (phase) {
      'identity' => 'relaunch',
      'relaunch' => iphone ? 'cleanup' : 'reinstall',
      _ => 'done',
    };
  }
}

class FakeProvider implements ProviderPlatform {
  String reply = '{"version":1,"state":"locked","generation":1}';
  bool fail = false;
  final sent = <String>[];

  @override
  Future<Uint8List> send(Uint8List body) async {
    sent.add(utf8.decode(body));
    if (fail) throw PlatformException(code: 'provider_unavailable');
    return utf8.encode(reply);
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class FakeProbe implements IdentityProbe {
  KeyReport key = const KeyReport(keys: 1, level: 'strongbox', strongBox: true);
  int resets = 0;
  bool failReset = false;
  String spec = 'accepted';
  @override
  Future<int> reset() async {
    resets++;
    if (failReset) throw PlatformException(code: 'probe_failed');
    return 0;
  }

  @override
  Future<String> strongBoxSpec() async => spec;

  @override
  Future<KeyReport> report() async => key;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final key = TestP256Key(BigInt.from(0x1234567));

  ({
    PhoneIdentityRun run,
    FakeServer server,
    FakeIdentity identity,
    FakeProvider provider,
    FakeProbe probe,
  })
  rig(
    String phase, {
    FakeIdentity? identity,
    ExpectedServer? expected,
    String? builtClass,
    bool android = false,
  }) {
    final parts = (
      server: FakeServer(phase),
      identity: identity ?? FakeIdentity(key),
      provider: FakeProvider(),
      probe: FakeProbe(),
    );
    return (
      run: PhoneIdentityRun(
        server: parts.server,
        identity: parts.identity,
        provider: parts.provider,
        core: RecordingCore(),
        probe: parts.probe,
        expected: expected,
        builtClass: builtClass,
        android: android,
      ),
      server: parts.server,
      identity: parts.identity,
      provider: parts.provider,
      probe: parts.probe,
    );
  }

  List<String> lines(RunResult result) => [
    for (final s in result.steps)
      '${s.outcome.name} ${s.name} ${s.code}'.trim(),
  ];

  final configured = ProviderConfiguration(
    configured: true,
    endpoint: 'https://127.0.0.1:18443/v1/companion',
    pin: pin,
    fingerprint: 'b' * 64,
  );

  test('first phase: create, certify, install, one exchange', () async {
    final r = rig('identity');
    final result = await r.run.run();
    expect(lines(result), [
      'pass parameters',
      'pass clean_start 0',
      'pass request',
      'pass issue',
      'pass install',
      'pass key_level strongbox',
      'note phone_strongbox present',
      'pass mtls_exchange session_locked',
    ]);
    expect(result.next, 'relaunch');
    expect(r.provider.sent, ['{"version":1,"command":"session"}']);
    expect(r.identity.calls, containsAllInOrder(['create', 'sign', 'install']));
  });

  test('the second phase needs a new process', () async {
    final r = rig('identity');
    await r.run.run();
    final again = await r.run.run();
    expect(again.relaunch, isTrue);
    expect(r.server.reports, hasLength(1));
    expect(r.provider.sent, hasLength(1));

    final fresh = rig(
      'relaunch',
      identity: FakeIdentity(key, saved: configured),
    );
    final result = await fresh.run.run();
    expect(lines(result), [
      'pass parameters',
      'pass stored_identity',
      'pass key_level strongbox',
      'note phone_strongbox present',
      'pass mtls_exchange session_locked',
    ]);
    expect(fresh.identity.calls, ['configuration']);
    expect(fresh.probe.resets, 0);
  });

  test('a lost identity or a failed exchange fails its phase', () async {
    final lost = await rig('relaunch').run.run();
    expect(lines(lost).last, 'fail stored_identity not_configured');
    expect(lost.next, isNull);

    final r = rig('relaunch', identity: FakeIdentity(key, saved: configured));
    r.provider.fail = true;
    final failed = await r.run.run();
    expect(lines(failed).last, 'fail mtls_exchange provider_unavailable');
    expect(failed.next, isNull);
    r.provider
      ..fail = false
      ..reply = 'unauthorized';
    expect(lines(await r.run.run()).last, 'fail mtls_exchange reply_invalid');
  });

  test('an iPhone build accepts only the server it was built for', () async {
    // sha256 of the fake server's two CA bytes.
    final right = sha256.convert([0x30, 0]).toString();
    const endpoint = 'https://127.0.0.1:18443';
    for (final (expected, admitted) in [
      (ExpectedServer(endpoint: endpoint, pin: pin, caSha256: right), true),
      (
        ExpectedServer(endpoint: endpoint, pin: 'c' * 64, caSha256: right),
        false,
      ),
      (ExpectedServer(endpoint: endpoint, pin: pin, caSha256: 'c' * 64), false),
      (
        ExpectedServer(
          endpoint: 'https://127.0.0.2:18443',
          pin: pin,
          caSha256: right,
        ),
        false,
      ),
      (const ExpectedServer(endpoint: '', pin: '', caSha256: ''), false),
    ]) {
      for (final phase in ['identity', 'relaunch']) {
        final r = rig(
          phase,
          identity: FakeIdentity(key, saved: configured),
          expected: expected,
        );
        final result = await r.run.run();
        if (admitted) {
          expect(result.next, isNotNull);
          continue;
        }
        expect(lines(result), ['fail parameters other_server']);
        expect(result.next, isNull);
        // Nothing was made, sent or reported.
        expect(r.identity.calls, isEmpty);
        expect(r.provider.sent, isEmpty);
        expect(r.server.reports, isEmpty);
        expect(r.probe.resets, 0);
      }
    }
  });

  test('the stored key must be of the class that was built', () async {
    for (final (built, stored, line) in [
      ('secure_enclave', 'secure_enclave', 'pass key_level secure_enclave'),
      ('keychain', 'keychain', 'pass key_level keychain'),
      (
        'secure_enclave',
        'keychain',
        'fail key_level built_secure_enclave_stored_keychain',
      ),
      (
        'keychain',
        'secure_enclave',
        'fail key_level built_keychain_stored_secure_enclave',
      ),
      ('keychain', 'unknown', 'fail key_level level_unknown'),
    ]) {
      final r = rig(
        'relaunch',
        identity: FakeIdentity(key, saved: configured),
        builtClass: built,
      );
      r.probe.key = KeyReport(keys: 1, level: stored);
      final result = await r.run.run();
      expect(lines(result), contains(line));
      expect(result.next, line.startsWith('fail') ? isNull : isNotNull);
    }
  });

  test('Android records whether StrongBox takes the key parameters', () async {
    for (final answer in ['accepted', 'unavailable', 'refused']) {
      final r = rig('identity', android: true)..probe.spec = answer;
      final result = await r.run.run();
      expect(lines(result), contains('note strongbox_spec $answer'));
      expect(result.next, 'relaunch');
    }
    // Also when the product's own key then fails.
    final r = rig(
      'identity',
      android: true,
      identity: FakeIdentity(key, failSign: true),
    );
    expect(lines(await r.run.run()), contains('note strongbox_spec accepted'));
  });

  test('a passed iPhone run deletes its test keys in the same tap', () async {
    for (final (fails, line) in [
      (false, 'note test_keys deleted-0'),
      (true, 'note test_keys left'),
    ]) {
      final r = rig('relaunch', identity: FakeIdentity(key, saved: configured));
      r.server.iphone = true;
      r.probe.failReset = fails;
      final result = await r.run.run();
      expect(lines(result).last, line);
      expect(result.next, 'done');
      expect(r.server.reports.map((report) => report.$1), [
        'relaunch',
        'cleanup',
      ]);
    }
    // The app was closed in between.
    final late = rig('cleanup');
    expect((await late.run.run()).next, 'done');
    expect(late.probe.resets, 1);
  });

  test('a refused key is reported by its code and discarded', () async {
    final r = rig('identity', identity: FakeIdentity(key, failSign: true));
    final result = await r.run.run();
    expect(lines(result).last, 'fail request provider_identity_unavailable');
    expect(r.identity.calls.last, 'discard');
    expect(r.server.reports.single.$1, 'identity');
  });

  test('the server must have seen the certificate', () async {
    final r = rig('identity');
    r.server.sees = false;
    final result = await r.run.run();
    expect(lines(result).last, 'fail report server_saw_no_certificate');
    expect(result.next, isNull);
  });

  test('key export: Secure Enclave must refuse, Keychain is noted', () async {
    Future<String> export(String level, String answer, [int? error]) async {
      final r = rig('relaunch', identity: FakeIdentity(key, saved: configured));
      r.probe.key = KeyReport(
        keys: 1,
        level: level,
        export: answer,
        exportError: error,
      );
      return lines(await r.run.run())
          .singleWhere((line) => line.contains('private_key_export'));
    }

    expect(
      await export('secure_enclave', 'refused', -4),
      'pass private_key_export refused_code_-4',
    );
    expect(
      await export('secure_enclave', 'exported'),
      'fail private_key_export exported',
    );
    expect(
      await export('keychain', 'refused', -50),
      'note private_key_export refused_code_-50',
    );
    expect(
      await export('keychain', 'exported'),
      'note private_key_export exported',
    );
    // A key that cannot sign shows nothing about export.
    for (final level in ['secure_enclave', 'keychain']) {
      expect(
        await export(level, 'not_tested'),
        'fail private_key_export not_tested',
      );
    }
  });

  test('a software or duplicate key fails the level step', () async {
    for (final (report, code) in [
      (const KeyReport(keys: 1, level: 'software'), 'level_software'),
      (const KeyReport(keys: 2, level: 'tee'), 'keys-2'),
      (const KeyReport(keys: 0, level: 'none'), 'keys-0'),
    ]) {
      final r = rig('relaunch', identity: FakeIdentity(key, saved: configured));
      r.probe.key = report;
      expect(lines(await r.run.run()), contains('fail key_level $code'));
    }
  });

  test('after a reinstall, leftovers are recorded', () async {
    final clean = rig('reinstall')
      ..probe.key = const KeyReport(keys: 0, level: 'none');
    final result = await clean.run.run();
    expect(lines(result), [
      'pass parameters',
      'pass keystore_read',
      'note reinstalled_app_sees_keys none',
      'pass saved_provider none',
    ]);
    expect(result.next, 'done');
    expect(clean.probe.resets, 0);
    expect(
      lines(await rig('reinstall').run.run()),
      contains('note reinstalled_app_sees_keys left-1'),
    );
  });

  test('no exception text ever becomes a code', () {
    for (final (error, code) in <(Object, String)>[
      (PlatformException(code: '/private/var/x'), 'failed'),
      (PlatformException(code: 'provider_secret'), 'failed'),
      (MissingPluginException('x'), 'native_missing'),
      (StateError('secret'), 'failed'),
      (const FormatException('secret'), 'reply_invalid'),
    ]) {
      expect(PhoneIdentityRun.failureCode(error), code);
    }
  });

  group('helper client', () {
    late HttpServer server;
    final seen = <String>[];
    var status = 200;
    Object reply = {};
    setUp(() async {
      // flutter_test replaces HttpClient; this group needs the real one.
      HttpOverrides.global = null;
      seen.clear();
      status = 200;
      server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((request) async {
        final body = await utf8.decodeStream(request);
        seen.add(
          '${request.method} ${request.uri.path} '
          '${request.headers.value('x-identity-test')} '
          '${request.headers.value('x-identity-test-commit')} $body',
        );
        request.response.statusCode = status;
        request.response.write(jsonEncode(reply));
        await request.response.close();
      });
    });
    tearDown(() => server.close(force: true));
    HttpTestServer client() => HttpTestServer(
      Uri.parse('http://127.0.0.1:${server.port}'),
      'word',
      commit: 'c0ffee',
    );

    test('sends the word and reads each reply', () async {
      reply = {
        'version': 1,
        'endpoint': 'https://127.0.0.1:1',
        'pin': pin,
        'ca': 'MAA=',
        'next': 'identity',
      };
      final parameters = await client().parameters();
      expect(parameters.ca, [0x30, 0]);
      reply = {'certificate': 'MAA='};
      expect(await client().issue(Uint8List.fromList([1])), [0x30, 0]);
      reply = {'passed': true, 'next': 'relaunch'};
      const steps = [Step('issue', Outcome.pass)];
      expect(await client().report('identity', steps), 'relaunch');
      reply = {'passed': false, 'next': 'identity'};
      expect(await client().report('identity', steps), isNull);
      expect(seen, [
        'GET /v1/parameters word c0ffee ',
        'POST /v1/issue word c0ffee {"csr":"AQ=="}',
        for (var i = 0; i < 2; i++)
          'POST /v1/report word c0ffee {"phase":"identity","steps":'
              '[{"step":"issue","outcome":"pass","code":""}]}',
      ]);
    });

    test('refusals and malformed replies become codes', () async {
      final helper = client();
      Future<String> code() async {
        try {
          await helper.parameters();
          return 'none';
        } on HelperRefusal catch (error) {
          return error.code;
        }
      }

      reply = {'version': 2};
      expect(await code(), 'server_reply_invalid');
      reply = [1];
      expect(await code(), 'server_reply_invalid');
      status = 403;
      reply = {'error': 'wrong_token'};
      expect(await code(), 'wrong_token');
      reply = {'error': 'No route to host'};
      expect(await code(), 'server_refused');
      await server.close(force: true);
      expect(await code(), 'server_unreachable');
    });
  });

  group('the native helper stays out of ordinary builds', () {
    // A Windows checkout has CRLF line ends and lists `\` paths.
    String read(String path) =>
        File(path).readAsStringSync().replaceAll('\r\n', '\n');

    test('no product source names it', () {
      final word = RegExp('identityTest|IdentityTest|IdentityDeviceTest');
      for (final root in ['lib', 'android/app/src/main', 'ios/Runner']) {
        for (final file in Directory(root).listSync(recursive: true)) {
          final path = file.path.replaceAll(r'\', '/');
          if (file is! File ||
              !RegExp(r'\.(dart|kt|java|xml|swift|plist)$').hasMatch(path) ||
              path.endsWith('/MobileIdentityDeviceTest.swift') ||
              path.endsWith('/MobileChannels.swift')) {
            continue;
          }
          expect(read(path), isNot(contains(word)), reason: path);
        }
      }
    });

    test('iOS: the whole helper is behind its build condition', () {
      const open = '#if COMPANION_IDENTITY_DEVICE_TEST';
      final helper = read('ios/Runner/MobileIdentityDeviceTest.swift').trim();
      expect(helper, startsWith(open));
      expect(helper, endsWith('#endif'));
      expect('#if'.allMatches(helper), hasLength(1));
      expect(helper, contains('"${NativeIdentityProbe.channelName}"'));
      final channels = read('ios/Runner/MobileChannels.swift');
      final guarded = RegExp('$open(.*?)#endif', dotAll: true);
      expect(
        channels.replaceAll(guarded, ''),
        isNot(contains('IdentityDeviceTest')),
      );
      expect(
        read('ios/Runner.xcodeproj/project.pbxproj'),
        isNot(contains('COMPANION_IDENTITY_DEVICE_TEST')),
      );
    });

    test('Android: only the property adds the helper, to debug alone', () {
      final gradle = read('android/app/build.gradle.kts');
      final start = gradle.indexOf('if (phoneIdentityTest) {');
      final end = gradle.indexOf('// end of phoneIdentityTest');
      expect(start, isNonNegative);
      expect(end, greaterThan(start));
      final rest = gradle.replaceRange(start, end, '');
      expect(rest, isNot(contains('src/identityTest')));
      expect(rest, isNot(contains('.identitytest')));
      final block = gradle.substring(start, end);
      expect(block, isNot(contains('getByName("release")')));
      expect(block, isNot(contains('getByName("main")')));
      expect(
        read(
          'android/app/src/identityTest/java/dev/vaultwarden/companionslice/IdentityTestActivity.java',
        ),
        contains('"${NativeIdentityProbe.channelName}"'),
      );
    });
  });
}
