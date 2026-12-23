/// The phone's side of the phone identity device test (phase M1, design
/// `docs/design/mobile-guided-pairing.md` §10.1), free of widgets so
/// `test/phone_identity_device_test.dart` runs it on a host. Only
/// `integration_test/phone_identity_device.dart` uses it; no product code does.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:companion_slice/platform/phone_identity.dart';
import 'package:companion_slice/platform/provider.dart';
import 'package:companion_slice/provider/phone_identity_request.dart';
import 'package:crypto/crypto.dart' show sha256;
import 'package:flutter/services.dart';

enum Outcome { pass, fail, note }

/// One line of the result. [code] is a word from a closed set (a native
/// refusal code, a key level); never an exception's text.
class Step {
  const Step(this.name, this.outcome, [this.code = '']);
  final String name, code;
  final Outcome outcome;
}

/// What the test server's helper port answers.
class ServerParameters {
  const ServerParameters({
    required this.endpoint,
    required this.pin,
    required this.ca,
    required this.next,
  });
  final String endpoint, pin, next;
  final Uint8List ca;
}

/// The server this app was built for (iPhone). The helper port is plain HTTP
/// on a LAN, so its answer must be exactly this; Android has none, its helper
/// comes through `adb reverse`.
class ExpectedServer {
  const ExpectedServer({
    required this.endpoint,
    required this.pin,
    required this.caSha256,
  });
  final String endpoint, pin, caSha256;

  bool admits(ServerParameters given) =>
      given.endpoint == endpoint &&
      given.pin == pin &&
      sha256.convert(given.ca).toString() == caSha256;
}

class HelperRefusal implements Exception {
  const HelperRefusal(this.code);
  final String code;
}

abstract interface class TestServer {
  Future<ServerParameters> parameters();
  Future<Uint8List> issue(Uint8List csr);

  /// The next phase, or null when this one did not pass on the server.
  Future<String?> report(String phase, List<Step> steps);
}

/// The helper port over plain HTTP. It carries public data only (a request,
/// certificates, results). The provider exchange never goes through here.
class HttpTestServer implements TestServer {
  HttpTestServer(
    this.base,
    this.token, {
    required this.commit,
    this.patience = Duration.zero,
  });
  final Uri base;
  final String token;

  /// The commit this app was built from; the server refuses another one.
  final String commit;

  /// How long [parameters] keeps trying to connect. On iOS the first attempt
  /// raises the local network prompt and fails until the owner allows it.
  final Duration patience;

  static const _limit = 65536;

  Future<Map<String, Object?>> _call(String path, [Object? body]) async {
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 5)
      ..findProxy = (_) => 'DIRECT';
    try {
      return await () async {
        final request = await client.openUrl(
          body == null ? 'GET' : 'POST',
          base.resolve(path),
        );
        request.followRedirects = false;
        request.headers.set('x-identity-test', token);
        request.headers.set('x-identity-test-commit', commit);
        if (body != null) {
          final bytes = utf8.encode(jsonEncode(body));
          request.headers.contentType = ContentType.json;
          request.contentLength = bytes.length;
          request.add(bytes);
        }
        final response = await request.close();
        final bytes = BytesBuilder(copy: false);
        await for (final chunk in response) {
          bytes.add(chunk);
          if (bytes.length > _limit) {
            throw const HelperRefusal('server_reply_invalid');
          }
        }
        final value = jsonDecode(utf8.decode(bytes.takeBytes()));
        if (value is! Map<String, Object?>) {
          throw const HelperRefusal('server_reply_invalid');
        }
        if (response.statusCode != 200) {
          final code = value['error'];
          throw HelperRefusal(
            code is String && RegExp(r'^[a-z_]{1,40}$').hasMatch(code)
                ? code
                : 'server_refused',
          );
        }
        return value;
      }().timeout(const Duration(seconds: 20));
    } on HelperRefusal {
      rethrow;
    } on FormatException {
      throw const HelperRefusal('server_reply_invalid');
    } on Object {
      throw const HelperRefusal('server_unreachable');
    } finally {
      client.close(force: true);
    }
  }

  @override
  Future<ServerParameters> parameters() async {
    final waited = Stopwatch()..start();
    while (true) {
      try {
        final value = await _call('/v1/parameters');
        final endpoint = value['endpoint'], pin = value['pin'];
        final ca = value['ca'], next = value['next'];
        if (value['version'] != 1 ||
            endpoint is! String ||
            pin is! String ||
            ca is! String ||
            next is! String) {
          throw const HelperRefusal('server_reply_invalid');
        }
        return ServerParameters(
          endpoint: endpoint,
          pin: pin,
          ca: _decode(ca),
          next: next,
        );
      } on HelperRefusal catch (error) {
        if (error.code != 'server_unreachable' || waited.elapsed >= patience) {
          rethrow;
        }
        await Future<void>.delayed(const Duration(seconds: 2));
      }
    }
  }

  static Uint8List _decode(String text) {
    try {
      return base64.decode(text);
    } on FormatException {
      throw const HelperRefusal('server_reply_invalid');
    }
  }

  @override
  Future<Uint8List> issue(Uint8List csr) async {
    final value = await _call('/v1/issue', {'csr': base64.encode(csr)});
    final certificate = value['certificate'];
    if (certificate is! String) {
      throw const HelperRefusal('server_reply_invalid');
    }
    return _decode(certificate);
  }

  @override
  Future<String?> report(String phase, List<Step> steps) async {
    final value = await _call('/v1/report', {
      'phase': phase,
      'steps': [
        for (final step in steps)
          {'step': step.name, 'outcome': step.outcome.name, 'code': step.code},
      ],
    });
    final next = value['next'];
    return value['passed'] == true && next is String ? next : null;
  }
}

/// The test build's native helper: what only native code can say about the
/// stored key. Absent from every ordinary build (`MissingPluginException`).
abstract interface class IdentityProbe {
  /// Deletes this test app's own keys and saved provider; how many keys.
  Future<int> reset();
  Future<KeyReport> report();

  /// Android: makes and deletes one key with the product's StrongBox
  /// parameters; `accepted`, `unavailable` (no StrongBox) or `refused`.
  Future<String> strongBoxSpec();
}

/// [level]: `strongbox`, `tee`, `secure_hardware` (Android 11, which cannot
/// say which of the two), `software`, `unknown`, `secure_enclave`, `keychain`
/// or `none`. [export] (iOS): `refused` (with [exportError]), `exported`, or
/// `not_tested` when the key could not sign, so a refusal would say nothing.
/// [strongBox] (Android): whether the phone says it has a StrongBox.
class KeyReport {
  const KeyReport({
    required this.keys,
    required this.level,
    this.export = '',
    this.exportError,
    this.strongBox,
  });
  final int keys;
  final int? exportError;
  final String level, export;
  final bool? strongBox;
}

class NativeIdentityProbe implements IdentityProbe {
  const NativeIdentityProbe();
  static const channelName = 'dev.vaultwarden.companionSlice/identityTest';
  static const _channel = MethodChannel(channelName);

  static const levels = {
    'strongbox',
    'tee',
    'secure_hardware',
    'software',
    'unknown',
    'secure_enclave',
    'keychain',
    'none',
  };

  @override
  Future<int> reset() async {
    final removed = await _channel.invokeMethod<Object?>('reset');
    if (removed is! int) throw const HelperRefusal('probe_invalid');
    return removed;
  }

  @override
  Future<KeyReport> report() async {
    final value = await _channel.invokeMethod<Object?>('report');
    if (value is Map) {
      final keys = value['keys'], level = value['level'];
      final export = value['export'] ?? '', strongBox = value['strongBox'];
      final exportError = value['exportError'];
      if (keys is int &&
          levels.contains(level) &&
          const {'', 'refused', 'exported', 'not_tested'}.contains(export) &&
          exportError is int? &&
          strongBox is bool?) {
        return KeyReport(
          keys: keys,
          level: level as String,
          export: export as String,
          exportError: exportError,
          strongBox: strongBox,
        );
      }
    }
    throw const HelperRefusal('probe_invalid');
  }

  @override
  Future<String> strongBoxSpec() async {
    final value = await _channel.invokeMethod<Object?>('strongBoxSpec');
    if (value is String &&
        const {'accepted', 'unavailable', 'refused'}.contains(value)) {
      return value;
    }
    throw const HelperRefusal('probe_invalid');
  }
}

/// What one tap on Run did. [next] is the phase to run next, null when this
/// one failed; [relaunch] when the app must first be closed and reopened.
class RunResult {
  const RunResult(this.phase, this.steps, {this.next, this.relaunch = false});
  final String phase;
  final List<Step> steps;
  final String? next;
  final bool relaunch;
}

class PhoneIdentityRun {
  PhoneIdentityRun({
    required this.server,
    required this.identity,
    required this.provider,
    required this.core,
    required this.probe,
    this.expected,
    this.builtClass,
    this.android = false,
    this.onStep,
  });
  final TestServer server;
  final PhoneIdentityPlatform identity;
  final ProviderPlatform provider;
  final CsrCore core;
  final IdentityProbe probe;

  /// iPhone: the only server, and the only key class, this build accepts.
  final ExpectedServer? expected;
  final String? builtClass;

  /// Ask for the StrongBox answer.
  final bool android;
  final void Function(Step)? onStep;

  /// An identity was made in this process, so the relaunch phase, whose whole
  /// point is a new process, must wait for one.
  bool madeHere = false;

  static const label = 'Identity test';
  late List<Step> _steps;

  void _add(Step step) {
    _steps.add(step);
    onStep?.call(step);
  }

  /// Runs [body] as the step [name]; its result is the PASS code. Null after
  /// a failure.
  Future<T?> _step<T extends Object>(
    String name,
    Future<T> Function() body, {
    String Function(T)? code,
  }) async {
    try {
      final value = await body();
      _add(Step(name, Outcome.pass, code?.call(value) ?? ''));
      return value;
    } on Object catch (error) {
      _add(Step(name, Outcome.fail, failureCode(error)));
      return null;
    }
  }

  static String failureCode(Object error) => switch (error) {
    HelperRefusal(:final code) => code,
    PhoneIdentityRefusal(:final code) => code,
    PlatformException(:final code)
        when code.startsWith('provider_') &&
            phoneIdentityCodes.contains(code) =>
      code,
    MissingPluginException() => 'native_missing',
    FormatException() => 'reply_invalid',
    TimeoutException() => 'timeout',
    _ => 'failed',
  };

  Future<RunResult> run() async {
    _steps = [];
    final parameters = await _step('parameters', () async {
      final given = await server.parameters();
      if (expected?.admits(given) == false) {
        throw const HelperRefusal('other_server');
      }
      return given;
    });
    if (parameters == null) return RunResult('start', _steps);
    final phase = parameters.next;
    if (phase == 'done') return RunResult(phase, _steps, next: 'done');
    if (phase == 'relaunch' && madeHere) {
      return RunResult(phase, _steps, relaunch: true);
    }
    if (phase == 'cleanup') {
      return RunResult(phase, _steps, next: await _cleanUp());
    }
    switch (phase) {
      case 'identity':
        await _identity(parameters);
      case 'relaunch':
        await _relaunch(parameters);
      case 'reinstall':
        await _reinstall();
      default:
        _add(const Step('phase', Outcome.fail, 'unknown_phase'));
        return RunResult(phase, _steps);
    }
    final sent = List.of(_steps);
    try {
      final next = await server.report(phase, sent);
      if (next == null && sent.every((s) => s.outcome != Outcome.fail)) {
        _add(const Step('report', Outcome.fail, 'server_saw_no_certificate'));
      }
      return RunResult(
        phase,
        _steps,
        next: next == 'cleanup' ? await _cleanUp() : next,
      );
    } on HelperRefusal catch (error) {
      _add(Step('report', Outcome.fail, error.code));
      return RunResult(phase, _steps);
    }
  }

  /// iPhone, once the test passed: iOS keeps Keychain items when an app is
  /// deleted, so the app deletes its own first. The answers are in already;
  /// what is left behind is a NOTE for the script to tell the owner.
  Future<String?> _cleanUp() async {
    var code = 'left';
    try {
      code = 'deleted-${await probe.reset()}';
    } on Object {
      // Said by the code.
    }
    final step = Step('test_keys', Outcome.note, code);
    _add(step);
    try {
      return await server.report('cleanup', [step]);
    } on HelperRefusal catch (error) {
      _add(Step('report', Outcome.fail, error.code));
      return null;
    }
  }

  Future<void> _identity(ServerParameters parameters) async {
    final removed = await _step('clean_start', probe.reset, code: (n) => '$n');
    if (removed == null) return;
    if (android) {
      try {
        _add(Step('strongbox_spec', Outcome.note, await probe.strongBoxSpec()));
      } on Object catch (error) {
        _add(Step('strongbox_spec', Outcome.fail, failureCode(error)));
      }
    }
    final attempt = await _step(
      'request',
      () => requestPhoneCertificate(
        platform: identity,
        core: core,
        target: PhoneProviderTarget(
          endpoint: parameters.endpoint,
          pin: parameters.pin,
          label: label,
        ),
      ),
    );
    if (attempt == null) return;
    try {
      final certificate = await _step('issue', () => server.issue(attempt.csr));
      if (certificate == null) return;
      madeHere = true;
      final saved = await _step(
        'install',
        () => attempt.install(certificate: certificate, ca: parameters.ca),
      );
      if (saved == null) return;
    } finally {
      try {
        await attempt.discard();
      } on Object {
        _add(const Step('discard', Outcome.fail, 'failed'));
      }
    }
    await _key();
    await _exchange();
  }

  Future<void> _relaunch(ServerParameters parameters) async {
    final stored = await _step('stored_identity', () async {
      final saved = await identity.configuration();
      if (!saved.configured) throw const HelperRefusal('not_configured');
      if (saved.pin != parameters.pin) throw const HelperRefusal('other_run');
      return saved;
    });
    if (stored == null) return;
    await _key();
    await _exchange();
  }

  /// Whether the reinstalled app can see the old keys (UV item 3) is an
  /// answer to record, so a leftover is a NOTE, not a failure of the test.
  /// Keystore entries belong to an app UID, so `none` under a new UID does not
  /// show that the old ones were deleted.
  Future<void> _reinstall() async {
    final key = await _step('keystore_read', probe.report);
    if (key == null) return;
    _add(
      Step(
        'reinstalled_app_sees_keys',
        Outcome.note,
        key.keys == 0 ? 'none' : 'left-${key.keys}',
      ),
    );
    await _step('saved_provider', () async {
      final saved = await identity.configuration();
      if (saved.configured) throw const HelperRefusal('left');
      return 'none';
    }, code: (value) => value);
  }

  Future<void> _key() async {
    final key = await _step('key_level', () async {
      final key = await probe.report();
      if (key.keys != 1) throw HelperRefusal('keys-${key.keys}');
      if (!const {
        'strongbox',
        'tee',
        'secure_hardware',
        'secure_enclave',
        'keychain',
      }.contains(key.level)) {
        throw HelperRefusal('level_${key.level}');
      }
      if (builtClass case final built? when built != key.level) {
        throw HelperRefusal('built_${built}_stored_${key.level}');
      }
      return key;
    }, code: (key) => key.level);
    if (key == null) return;
    if (key.strongBox case final present?) {
      _add(
        Step('phone_strongbox', Outcome.note, present ? 'present' : 'absent'),
      );
    }
    if (key.export.isNotEmpty) {
      // A Secure Enclave key must not export. For a Keychain key the answer
      // is what the owner's check records; nothing relies on it. Without a
      // signature by the same key first there is no answer.
      final outcome = key.export == 'not_tested'
          ? Outcome.fail
          : key.level == 'keychain'
          ? Outcome.note
          : key.export == 'refused'
          ? Outcome.pass
          : Outcome.fail;
      final error = key.exportError;
      _add(
        Step(
          'private_key_export',
          outcome,
          error == null ? key.export : '${key.export}_code_$error',
        ),
      );
    }
  }

  /// One real exchange through the product's `send`: URLSession or
  /// HttpsURLConnection, the pinned leaf, the private CA, the stored key.
  Future<void> _exchange() => _step('mtls_exchange', () async {
    final reply = await provider.send(
      utf8.encode('{"version":1,"command":"session"}'),
    );
    final value = jsonDecode(utf8.decode(reply));
    final state = value is Map ? value['state'] : null;
    if (value is! Map ||
        value['version'] != 1 ||
        (state != 'locked' && state != 'unlocked')) {
      throw const HelperRefusal('reply_invalid');
    }
    return state as String;
  }, code: (state) => 'session_$state');
}
