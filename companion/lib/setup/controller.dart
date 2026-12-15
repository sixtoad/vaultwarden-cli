import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';

import 'facts.dart';
import 'login_flow.dart';
import 'platform.dart';
import 'position.dart';

/// The guided setup (#107 P5, design §8). Holds no position of its own: every
/// action ends with [refresh], which reads `hello`, `status`, the local
/// configuration and the login again and derives the step (§3.10 D5).
class SetupWizardController extends ChangeNotifier {
  SetupWizardController({
    required this.helper,
    required this.core,
    required this.localProvider,
    this.onConfigured,
    this.pollInterval = const Duration(seconds: 5),
  });
  final SetupHelperPlatform helper;
  final SetupCore core;

  /// The companion's saved provider configuration (the provider channel's).
  final Future<LocalProvider> Function() localProvider;

  /// Called after enrollment saved a configuration (the page reloads it).
  final Future<void> Function()? onConfigured;

  /// Null: no polling (tests). The wizard polls only while it waits for
  /// something outside the app: the package install, a command, the service.
  final Duration? pollInterval;

  SetupFacts? facts;
  SetupPosition? position;
  SetupLogin? login;
  TlsMaterial? tls;
  bool busy = false, disposed = false;

  /// The last refusal class (mapped to text by the view), or null.
  String? refusal;

  /// A non-blocking notice class (`relogin_required`).
  String? notice;

  /// The enrollment prepared for the fallback command: key tag and CSR.
  ({String tag, String csrBase64, String label})? preparedEnroll;
  String? fingerprint;
  bool administrator = false;
  Timer? _poll;

  Future<void> refresh() async {
    final environment = await helper.environment();
    var hello = const HelloResult.refused('unsupported');
    HelperStatus? status;
    if (environment.supported) {
      hello = await helper.hello();
      if (hello.ok) {
        try {
          status = HelperStatus.parse(await helper.call('status', '{}'));
        } on SetupRefusal {
          status = null;
        } on FormatException {
          status = null;
        }
      }
    }
    LocalProvider local;
    try {
      local = await localProvider();
    } catch (_) {
      local = const LocalProvider();
    }
    login = await core.login();
    final next = SetupFacts(
      environment: environment,
      hello: hello,
      status: status,
      local: local,
      tls: tls,
      loginReady: login != null,
      loginHoldsSecret: login?.holdsSecret ?? false,
    );
    if (disposed) return;
    facts = next;
    position = derivePosition(next);
    _schedulePoll();
    notifyListeners();
  }

  bool get _waitingOutside => switch (position?.step) {
    SetupStep.installService || SetupStep.start => true,
    SetupStep.keys ||
    SetupStep.enroll ||
    SetupStep.connect ||
    SetupStep.accounts => refusal != null,
    _ => false,
  };

  void _schedulePoll() {
    _poll?.cancel();
    final interval = pollInterval;
    if (interval == null || !_waitingOutside) return;
    _poll = Timer(interval, () {
      if (!busy && !disposed) unawaited(refresh());
    });
  }

  /// Runs one step: refusals become [refusal], then the position is read again.
  Future<void> run(Future<void> Function() step) async {
    if (busy) return;
    busy = true;
    refusal = null;
    notifyListeners();
    try {
      await step();
    } on SetupRefusal catch (error) {
      refusal = error.code;
    } catch (_) {
      refusal = 'internal';
    } finally {
      busy = false;
      if (!disposed) {
        try {
          await refresh();
        } catch (_) {
          refusal ??= 'internal';
          notifyListeners();
        }
      }
    }
  }

  Future<void> openReleasePage() => run(helper.openReleasePage);

  Future<void> createAccounts() => run(() async {
    try {
      await helper.call('provider.setup', '{"agent_account":false}');
    } on SetupRefusal catch (error) {
      if (error.code != 'relogin_required') rethrow;
      notice = error.code;
    }
  });

  Future<void> repairMembership() => run(() async {
    try {
      await helper.call('operator.add', '{}');
    } on SetupRefusal catch (error) {
      if (error.code != 'relogin_required') rethrow;
      notice = error.code;
    }
  });

  /// `tls.create` for the loopback listener (§3.9): 127.0.0.1, 397 days.
  Future<void> createCertificates({required bool replace}) => run(() async {
    final reply = await helper.call(
      'tls.create',
      jsonEncode({
        'server_ips': ['127.0.0.1'],
        'server_dns': <String>[],
        'days': 397,
        'replace': replace,
      }),
    );
    tls = TlsMaterial.parse(reply) ?? (throw const SetupRefusal('internal'));
  });

  /// The fallback (§9): `tls.create`'s output pasted from Terminal.
  bool acceptPastedCertificates(String text) {
    final value = TlsMaterial.parse(text);
    if (value == null) return false;
    tls = value;
    unawaited(refresh());
    return true;
  }

  Future<void> signIn(
    String server,
    String email,
    String clientId,
    String clientSecret,
  ) => run(
    () => signInToVaultwarden(
      helper,
      core,
      server,
      email,
      clientId,
      clientSecret,
    ),
  );

  /// `backend.install` with the login's fields, then `secret.store` through a
  /// pipe the Rust core writes and closes (its copy is then zeroized).
  Future<void> connect() => run(() async {
    final files = facts?.status?.files;
    final account = login ?? (throw const SetupRefusal('login_state'));
    if (files?.backend != true) {
      await helper.call('backend.install', account.backendRequest);
    }
    if (files?.secret != true) {
      final pipe = await helper.openSecretPipe();
      await core.writeSecret(pipe.fd);
      await helper.call(
        'secret.store',
        '{"record":"bootstrap-client-secret"}',
        pipe: pipe.pipe,
      );
    }
  });

  Future<({String tag, Uint8List csr})> _request(String label) async {
    final key = await helper.createKey();
    try {
      final info = await core.csrInfo(key.publicKey, label);
      final signature = await helper.sign(key.tag, info);
      return (tag: key.tag, csr: await core.csrAssemble(info, signature));
    } catch (_) {
      await helper.deleteKey(key.tag);
      rethrow;
    }
  }

  Future<void> _install(String tag, EnrollResult result) async {
    final material =
        tls ?? (throw const SetupRefusal('credentials_incomplete'));
    final saved = await helper.installIdentity(
      tag,
      result.certificate,
      material,
    );
    if (saved != result.fingerprint) throw const SetupRefusal('configuration');
    fingerprint = result.fingerprint;
    tls = null;
    preparedEnroll = null;
    await onConfigured?.call();
  }

  /// Step 7: a Keychain key, its request, `companion.enroll`, then the
  /// certificate and the provider configuration saved together.
  Future<void> enroll(String label) => run(() async {
    final request = await _request(label);
    try {
      final reply = await helper.call(
        'companion.enroll',
        jsonEncode({'csr_der': base64.encode(request.csr), 'label': label}),
      );
      await _install(
        request.tag,
        EnrollResult.parse(reply) ?? (throw const SetupRefusal('internal')),
      );
    } catch (_) {
      await helper.deleteKey(request.tag);
      rethrow;
    }
  });

  /// The fallback: the key and its request, for the command.
  Future<void> prepareEnrollCommand(String label) => run(() async {
    if (preparedEnroll case final previous?) {
      await helper.deleteKey(previous.tag);
    }
    final request = await _request(label);
    preparedEnroll = (
      tag: request.tag,
      csrBase64: base64.encode(request.csr),
      label: label,
    );
  });

  Future<void> acceptPastedEnrollment(String text) => run(() async {
    final prepared =
        preparedEnroll ?? (throw const SetupRefusal('credentials_incomplete'));
    await _install(
      prepared.tag,
      EnrollResult.parse(text) ?? (throw const SetupRefusal('invalid_request')),
    );
  });

  Future<void> grantAdministrator() => run(() async {
    final value =
        fingerprint ?? (throw const SetupRefusal('credentials_incomplete'));
    await helper.call(
      'companion.grant-admin',
      jsonEncode({'fingerprint_sha256': value}),
    );
    administrator = true;
  });

  Future<void> start() => run(() async {
    await helper.call('service.start', '{}');
  });

  /// `service_running` (P4 D6): credentials change only while it is stopped.
  Future<void> stop() => run(() async {
    await helper.call('service.stop', '{"acknowledge_active_work":true}');
  });

  @override
  void dispose() {
    disposed = true;
    _poll?.cancel();
    if (preparedEnroll case final prepared?) {
      unawaited(helper.deleteKey(prepared.tag).catchError((_) {}));
    }
    // Leaving the wizard forgets the client secret and the authorization.
    unawaited(core.discard().catchError((_) {}));
    unawaited(helper.endSession().catchError((_) {}));
    super.dispose();
  }
}
