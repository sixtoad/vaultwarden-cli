import 'package:flutter/services.dart';

import '../src/rust/api/setup.dart' as core;
import 'facts.dart';

/// A refusal class from the helper, the native bridge or the Rust core. Its
/// text comes from `refusalText`; nothing else is shown.
class SetupRefusal implements Exception {
  const SetupRefusal(this.code);
  final String code;
  @override
  String toString() => 'SetupRefusal($code)';
}

/// One HTTPS exchange, as the Rust core built it.
class SetupRequest {
  const SetupRequest({
    required this.method,
    required this.url,
    this.authorization = '',
    this.contentType = '',
    required this.body,
  });
  final String method, url, authorization, contentType;
  final Uint8List body;
}

class SetupResponse {
  const SetupResponse(this.status, this.body);
  final int status;
  final Uint8List body;
}

/// The finished Vaultwarden login (no secret: the Rust core keeps it).
class SetupLogin {
  const SetupLogin({
    required this.server,
    required this.email,
    required this.kdfIterations,
    required this.organizations,
    required this.backendRequest,
    required this.holdsSecret,
  });
  final String server, email, backendRequest;
  final int kdfIterations, organizations;
  final bool holdsSecret;
}

/// The native side (`SetupHelperBridge.swift`): the helper over XPC, the
/// Keychain key, HTTPS for the login, the release page.
abstract interface class SetupHelperPlatform {
  Future<SetupEnvironment> environment();
  Future<HelloResult> hello();

  /// The verb's JSON reply; throws [SetupRefusal].
  Future<String> call(String verb, String request, {int? pipe});

  /// A pipe for `secret.store`: its token and the write end's descriptor.
  Future<({int pipe, int fd})> openSecretPipe();
  Future<SetupResponse> fetch(SetupRequest request);
  Future<({String tag, Uint8List publicKey})> createKey();
  Future<Uint8List> sign(String tag, Uint8List message);

  /// Adds the certificate beside the key and saves the provider
  /// configuration; returns the saved fingerprint.
  Future<String> installIdentity(
    String tag,
    Uint8List certificate,
    TlsMaterial tls,
  );
  Future<void> deleteKey(String tag);
  Future<void> openReleasePage();
  Future<void> endSession();
}

/// The Rust core (`companion/rust/src/api/setup.rs`).
abstract interface class SetupCore {
  Future<SetupRequest> loginBegin(
    String server,
    String email,
    String clientId,
    String clientSecret,
  );
  Future<SetupRequest> loginToken(SetupResponse reply);
  Future<SetupLogin> loginProfile(SetupResponse reply);
  Future<SetupLogin?> login();
  Future<void> writeSecret(int fd);
  Future<void> discard();
  Future<Uint8List> csrInfo(Uint8List publicKey, String label);
  Future<Uint8List> csrAssemble(Uint8List info, Uint8List signature);
}

class NativeSetupHelper implements SetupHelperPlatform {
  static const channel = MethodChannel('dev.vaultwarden.companionSlice/setup');

  Future<T> _invoke<T>(String method, [Object? arguments]) async {
    try {
      final value = await channel.invokeMethod<T>(method, arguments);
      if (value == null && null is! T) throw const SetupRefusal('internal');
      return value as T;
    } on PlatformException catch (error) {
      throw SetupRefusal(error.code);
    } on MissingPluginException {
      throw const SetupRefusal('helper_missing');
    }
  }

  @override
  Future<SetupEnvironment> environment() async => SetupEnvironment.from(
    await _invoke<Map<Object?, Object?>>('environment'),
  );

  @override
  Future<HelloResult> hello() async {
    try {
      final reply = await _invoke<Map<Object?, Object?>>('hello');
      return HelloResult.ok(reply['helperVersion'] as String? ?? '');
    } on SetupRefusal catch (refusal) {
      return HelloResult.refused(refusal.code);
    }
  }

  @override
  Future<String> call(String verb, String request, {int? pipe}) =>
      _invoke<String>('call', {
        'verb': verb,
        'request': request,
        'pipe': ?pipe,
      });

  @override
  Future<({int pipe, int fd})> openSecretPipe() async {
    final reply = await _invoke<Map<Object?, Object?>>('openSecretPipe');
    return (pipe: reply['pipe'] as int, fd: reply['fd'] as int);
  }

  @override
  Future<SetupResponse> fetch(SetupRequest request) async {
    final reply = await _invoke<Map<Object?, Object?>>('fetch', {
      'method': request.method,
      'url': request.url,
      'authorization': request.authorization,
      'contentType': request.contentType,
      'body': request.body,
    });
    return SetupResponse(reply['status'] as int, reply['body'] as Uint8List);
  }

  @override
  Future<({String tag, Uint8List publicKey})> createKey() async {
    final reply = await _invoke<Map<Object?, Object?>>('createKey');
    return (
      tag: reply['tag'] as String,
      publicKey: reply['publicKey'] as Uint8List,
    );
  }

  @override
  Future<Uint8List> sign(String tag, Uint8List message) =>
      _invoke<Uint8List>('sign', {'tag': tag, 'message': message});

  @override
  Future<String> installIdentity(
    String tag,
    Uint8List certificate,
    TlsMaterial tls,
  ) async {
    final reply = await _invoke<Map<Object?, Object?>>('installIdentity', {
      'tag': tag,
      'certificate': certificate,
      'serverCA': tls.serverCA,
      'pin': tls.leafSHA256,
    });
    return reply['fingerprint'] as String? ?? '';
  }

  @override
  Future<void> deleteKey(String tag) => _invoke<void>('deleteKey', tag);
  @override
  Future<void> openReleasePage() => _invoke<void>('openReleasePage');
  @override
  Future<void> endSession() => _invoke<void>('endSession');
}

class RustSetupCore implements SetupCore {
  static String _code(core.SetupLoginError error) => switch (error) {
    core.SetupLoginError.input => 'login_input',
    core.SetupLoginError.credentials => 'login_credentials',
    core.SetupLoginError.argon2 => 'login_argon2',
    core.SetupLoginError.kdf => 'login_kdf',
    core.SetupLoginError.emailMismatch => 'login_email_mismatch',
    core.SetupLoginError.server => 'login_server',
    core.SetupLoginError.state => 'login_state',
    core.SetupLoginError.pipe => 'pipe',
  };

  static Future<T> _guard<T>(Future<T> Function() body) async {
    try {
      return await body();
    } on core.SetupLoginError catch (error) {
      throw SetupRefusal(_code(error));
    }
  }

  static SetupRequest _request(core.SetupExchange value) => SetupRequest(
    method: value.method,
    url: value.url,
    authorization: value.authorization,
    contentType: value.contentType,
    body: value.body,
  );

  static SetupLogin _login(core.SetupAccount value) => SetupLogin(
    server: value.server,
    email: value.email,
    kdfIterations: value.kdfIterations,
    organizations: value.organizations,
    backendRequest: value.backendRequest,
    holdsSecret: value.holdsSecret,
  );

  @override
  Future<SetupRequest> loginBegin(
    String server,
    String email,
    String clientId,
    String clientSecret,
  ) => _guard(
    () async => _request(
      await core.setupLoginBegin(
        server: server,
        email: email,
        clientId: clientId,
        clientSecret: clientSecret,
      ),
    ),
  );

  @override
  Future<SetupRequest> loginToken(SetupResponse reply) => _guard(
    () async => _request(
      await core.setupLoginToken(status: reply.status, body: reply.body),
    ),
  );

  @override
  Future<SetupLogin> loginProfile(SetupResponse reply) => _guard(
    () async => _login(
      await core.setupLoginProfile(status: reply.status, body: reply.body),
    ),
  );

  @override
  Future<SetupLogin?> login() async {
    final value = await core.setupAccount();
    return value == null ? null : _login(value);
  }

  @override
  Future<void> writeSecret(int fd) =>
      _guard(() => core.setupWriteSecret(fd: fd));
  @override
  Future<void> discard() => core.setupLoginDiscard();

  @override
  Future<Uint8List> csrInfo(Uint8List publicKey, String label) async {
    try {
      return await core.setupCsrInfo(publicKey: publicKey, label: label);
    } catch (_) {
      throw const SetupRefusal('invalid_request');
    }
  }

  @override
  Future<Uint8List> csrAssemble(Uint8List info, Uint8List signature) async {
    try {
      return await core.setupCsrAssemble(info: info, signature: signature);
    } catch (_) {
      throw const SetupRefusal('keychain');
    }
  }
}
