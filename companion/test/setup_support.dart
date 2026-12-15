import 'dart:convert';
import 'dart:typed_data';

import 'package:companion_slice/setup/facts.dart';
import 'package:companion_slice/setup/platform.dart';

/// Fakes for the guided setup (#107 P5). A scripted helper: `status` is built
/// from its fields, every other verb is recorded and answered from [replies]
/// (a [SetupRefusal] is thrown) or a default success.
class FakeHelper implements SetupHelperPlatform {
  SetupEnvironment env = const SetupEnvironment(
    arm64: true,
    macosMajor: 27,
    companionVersion: '0.2.0',
  );
  HelloResult helloResult = const HelloResult.ok('0.2.0');
  String receipt = 'present', receiptStatus = 'installed';
  bool operatorIsCaller = true, withFiles = true;
  bool tls = false, backend = false, secret = false, companions = false;
  String serviceState = 'not running';
  final calls = <(String, String, int?)>[];
  final replies = <String, Object>{};
  final deleted = <String>[];
  final installed = <(String, Uint8List, TlsMaterial)>[];
  final fetches = <SetupRequest>[];
  final fetchReplies = <SetupResponse>[];
  int ended = 0, opened = 0;
  String installFingerprint = 'f' * 64;

  String status() => jsonEncode({
    'helper_version': '0.2.0',
    'protocol_version': 1,
    'receipt': receipt,
    if (receipt == 'present') 'receipt_status': receiptStatus,
    if (receipt == 'present') 'active_version': '0.2.0',
    'operator_is_caller': operatorIsCaller,
    if (receipt == 'present' && receiptStatus == 'installed')
      'installation': {
        'created_accounts': ['_vwprovider'],
        if (withFiles)
          'credential_files': {
            'tls': tls,
            'backend': backend,
            'secret': secret,
            'companions': companions,
          },
        'service': {'loaded': true, 'disabled': false, 'state': serviceState},
        'problems': <String>[],
      },
  });

  @override
  Future<SetupEnvironment> environment() async => env;
  @override
  Future<HelloResult> hello() async => helloResult;
  @override
  Future<String> call(String verb, String request, {int? pipe}) async {
    if (verb == 'status') return status();
    calls.add((verb, request, pipe));
    final reply = replies[verb];
    if (reply is SetupRefusal) throw reply;
    if (reply is String) return reply;
    switch (verb) {
      case 'tls.create':
        tls = true;
        return jsonEncode({
          'tls': 'created',
          'server_ca_der': base64.encode([1, 2, 3]),
          'server_leaf_sha256': 'a' * 64,
          'companion_ca': 'created',
        });
      case 'backend.install':
        backend = true;
        return '{"backend":"installed"}';
      case 'secret.store':
        secret = true;
        return '{"secret":"stored","record":"bootstrap-client-secret"}';
      case 'companion.enroll':
        companions = true;
        return jsonEncode({
          'certificate_der': base64.encode([9, 9]),
          'fingerprint_sha256': 'f' * 64,
          'administrator': false,
        });
      case 'service.start':
        serviceState = 'running';
    }
    return '{}';
  }

  @override
  Future<({int pipe, int fd})> openSecretPipe() async => (pipe: 1, fd: 42);
  @override
  Future<SetupResponse> fetch(SetupRequest request) async {
    fetches.add(request);
    return fetchReplies.removeAt(0);
  }

  @override
  Future<({String tag, Uint8List publicKey})> createKey() async => (
    tag: 'tag-${deleted.length + installed.length}',
    publicKey: Uint8List.fromList([4, ...List.filled(64, 1)]),
  );
  @override
  Future<Uint8List> sign(String tag, Uint8List message) async =>
      Uint8List.fromList([0x30, 0]);
  @override
  Future<String> installIdentity(
    String tag,
    Uint8List certificate,
    TlsMaterial tls,
  ) async {
    installed.add((tag, certificate, tls));
    return installFingerprint;
  }

  @override
  Future<void> deleteKey(String tag) async => deleted.add(tag);
  @override
  Future<void> openReleasePage() async => opened++;
  @override
  Future<void> endSession() async => ended++;
}

/// The Rust core as a fake: the login state machine without HTTP.
class FakeCore implements SetupCore {
  SetupLogin? current;
  bool holdsSecret = false;
  final written = <int>[];
  int discarded = 0;
  String? refuseAt;
  String backendRequest = jsonEncode({
    'server': 'https://vault.example.test',
    'email': 'user@example.test',
    'client_id': 'user.client',
    'encrypted_key': '2.a|b|c',
    'kdf': 'pbkdf2',
    'kdf_iterations': 600000,
  });

  void _maybeRefuse(String stage) {
    if (refuseAt == stage) throw SetupRefusal('login_$stage');
  }

  @override
  Future<SetupRequest> loginBegin(
    String server,
    String email,
    String clientId,
    String clientSecret,
  ) async {
    _maybeRefuse('input');
    holdsSecret = true;
    return SetupRequest(
      method: 'POST',
      url: '$server/identity/connect/token',
      body: Uint8List(1),
    );
  }

  @override
  Future<SetupRequest> loginToken(SetupResponse reply) async {
    _maybeRefuse('argon2');
    return SetupRequest(
      method: 'GET',
      url: 'https://vault.example.test/api/accounts/profile',
      body: Uint8List(0),
    );
  }

  @override
  Future<SetupLogin> loginProfile(SetupResponse reply) async {
    _maybeRefuse('email_mismatch');
    return current = _login();
  }

  SetupLogin _login() => SetupLogin(
    server: 'https://vault.example.test',
    email: 'user@example.test',
    kdfIterations: 600000,
    organizations: 0,
    backendRequest: backendRequest,
    holdsSecret: holdsSecret,
  );

  @override
  Future<SetupLogin?> login() async => current == null ? null : _login();
  @override
  Future<void> writeSecret(int fd) async {
    if (!holdsSecret) throw const SetupRefusal('login_state');
    written.add(fd);
    holdsSecret = false;
  }

  @override
  Future<void> discard() async {
    discarded++;
    current = null;
    holdsSecret = false;
  }

  @override
  Future<Uint8List> csrInfo(Uint8List publicKey, String label) async {
    if (label.isEmpty) throw const SetupRefusal('invalid_request');
    return Uint8List.fromList([0x30, 1]);
  }

  @override
  Future<Uint8List> csrAssemble(Uint8List info, Uint8List signature) async =>
      Uint8List.fromList([0x30, 2, 1, 1]);
}
