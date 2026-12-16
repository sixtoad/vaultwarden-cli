import 'dart:convert';

import 'package:companion_slice/setup/facts.dart';
import 'package:companion_slice/setup/fallback.dart';
import 'package:companion_slice/setup/position.dart';
import 'package:companion_slice/setup/texts.dart';
import 'package:flutter_test/flutter_test.dart';

import 'setup_support.dart';

/// The position is a function of the facts (#107 P5, §3.10 D5).
void main() {
  const env = SetupEnvironment(
    arm64: true,
    macosMajor: 27,
    companionVersion: '0.2.0',
  );
  const local = LocalProvider(
    configured: true,
    endpoint: 'https://127.0.0.1:8443',
    pin: '',
  );
  final tls = TlsMaterial.parse(
    jsonEncode({
      'server_ca_der': base64.encode([1]),
      'server_leaf_sha256': 'a' * 64,
    }),
  );

  SetupPosition at(
    FakeHelper helper, {
    SetupEnvironment environment = env,
    LocalProvider provider = const LocalProvider(),
    TlsMaterial? material,
    bool login = false,
    bool holds = false,
  }) => derivePosition(
    SetupFacts(
      environment: environment,
      hello: helper.helloResult,
      status: helper.helloResult.ok
          ? HelperStatus.parse(helper.status())
          : null,
      local: provider,
      tls: material,
      loginReady: login,
      loginHoldsSecret: holds,
    ),
  );

  test('every step in order, from facts only', () {
    final helper = FakeHelper();
    expect(
      at(
        helper,
        environment: const SetupEnvironment(
          arm64: false,
          macosMajor: 27,
          companionVersion: '',
        ),
      ),
      const SetupPosition(SetupStep.prerequisites, reason: 'unsupported'),
    );
    expect(
      at(
        helper,
        environment: const SetupEnvironment(
          arm64: true,
          macosMajor: 13,
          companionVersion: '',
        ),
      ).step,
      SetupStep.prerequisites,
    );
    helper.helloResult = const HelloResult.refused('helper_missing');
    expect(
      at(helper),
      const SetupPosition(SetupStep.installService, reason: 'helper_missing'),
    );
    helper.helloResult = const HelloResult.refused('helper_too_old');
    expect(at(helper).step, SetupStep.installService);
    helper.helloResult = const HelloResult.refused('companion_too_old');
    expect(
      at(helper),
      const SetupPosition(SetupStep.blocked, reason: 'companion_too_old'),
    );
    helper.helloResult = const HelloResult.refused('caller_refused');
    expect(at(helper).step, SetupStep.blocked);
    helper.helloResult = const HelloResult.ok('0.2.0');
    helper.receipt = 'absent';
    expect(at(helper).step, SetupStep.accounts);
    helper.receipt = 'present';
    helper.receiptStatus = 'creating';
    expect(at(helper).step, SetupStep.accounts);
    helper.receiptStatus = 'installed';
    helper.operatorIsCaller = false;
    expect(
      at(helper),
      const SetupPosition(SetupStep.blocked, reason: 'operator_mismatch'),
    );
    helper.operatorIsCaller = true;
    helper.withFiles = false;
    expect(
      at(helper),
      const SetupPosition(SetupStep.installService, reason: 'helper_too_old'),
    );
    helper.withFiles = true;
    expect(at(helper).step, SetupStep.keys);
    helper.tls = true;
    expect(at(helper, material: tls).step, SetupStep.server);
    expect(
      at(helper, material: tls, login: true).step,
      SetupStep.server,
      reason: 'the secret is gone',
    );
    expect(
      at(helper, material: tls, login: true, holds: true).step,
      SetupStep.connect,
    );
    helper.backend = true;
    expect(
      at(helper, material: tls, login: true, holds: true).step,
      SetupStep.connect,
    );
    helper.secret = true;
    expect(
      at(helper, material: tls).step,
      SetupStep.enroll,
      reason: 'no login needed once both are stored',
    );
    expect(
      at(helper),
      const SetupPosition(SetupStep.keys, reason: 'tls_not_held'),
    );
    helper.companions = true;
    expect(
      at(helper, material: tls).step,
      SetupStep.enroll,
      reason: 'another companion, not this Mac',
    );
    expect(
      at(
        helper,
        provider: const LocalProvider(
          configured: true,
          endpoint: 'https://example.test:8443',
        ),
      ).step,
      SetupStep.keys,
      reason: 'a configuration for another provider is not this one',
    );
    expect(at(helper, provider: local).step, SetupStep.start);
    helper.serviceState = 'running';
    expect(at(helper, provider: local), const SetupPosition(SetupStep.unlock));
  });

  test(
    'a backend without its secret needs the login again, not a new backend',
    () {
      final helper = FakeHelper()
        ..tls = true
        ..backend = true;
      expect(
        at(helper, material: tls, login: true, holds: true).step,
        SetupStep.connect,
      );
      expect(at(helper, material: tls).step, SetupStep.server);
    },
  );

  test('status parsing is strict about types', () {
    expect(() => HelperStatus.parse('[]'), throwsFormatException);
    final parsed = HelperStatus.parse(
      jsonEncode({
        'receipt': 'present',
        'receipt_status': 'installed',
        'active_version': 1,
      }),
    );
    expect(parsed.installed, isFalse);
    expect(parsed.files, isNull);
  });

  test('pasted output is read only when it is exactly the reply', () {
    expect(
      TlsMaterial.parse(
        '{"server_ca_der":"AQ==","server_leaf_sha256":"${'a' * 64}"}',
      )?.leafSHA256,
      'a' * 64,
    );
    for (final bad in [
      '',
      'x',
      '[]',
      '{"server_ca_der":"AQ==","server_leaf_sha256":"A"}',
      '{"server_ca_der":"!!","server_leaf_sha256":"${'a' * 64}"}',
    ]) {
      expect(TlsMaterial.parse(bad), isNull, reason: bad);
    }
    expect(
      EnrollResult.parse(
        '{"certificate_der":"CQk=","fingerprint_sha256":"${'f' * 64}"}',
      )?.certificate,
      [9, 9],
    );
    expect(
      EnrollResult.parse(
        '{"certificate_der":"","fingerprint_sha256":"${'f' * 64}"}',
      ),
      isNull,
    );
  });

  test('every refusal class has its own text; unknown codes are internal', () {
    const classes = [
      'canceled',
      'denied',
      'exists',
      'service_running',
      'relogin_required',
      'operator_mismatch',
      'helper_missing',
      'helper_too_old',
      'companion_too_old',
      'caller_refused',
      'invalid_request',
      'rights_tampered',
      'not_implemented',
      'not_installed',
      'credentials_incomplete',
      'busy',
      'internal',
      'login_argon2',
      'login_credentials',
      'network',
      'keychain',
      'tls_not_held',
    ];
    for (final code in classes) {
      expect(refusalTexts[code], isNotNull, reason: code);
    }
    expect(refusalText('something a server said'), refusalTexts['internal']);
    expect(refusalText(null), refusalTexts['internal']);
    expect(refusalTexts['login_argon2'], contains('Argon2id'));
    expect(stepTexts.keys.toSet(), SetupStep.values.toSet());
  });

  test('fallback commands carry no secret and quote values', () {
    final backend = BackendFields(
      server: 'https://vault.example.test',
      email: "o'brien@example.test",
      clientId: 'user.client',
      encryptedKey: '2.iv|data|mac',
      kdfIterations: 600000,
    );
    final connect = fallbackCommands(
      const SetupPosition(SetupStep.connect),
      backend: backend,
    );
    expect(connect.map((c) => c.command), [
      "sudo $helperPath backend.install --server https://vault.example.test --email 'o'\\''brien@example.test' --client-id user.client --encrypted-key '2.iv|data|mac' --kdf pbkdf2 --kdf-iterations 600000",
      'sudo $helperPath secret.store',
    ]);
    expect(
      connect.every(
        (c) =>
            !c.command.contains('secret') || c.command.endsWith('secret.store'),
      ),
      isTrue,
    );
    final keys = fallbackCommands(
      const SetupPosition(SetupStep.keys, reason: 'tls_not_held'),
    );
    expect(keys.single.command, 'sudo $helperPath tls.create --replace');
    expect(keys.single.pasteOutput, isTrue);
    expect(
      fallbackCommands(const SetupPosition(SetupStep.keys)).single.command,
      'sudo $helperPath tls.create',
    );
    final enroll = fallbackCommands(
      const SetupPosition(SetupStep.enroll),
      csrBase64: 'MAA=',
      label: 'My Mac',
      fingerprint: 'f' * 64,
    );
    expect(
      enroll.first.command,
      "sudo $helperPath companion.enroll --csr-base64 MAA= --label 'My Mac'",
    );
    expect(
      enroll.last.command,
      'sudo $helperPath companion.grant-admin --fingerprint ${'f' * 64}',
    );
    expect(
      fallbackCommands(const SetupPosition(SetupStep.enroll)).single.command,
      isEmpty,
    );
    expect(
      fallbackCommands(const SetupPosition(SetupStep.installService))
          .first
          .command,
      'open $releasePage',
    );
    expect(
      fallbackCommands(const SetupPosition(SetupStep.unlock)).single.command,
      '$helperPath status',
    );
    for (final step in SetupStep.values) {
      expect(
        fallbackCommands(SetupPosition(step)),
        isNotEmpty,
        reason: '$step',
      );
    }
    final orgs = BackendFields.fromRequest(
      jsonEncode({
        'server': 'https://v.test',
        'email': 'a@b',
        'client_id': 'c',
        'encrypted_key': '2.a|b|c',
        'kdf': 'pbkdf2',
        'kdf_iterations': 600000,
        'org_keys': {'1': '4.x'},
      }),
    )!;
    expect(
      fallbackCommands(
        const SetupPosition(SetupStep.connect),
        backend: orgs,
      ).first.note,
      contains('organization'),
    );
  });
}
