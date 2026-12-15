import 'dart:convert';
import 'dart:typed_data';

import 'package:companion_slice/setup/controller.dart';
import 'package:companion_slice/setup/facts.dart';
import 'package:companion_slice/setup/platform.dart';
import 'package:companion_slice/setup/position.dart';
import 'package:flutter_test/flutter_test.dart';

import 'setup_support.dart';

/// The wizard's actions against fakes (#107 P5): each ends at the position
/// the new facts give, refusals are classes, secrets go only through the pipe.
void main() {
  late FakeHelper helper;
  late FakeCore core;
  late LocalProvider local;
  late int reloads;
  SetupWizardController make() => SetupWizardController(
    helper: helper,
    core: core,
    localProvider: () async => local,
    onConfigured: () async => reloads++,
    pollInterval: null,
  );

  setUp(() {
    helper = FakeHelper()..receipt = 'absent';
    core = FakeCore();
    local = const LocalProvider();
    reloads = 0;
  });

  test('a full run from accounts to unlock', () async {
    final wizard = make();
    await wizard.refresh();
    expect(wizard.position!.step, SetupStep.accounts);
    helper.replies['provider.setup'] = const SetupRefusal('relogin_required');
    await wizard.createAccounts();
    expect(wizard.notice, 'relogin_required');
    expect(wizard.refusal, isNull);
    helper.receipt = 'present';
    await wizard.refresh();
    expect(wizard.position!.step, SetupStep.keys);

    await wizard.createCertificates(replace: false);
    expect(jsonDecode(helper.calls.last.$2), {
      'server_ips': ['127.0.0.1'],
      'server_dns': <String>[],
      'days': 397,
      'replace': false,
    });
    expect(wizard.tls!.leafSHA256, 'a' * 64);
    expect(wizard.position!.step, SetupStep.server);

    helper.fetchReplies.addAll([
      SetupResponse(200, Uint8List(0)),
      SetupResponse(200, Uint8List(0)),
    ]);
    await wizard.signIn(
      ' https://vault.example.test ',
      'user@example.test',
      'user.client',
      's3cret',
    );
    expect(
      helper.fetches.first.url,
      'https://vault.example.test/identity/connect/token',
    );
    expect(wizard.position!.step, SetupStep.connect);

    await wizard.connect();
    expect(helper.calls.map((c) => c.$1).skip(2), [
      'backend.install',
      'secret.store',
    ]);
    expect(helper.calls[2].$2, core.backendRequest);
    expect(helper.calls.last, (
      'secret.store',
      '{"record":"bootstrap-client-secret"}',
      1,
    ));
    expect(core.written, [42]);
    expect(helper.calls.any((c) => c.$2.contains('s3cret')), isFalse);
    expect(wizard.position!.step, SetupStep.enroll);

    await wizard.enroll('My Mac');
    final enroll = jsonDecode(helper.calls.last.$2) as Map;
    expect(enroll, {
      'csr_der': base64.encode([0x30, 2, 1, 1]),
      'label': 'My Mac',
    });
    expect(helper.installed.single.$3.leafSHA256, 'a' * 64);
    expect(reloads, 1);
    expect(wizard.fingerprint, 'f' * 64);
    expect(wizard.tls, isNull);
    local = const LocalProvider(
      configured: true,
      endpoint: 'https://127.0.0.1:8443',
    );
    await wizard.refresh();
    expect(wizard.position!.step, SetupStep.start);

    await wizard.start();
    expect(wizard.position!.step, SetupStep.unlock);
    await wizard.grantAdministrator();
    expect(jsonDecode(helper.calls.last.$2), {'fingerprint_sha256': 'f' * 64});
    expect(wizard.administrator, isTrue);

    wizard.dispose();
    expect(core.discarded, 1);
    expect(helper.ended, 1);
  });

  test('refusals stay classes and the position is read again', () async {
    helper
      ..receipt = 'present'
      ..tls = true;
    final wizard = make();
    await wizard.refresh();
    core.refuseAt = 'argon2';
    helper.fetchReplies.add(SetupResponse(200, Uint8List(0)));
    await wizard.signIn('https://v.test', 'a@b', 'c', 'secret');
    expect(wizard.refusal, 'login_argon2');
    expect(core.discarded, 1, reason: 'a failed login is forgotten');
    expect(wizard.position!.step, SetupStep.server);

    helper.replies['tls.create'] = const SetupRefusal('service_running');
    helper.tls = false;
    await wizard.refresh();
    await wizard.createCertificates(replace: false);
    expect(wizard.refusal, 'service_running');
    expect(wizard.position!.step, SetupStep.keys);
    await wizard.stop();
    expect(helper.calls.last, (
      'service.stop',
      '{"acknowledge_active_work":true}',
      null,
    ));
    expect(wizard.refusal, isNull);

    helper.replies['tls.create'] = '{"tls":"created"}';
    await wizard.createCertificates(replace: false);
    expect(wizard.refusal, 'internal', reason: 'a reply without the CA');
  });

  test('a failed enrollment removes the Keychain key', () async {
    helper
      ..receipt = 'present'
      ..tls = true
      ..backend = true
      ..secret = true;
    final wizard = make();
    await wizard.createCertificates(replace: true);
    expect(jsonDecode(helper.calls.last.$2)['replace'], isTrue);
    helper.replies['companion.enroll'] = const SetupRefusal('canceled');
    await wizard.enroll('Mac');
    expect(wizard.refusal, 'canceled');
    expect(helper.deleted, ['tag-0']);
    helper.replies.remove('companion.enroll');
    helper.installFingerprint = 'e' * 64;
    await wizard.enroll('Mac');
    expect(
      wizard.refusal,
      'configuration',
      reason: 'the saved identity is not the issued one',
    );
    expect(helper.deleted.length, 2);
    await wizard.enroll('');
    expect(wizard.refusal, 'invalid_request');
    expect(helper.deleted.length, 3);
  });

  test('the fallback: pasted tls.create and companion.enroll output', () async {
    helper
      ..receipt = 'present'
      ..tls = true
      ..backend = true
      ..secret = true;
    final wizard = make();
    await wizard.refresh();
    expect(
      wizard.position,
      const SetupPosition(SetupStep.keys, reason: 'tls_not_held'),
    );
    expect(wizard.acceptPastedCertificates('not json'), isFalse);
    expect(
      wizard.acceptPastedCertificates(
        jsonEncode({'server_ca_der': 'AQI=', 'server_leaf_sha256': 'b' * 64}),
      ),
      isTrue,
    );
    await wizard.refresh();
    expect(wizard.position!.step, SetupStep.enroll);
    await wizard.acceptPastedEnrollment('{}');
    expect(
      wizard.refusal,
      'credentials_incomplete',
      reason: 'no key prepared yet',
    );
    await wizard.prepareEnrollCommand('Mac');
    expect(wizard.preparedEnroll!.csrBase64, base64.encode([0x30, 2, 1, 1]));
    await wizard.prepareEnrollCommand('Mac');
    expect(helper.deleted, ['tag-0'], reason: 'a replaced key is removed');
    await wizard.acceptPastedEnrollment('garbage');
    expect(wizard.refusal, 'invalid_request');
    await wizard.acceptPastedEnrollment(
      jsonEncode({'certificate_der': 'CQk=', 'fingerprint_sha256': 'f' * 64}),
    );
    expect(wizard.refusal, isNull);
    expect(helper.installed.single.$3.leafSHA256, 'b' * 64);
    expect(wizard.preparedEnroll, isNull);
    expect(helper.calls.where((c) => c.$1 == 'companion.enroll'), isEmpty);
  });

  test('a missing helper or an old companion does not call any verb', () async {
    helper.helloResult = const HelloResult.refused('helper_missing');
    final wizard = make();
    await wizard.refresh();
    expect(
      wizard.position,
      const SetupPosition(SetupStep.installService, reason: 'helper_missing'),
    );
    await wizard.openReleasePage();
    expect(helper.opened, 1);
    helper.helloResult = const HelloResult.refused('companion_too_old');
    await wizard.refresh();
    expect(wizard.position!.step, SetupStep.blocked);
    expect(helper.calls, isEmpty);
  });

  test('connect without a login is refused before any verb', () async {
    helper
      ..receipt = 'present'
      ..tls = true;
    final wizard = make();
    await wizard.refresh();
    await wizard.connect();
    expect(wizard.refusal, 'login_state');
    expect(helper.calls, isEmpty);
  });
}
