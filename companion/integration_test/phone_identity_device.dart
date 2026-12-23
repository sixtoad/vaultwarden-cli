// Test-only entrypoint: the phone identity device test (phase M1, design
// docs/design/mobile-guided-pairing.md §10.1). lib/main.dart has no such hook.
// Built with its own application id by scripts/test-android-companion.sh and
// scripts/phone-identity-test-ios.sh; its server is started by
// scripts/phone-identity-test-{android,ios}.sh.
import 'dart:io';

import 'package:companion_slice/platform/core_loader.dart';
import 'package:companion_slice/platform/phone_identity.dart';
import 'package:companion_slice/platform/provider.dart';
import 'package:companion_slice/provider/phone_identity_request.dart';
import 'package:flutter/material.dart' hide Step;

import 'phone_identity/run.dart';

/// Android takes the defaults: loopback, through `adb reverse`. The iPhone
/// build gets the Mac's address and a random word from its script.
const _server = String.fromEnvironment(
  'IDENTITY_TEST_SERVER',
  defaultValue: 'http://127.0.0.1:18444',
);
const _token = String.fromEnvironment(
  'IDENTITY_TEST_TOKEN',
  defaultValue: 'usb-loopback',
);

/// The commit both builds come from; the test server refuses another one.
const _commit = String.fromEnvironment('IDENTITY_TEST_COMMIT');

/// iPhone only: the server and key class this build is for. Empty values
/// match nothing, so a build without them passes nothing.
const _expected = ExpectedServer(
  endpoint: String.fromEnvironment('IDENTITY_TEST_ENDPOINT'),
  pin: String.fromEnvironment('IDENTITY_TEST_PIN'),
  caSha256: String.fromEnvironment('IDENTITY_TEST_CA_SHA256'),
);
const _keyClass = String.fromEnvironment('IDENTITY_TEST_KEY_CLASS');

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const MaterialApp(home: IdentityTestScreen()));
}

class IdentityTestScreen extends StatefulWidget {
  const IdentityTestScreen({super.key});
  @override
  State<IdentityTestScreen> createState() => _IdentityTestScreenState();
}

class _IdentityTestScreenState extends State<IdentityTestScreen> {
  late final PhoneIdentityRun _run = PhoneIdentityRun(
    server: HttpTestServer(
      Uri.parse(_server),
      _token,
      commit: _commit,
      patience: Platform.isIOS
          ? const Duration(seconds: 60)
          : const Duration(seconds: 5),
    ),
    identity: NativePhoneIdentityPlatform(),
    provider: NativeProviderPlatform(),
    core: const PackagedCsrCore(),
    probe: const NativeIdentityProbe(),
    expected: Platform.isIOS ? _expected : null,
    builtClass: Platform.isIOS ? _keyClass : null,
    android: Platform.isAndroid,
    onStep: (step) => setState(() => _steps.add(step)),
  );
  final _steps = <Step>[];
  var _message = 'Tap Run. The script on the computer must be running.';
  bool? _passed;
  var _running = false, _core = false;

  Future<void> _start() async {
    setState(() {
      _running = true;
      _passed = null;
      _steps.clear();
      _message = Platform.isIOS
          ? 'Running. If iOS asks about devices on your local network, '
                'tap Allow.'
          : 'Running.';
    });
    var message = 'The app could not load its core: core_unavailable.';
    bool? passed = false;
    try {
      if (!_core) await initializePackagedCore();
      _core = true;
      final result = await _run.run();
      passed = result.relaunch ? null : result.next != null;
      message = _next(result);
    } on Object {
      // Only the fixed message above: no exception text on the screen.
    }
    if (!mounted) return;
    setState(() {
      _running = false;
      _passed = passed;
      _message = message;
    });
  }

  static String _next(RunResult result) {
    if (result.relaunch || result.next == 'relaunch') {
      return Platform.isIOS
          ? 'Now close this app: swipe it away in the app switcher. '
                'Then open it again and tap Run.'
          : 'Now wait: the script restarts this app. Then tap Run.';
    }
    return switch (result.next) {
      'reinstall' =>
        'Now wait: the script removes and installs this app again. '
            'Then tap Run.',
      'done' => 'The test is complete. The results are on the computer.',
      _ =>
        'A step failed. Tap Run to try again, or read the terminal on the '
            'computer to keep this answer.',
    };
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('Phone identity test')),
    body: SafeArea(
      child: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Text(_message, style: Theme.of(context).textTheme.titleMedium),
          const SizedBox(height: 16),
          FilledButton(
            onPressed: _running ? null : _start,
            child: const Text('Run'),
          ),
          const SizedBox(height: 16),
          for (final step in _steps)
            Text(
              '${step.outcome.name.toUpperCase()}  ${step.name}  ${step.code}',
              style: TextStyle(
                fontFamily: 'monospace',
                fontSize: 16,
                color: switch (step.outcome) {
                  Outcome.pass => Colors.green.shade800,
                  Outcome.fail => Colors.red.shade800,
                  Outcome.note => null,
                },
              ),
            ),
          if (_passed case final passed?)
            Padding(
              padding: const EdgeInsets.only(top: 16),
              child: Text(
                passed ? 'PASS' : 'FAIL',
                style: Theme.of(context).textTheme.headlineMedium,
              ),
            ),
        ],
      ),
    ),
  );
}
