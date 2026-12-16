import 'package:companion_slice/design/access_theme.dart';
import 'package:companion_slice/provider/page.dart';
import 'package:companion_slice/setup/controller.dart';
import 'package:companion_slice/setup/facts.dart';
import 'package:companion_slice/setup/platform.dart';
import 'package:companion_slice/setup/texts.dart';
import 'package:companion_slice/setup/wizard_view.dart';
import 'package:companion_slice/src/rust/frb_generated.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'provider_support.dart';
import 'setup_support.dart';

/// The wizard's screens (#107 P5, §8, §9) against the fakes.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(() async => RustLib.init());
  setUp(resetProvider);

  late FakeHelper helper;
  late FakeCore core;
  Future<void> show(WidgetTester tester) async {
    tester.view.physicalSize = const Size(1000, 1800);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await tester.pumpWidget(
      MaterialApp(
        theme: accessTheme(Brightness.light),
        home: SetupWizardPage(
          create: () => SetupWizardController(
            helper: helper,
            core: core,
            localProvider: () async => const LocalProvider(),
            pollInterval: null,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
  }

  setUp(() {
    helper = FakeHelper();
    core = FakeCore();
  });

  testWidgets(
    'a missing helper offers the release page and opens the commands',
    (tester) async {
      helper.helloResult = const HelloResult.refused('helper_missing');
      await show(tester);
      expect(
        find.byKey(const Key('setup-step-installService')),
        findsOneWidget,
      );
      expect(find.text(refusalText('helper_missing')), findsOneWidget);
      expect(find.text('Step 2 of 9'), findsOneWidget);
      expect(
        find.textContaining('vw-setup-helper status'),
        findsOneWidget,
        reason: 'the commands are expanded',
      );
      await tester.tap(find.byKey(const Key('setup-open-release')));
      await tester.pumpAndSettle();
      expect(helper.opened, 1);
    },
  );

  testWidgets('step 2: the secret field is cleared when the core takes it', (
    tester,
  ) async {
    helper.tls = true;
    helper.fetchReplies.addAll([
      SetupResponse(200, Uint8List(0)),
      SetupResponse(200, Uint8List(0)),
    ]);
    await show(tester);
    expect(find.byKey(const Key('setup-step-server')), findsOneWidget);
    await tester.enterText(
      find.byKey(const Key('setup-server')),
      'https://vault.example.test',
    );
    await tester.enterText(
      find.byKey(const Key('setup-email')),
      'user@example.test',
    );
    await tester.enterText(
      find.byKey(const Key('setup-client-id')),
      'user.client',
    );
    await tester.enterText(
      find.byKey(const ValueKey('API key client_secret')),
      'top-secret',
    );
    await tester.tap(find.byKey(const Key('setup-sign-in')));
    await tester.pumpAndSettle();
    expect(find.text('top-secret'), findsNothing);
    expect(find.byKey(const Key('setup-step-connect')), findsOneWidget);
    expect(find.text('PBKDF2-SHA256, 600000 iterations'), findsOneWidget);
  });

  testWidgets('a refusal shows its text; service_running offers the stop', (
    tester,
  ) async {
    helper.replies['tls.create'] = const SetupRefusal('service_running');
    await show(tester);
    await tester.tap(find.byKey(const Key('setup-keys')));
    await tester.pumpAndSettle();
    expect(find.text(refusalText('service_running')), findsOneWidget);
    await tester.tap(find.byKey(const Key('setup-stop')));
    await tester.pumpAndSettle();
    expect(helper.calls.last.$1, 'service.stop');
  });

  testWidgets('the copy button copies the exact command', (tester) async {
    String? copied;
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      (call) async {
        if (call.method == 'Clipboard.setData') {
          copied = (call.arguments as Map)['text'] as String;
        }
        return null;
      },
    );
    addTearDown(
      () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        SystemChannels.platform,
        null,
      ),
    );
    helper.receipt = 'absent';
    await show(tester);
    await tester.tap(find.byKey(const Key('setup-commands')));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Copy').first);
    expect(
      copied,
      'sudo /Library/VaultwardenAccess/libexec/current/vw-setup-helper provider.setup',
    );
  });

  testWidgets('Settings offers the wizard only when the page is given one', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(1200, 2400);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    Future<void> settings({required bool offered}) async {
      await tester.pumpWidget(
        MaterialApp(
          home: ProviderPage(
            key: ValueKey(offered),
            platform: FixtureProviderPlatform(),
            operatingSystem: 'macos',
            syntheticBuilder: (_) => const SizedBox(),
            setupWizard: offered
                ? (_, _) => const Scaffold(body: Text('wizard opened'))
                : null,
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('destination-settings')));
      await tester.pumpAndSettle();
    }

    await settings(offered: false);
    expect(find.byKey(const Key('open-setup-wizard')), findsNothing);
    await settings(offered: true);
    await tester.ensureVisible(find.byKey(const Key('open-setup-wizard')));
    await tester.tap(find.byKey(const Key('open-setup-wizard')));
    await tester.pumpAndSettle();
    expect(find.text('wizard opened'), findsOneWidget);
  });
}
