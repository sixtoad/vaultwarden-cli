import 'package:flutter/widgets.dart';

import '../platform/provider.dart';
import 'controller.dart';
import 'facts.dart';
import 'platform.dart';
import 'wizard_view.dart';

/// The macOS wizard as the provider page opens it (main.dart passes this on
/// macOS only): the native helper bridge and the Rust core.
Widget macosSetupWizard(
  ProviderPlatform platform,
  Future<void> Function() reload,
) => SetupWizardPage(
  create: () => SetupWizardController(
    helper: NativeSetupHelper(),
    core: RustSetupCore(),
    localProvider: () async {
      final saved = await platform.configuration();
      return LocalProvider(
        configured: saved.configured,
        endpoint: saved.endpoint,
        pin: saved.pin,
      );
    },
    onConfigured: reload,
  ),
);
