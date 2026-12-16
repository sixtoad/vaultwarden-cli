import 'package:flutter/material.dart';

import '../design/components.dart';
import 'controller.dart';
import 'fallback_view.dart';
import 'position.dart';
import 'step_views.dart';
import 'texts.dart';

/// The guided macOS setup (#107 P5, design §8): the steps, the current one,
/// its refusal text, and the copyable commands (§9).
class SetupWizardPage extends StatefulWidget {
  const SetupWizardPage({super.key, required this.create});

  /// Builds the controller; the page owns and disposes it.
  final SetupWizardController Function() create;
  @override
  State<SetupWizardPage> createState() => _SetupWizardPageState();
}

class _SetupWizardPageState extends State<SetupWizardPage> {
  late final SetupWizardController controller = widget.create();
  @override
  void initState() {
    super.initState();
    controller.run(() async {});
  }

  @override
  void dispose() {
    controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('Guided provider setup')),
    body: ListenableBuilder(
      listenable: controller,
      builder: (context, _) => SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: SetupWizardView(controller: controller),
      ),
    ),
  );
}

class SetupWizardView extends StatelessWidget {
  const SetupWizardView({super.key, required this.controller});
  final SetupWizardController controller;
  static const _shown = [
    SetupStep.prerequisites,
    SetupStep.installService,
    SetupStep.accounts,
    SetupStep.keys,
    SetupStep.server,
    SetupStep.connect,
    SetupStep.enroll,
    SetupStep.start,
    SetupStep.unlock,
  ];

  @override
  Widget build(BuildContext context) {
    final position = controller.position;
    if (position == null) {
      return const Text('Checking this Mac…', key: Key('setup-checking'));
    }
    final current = position.step;
    final (title, changes) = stepTexts[current]!;
    final index = _shown.indexOf(current);
    return AccessPanel(
      child: Column(
        key: Key('setup-step-${current.name}'),
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          AccessHeading(title, changes),
          if (index >= 0)
            Text(
              'Step ${index + 1} of ${_shown.length}',
              key: const Key('setup-progress'),
            ),
          const SizedBox(height: 16),
          if (position.reason case final reason?) ...[
            AccessNotice(
              child: Text(refusalText(reason), key: const Key('setup-reason')),
            ),
            const SizedBox(height: 16),
          ],
          SetupStepBody(controller: controller, position: position),
          if (controller.refusal case final refusal?) ...[
            const SizedBox(height: 16),
            AccessNotice(
              child: Text(
                refusalText(refusal),
                key: const Key('setup-refusal'),
              ),
            ),
            if (refusal == 'service_running') ...[
              const SizedBox(height: 8),
              OutlinedButton(
                key: const Key('setup-stop'),
                onPressed: controller.busy ? null : controller.stop,
                child: const Text('Stop the provider (interrupts active work)'),
              ),
            ],
          ],
          if (controller.notice case final notice?) ...[
            const SizedBox(height: 16),
            AccessNotice(
              child: Text(refusalText(notice), key: const Key('setup-notice')),
            ),
          ],
          const SizedBox(height: 16),
          AccessActions(
            children: [
              OutlinedButton(
                key: const Key('setup-refresh'),
                onPressed: controller.busy
                    ? null
                    : () => controller.run(() async {}),
                child: const Text('Check again'),
              ),
            ],
          ),
          if (controller.busy)
            const Padding(
              padding: EdgeInsets.only(top: 12),
              child: LinearProgressIndicator(),
            ),
          const SizedBox(height: 24),
          SetupFallback(
            controller: controller,
            position: position,
            initiallyExpanded:
                controller.refusal == 'internal' ||
                position.reason == 'helper_missing' ||
                position.reason == 'caller_refused',
          ),
        ],
      ),
    );
  }
}
