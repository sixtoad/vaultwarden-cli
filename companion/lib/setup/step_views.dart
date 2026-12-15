import 'package:flutter/material.dart';

import '../design/components.dart';
import 'controller.dart';
import 'position.dart';
import 'server_form.dart';

/// The current step's facts and its one action.
class SetupStepBody extends StatelessWidget {
  const SetupStepBody({
    super.key,
    required this.controller,
    required this.position,
  });
  final SetupWizardController controller;
  final SetupPosition position;

  @override
  Widget build(BuildContext context) {
    final busy = controller.busy;
    final status = controller.facts?.status;
    Widget action(String key, String label, VoidCallback? onPressed) =>
        FilledButton(
          key: Key(key),
          onPressed: busy ? null : onPressed,
          child: Text(label),
        );
    return switch (position.step) {
      SetupStep.prerequisites || SetupStep.blocked => const SizedBox.shrink(),
      SetupStep.installService => AccessActions(
        children: [
          action(
            'setup-open-release',
            'Open the release page',
            controller.openReleasePage,
          ),
        ],
      ),
      SetupStep.accounts => action(
        'setup-accounts',
        'Create accounts',
        controller.createAccounts,
      ),
      SetupStep.keys => action(
        'setup-keys',
        position.reason == 'tls_not_held'
            ? 'Recreate the server certificate'
            : 'Create keys and certificates',
        () => controller.createCertificates(
          replace: position.reason == 'tls_not_held',
        ),
      ),
      SetupStep.server => SetupServerForm(controller: controller),
      SetupStep.connect => Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (controller.login case final login?) ...[
            FactRow('Vaultwarden server', login.server),
            FactRow('Account', login.email),
            FactRow(
              'Key derivation',
              'PBKDF2-SHA256, ${login.kdfIterations} iterations',
            ),
            FactRow('Organizations', '${login.organizations}'),
          ],
          const SizedBox(height: 12),
          action('setup-connect', 'Connect the provider', controller.connect),
        ],
      ),
      SetupStep.enroll => SetupEnrollForm(controller: controller),
      SetupStep.start => action(
        'setup-start',
        'Start the provider',
        controller.start,
      ),
      SetupStep.unlock => Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (status?.serviceState case final state?)
            FactRow('Provider service', state),
          if (controller.fingerprint case final fingerprint?) ...[
            FactRow('This Mac\'s certificate (SHA-256)', fingerprint),
            if (!controller.administrator)
              OutlinedButton(
                key: const Key('setup-grant-admin'),
                onPressed: busy ? null : controller.grantAdministrator,
                child: const Text('Allow this Mac to manage devices'),
              )
            else
              const Text('This Mac can manage devices.'),
          ],
          const SizedBox(height: 12),
          FilledButton(
            key: const Key('setup-done'),
            onPressed: () => Navigator.of(context).maybePop(),
            child: const Text('Go to unlock'),
          ),
        ],
      ),
    };
  }
}

class SetupEnrollForm extends StatefulWidget {
  const SetupEnrollForm({super.key, required this.controller});
  final SetupWizardController controller;
  @override
  State<SetupEnrollForm> createState() => _SetupEnrollFormState();
}

class _SetupEnrollFormState extends State<SetupEnrollForm> {
  final label = TextEditingController(text: 'This Mac');
  @override
  void dispose() {
    label.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      TextField(
        key: const Key('setup-label'),
        controller: label,
        maxLength: 64,
        enabled: !widget.controller.busy,
        decoration: const InputDecoration(
          labelText: 'Name of this Mac (shown in the device list)',
        ),
      ),
      FilledButton(
        key: const Key('setup-enroll'),
        onPressed: widget.controller.busy
            ? null
            : () => widget.controller.enroll(label.text.trim()),
        child: const Text('Enroll this Mac'),
      ),
      const SizedBox(height: 8),
      OutlinedButton(
        key: const Key('setup-prepare-enroll'),
        onPressed: widget.controller.busy
            ? null
            : () => widget.controller.prepareEnrollCommand(label.text.trim()),
        child: const Text('Create the key for the command instead'),
      ),
    ],
  );
}
