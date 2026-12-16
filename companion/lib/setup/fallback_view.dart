import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'controller.dart';
import 'fallback.dart';
import 'position.dart';

/// §9: the exact commands for the current step, a copy button, and where a
/// command's output must come back, a paste field. The wizard keeps polling
/// `status` while the user runs them.
class SetupFallback extends StatefulWidget {
  const SetupFallback({
    super.key,
    required this.controller,
    required this.position,
    this.initiallyExpanded = false,
  });
  final SetupWizardController controller;
  final SetupPosition position;
  final bool initiallyExpanded;
  @override
  State<SetupFallback> createState() => _SetupFallbackState();
}

class _SetupFallbackState extends State<SetupFallback> {
  final pasted = TextEditingController();
  String? pasteMessage;
  @override
  void dispose() {
    pasted.dispose();
    super.dispose();
  }

  Future<void> accept() async {
    final controller = widget.controller;
    if (widget.position.step == SetupStep.keys) {
      final ok = controller.acceptPastedCertificates(pasted.text);
      setState(
        () =>
            pasteMessage = ok ? null : 'That is not the output of tls.create.',
      );
    } else {
      await controller.acceptPastedEnrollment(pasted.text);
    }
    if (mounted) pasted.clear();
  }

  @override
  Widget build(BuildContext context) {
    final controller = widget.controller;
    final login = controller.login;
    final prepared = controller.preparedEnroll;
    final commands = fallbackCommands(
      widget.position,
      backend: login == null
          ? null
          : BackendFields.fromRequest(login.backendRequest),
      csrBase64: prepared?.csrBase64,
      label: prepared?.label,
      fingerprint: controller.fingerprint,
    );
    return ExpansionTile(
      key: const Key('setup-commands'),
      title: const Text('Show the commands'),
      subtitle: const Text(
        'Run the step in Terminal instead. No command contains a secret.',
      ),
      initiallyExpanded: widget.initiallyExpanded,
      childrenPadding: const EdgeInsets.only(bottom: 12),
      expandedCrossAxisAlignment: CrossAxisAlignment.start,
      children: [
        for (final command in commands) ...[
          Text(command.note),
          if (command.command.isNotEmpty)
            Row(
              children: [
                Expanded(
                  child: SelectableText(
                    command.command,
                    style: const TextStyle(fontFamily: 'Menlo'),
                  ),
                ),
                IconButton(
                  tooltip: 'Copy',
                  icon: const Icon(Icons.copy),
                  onPressed: () =>
                      Clipboard.setData(ClipboardData(text: command.command)),
                ),
              ],
            ),
          if (command.pasteOutput &&
              (widget.position.step == SetupStep.keys || prepared != null)) ...[
            TextField(
              key: const Key('setup-paste'),
              controller: pasted,
              minLines: 2,
              maxLines: 6,
              decoration: const InputDecoration(
                labelText: 'Paste the command\'s output',
              ),
            ),
            if (pasteMessage case final message?) Text(message),
            OutlinedButton(
              key: const Key('setup-accept-paste'),
              onPressed: controller.busy ? null : accept,
              child: const Text('Use this output'),
            ),
          ],
          const SizedBox(height: 12),
        ],
        Text(
          'If the package cannot be installed at all, follow the manual setup in docs/macos-setup.md.',
          style: Theme.of(context).textTheme.bodySmall,
        ),
      ],
    );
  }
}
