import 'package:flutter/material.dart';

import '../design/components.dart';
import 'controller.dart';

/// Step 2's form. The client secret field is cleared as soon as the Rust core
/// has it: from then on it exists only there (zeroized when used or dropped).
class SetupServerForm extends StatefulWidget {
  const SetupServerForm({super.key, required this.controller});
  final SetupWizardController controller;
  @override
  State<SetupServerForm> createState() => _SetupServerFormState();
}

class _SetupServerFormState extends State<SetupServerForm> {
  final server = TextEditingController(text: 'https://'),
      email = TextEditingController(),
      clientId = TextEditingController(),
      clientSecret = TextEditingController(); // secrets-ignore: UI controller
  @override
  void dispose() {
    for (final field in [server, email, clientId, clientSecret]) {
      field.clear();
      field.dispose();
    }
    super.dispose();
  }

  Future<void> submit() async {
    final secret = clientSecret.text; // secrets-ignore: handed to the core
    clientSecret.clear();
    await widget.controller.signIn(
      server.text,
      email.text,
      clientId.text,
      secret,
    );
  }

  @override
  Widget build(BuildContext context) {
    final enabled = !widget.controller.busy;
    TextField field(String key, TextEditingController value, String label) =>
        TextField(
          key: Key(key),
          controller: value,
          enabled: enabled,
          autocorrect: false,
          enableSuggestions: false,
          decoration: InputDecoration(labelText: label),
        );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const Text(
          'Use the account\'s personal API key from the web vault (Settings > Security > Keys > API key). The master password is not needed here.',
        ),
        field('setup-server', server, 'Vaultwarden server (https://…)'),
        field('setup-email', email, 'Account email'),
        field('setup-client-id', clientId, 'API key client_id'),
        accessPassword(clientSecret, 'API key client_secret'),
        const SizedBox(height: 12),
        FilledButton(
          key: const Key('setup-sign-in'),
          onPressed: enabled ? submit : null,
          child: const Text('Sign in'),
        ),
      ],
    );
  }
}
