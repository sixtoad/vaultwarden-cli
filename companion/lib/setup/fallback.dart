import 'dart:convert';

import 'position.dart';

/// The copyable commands (design §9): the helper's CLI mode, the same verbs
/// under `sudo`. A command never carries a secret: `secret.store` reads the
/// client secret from its own prompt. Values are single-quoted for the shell.
const helperPath = '/Library/VaultwardenAccess/libexec/current/vw-setup-helper';
const releasePage =
    'https://github.com/sixtoad/vaultwarden-cli/releases/latest';

String shellQuote(String value) =>
    RegExp(r'^[A-Za-z0-9_./:@=+-]+$').hasMatch(value)
    ? value
    : "'${value.replaceAll("'", "'\\''")}'";

String helperCommand(String verb, [List<String> flags = const []]) =>
    [if (verb != 'status') 'sudo', helperPath, verb, ...flags].join(' ');

/// The `backend.install` fields from the Rust core (`SetupAccount.backend_request`).
/// The CLI has no organization-key flag: an account with organization keys is
/// connected through the app, and the command says so.
class BackendFields {
  const BackendFields({
    required this.server,
    required this.email,
    required this.clientId,
    required this.encryptedKey,
    required this.kdfIterations,
    this.encryptedPrivateKey,
    this.organizations = 0,
  });

  static BackendFields? fromRequest(String json) {
    final value = jsonDecode(json);
    if (value is! Map<String, dynamic>) return null;
    final orgs = value['org_keys'];
    return BackendFields(
      server: value['server'] as String,
      email: value['email'] as String,
      clientId: value['client_id'] as String,
      encryptedKey: value['encrypted_key'] as String,
      kdfIterations: value['kdf_iterations'] as int,
      encryptedPrivateKey: value['encrypted_private_key'] as String?,
      organizations: orgs is Map ? orgs.length : 0,
    );
  }

  final String server, email, clientId, encryptedKey;
  final int kdfIterations;
  final String? encryptedPrivateKey;
  final int organizations;
}

/// One command, what it does, and whether its JSON output must be pasted back.
class FallbackCommand {
  const FallbackCommand(this.command, this.note, {this.pasteOutput = false});
  final String command, note;
  final bool pasteOutput;
}

List<FallbackCommand> fallbackCommands(
  SetupPosition position, {
  BackendFields? backend,
  String? csrBase64,
  String? label,
  String? fingerprint,
}) {
  final status = FallbackCommand(
    helperCommand('status'),
    'Shows what is installed; needs no administrator.',
  );
  return switch (position.step) {
    SetupStep.prerequisites || SetupStep.blocked => [status],
    SetupStep.installService => [
      FallbackCommand(
        'open $releasePage',
        'Download the provider package (.pkg) from the release and open it. Installer asks for an administrator.',
      ),
      status,
    ],
    SetupStep.accounts => [
      FallbackCommand(
        helperCommand('provider.setup'),
        'Creates the provider accounts. Log out and in afterwards.',
      ),
      FallbackCommand(
        helperCommand('operator.add'),
        'Repairs your membership of the provider group, when the accounts exist.',
      ),
    ],
    SetupStep.keys => [
      FallbackCommand(
        helperCommand('tls.create', [
          if (position.reason == 'tls_not_held') '--replace',
        ]),
        'Creates the certificates. Paste its output below so this app can pin the server.',
        pasteOutput: true,
      ),
    ],
    SetupStep.server => [status],
    SetupStep.connect => [
      if (backend == null)
        FallbackCommand(
          helperCommand('backend.install', [
            '--server',
            'https://VAULT',
            '--email',
            'EMAIL',
            '--client-id',
            'CLIENT_ID',
            '--encrypted-key',
            'ENCRYPTED_KEY',
            '--kdf',
            'pbkdf2',
            '--kdf-iterations',
            'ITERATIONS',
          ]),
          'Sign in to Vaultwarden above to fill these values in.',
        )
      else
        FallbackCommand(
          helperCommand('backend.install', [
            '--server',
            shellQuote(backend.server),
            '--email',
            shellQuote(backend.email),
            '--client-id',
            shellQuote(backend.clientId),
            '--encrypted-key',
            shellQuote(backend.encryptedKey),
            '--kdf',
            'pbkdf2',
            '--kdf-iterations',
            '${backend.kdfIterations}',
            if (backend.encryptedPrivateKey case final key?) ...[
              '--encrypted-private-key',
              shellQuote(key),
            ],
          ]),
          backend.organizations > 0
              ? 'Saves the account for the provider. The command cannot carry the ${backend.organizations} organization keys: organization items need the guided step.'
              : 'Saves the account for the provider. It contains no secret: the keys are encrypted with your master password.',
        ),
      FallbackCommand(
        helperCommand('secret.store'),
        'Prompts for the API key client_secret without echo and saves it for the provider.',
      ),
    ],
    SetupStep.enroll => [
      if (csrBase64 != null && label != null)
        FallbackCommand(
          helperCommand('companion.enroll', [
            '--csr-base64',
            csrBase64,
            '--label',
            shellQuote(label),
          ]),
          'Certifies this Mac\'s key (the request is public). Paste its output below.',
          pasteOutput: true,
        )
      else
        const FallbackCommand(
          '',
          'Create this Mac\'s key above first: the command carries its certificate request.',
        ),
      if (fingerprint != null)
        FallbackCommand(
          helperCommand('companion.grant-admin', [
            '--fingerprint',
            fingerprint,
          ]),
          'Optional: lets this Mac manage other devices.',
        ),
    ],
    SetupStep.start => [
      FallbackCommand(helperCommand('service.start'), 'Starts the provider.'),
      status,
    ],
    SetupStep.unlock => [status],
  };
}
