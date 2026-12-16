import 'position.dart';

/// User text for every refusal class and wizard reason (design §8). An
/// unknown code is `internal`: nothing a reply carries is shown verbatim.
const refusalTexts = <String, String>{
  // The helper's classes (§5.3, §3.7-§3.9).
  'canceled': 'The administrator prompt was cancelled. Nothing was changed. Try again when ready.',
  'denied': 'macOS did not authorize the change. Use an administrator account, or run the command below.',
  'exists': 'A different configuration is already installed. It was left unchanged. Remove it with the documented commands, or keep it.',
  'service_running': 'The provider is running. Stop it before changing its credentials; active work is interrupted.',
  'relogin_required': 'The accounts are ready. Log out of macOS and log in again so your account joins the provider group. You can continue now; the provider commands in Terminal work after the next login.',
  'operator_mismatch': 'This Mac\'s provider was installed for another macOS account. Only that account can configure it.',
  'helper_missing': 'The setup service is not reachable. Install the provider package, or turn the service on in System Settings > General > Login Items. A development build cannot reach it: use the commands.',
  'helper_too_old': 'The installed setup service is older than this app. Install the newer provider package.',
  'companion_too_old': 'This app is older than the installed setup service. Install the newer app from the same release.',
  'caller_refused': 'The setup service refused this app: it accepts only the signed Vaultwarden Access app, run by the logged-in user. Use the commands.',
  'invalid_request':
      'The setup service rejected the request. Check the values and try again.',
  'rights_tampered': 'The administrator rights of the setup service were changed on this Mac. Reinstall the provider package.',
  'not_implemented': 'The installed setup service cannot do this step. Install the newer provider package, or use the command.',
  'not_installed':
      'The provider is not installed yet. Run the accounts step first.',
  'credentials_incomplete':
      'A credential is missing. Finish the earlier steps first.',
  'busy':
      'Another setup step is running. Wait for it to finish, then try again.',
  'internal': 'The step failed. Nothing more is known here; run the command below to see the full error.',
  // The companion's own classes.
  'network': 'The Vaultwarden server could not be reached over HTTPS. Check the address and the network.',
  'keychain': 'The Keychain refused to create or use this Mac\'s key. Unlock the login Keychain and try again.',
  'configuration': 'The companion could not save the provider configuration. Resolve any pending request, then try again.',
  'pipe': 'The client secret could not be handed to the setup service. Sign in to Vaultwarden again.',
  // Login refusals from the Rust core (`SetupLoginError`).
  'login_input': 'Enter an https:// server address, the account email and the API key client_id and client_secret.',
  'login_credentials': 'Vaultwarden refused the API key. Check client_id and client_secret in the web vault (Settings > Security > Keys > API key).',
  'login_argon2': 'This account uses Argon2id. The provider supports only PBKDF2-SHA256 accounts. Change the KDF to PBKDF2 in the web vault, then sign in again.',
  'login_kdf': 'The account\'s key-derivation settings are outside what the provider accepts (PBKDF2, 100,000 to 2,000,000 iterations).',
  'login_email_mismatch':
      'The API key belongs to another account than the email entered.',
  'login_server':
      'The server\'s answer was not a Vaultwarden login. Check the address.',
  'login_state': 'Sign in to Vaultwarden again.',
  // Wizard reasons.
  'unsupported':
      'The guided setup needs a Mac with Apple silicon and macOS 14 or later.',
  'status_failed': 'The setup service answered but its status could not be read. Try again, or use the commands.',
  'receipt_unreadable':
      'The installation record is unreadable. Use the commands to inspect it.',
  'tls_not_held': 'Server certificates exist, but this app no longer holds their public details. Recreate them: the provider gets a new server certificate; devices already enrolled keep their certificates.',
};

String refusalText(String? code) =>
    refusalTexts[code] ?? refusalTexts['internal']!;

/// Each step: its title and what it changes (§8: every screen says so).
const stepTexts = <SetupStep, (String, String)>{
  SetupStep.prerequisites: ('Check this Mac', 'Nothing is changed.'),
  SetupStep.installService: (
    'Install the provider package',
    'The package adds the provider, its setup service and their administrator rights. The app opens the release page; it downloads and installs nothing itself.',
  ),
  SetupStep.blocked: ('Setup cannot continue here', 'Nothing was changed.'),
  SetupStep.accounts: (
    'Create the provider accounts',
    'Creates the restricted macOS accounts and groups the provider runs as, and adds you to its group. Needs an administrator.',
  ),
  SetupStep.keys: (
    'Create keys and certificates',
    'Creates the provider\'s server certificate and the authority that certifies devices. The server certificate pin is kept for this app.',
  ),
  SetupStep.server: (
    'Sign in to Vaultwarden',
    'Reads the account\'s key-derivation settings and encrypted key with its API key. The client secret stays in this app\'s memory until the next step hands it to the provider.',
  ),
  SetupStep.connect: (
    'Connect the provider to Vaultwarden',
    'Saves the account\'s server, email, API key client_id and encrypted keys for the provider, then the client secret. Needs an administrator.',
  ),
  SetupStep.enroll: (
    'Enroll this Mac',
    'Creates this Mac\'s key in your Keychain and has the provider certify it. The private key never leaves the Keychain.',
  ),
  SetupStep.start: (
    'Start the provider',
    'Starts the provider service. Needs an administrator.',
  ),
  SetupStep.unlock: (
    'Unlock and verify',
    'The provider is running. Unlock it with your master password in Requests; it goes to the provider and is never stored by this app.',
  ),
};
