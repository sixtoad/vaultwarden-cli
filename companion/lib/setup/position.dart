import 'facts.dart';

/// The wizard's steps (design §8). [blocked] is a state no action of this
/// wizard can leave (another operator, a newer helper needed by this app).
enum SetupStep {
  prerequisites,
  installService,
  blocked,
  accounts,
  keys,
  server,
  connect,
  enroll,
  start,
  unlock,
}

/// Everything the position is derived from, read fresh on every refresh.
class SetupFacts {
  const SetupFacts({
    required this.environment,
    required this.hello,
    this.status,
    this.local = const LocalProvider(),
    this.tls,
    this.loginReady = false,
    this.loginHoldsSecret = false,
  });
  final SetupEnvironment environment;
  final HelloResult hello;

  /// Null when `status` itself failed after a good `hello`.
  final HelperStatus? status;
  final LocalProvider local;

  /// `tls.create`'s result, while it is not yet in the local configuration.
  final TlsMaterial? tls;

  /// Step 2 ran: the Rust core holds the backend fields (and the secret until
  /// `secret.store` takes it).
  final bool loginReady, loginHoldsSecret;
}

/// The wizard's position and, when it cannot move, why.
class SetupPosition {
  const SetupPosition(this.step, {this.reason});
  final SetupStep step;

  /// A refusal class or wizard reason the texts map (`helper_missing`, ...).
  final String? reason;
  @override
  bool operator ==(Object other) =>
      other is SetupPosition && other.step == step && other.reason == reason;
  @override
  int get hashCode => Object.hash(step, reason);
  @override
  String toString() => 'SetupPosition($step, $reason)';
}

/// The provider endpoint the helper's provider listens on; a local
/// configuration for anything else is not this wizard's.
const providerEndpoint = 'https://127.0.0.1:8443';

bool _localIsThisProvider(LocalProvider local) =>
    local.configured &&
    Uri.tryParse(local.endpoint)?.origin == Uri.parse(providerEndpoint).origin;

/// §3.10 D5: the order the facts are checked in. Each step is reached only
/// when everything before it holds, so a restarted wizard resumes at the
/// first step that is not yet true, whatever it did before.
SetupPosition derivePosition(SetupFacts facts) {
  if (!facts.environment.supported) {
    return const SetupPosition(SetupStep.prerequisites, reason: 'unsupported');
  }
  final hello = facts.hello;
  if (!hello.ok) {
    return switch (hello.refusal) {
      'companion_too_old' || 'caller_refused' => SetupPosition(
        SetupStep.blocked,
        reason: hello.refusal,
      ),
      _ => SetupPosition(SetupStep.installService, reason: hello.refusal),
    };
  }
  final status = facts.status;
  if (status == null) {
    return const SetupPosition(
      SetupStep.installService,
      reason: 'status_failed',
    );
  }
  if (status.receipt == 'unreadable') {
    return const SetupPosition(SetupStep.blocked, reason: 'receipt_unreadable');
  }
  if (!status.installed) return const SetupPosition(SetupStep.accounts);
  if (!status.operatorIsCaller) {
    return const SetupPosition(SetupStep.blocked, reason: 'operator_mismatch');
  }
  final files = status.files;
  if (files == null) {
    return const SetupPosition(
      SetupStep.installService,
      reason: 'helper_too_old',
    );
  }
  final configured = _localIsThisProvider(facts.local);
  if (!files.tls) return const SetupPosition(SetupStep.keys);
  if (!files.backend || !files.secret) {
    final needsSecret = !files.secret;
    if (!facts.loginReady || (needsSecret && !facts.loginHoldsSecret)) {
      return const SetupPosition(SetupStep.server);
    }
    return const SetupPosition(SetupStep.connect);
  }
  if (!files.companions || !configured) {
    if (facts.tls == null) {
      // The CA and pin are read only from `tls.create`'s reply: a wizard that
      // stopped between steps 5 and 7 recreates the server certificate (D6).
      return const SetupPosition(SetupStep.keys, reason: 'tls_not_held');
    }
    return const SetupPosition(SetupStep.enroll);
  }
  if (!status.running) return const SetupPosition(SetupStep.start);
  return const SetupPosition(SetupStep.unlock);
}
