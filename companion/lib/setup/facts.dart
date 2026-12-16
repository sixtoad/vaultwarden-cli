import 'dart:convert';
import 'dart:typed_data';

/// What the wizard knows (#107 P5, design §8 and §3.10). Every value is read
/// again on each refresh: the position is derived from these, never stored.

/// Step 1's prerequisites, from the native side.
class SetupEnvironment {
  const SetupEnvironment({
    required this.arm64,
    required this.macosMajor,
    required this.companionVersion,
  });
  factory SetupEnvironment.from(Map<Object?, Object?> data) => SetupEnvironment(
    arm64: data['arm64'] == true,
    macosMajor: data['macosMajor'] is int ? data['macosMajor'] as int : 0,
    companionVersion: data['companionVersion'] is String
        ? data['companionVersion'] as String
        : '',
  );
  static const minimumMacOS = 14;
  final bool arm64;
  final int macosMajor;
  final String companionVersion;
  bool get supported => arm64 && macosMajor >= minimumMacOS;
}

/// `hello`'s outcome: `ok`, or a refusal class (`helper_missing`,
/// `helper_too_old`, `companion_too_old`, ...).
class HelloResult {
  const HelloResult.ok(this.helperVersion) : refusal = null;
  const HelloResult.refused(String this.refusal) : helperVersion = '';
  final String helperVersion;
  final String? refusal;
  bool get ok => refusal == null;
}

/// The credential files `status` reports per wizard step (§3.10 D2).
class CredentialFiles {
  const CredentialFiles({
    this.tls = false,
    this.backend = false,
    this.secret = false,
    this.companions = false,
  });
  final bool tls, backend, secret, companions;
}

/// The helper's `status` reply, reduced to the facts the wizard reads.
class HelperStatus {
  const HelperStatus({
    required this.receipt,
    this.receiptStatus,
    this.operatorIsCaller = false,
    this.installed = false,
    this.files,
    this.serviceLoaded = false,
    this.serviceState,
    this.createdAccounts = const [],
    this.problems = const [],
  });

  /// Throws [FormatException] for anything but a JSON object.
  factory HelperStatus.parse(String text) {
    final value = jsonDecode(text);
    if (value is! Map<String, dynamic>) throw const FormatException('status');
    final installation = value['installation'];
    final details = installation is Map<String, dynamic>
        ? installation
        : const <String, dynamic>{};
    final files = details['credential_files'];
    final service = details['service'];
    final receiptStatus = value['receipt_status'];
    final active = value['active_version'];
    return HelperStatus(
      receipt: value['receipt'] is String ? value['receipt'] as String : '',
      receiptStatus: receiptStatus is String ? receiptStatus : null,
      operatorIsCaller: value['operator_is_caller'] == true,
      installed:
          value['receipt'] == 'present' &&
          receiptStatus == 'installed' &&
          active is String,
      files: files is Map<String, dynamic>
          ? CredentialFiles(
              tls: files['tls'] == true,
              backend: files['backend'] == true,
              secret: files['secret'] == true,
              companions: files['companions'] == true,
            )
          : null,
      serviceLoaded: service is Map && service['loaded'] == true,
      serviceState: service is Map && service['state'] is String
          ? service['state'] as String
          : null,
      createdAccounts: _strings(details['created_accounts']),
      problems: _strings(details['problems']),
    );
  }

  static List<String> _strings(Object? value) => value is List
      ? [
          for (final item in value)
            if (item is String) item,
        ]
      : const [];

  final String receipt;
  final String? receiptStatus;
  final bool operatorIsCaller, installed, serviceLoaded;

  /// Null on a helper older than this companion's wizard (no
  /// `credential_files`): that is `helper_too_old`.
  final CredentialFiles? files;
  final String? serviceState;
  final List<String> createdAccounts, problems;
  bool get running => serviceState == 'running';
}

/// The companion's saved provider configuration.
class LocalProvider {
  const LocalProvider({
    this.configured = false,
    this.endpoint = '',
    this.pin = '',
  });
  final bool configured;
  final String endpoint, pin;
}

/// `tls.create`'s public result: the server CA and the leaf pin the companion
/// stores at enrollment. Held in memory between steps 5 and 7.
class TlsMaterial {
  const TlsMaterial({required this.serverCA, required this.leafSHA256});

  /// `tls.create`'s JSON (from the helper, or pasted from the command).
  static TlsMaterial? parse(String text) {
    try {
      final value = jsonDecode(text.trim());
      if (value is! Map<String, dynamic>) return null;
      final ca = value['server_ca_der'], pin = value['server_leaf_sha256'];
      if (ca is! String || pin is! String || !isPin(pin)) return null;
      final der = base64.decode(ca);
      if (der.isEmpty || der.length > 16384 || base64.encode(der) != ca) {
        return null;
      }
      return TlsMaterial(serverCA: der, leafSHA256: pin);
    } on FormatException {
      return null;
    }
  }

  static bool isPin(String value) => RegExp(r'^[0-9a-f]{64}$').hasMatch(value);
  final Uint8List serverCA;
  final String leafSHA256;
}

/// `companion.enroll`'s result (from the helper, or pasted).
class EnrollResult {
  const EnrollResult({required this.certificate, required this.fingerprint});
  static EnrollResult? parse(String text) {
    try {
      final value = jsonDecode(text.trim());
      if (value is! Map<String, dynamic>) return null;
      final der = value['certificate_der'],
          fingerprint = value['fingerprint_sha256'];
      if (der is! String ||
          fingerprint is! String ||
          !TlsMaterial.isPin(fingerprint)) {
        return null;
      }
      final bytes = base64.decode(der);
      if (bytes.isEmpty ||
          bytes.length > 16384 ||
          base64.encode(bytes) != der) {
        return null;
      }
      return EnrollResult(certificate: bytes, fingerprint: fingerprint);
    } on FormatException {
      return null;
    }
  }

  final Uint8List certificate;
  final String fingerprint;
}
