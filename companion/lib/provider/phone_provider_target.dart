import '../platform/phone_identity.dart';
import '../platform/provider_endpoint.dart';

/// The provider a pairing installs, checked before any key exists: its
/// endpoint and leaf pin (from the invitation) and its label. The server CA
/// arrives with the certificate and is checked by `PhoneIdentityAttempt.install`
/// and again natively. Refuses with `provider_configuration_invalid`.
class PhoneProviderTarget {
  PhoneProviderTarget({
    required this.endpoint,
    required this.pin,
    required this.label,
  }) {
    if (providerEndpoint(endpoint) == null ||
        !RegExp(r'^[0-9a-f]{64}$').hasMatch(pin) ||
        !validProviderLabel(label)) {
      throw const PhoneIdentityRefusal('provider_configuration_invalid');
    }
  }
  final String endpoint, pin, label;
}

/// The provider label rule (`companion/rust/src/setup/csr.rs` `valid_label`,
/// native `validLabel`): 1-64 printable ASCII, no leading or trailing space.
bool validProviderLabel(String label) =>
    label.isNotEmpty &&
    label.length <= 64 &&
    label.codeUnits.every((c) => c >= 0x20 && c <= 0x7e) &&
    !label.startsWith(' ') &&
    !label.endsWith(' ');
