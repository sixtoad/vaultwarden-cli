/// The provider endpoint rule, checked on the raw text and at least as strict
/// as both native rules (Android `ProviderRules.endpoint` on
/// `java.net.URI`, Apple `ProviderConfiguration` on `URL`), so a target Dart
/// admits is never refused natively for its route: exactly the lowercase
/// `https://` prefix; a host that is an IPv4 literal, a bracketed IPv6
/// literal or an ASCII LDH DNS name whose last label starts with a letter
/// (the names `java.net.URI` gives a host; no `_`, no non-ASCII, no trailing
/// dot); an optional port 1-65535 (decimal, no leading zero); a raw path of
/// `''`, `/` or `/v1/companion`; no user info, query, fragment or `%` escape
/// anywhere; no whitespace or backslash; at most 2048 characters.
/// Returns the route a native side saves (`/v1/companion`), or null.
Uri? providerEndpoint(String text) {
  const scheme = 'https://';
  if (text.length > 2048 ||
      !text.startsWith(scheme) ||
      RegExp(r'[\s\\%?#@]').hasMatch(text)) {
    return null;
  }
  final rest = text.substring(scheme.length);
  final slash = rest.indexOf('/');
  final authority = slash < 0 ? rest : rest.substring(0, slash);
  final path = slash < 0 ? '' : rest.substring(slash);
  if (!['', '/', '/v1/companion'].contains(path)) return null;
  final String host;
  String? port;
  if (authority.startsWith('[')) {
    final close = authority.indexOf(']');
    if (close < 0) return null;
    host = authority.substring(0, close + 1);
    final tail = authority.substring(close + 1);
    if (tail.isNotEmpty) {
      if (!tail.startsWith(':')) return null;
      port = tail.substring(1);
    }
    if (!_ipv6(host.substring(1, host.length - 1))) return null;
  } else {
    final colon = authority.indexOf(':');
    host = colon < 0 ? authority : authority.substring(0, colon);
    if (colon >= 0) port = authority.substring(colon + 1);
    if (!_ipv4(host) && !_dnsName(host)) return null;
  }
  if (port != null &&
      (!RegExp(r'^[1-9][0-9]{0,4}$').hasMatch(port) ||
          int.parse(port) > 65535)) {
    return null;
  }
  return Uri.parse(
    '$scheme${port == null ? host : '$host:$port'}/v1/companion',
  );
}

bool _ipv4(String host) {
  final parts = host.split('.');
  return parts.length == 4 &&
      parts.every(
        (p) =>
            RegExp(r'^(0|[1-9][0-9]{0,2})$').hasMatch(p) && int.parse(p) <= 255,
      );
}

bool _ipv6(String literal) {
  if (literal.isEmpty || !RegExp(r'^[0-9A-Fa-f:.]+$').hasMatch(literal)) {
    return false;
  }
  try {
    Uri.parseIPv6Address(literal);
    return true;
  } on FormatException {
    return false;
  }
}

final _label = RegExp(r'^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$');

bool _dnsName(String host) {
  if (host.isEmpty || host.length > 253) return false;
  final labels = host.split('.');
  return labels.every(_label.hasMatch) &&
      RegExp(r'^[A-Za-z]').hasMatch(labels.last);
}

/// Whether [saved] (a `configuration` reply's endpoint, already the
/// `/v1/companion` route) is the route [given] names.
bool sameProviderEndpoint(String given, String saved) {
  final a = providerEndpoint(given), b = providerEndpoint(saved);
  return a != null &&
      b != null &&
      saved.endsWith('/v1/companion') &&
      a.host == b.host &&
      a.port == b.port;
}
