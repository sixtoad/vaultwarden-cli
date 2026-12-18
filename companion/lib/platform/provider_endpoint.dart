/// The provider endpoint rule every native side applies (Android
/// `ProviderRules.endpoint`, Apple `ProviderConfiguration`): HTTPS, a host, no
/// user info, query or fragment, a path of `''`, `/` or `/v1/companion`, a
/// port in range, no whitespace or backslash, at most 2048 characters.
/// Returns the route a native side saves (`/v1/companion`), or null.
Uri? providerEndpoint(String text) {
  if (text.length > 2048 || RegExp(r'[\s\\]').hasMatch(text)) return null;
  final Uri url;
  try {
    url = Uri.parse(text);
  } on FormatException {
    return null;
  }
  if (url.scheme != 'https' ||
      !url.hasAuthority ||
      url.host.isEmpty ||
      url.userInfo.isNotEmpty ||
      url.hasQuery ||
      url.hasFragment ||
      !['', '/', '/v1/companion'].contains(url.path) ||
      url.port <= 0 ||
      url.port > 65535) {
    return null;
  }
  return url.replace(path: '/v1/companion');
}

/// Whether [saved] (a `configuration` reply's endpoint, already the
/// `/v1/companion` route) is the route [given] names.
bool sameProviderEndpoint(String given, String saved) {
  final a = providerEndpoint(given), b = providerEndpoint(saved);
  return a != null &&
      b != null &&
      Uri.tryParse(saved)?.path == '/v1/companion' &&
      a.host == b.host &&
      a.port == b.port;
}
