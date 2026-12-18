import 'dart:io';

import 'package:flutter/services.dart';

import 'approval_client.dart';
import 'provider.dart';
import 'provider_endpoint.dart';

/// A refusal from the phone's identity methods. [code] is one of
/// [phoneIdentityCodes]; nothing else (no OS text) crosses the channel.
class PhoneIdentityRefusal implements Exception {
  const PhoneIdentityRefusal(this.code);
  final String code;
  @override
  String toString() => 'PhoneIdentityRefusal($code)';
}

/// The codes a phone's `identity*` methods may return
/// (docs/mobile-clients.md, provider transport). Any other code, a missing
/// method or a malformed reply is `provider_unavailable`. No native code
/// says whether a failed install saved its configuration (once it has, the
/// native side has closed the attempt, so a discard after any install failure
/// is safe); `PhoneIdentityAttempt.install` settles that by re-reading
/// `configuration`, and reports [installUncertainCode] when it cannot.
const phoneIdentityCodes = {
  // Bad arguments, an attempt already open or busy, not in the foreground,
  // another call in flight, a pending recovery.
  'provider_unavailable',
  // The key could not be made, read, used or certified (a leaf for another
  // key, an unreadable leaf).
  'provider_identity_unavailable',
  // No secure key storage: Android produced only a software or unknown-level
  // key (deleted), or an iOS Secure Enclave build has no Secure Enclave.
  'provider_identity_unsafe',
  // The provider CA, endpoint or pin is not acceptable (also Dart's own
  // check before any key exists), or the saved configuration cannot be read.
  'provider_configuration_invalid',
  'provider_configuration_unreadable',
};

/// Dart's own code (never native): an install failed, but the saved
/// configuration changed or could not be read afterwards, so a configuration
/// naming the new key MAY have been saved. Read `configuration` before
/// anything else; never restart pairing blindly over it.
const installUncertainCode = 'provider_install_uncertain';

/// The phone's mTLS key for one pairing (design
/// `docs/design/mobile-guided-pairing.md` §4.3), generated in StrongBox/the
/// TEE or the Secure Enclave and never exported: Dart sees only its public
/// point, the signature over the request info, and the configuration the
/// install saves. [pairingId] is 32 lowercase hex, one attempt at a time.
abstract interface class PhoneIdentityPlatform {
  bool get available;

  /// A new key for [pairingId]; its SEC1 uncompressed public point.
  Future<Uint8List> create(String pairingId);

  /// ECDSA-SHA256 over [info] (the request info Rust built); DER.
  Future<Uint8List> sign(String pairingId, Uint8List info);

  /// Sets the issued leaf beside the key and saves the provider
  /// configuration; returns it as `configuration` would.
  Future<ProviderConfiguration> install({
    required String pairingId,
    required Uint8List certificate,
    required Uint8List ca,
    required String endpoint,
    required String pin,
    required String label,
  });

  /// Deletes an attempt's key; a no-op for an attempt that is not open.
  Future<void> discard(String pairingId);

  /// The saved provider configuration (the provider channel's
  /// `configuration`), read before and after an install.
  Future<ProviderConfiguration> configuration();
}

final _pairingId = RegExp(r'^[0-9a-f]{32}$');

bool validPairingId(String value) => _pairingId.hasMatch(value);

/// The provider channel's `identity*` methods on Android and iOS.
class NativePhoneIdentityPlatform implements PhoneIdentityPlatform {
  NativePhoneIdentityPlatform({bool? mobile, MethodChannel? channel})
    : available = mobile ?? isMobileSystem(Platform.operatingSystem),
      _channel =
          channel ??
          const MethodChannel('dev.vaultwarden.companionSlice/provider');
  @override
  final bool available;
  final MethodChannel _channel;

  Future<Object?> _invoke(String method, Map<String, Object> arguments) async {
    if (!available) throw const PhoneIdentityRefusal('provider_unavailable');
    final id = arguments['pairingId'];
    if (id is! String || !validPairingId(id)) {
      throw const PhoneIdentityRefusal('provider_unavailable');
    }
    try {
      return await _channel.invokeMethod<Object?>(method, arguments);
    } on PlatformException catch (error) {
      throw PhoneIdentityRefusal(
        phoneIdentityCodes.contains(error.code)
            ? error.code
            : 'provider_unavailable',
      );
    } on MissingPluginException {
      throw const PhoneIdentityRefusal('provider_unavailable');
    }
  }

  /// A closed one-entry reply holding bytes.
  static Uint8List _bytes(
    Object? reply,
    String key,
    bool Function(Uint8List) valid,
  ) {
    if (reply is Map && reply.length == 1) {
      final value = reply[key];
      if (value is Uint8List && valid(value)) return value;
    }
    throw const PhoneIdentityRefusal('provider_unavailable');
  }

  @override
  Future<Uint8List> create(String pairingId) async => _bytes(
    await _invoke('identityCreate', {'pairingId': pairingId}),
    'publicKey',
    (key) => key.length == 65 && key[0] == 0x04,
  );

  @override
  Future<Uint8List> sign(String pairingId, Uint8List info) async => _bytes(
    await _invoke('identitySign', {'pairingId': pairingId, 'info': info}),
    'signature',
    (signature) =>
        signature.length >= 8 && signature.length <= 72 && signature[0] == 0x30,
  );

  @override
  Future<ProviderConfiguration> install({
    required String pairingId,
    required Uint8List certificate,
    required Uint8List ca,
    required String endpoint,
    required String pin,
    required String label,
  }) async {
    final reply = await _invoke('identityInstall', {
      'pairingId': pairingId,
      'certificate': certificate,
      'ca': ca,
      'endpoint': endpoint,
      'pin': pin,
      'label': label,
    });
    final ProviderConfiguration configuration;
    try {
      configuration = parseProviderConfiguration(reply);
    } on FormatException {
      throw const PhoneIdentityRefusal('provider_unavailable');
    }
    // The install saves a configuration with the route and pin it was given.
    // The fingerprint is not recomputed here (Dart has no runtime SHA-256);
    // both native sides check the saved identity's leaf is `certificate`.
    if (!configuration.configured ||
        configuration.pin != pin ||
        !sameProviderEndpoint(endpoint, configuration.endpoint)) {
      throw const PhoneIdentityRefusal('provider_unavailable');
    }
    return configuration;
  }

  @override
  Future<void> discard(String pairingId) async {
    final reply = await _invoke('identityDiscard', {'pairingId': pairingId});
    if (reply != null) throw const PhoneIdentityRefusal('provider_unavailable');
  }

  @override
  Future<ProviderConfiguration> configuration() async {
    if (!available) throw const PhoneIdentityRefusal('provider_unavailable');
    try {
      return parseProviderConfiguration(
        await _channel.invokeMethod<Object?>('configuration'),
      );
    } on PlatformException catch (error) {
      throw PhoneIdentityRefusal(
        phoneIdentityCodes.contains(error.code)
            ? error.code
            : 'provider_unavailable',
      );
    } on MissingPluginException {
      throw const PhoneIdentityRefusal('provider_unavailable');
    } on FormatException {
      throw const PhoneIdentityRefusal('provider_unavailable');
    }
  }
}
