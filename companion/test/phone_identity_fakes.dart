import 'package:companion_slice/platform/phone_identity.dart';
import 'package:companion_slice/platform/provider.dart';
import 'package:companion_slice/provider/phone_identity_request.dart';
import 'package:flutter/foundation.dart' show listEquals;
import 'package:flutter/services.dart';

import 'p256_test_key.dart';

bool containsBytes(List<int> haystack, List<int> needle) {
  for (var i = 0; i + needle.length <= haystack.length; i++) {
    if (listEquals(haystack.sublist(i, i + needle.length), needle)) return true;
  }
  return false;
}

class FakeIdentity implements PhoneIdentityPlatform {
  FakeIdentity(
    this.key, {
    this.failCreate = false,
    this.failSign = false,
    this.failInstall = false,
    this.saveThenFail = false,
    this.failDiscard = false,
    this.failReads = const {},
    ProviderConfiguration? saved,
  }) : saved = saved ?? const ProviderConfiguration(configured: false);
  final TestP256Key key;
  final bool failCreate, failSign, failInstall;

  /// The install saves its configuration, then its read-back fails.
  final bool saveThenFail;
  bool failDiscard;

  /// Which `configuration` reads fail (0 the first).
  final Set<int> failReads;
  ProviderConfiguration saved;
  var _reads = 0;
  final calls = <String>[];
  Uint8List? signed, signature;
  Map<String, String>? installed;

  @override
  bool get available => true;

  @override
  Future<Uint8List> create(String pairingId) async {
    calls.add('create');
    if (failCreate) {
      throw const PhoneIdentityRefusal('provider_identity_unsafe');
    }
    return key.publicKey;
  }

  @override
  Future<Uint8List> sign(String pairingId, Uint8List info) async {
    calls.add('sign');
    if (failSign) {
      throw const PhoneIdentityRefusal('provider_identity_unavailable');
    }
    signed = info;
    return signature = key.sign(info);
  }

  @override
  Future<ProviderConfiguration> install({
    required String pairingId,
    required Uint8List certificate,
    required Uint8List ca,
    required String endpoint,
    required String pin,
    required String label,
  }) async {
    calls.add('install');
    if (failInstall) {
      throw const PhoneIdentityRefusal('provider_identity_unavailable');
    }
    installed = {'endpoint': endpoint, 'pin': pin, 'label': label};
    saved = ProviderConfiguration(
      configured: true,
      endpoint: '${Uri.parse(endpoint).origin}/v1/companion',
      pin: pin,
      fingerprint: 'b' * 64,
    );
    if (saveThenFail) {
      throw const PhoneIdentityRefusal('provider_configuration_unreadable');
    }
    return saved;
  }

  @override
  Future<void> discard(String pairingId) async {
    calls.add('discard');
    if (failDiscard) throw const PhoneIdentityRefusal('provider_unavailable');
  }

  @override
  Future<ProviderConfiguration> configuration() async {
    calls.add('configuration');
    if (failReads.contains(_reads++)) {
      throw const PhoneIdentityRefusal('provider_configuration_unreadable');
    }
    return saved;
  }
}

class RecordingCore implements CsrCore {
  RecordingCore({this.fail = ''});
  final String fail;
  final calls = <String>[];
  Uint8List? publicKey, info, signature;
  String? label;

  @override
  Future<Uint8List> csrInfo(Uint8List publicKey, String label) async {
    calls.add('info');
    if (fail == 'info') throw StateError('label');
    this.publicKey = publicKey;
    this.label = label;
    return info = Uint8List.fromList([0x30, 1, 0]);
  }

  @override
  Future<Uint8List> csrAssemble(Uint8List info, Uint8List signature) async {
    calls.add('assemble');
    if (fail == 'assemble') throw StateError('signature');
    this.signature = signature;
    return Uint8List.fromList([0x30, 0]);
  }
}
