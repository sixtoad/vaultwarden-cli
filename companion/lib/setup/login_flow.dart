import 'platform.dart';

/// Step 2 (design §8, §3.10 D1): the Rust core builds each request and reads
/// each reply (the Argon2id refusal, the KDF, the keys); the platform only
/// carries the bytes over HTTPS. A failed login is forgotten by the core.
Future<void> signInToVaultwarden(
  SetupHelperPlatform helper,
  SetupCore core,
  String server,
  String email,
  String clientId,
  String clientSecret,
) async {
  try {
    final token = await core.loginBegin(
      server.trim(),
      email.trim(),
      clientId.trim(),
      clientSecret,
    );
    final profile = await core.loginToken(await helper.fetch(token));
    await core.loginProfile(await helper.fetch(profile));
  } on SetupRefusal {
    await core.discard();
    rethrow;
  } catch (_) {
    await core.discard();
    throw const SetupRefusal('internal');
  }
}
