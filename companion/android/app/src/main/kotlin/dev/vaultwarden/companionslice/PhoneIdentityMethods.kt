package dev.vaultwarden.companionslice

import android.os.Handler
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.security.SecureRandom
import java.util.concurrent.Executor

/**
 * The provider channel's pairing identity methods (design §4.3,
 * `docs/mobile-clients.md`): a Keystore key per pairing, its request info
 * signed natively, the issued leaf set on the same entry. Called on the main
 * thread by `ProviderChannel`; Keystore and file work runs on [worker]. The
 * attempt lifecycle is [PendingIdentity]'s.
 */
class PhoneIdentityMethods(
    private val settings: ProviderSettings,
    private val worker: Executor,
    private val main: Handler,
    private val host: Host,
) {
    /** What the identity methods share with `setup` and `send`. */
    interface Host {
        val foreground: Boolean
        /** No `setup`, `send` or install in flight. */
        val idle: Boolean
        fun hold()
        fun release()
        fun fail(result: MethodChannel.Result, error: Throwable?)
    }

    private companion object {
        /** The provider CA, endpoint or pin is not acceptable (`docs/mobile-clients.md`). */
        const val CONFIGURATION_INVALID = "provider_configuration_invalid"
    }

    private val pairing = PendingIdentity()
    private val random = SecureRandom()

    fun create(call: MethodCall, result: MethodChannel.Result) {
        val id = IdentityRequests.pairingId(call.arguments) ?: return host.fail(result, null)
        // As `setup`, before any side effect: foreground, nothing in flight, no
        // unresolved request (an install could not save over it).
        if (!host.foreground || !host.idle || settings.hasPending()) return host.fail(result, null)
        val alias = ClientIdentityPolicy.alias(ByteArray(16).also { random.nextBytes(it) })
        if (!pairing.begin(id, alias)) return host.fail(result, null)
        worker.execute {
            val outcome = runCatching { PhoneIdentity.create(alias) }
            main.post {
                outcome.fold({
                    pairing.release(alias)
                    result.success(mapOf("publicKey" to it))
                }, {
                    // A failed create left no key; end the attempt only if it is still this one.
                    pairing.end(alias)
                    host.fail(result, it)
                })
            }
        }
    }

    fun sign(call: MethodCall, result: MethodChannel.Result) {
        val request = IdentityRequests.sign(call.arguments) ?: return host.fail(result, null)
        val alias = pairing.claim(request.pairingId) ?: return host.fail(result, null)
        worker.execute {
            val outcome = runCatching { PhoneIdentity.sign(alias, request.info) }
            main.post {
                pairing.release(alias)
                outcome.fold({ result.success(mapOf("signature" to it)) }, { host.fail(result, it) })
            }
        }
    }

    fun install(call: MethodCall, result: MethodChannel.Result) {
        val request = IdentityRequests.install(call.arguments) ?: return host.fail(result, null)
        val endpoint = ProviderRules.endpoint(request.endpoint)
            ?: return host.fail(result, SettingsException(CONFIGURATION_INVALID))
        if (!host.idle) return host.fail(result, null)
        val alias = pairing.claim(request.pairingId) ?: return host.fail(result, null)
        host.hold()
        worker.execute {
            val outcome = runCatching {
                // Validate routing and trust before the key entry changes.
                try {
                    PinnedTrustManager(PinnedTrustManager.certificate(request.ca), request.pin)
                } catch (_: Exception) {
                    throw SettingsException(CONFIGURATION_INVALID)
                }
                if (settings.hasPending()) throw SettingsException("provider_unavailable")
                PhoneIdentity.install(alias, request.certificate)
                // The label is validated here and stored with the entry from M2 (providers-v2.json).
                settings.save(ProviderSettings.Saved(endpoint, request.ca, request.pin, alias, RecoveryState()))
                // The saved configuration names this key: close the attempt now, so a
                // later failure (the metadata read) can never lead to its deletion.
                main.post { pairing.end(alias) }
                settings.metadata()
            }
            main.post {
                host.release()
                pairing.release(alias) // a no-op once the save ended the attempt
                outcome.fold({ result.success(it) }, { host.fail(result, it) })
            }
        }
    }

    fun discard(call: MethodCall, result: MethodChannel.Result) {
        val id = IdentityRequests.pairingId(call.arguments) ?: return host.fail(result, null)
        // A create, sign or install for this attempt is in flight (an install may be
        // saving its key): refuse; Dart discards after the call returns.
        if (pairing.isBusy(id)) return host.fail(result, null)
        val alias = pairing.discard(id) ?: return result.success(null)
        worker.execute {
            PhoneIdentity.discard(alias)
            main.post { result.success(null) }
        }
    }
}
