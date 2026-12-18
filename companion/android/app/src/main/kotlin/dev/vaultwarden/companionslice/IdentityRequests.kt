package dev.vaultwarden.companionslice

/**
 * The closed argument schemas of the provider channel's `identity*` methods
 * (design §4.3). Anything else is refused before the Keystore is touched.
 */
object IdentityRequests {
    const val MAX_INFO = 4096
    const val MAX_CERTIFICATE = 16_384
    const val MAX_CA = 65_536

    class Sign(val pairingId: String, val info: ByteArray)
    class Install(val pairingId: String, val certificate: ByteArray, val ca: ByteArray,
                  val endpoint: String, val pin: String, val label: String)

    /** A pairing attempt's id: 128 bits as 32 lowercase hex, chosen by Dart. */
    fun validPairingId(value: String): Boolean = Wire.validHex(value, 32)

    /** The provider label rule (`companion/rust/src/setup/csr.rs` `valid_label`). */
    fun validLabel(value: String): Boolean =
        value.length in 1..64 && value.all { it in ' '..'~' } && !value.startsWith(' ') && !value.endsWith(' ')

    /** `identityCreate` and `identityDiscard`: exactly `{pairingId}`. */
    fun pairingId(arguments: Any?): String? {
        val args = arguments as? Map<*, *> ?: return null
        if (args.keys != setOf("pairingId")) return null
        return (args["pairingId"] as? String)?.takeIf(::validPairingId)
    }

    /** `identitySign`: exactly `{pairingId, info}`; the info is a DER SEQUENCE. */
    fun sign(arguments: Any?): Sign? {
        val args = arguments as? Map<*, *> ?: return null
        if (args.keys != setOf("pairingId", "info")) return null
        val id = (args["pairingId"] as? String)?.takeIf(::validPairingId) ?: return null
        val info = args["info"] as? ByteArray ?: return null
        if (info.isEmpty() || info.size > MAX_INFO || info[0] != 0x30.toByte()) return null
        return Sign(id, info)
    }

    /** `identityInstall`: exactly `{pairingId, certificate, ca, endpoint, pin, label}`. */
    fun install(arguments: Any?): Install? {
        val args = arguments as? Map<*, *> ?: return null
        if (args.keys != setOf("pairingId", "certificate", "ca", "endpoint", "pin", "label")) return null
        val id = (args["pairingId"] as? String)?.takeIf(::validPairingId) ?: return null
        val certificate = (args["certificate"] as? ByteArray)?.takeIf { it.isNotEmpty() && it.size <= MAX_CERTIFICATE } ?: return null
        val ca = (args["ca"] as? ByteArray)?.takeIf { it.isNotEmpty() && it.size <= MAX_CA } ?: return null
        val endpoint = (args["endpoint"] as? String)?.takeIf { it.length <= 2048 } ?: return null
        val pin = (args["pin"] as? String)?.takeIf { Wire.validHex(it, 64) } ?: return null
        val label = (args["label"] as? String)?.takeIf(::validLabel) ?: return null
        return Install(id, certificate, ca, endpoint, pin, label)
    }
}

/**
 * The one pairing identity in progress: its pairing id, Keystore alias and
 * whether a call on it is in flight. Main thread only. One attempt at a time;
 * held in memory only: a key whose process died before `identityInstall` is
 * left for the reinstall/orphan sweep (design §10, M3).
 *
 * Lifecycle (`docs/mobile-clients.md`): `identityCreate` opens the attempt
 * busy; a failed create ends it, a successful one leaves it idle. Sign and
 * install [claim] it for their call. An install ends it as soon as the
 * configuration naming its key is saved. `identityDiscard` is refused while a
 * call is in flight, so it can never delete a key an install is saving.
 */
class PendingIdentity {
    private var pairingId: String? = null
    private var alias: String? = null
    private var busy = false

    /** Opens [id] for [newAlias], busy until the create returns; false while another attempt is open. */
    fun begin(id: String, newAlias: String): Boolean {
        if (pairingId != null) return false
        pairingId = id
        alias = newAlias
        busy = true
        return true
    }

    /** The alias of the open, idle attempt [id], now busy; null otherwise. */
    fun claim(id: String): String? {
        if (id != pairingId || busy) return null
        busy = true
        return alias
    }

    /** A call on [heldAlias] returned; the attempt, if it is still that one, is idle again. */
    fun release(heldAlias: String) {
        if (heldAlias == alias) busy = false
    }

    /** Ends the attempt only if it still holds [heldAlias] (a failed create, a saved install). */
    fun end(heldAlias: String): Boolean {
        if (heldAlias != alias) return false
        clear()
        return true
    }

    fun isBusy(id: String): Boolean = id == pairingId && busy

    /** `identityDiscard`: ends the idle attempt [id], returning the alias to delete; null when [id] is not open or busy. */
    fun discard(id: String): String? {
        if (id != pairingId || busy) return null
        val ended = alias
        clear()
        return ended
    }

    private fun clear() {
        pairingId = null
        alias = null
        busy = false
    }
}
