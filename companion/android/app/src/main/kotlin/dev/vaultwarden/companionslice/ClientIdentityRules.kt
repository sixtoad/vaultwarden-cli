package dev.vaultwarden.companionslice

/**
 * The phone's own mTLS key (pairing, `docs/design/mobile-guided-pairing.md`
 * §4.3), kept free of android.* so JVM unit tests pin it. `PhoneIdentity`
 * maps [ClientIdentitySpec] onto a `KeyGenParameterSpec` and reads the key
 * back into [ClientIdentityFacts]; a key [ClientIdentityPolicy.admits]
 * refuses is deleted and the call fails with `provider_identity_unsafe`.
 *
 * Unlike the approval key, this key has no user authentication: it is the
 * transport credential, not an approval factor (as the PKCS#12 import,
 * `ClientIdentity`).
 */
data class ClientIdentitySpec(
    val curve: String = "secp256r1",
    val purposes: Int = KeyProps.PURPOSE_SIGN,
    // TLS client authentication through the Keystore provider signs a digest
    // the stack computed (NONE); the CSR is signed with SHA-256. Whether
    // StrongBox accepts NONE is unverified on a device: a refusal falls back
    // to the TEE, and the level check below still applies.
    val digests: List<String> = listOf(DIGEST_NONE, DIGEST_SHA256),
    val userAuthenticationRequired: Boolean = false,
    val strongBox: Boolean,
) {
    companion object {
        /** `KeyProperties.DIGEST_*` values (pinned by `ClientIdentityRulesTest`). */
        const val DIGEST_NONE = "NONE"
        const val DIGEST_SHA256 = "SHA-256"

        /** StrongBox first; the TEE only when StrongBox is absent or refuses the spec. */
        val preferred = listOf(ClientIdentitySpec(strongBox = true), ClientIdentitySpec(strongBox = false))
    }
}

/** What `KeyInfo` reports for the generated key. */
data class ClientIdentityFacts(
    val securityLevel: Int,
    val origin: Int,
    val purposes: Int,
    val keySize: Int,
    val userAuthenticationRequired: Boolean,
)

object ClientIdentityPolicy {
    /** Only a generated, hardware-backed (StrongBox or TEE) P-256 signing key. */
    fun admits(facts: ClientIdentityFacts): Boolean =
        (facts.securityLevel == KeyProps.SECURITY_LEVEL_STRONGBOX ||
            facts.securityLevel == KeyProps.SECURITY_LEVEL_TRUSTED_ENVIRONMENT) &&
            facts.origin == KeyProps.ORIGIN_GENERATED &&
            facts.purposes == KeyProps.PURPOSE_SIGN &&
            facts.keySize == 256 &&
            !facts.userAuthenticationRequired

    /** A generated alias: the shared prefix and 128 random bits (32 lowercase hex). */
    fun alias(random: ByteArray): String {
        require(random.size == 16)
        return ClientIdentity.ALIAS_PREFIX + Wire.hex(random)
    }
}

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
 * The one pairing identity in progress: its pairing id and Keystore alias.
 * One at a time; Dart discards an attempt before starting another. Held in
 * memory only: a key whose process died before `identityInstall` is left
 * for the reinstall/orphan sweep (design §10, M3).
 */
class PendingIdentity {
    private var pairingId: String? = null
    private var alias: String? = null

    /** Reserves [id] for [newAlias]; false while another attempt is open. */
    fun begin(id: String, newAlias: String): Boolean {
        if (pairingId != null) return false
        pairingId = id
        alias = newAlias
        return true
    }

    fun alias(id: String): String? = if (id == pairingId) alias else null

    /** Ends the attempt [id] and returns its alias (null when it was not open). */
    fun end(id: String): String? {
        if (id != pairingId) return null
        val ended = alias
        pairingId = null
        alias = null
        return ended
    }
}
