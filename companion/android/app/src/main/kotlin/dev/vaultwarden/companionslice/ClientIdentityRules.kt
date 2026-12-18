package dev.vaultwarden.companionslice

/**
 * The phone's own mTLS key (pairing, `docs/design/mobile-guided-pairing.md`
 * §4.3), kept free of android.* so JVM unit tests pin it. `PhoneIdentity`
 * maps [ClientIdentitySpec] onto a `KeyGenParameterSpec` (through
 * [ClientIdentitySpec.applyTo]) and reads the key back into
 * [ClientIdentityFacts]; a key [ClientIdentityPolicy.admits] refuses is
 * deleted and the call fails with `provider_identity_unsafe`.
 *
 * Unlike the approval key, this key has no user authentication: it is the
 * transport credential, not an approval factor (as the PKCS#12 import,
 * `ClientIdentity`).
 */
data class ClientIdentitySpec(
    val curve: String = "secp256r1",
    val purposes: Int = KeyProps.PURPOSE_SIGN,
    // TLS client authentication through the Keystore provider signs a digest
    // the stack computed (Conscrypt's NONEwithECDSA upcall), so NONE stays;
    // the CSR is signed with SHA-256. Whether StrongBox accepts NONE is UV
    // (design §10.1): a refusal falls back to the TEE, and the level check
    // below still applies.
    val digests: List<String> = listOf(DIGEST_NONE, DIGEST_SHA256),
    val userAuthenticationRequired: Boolean = false,
    val strongBox: Boolean,
) {
    /** The `KeyGenParameterSpec.Builder` calls this spec makes, in order. */
    fun applyTo(target: KeyGenTarget) {
        target.curve(curve)
        target.digests(digests)
        target.userAuthenticationRequired(userAuthenticationRequired)
        target.strongBox(strongBox)
    }

    companion object {
        /** `KeyProperties.DIGEST_*` values (pinned by `ClientIdentityRulesTest`). */
        const val DIGEST_NONE = "NONE"
        const val DIGEST_SHA256 = "SHA-256"

        /** StrongBox first; the TEE when StrongBox is absent, refuses the spec or its key is refused. */
        val preferred = listOf(ClientIdentitySpec(strongBox = true), ClientIdentitySpec(strongBox = false))
    }
}

/** The builder setters [ClientIdentitySpec.applyTo] drives (a recording fake in tests). */
interface KeyGenTarget {
    fun curve(name: String)
    fun digests(values: List<String>)
    fun userAuthenticationRequired(required: Boolean)
    fun strongBox(backed: Boolean)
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
    /**
     * Only a generated, hardware-backed (StrongBox or TEE) P-256 signing key.
     * `SECURITY_LEVEL_UNKNOWN_SECURE` (-1) and `SECURITY_LEVEL_UNKNOWN` (-2)
     * are refused: neither shows which secure hardware holds the key.
     */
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
