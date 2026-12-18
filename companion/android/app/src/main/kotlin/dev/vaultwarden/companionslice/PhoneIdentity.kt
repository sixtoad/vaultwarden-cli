package dev.vaultwarden.companionslice

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/**
 * The phone's mTLS key generated in AndroidKeyStore for a pairing (design
 * §4.3): P-256, StrongBox else the TEE, a software key deleted and refused,
 * no user authentication. The private key never leaves the Keystore: Rust
 * builds the request info, this signs it, and the issued certificate is set
 * on the same entry, so `ClientIdentity.keyManager` and `FixedKeyManager`
 * use it unchanged. Every method runs off the main thread and throws
 * [SettingsException] with a closed code only.
 */
object PhoneIdentity {
    private const val PROVIDER = "AndroidKeyStore"
    private const val UNAVAILABLE = "provider_identity_unavailable"
    private const val UNSAFE = "provider_identity_unsafe"

    private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    /**
     * Generates the key at [alias]; returns its SEC1 uncompressed public point.
     * StrongBox first: a StrongBox that cannot generate the spec, or whose key
     * the policy refuses, gets one TEE try. Only a key the policy refuses on
     * the last try is `provider_identity_unsafe`; anything else is
     * `provider_identity_unavailable`. A refused key is never left behind.
     */
    fun create(alias: String): ByteArray {
        if (runCatching { keyStore().containsAlias(alias) }.getOrDefault(true)) throw SettingsException(UNAVAILABLE)
        for (spec in ClientIdentitySpec.preferred) {
            val generated = try {
                KeyPairGenerator.getInstance("EC", PROVIDER).apply { initialize(parameters(alias, spec)) }
                    .generateKeyPair()
                true
            } catch (_: Exception) {
                // StrongBoxUnavailableException, or a StrongBox that refuses the digests.
                false
            }
            if (!generated) {
                discard(alias)
                if (spec.strongBox) continue
                throw SettingsException(UNAVAILABLE)
            }
            val admitted = try {
                admittedPoint(alias)
            } catch (_: Exception) {
                discard(alias)
                throw SettingsException(UNAVAILABLE)
            }
            if (admitted != null) return admitted
            // Never leave a key that does not meet the policy behind.
            discard(alias)
            if (!spec.strongBox) throw SettingsException(UNSAFE)
        }
        throw SettingsException(UNAVAILABLE)
    }

    /** The public point of the key at [alias]; null when the policy refuses it, a throw when it cannot be read. */
    private fun admittedPoint(alias: String): ByteArray? {
        val entry = keyStore().getEntry(alias, null) as KeyStore.PrivateKeyEntry
        if (!ClientIdentityPolicy.admits(facts(entry.privateKey))) return null
        return SignatureEncoding.sec1(entry.certificate.publicKey as ECPublicKey) ?: throw IllegalStateException()
    }

    fun parameters(alias: String, spec: ClientIdentitySpec): KeyGenParameterSpec {
        val builder = KeyGenParameterSpec.Builder(alias, spec.purposes)
        spec.applyTo(object : KeyGenTarget {
            override fun curve(name: String) {
                builder.setAlgorithmParameterSpec(ECGenParameterSpec(name))
            }
            override fun digests(values: List<String>) {
                builder.setDigests(*values.toTypedArray())
            }
            override fun userAuthenticationRequired(required: Boolean) {
                builder.setUserAuthenticationRequired(required)
            }
            override fun strongBox(backed: Boolean) {
                builder.setIsStrongBoxBacked(backed)
            }
        })
        return builder.build()
    }

    fun facts(key: PrivateKey): ClientIdentityFacts {
        val info = KeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java)
        val level = if (android.os.Build.VERSION.SDK_INT >= 31) {
            // UNKNOWN_SECURE (-1) and UNKNOWN (-2) pass through and are refused by the policy.
            info.securityLevel
        } else {
            @Suppress("DEPRECATION")
            if (info.isInsideSecureHardware) KeyProps.SECURITY_LEVEL_TRUSTED_ENVIRONMENT else KeyProps.SECURITY_LEVEL_SOFTWARE
        }
        return ClientIdentityFacts(level, info.origin, info.purposes, info.keySize, info.isUserAuthenticationRequired)
    }

    private fun admitted(alias: String): KeyStore.PrivateKeyEntry {
        val entry = try { keyStore().getEntry(alias, null) as? KeyStore.PrivateKeyEntry } catch (_: Exception) { null }
            ?: throw SettingsException(UNAVAILABLE)
        val facts = try { facts(entry.privateKey) } catch (_: Exception) { throw SettingsException(UNAVAILABLE) }
        if (!ClientIdentityPolicy.admits(facts)) throw SettingsException(UNSAFE)
        return entry
    }

    /** ECDSA with SHA-256 over [info] (the request info); the DER signature as made. */
    fun sign(alias: String, info: ByteArray): ByteArray {
        val entry = admitted(alias)
        return try {
            Signature.getInstance("SHA256withECDSA").run {
                initSign(entry.privateKey)
                update(info)
                sign()
            }
        } catch (_: Exception) {
            throw SettingsException(UNAVAILABLE)
        }
    }

    /**
     * Sets the issued leaf on the key's entry; it must certify exactly this
     * key. Returns its SHA-256. The issuer is not checked here: the leaf comes
     * from the provider's companion CA, which the phone does not hold (`ca` is
     * the provider's server CA); the provider checks it at every handshake.
     */
    fun install(alias: String, der: ByteArray): String {
        val entry = admitted(alias)
        val issued = try {
            CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate
        } catch (_: Exception) {
            throw SettingsException(UNAVAILABLE)
        }
        val certified = (issued.publicKey as? ECPublicKey)?.let(SignatureEncoding::sec1)
        val own = (entry.certificate?.publicKey as? ECPublicKey)?.let(SignatureEncoding::sec1)
        if (certified == null || own == null || !certified.contentEquals(own) || !issued.encoded.contentEquals(der)) {
            throw SettingsException(UNAVAILABLE)
        }
        try {
            keyStore().setKeyEntry(alias, entry.privateKey, null, arrayOf(issued))
        } catch (_: Exception) {
            throw SettingsException(UNAVAILABLE)
        }
        val fingerprint = Wire.hex(Wire.sha256(der))
        if (ClientIdentity.fingerprint(alias) != fingerprint) throw SettingsException(UNAVAILABLE)
        return fingerprint
    }

    /** Removes an abandoned attempt's key; only generated aliases. */
    fun discard(alias: String) {
        if (!alias.startsWith(ClientIdentity.ALIAS_PREFIX)) return
        runCatching { keyStore().deleteEntry(alias) }
    }
}
