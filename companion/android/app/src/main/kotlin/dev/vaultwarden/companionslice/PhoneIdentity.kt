package dev.vaultwarden.companionslice

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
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

    /** Generates the key at [alias]; returns its SEC1 uncompressed public point. */
    fun create(alias: String): ByteArray {
        val store = keyStore()
        if (store.containsAlias(alias)) throw SettingsException(UNAVAILABLE)
        var generated = false
        for (spec in ClientIdentitySpec.preferred) {
            try {
                KeyPairGenerator.getInstance("EC", PROVIDER).apply { initialize(parameters(alias, spec)) }
                    .generateKeyPair()
                generated = true
                break
            } catch (_: ProviderException) {
                // StrongBoxUnavailableException is one; a StrongBox that refuses
                // the digests may report another. Only StrongBox falls back.
                runCatching { keyStore().deleteEntry(alias) }
                if (!spec.strongBox) throw SettingsException(UNAVAILABLE)
            } catch (_: Exception) {
                runCatching { keyStore().deleteEntry(alias) }
                throw SettingsException(UNAVAILABLE)
            }
        }
        if (!generated) throw SettingsException(UNAVAILABLE)
        val point = try {
            val entry = keyStore().getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            if (entry == null || !ClientIdentityPolicy.admits(facts(entry.privateKey))) null
            else (entry.certificate?.publicKey as? ECPublicKey)?.let(SignatureEncoding::sec1)
        } catch (_: Exception) {
            null
        }
        if (point == null) {
            // Never leave a key that does not meet the policy behind.
            runCatching { keyStore().deleteEntry(alias) }
            throw SettingsException(UNSAFE)
        }
        return point
    }

    fun parameters(alias: String, spec: ClientIdentitySpec): KeyGenParameterSpec =
        KeyGenParameterSpec.Builder(alias, spec.purposes)
            .setAlgorithmParameterSpec(ECGenParameterSpec(spec.curve))
            .setDigests(*spec.digests.toTypedArray())
            .setUserAuthenticationRequired(spec.userAuthenticationRequired)
            .setIsStrongBoxBacked(spec.strongBox)
            .build()

    fun facts(key: PrivateKey): ClientIdentityFacts {
        val info = KeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java)
        val level = if (android.os.Build.VERSION.SDK_INT >= 31) {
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
        if (!ClientIdentityPolicy.admits(facts(entry.privateKey))) throw SettingsException(UNSAFE)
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

    /** Sets the issued leaf on the key's entry; it must certify exactly this key. Returns its SHA-256. */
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
