package dev.vaultwarden.companionslice

import android.security.keystore.KeyProperties
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The pairing identity's key spec and policy (design §4.3, §8.1). */
class ClientIdentityRulesTest {
    private val good = ClientIdentityFacts(
        securityLevel = KeyProps.SECURITY_LEVEL_STRONGBOX,
        origin = KeyProps.ORIGIN_GENERATED,
        purposes = KeyProps.PURPOSE_SIGN,
        keySize = 256,
        userAuthenticationRequired = false,
    )

    @Test fun digestsAndLevelsAreTheAndroidOnes() {
        assertEquals(KeyProperties.DIGEST_NONE, ClientIdentitySpec.DIGEST_NONE)
        assertEquals(KeyProperties.DIGEST_SHA256, ClientIdentitySpec.DIGEST_SHA256)
        assertEquals(KeyProperties.SECURITY_LEVEL_UNKNOWN, KeyProps.SECURITY_LEVEL_UNKNOWN)
        assertEquals(KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE, KeyProps.SECURITY_LEVEL_UNKNOWN_SECURE)
    }

    /** Records what `PhoneIdentity.parameters` sets on the real `KeyGenParameterSpec.Builder`. */
    private class RecordingTarget : KeyGenTarget {
        val calls = mutableListOf<Pair<String, Any>>()
        override fun curve(name: String) { calls += "curve" to name }
        override fun digests(values: List<String>) { calls += "digests" to values }
        override fun userAuthenticationRequired(required: Boolean) { calls += "userAuthenticationRequired" to required }
        override fun strongBox(backed: Boolean) { calls += "strongBox" to backed }
    }

    @Test fun theBuilderGetsNoUserAuthenticationAndTheTlsDigests() {
        for ((spec, strongBox) in ClientIdentitySpec.preferred.zip(listOf(true, false))) {
            val target = RecordingTarget()
            spec.applyTo(target)
            assertEquals(
                listOf(
                    "curve" to "secp256r1",
                    "digests" to listOf(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256),
                    "userAuthenticationRequired" to false,
                    "strongBox" to strongBox,
                ),
                target.calls,
            )
        }
        // A spec that asked for user authentication would reach the builder as such.
        val target = RecordingTarget()
        ClientIdentitySpec(strongBox = false, userAuthenticationRequired = true).applyTo(target)
        assertTrue(target.calls.contains("userAuthenticationRequired" to true))
    }

    @Test fun theSpecIsStrongBoxThenTeeWithoutUserAuthentication() {
        val specs = ClientIdentitySpec.preferred
        assertEquals(listOf(true, false), specs.map { it.strongBox })
        for (spec in specs) {
            assertEquals("secp256r1", spec.curve)
            assertEquals(KeyProps.PURPOSE_SIGN, spec.purposes)
            assertFalse("the mTLS key is not an approval factor", spec.userAuthenticationRequired)
            assertEquals(listOf("NONE", "SHA-256"), spec.digests)
        }
    }

    @Test fun onlyAGeneratedHardwareKeyIsAdmitted() {
        assertTrue(ClientIdentityPolicy.admits(good))
        assertTrue(ClientIdentityPolicy.admits(good.copy(securityLevel = KeyProps.SECURITY_LEVEL_TRUSTED_ENVIRONMENT)))
        val refused = listOf(
            good.copy(securityLevel = KeyProps.SECURITY_LEVEL_SOFTWARE),
            good.copy(securityLevel = KeyProps.SECURITY_LEVEL_UNKNOWN), // -2
            good.copy(securityLevel = KeyProps.SECURITY_LEVEL_UNKNOWN_SECURE), // -1: secure, but which hardware is unknown
            good.copy(origin = 2), // imported
            good.copy(purposes = KeyProps.PURPOSE_SIGN or 8),
            good.copy(keySize = 384),
            good.copy(userAuthenticationRequired = true),
        )
        refused.forEach { assertFalse(it.toString(), ClientIdentityPolicy.admits(it)) }
    }

    @Test fun generatedAliasesAreRandomAndDistinctFromImportedOnes() {
        val alias = ClientIdentityPolicy.alias(ByteArray(16) { it.toByte() })
        assertEquals(ClientIdentity.ALIAS_PREFIX + "000102030405060708090a0b0c0d0e0f", alias)
        assertTrue(alias.startsWith("dev.vaultwarden.companion.client-identity."))
        // A PKCS#12 import's alias ends in a 64-hex fingerprint; a generated one in 32 hex.
        assertEquals(32, alias.length - ClientIdentity.ALIAS_PREFIX.length)
        assertTrue(runCatching { ClientIdentityPolicy.alias(ByteArray(15)) }.isFailure)
    }
}
