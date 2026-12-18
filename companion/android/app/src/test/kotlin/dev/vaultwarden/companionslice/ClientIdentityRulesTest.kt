package dev.vaultwarden.companionslice

import android.security.keystore.KeyProperties
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The pairing identity's key policy and closed method schemas (design §4.3, §8.1). */
class ClientIdentityRulesTest {
    private val good = ClientIdentityFacts(
        securityLevel = KeyProps.SECURITY_LEVEL_STRONGBOX,
        origin = KeyProps.ORIGIN_GENERATED,
        purposes = KeyProps.PURPOSE_SIGN,
        keySize = 256,
        userAuthenticationRequired = false,
    )
    private val id = "0123456789abcdef0123456789abcdef"

    @Test fun digestsAreTheAndroidOnes() {
        assertEquals(KeyProperties.DIGEST_NONE, ClientIdentitySpec.DIGEST_NONE)
        assertEquals(KeyProperties.DIGEST_SHA256, ClientIdentitySpec.DIGEST_SHA256)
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
            good.copy(securityLevel = -2), // unknown secure
            good.copy(securityLevel = -1), // unknown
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

    @Test fun createAndDiscardTakeExactlyAPairingId() {
        assertEquals(id, IdentityRequests.pairingId(mapOf("pairingId" to id)))
        assertNull(IdentityRequests.pairingId(mapOf("pairingId" to id, "extra" to 1)))
        assertNull(IdentityRequests.pairingId(mapOf("pairingId" to id.uppercase())))
        assertNull(IdentityRequests.pairingId(mapOf("pairingId" to id.dropLast(1))))
        assertNull(IdentityRequests.pairingId(mapOf("pairingId" to 7)))
        assertNull(IdentityRequests.pairingId(id))
        assertNull(IdentityRequests.pairingId(null))
    }

    @Test fun signTakesExactlyAPairingIdAndADerInfo() {
        val info = byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x00)
        assertNotNull(IdentityRequests.sign(mapOf("pairingId" to id, "info" to info)))
        assertNull(IdentityRequests.sign(mapOf("pairingId" to id, "info" to info, "label" to "x")))
        assertNull(IdentityRequests.sign(mapOf("pairingId" to id, "info" to ByteArray(0))))
        assertNull(IdentityRequests.sign(mapOf("pairingId" to id, "info" to byteArrayOf(0x31, 0))))
        assertNull(IdentityRequests.sign(mapOf("pairingId" to id, "info" to ByteArray(4097) { 0x30 })))
        assertNull(IdentityRequests.sign(mapOf("pairingId" to id, "info" to "MAMCAQA=")))
    }

    @Test fun installTakesExactlyItsSixArguments() {
        val args = mapOf(
            "pairingId" to id, "certificate" to byteArrayOf(0x30), "ca" to byteArrayOf(0x30),
            "endpoint" to "https://192.168.1.10:8443", "pin" to "a".repeat(64), "label" to "Linux laptop",
        )
        val parsed = IdentityRequests.install(args)!!
        assertEquals("Linux laptop", parsed.label)
        assertNull(IdentityRequests.install(args - "label"))
        assertNull(IdentityRequests.install(args + ("passphrase" to "x")))
        assertNull(IdentityRequests.install(args + ("pin" to "A".repeat(64))))
        assertNull(IdentityRequests.install(args + ("certificate" to ByteArray(0))))
        assertNull(IdentityRequests.install(args + ("certificate" to ByteArray(16_385))))
        assertNull(IdentityRequests.install(args + ("ca" to ByteArray(65_537))))
        assertNull(IdentityRequests.install(args + ("endpoint" to "https://" + "a".repeat(2048))))
        for (label in listOf("", " lead", "trail ", "L".repeat(65), "tab\t", "café")) {
            assertNull(label, IdentityRequests.install(args + ("label" to label)))
        }
        assertNotNull(IdentityRequests.install(args + ("label" to "L".repeat(64))))
    }

    @Test fun oneAttemptAtATime() {
        val pending = PendingIdentity()
        assertTrue(pending.begin(id, "a"))
        assertFalse(pending.begin("f".repeat(32), "b"))
        assertNull(pending.alias("f".repeat(32)))
        assertEquals("a", pending.alias(id))
        assertNull(pending.end("f".repeat(32)))
        assertEquals("a", pending.end(id))
        assertNull(pending.alias(id))
        assertNull(pending.end(id))
        assertTrue(pending.begin("f".repeat(32), "b"))
    }
}
