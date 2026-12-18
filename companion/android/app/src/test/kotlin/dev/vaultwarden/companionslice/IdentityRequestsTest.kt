package dev.vaultwarden.companionslice

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The pairing identity's closed method schemas and attempt lifecycle (design §4.3, §8.1). */
class IdentityRequestsTest {
    private val id = "0123456789abcdef0123456789abcdef"
    private val other = "f".repeat(32)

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
        assertFalse(pending.begin(other, "b"))
        pending.release("a")
        assertNull(pending.claim(other))
        assertNull(pending.discard(other))
        assertEquals("a", pending.discard(id))
        assertNull(pending.claim(id))
        assertNull(pending.discard(id))
        assertTrue(pending.begin(other, "b"))
    }

    @Test fun aCallInFlightBlocksDiscardAndOtherCalls() {
        val pending = PendingIdentity()
        assertTrue(pending.begin(id, "a"))
        // The create is in flight.
        assertTrue(pending.isBusy(id))
        assertNull(pending.discard(id))
        assertNull(pending.claim(id))
        pending.release("a")
        assertFalse(pending.isBusy(id))
        // Sign or install in flight.
        assertEquals("a", pending.claim(id))
        assertTrue(pending.isBusy(id))
        assertNull(pending.discard(id))
        assertNull(pending.claim(id))
        pending.release("a")
        assertEquals("a", pending.discard(id))
    }

    @Test fun aSavedInstallClosesTheAttemptSoDiscardDeletesNothing() {
        val pending = PendingIdentity()
        assertTrue(pending.begin(id, "a"))
        pending.release("a")
        assertEquals("a", pending.claim(id))
        assertTrue(pending.end("a")) // the configuration naming "a" was saved
        pending.release("a") // the install's reply: a no-op
        assertFalse(pending.isBusy(id))
        assertNull(pending.discard(id))
    }

    @Test fun aFailedCreateEndsOnlyItsOwnAttempt() {
        val pending = PendingIdentity()
        assertTrue(pending.begin(id, "a"))
        assertFalse(pending.end("b"))
        assertTrue(pending.isBusy(id))
        assertTrue(pending.end("a"))
        assertTrue(pending.begin(other, "c"))
        // A late callback for "a" leaves the new attempt alone.
        assertFalse(pending.end("a"))
        pending.release("a")
        assertTrue(pending.isBusy(other))
    }
}
