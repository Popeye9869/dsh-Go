package io.github.ccch1mneyyy.dsh_app.runtime

import java.io.File
import java.security.KeyPairGenerator
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateNotYetValidException
import java.util.Base64
import java.util.Date
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class RelayCertificatesTest {
    @get:Rule val temp = TemporaryFolder()
    private val origin = "https://relay.example:9443"
    private val store get() = File(temp.root, "relay.json")
    private val guest get() = File(temp.root, "guest")
    private val snapshot get() = File(guest, ".dsh-go-relay-trust.json")

    private fun cert(ca: Boolean = true, offset: Long = 0, wrongKey: Boolean = false): ByteArray {
        val keys = KeyPairGenerator.getInstance("EC").apply { initialize(256) }
        val pair = keys.generateKeyPair()
        val name = X500Name("CN=Relay")
        val now = System.currentTimeMillis() + offset
        val builder = JcaX509v3CertificateBuilder(
            name, 1.toBigInteger(), Date(now - 60_000), Date(now + 60_000), name, pair.public,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(ca))
        val key = if (wrongKey) keys.generateKeyPair().private else pair.private
        return builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(key)).encoded
    }

    private fun call(operation: String, input: ByteArray? = null, url: String = origin) =
        RelayCertificates.handle(store, guest, mapOf("operation" to operation, "bytes" to input, "origin" to url))

    @Test fun previewDoesNotGrantTrustAndPrivateMaterialIsRejected() {
        val der = cert()
        val pem = "-----BEGIN CERTIFICATE-----\r\n${Base64.getMimeEncoder().encodeToString(der)}\r\n-----END CERTIFICATE-----\r\n"
        val info = call("inspect", pem.toByteArray()) as Map<*, *>
        assertArrayEquals(der, info["der"] as ByteArray)
        assertEquals(true, info["ca"])
        assertFalse(store.exists())
        for (bad in listOf(
            (pem + "-----BEGIN PRIVATE KEY-----").toByteArray(), (pem + pem).toByteArray(),
            der + byteArrayOf(0), cert(wrongKey = true), ByteArray(65537), ByteArray(0),
        )) {
            assertThrows(Exception::class.java) { call("save", bad) }
            assertFalse(store.exists())
        }
    }

    @Test fun onlyOneOriginChangesAndGuestEditsCannotGrantAppTrust() {
        val der = cert(false)
        call("save", der)
        assertFalse(guest.exists())
        assertArrayEquals(der, call("lookup") as ByteArray)
        assertNull(call("lookup", url = "https://relay.example"))
        assertEquals(false, ((call("list") as List<*>).single() as Map<*, *>)["ca"])
        assertTrue(guest.mkdir())
        RelayCertificates.publish(store, guest)
        assertEquals(Base64.getEncoder().encodeToString(der), JSONObject(snapshot.readText()).getString(origin))
        snapshot.writeText("{}")
        assertArrayEquals(der, call("lookup") as ByteArray)
        val next = cert()
        call("save", next)
        assertArrayEquals(next, call("lookup") as ByteArray)
        assertEquals(store.readText(), snapshot.readText())
        call("remove")
        assertNull(call("lookup"))
        assertEquals(0, JSONObject(snapshot.readText()).length())
    }

    @Test fun failedReplacementsLeaveThePreviousDecisionIntact() {
        guest.mkdir()
        val der = cert()
        call("save", der)
        assertThrows(CertificateExpiredException::class.java) { call("save", cert(offset = -120_000)) }
        assertThrows(CertificateNotYetValidException::class.java) { call("save", cert(offset = 120_000)) }
        for (url in listOf(
            "http://relay.example", "https://user@relay.example", "$origin/v1",
            "https://relay.example:0", "https://relay.example:65536",
        )) {
            assertThrows(IllegalArgumentException::class.java) { call("save", der, url) }
        }
        assertArrayEquals(der, call("lookup") as ByteArray)
        assertEquals(store.readText(), snapshot.readText())
        snapshot.delete()
        snapshot.mkdir()
        assertThrows(java.io.IOException::class.java) { call("remove") }
        assertArrayEquals(der, call("lookup") as ByteArray)
    }
}
