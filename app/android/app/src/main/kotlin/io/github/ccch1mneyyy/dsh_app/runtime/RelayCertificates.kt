package io.github.ccch1mneyyy.dsh_app.runtime

import java.io.File
import java.net.URI
import java.nio.file.Files
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import org.json.JSONObject

/** Only public, self-signed X.509 certificates cross the app/engine boundary. */
internal object RelayCertificates {
    private const val SNAPSHOT = ".dsh-go-relay-trust.json"
    private const val BEGIN = "-----BEGIN CERTIFICATE-----"
    private const val END = "-----END CERTIFICATE-----"

    fun parse(input: ByteArray): X509Certificate {
        require(input.size in 1..65536)
        val text = input.toString(Charsets.US_ASCII).trim()
        val der = if (text.startsWith(BEGIN)) {
            require(text.endsWith(END))
            val body = text.substring(BEGIN.length, text.length - END.length)
            Base64.getDecoder().decode(body.filterNot { it.isWhitespace() })
        } else input
        val cert = CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate
        // CertificateFactory also accepts a prefix of a bundle. Never persist
        // trailing material (a private key, another certificate, or a PKCS#7).
        require(cert.encoded.contentEquals(der) && cert.subjectX500Principal == cert.issuerX500Principal)
        cert.verify(cert.publicKey)
        return cert
    }

    private fun describe(cert: X509Certificate) = mapOf(
        "der" to cert.encoded,
        "subject" to cert.subjectX500Principal.name,
        "ca" to (cert.basicConstraints >= 0),
        "expires" to cert.notAfter.time,
    )

    private fun read(store: File) = if (store.exists()) JSONObject(store.readText()) else JSONObject()

    private fun replace(target: File, contents: String) {
        val tmp = File.createTempFile("relay-", ".tmp", target.parentFile)
        try {
            tmp.writeText(contents)
            Files.move(tmp.toPath(), target.toPath(), ATOMIC_MOVE)
        } finally {
            tmp.delete()
        }
    }

    // The guest can change its own files. Never use its copy to grant trust
    // to the Android client. Refresh it on launch, including after a reinstall.
    @Synchronized
    fun publish(store: File, rootfs: File) {
        if (!rootfs.isDirectory) return
        val snapshot = File(rootfs, SNAPSHOT)
        if (store.exists()) replace(snapshot, store.readText())
        else Files.deleteIfExists(snapshot.toPath())
    }

    @Synchronized
    fun handle(store: File, rootfs: File, args: Map<*, *>): Any? {
        val operation = args["operation"]
        if (operation == "inspect") return describe(parse(args["bytes"] as ByteArray).also { it.checkValidity() })
        val entries = read(store)
        if (operation == "list") return entries.keys().asSequence().map { key ->
            describe(parse(Base64.getDecoder().decode(entries.getString(key)))) + ("origin" to key)
        }.toList()

        val origin = args["origin"] as String
        if (operation == "lookup") return if (entries.has(origin)) Base64.getDecoder().decode(entries.getString(origin)) else null
        val url = URI(origin)
        require(url.scheme == "https" && url.host != null && url.userInfo == null && origin == "https://${url.rawAuthority}")
        require(url.port == -1 || url.port in 1..65535)
        val before = entries.toString()
        when (operation) {
            "save" -> {
                val cert = parse(args["bytes"] as ByteArray)
                cert.checkValidity()
                entries.put(origin, Base64.getEncoder().encodeToString(cert.encoded))
            }
            "remove" -> entries.remove(origin)
            else -> throw IllegalArgumentException()
        }
        replace(store, entries.toString())
        try {
            publish(store, rootfs)
        } catch (error: Exception) {
            replace(store, before)
            throw error
        }
        return null
    }
}
