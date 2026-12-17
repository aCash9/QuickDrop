package com.akash.quickdrop

import android.content.ContentResolver
import android.net.Uri
import android.util.Base64
import java.io.IOException
import java.io.InputStream
import java.net.URI
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager
import javax.net.ssl.HttpsURLConnection

/**
 * Blocking single-file upload. Call on a worker thread while the URI grant is valid.
 * The receiver certificate fingerprint must be copied from the Mac in person.
 */
internal class FileUpload(private val resolver: ContentResolver, private val control: TransferControl? = null) {
    fun send(receiver: URI, token: String, source: Uri, name: String, fingerprint: String) {
        require(receiver.scheme == "https" && receiver.host != null && receiver.userInfo == null)
        require(token.matches(Regex("[A-Za-z0-9_-]{43}")))
        require(fingerprint.matches(Regex("[a-fA-F0-9]{64}")))
        require(source.scheme == ContentResolver.SCHEME_CONTENT)
        val filename = name.toByteArray(Charsets.UTF_8)
        require(filename.size in 1..255)

        val digest = MessageDigest.getInstance("SHA-256")
        var size = 0L
        val buffer = ByteArray(64 * 1024)
        open(source).use { input ->
            while (true) {
                control?.check()
                val count = input.read(buffer)
                if (count == -1) break
                digest.update(buffer, 0, count)
                size += count
                if (size > 1_073_741_824L) throw IOException("Files must be 1 GiB or smaller.")
            }
        }

        val connection = connect(receiver.resolve("/v1/files"), fingerprint)
        try {
            connection.requestMethod = "POST"
            connection.doOutput = true
            connection.setFixedLengthStreamingMode(size)
            connection.setRequestProperty("Authorization", "Bearer $token")
            connection.setRequestProperty("Content-Type", "application/octet-stream")
            connection.setRequestProperty("QuickDrop-Name", encode(filename))
            connection.setRequestProperty("QuickDrop-SHA256", encode(digest.digest()))
            open(source).use { input ->
                connection.outputStream.use { output -> while (true) {
                        control?.check()
                        val n = input.read(buffer); if (n < 0) break
                        output.write(buffer, 0, n)
                    } }
            }
            val status = connection.responseCode
            if (status != 201) throw IOException("QuickDrop upload rejected (HTTP $status)")
        } finally {
            disconnect(connection)
        }
    }

    fun offer(receiver: URI, fingerprint: String, sender: String, count: Int, challenge: String? = null): String {
        require(count in 1..10_000)
        val connection = connect(receiver.resolve("/v1/offers"), fingerprint)
        try {
            connection.requestMethod = "POST"
            connection.readTimeout = 70_000
            connection.doOutput = true
            connection.setFixedLengthStreamingMode(0)
            connection.setRequestProperty("QuickDrop-Sender", encode(sender.take(30).toByteArray(Charsets.UTF_8)))
            connection.setRequestProperty("QuickDrop-Count", count.toString())
            challenge?.let { connection.setRequestProperty("QuickDrop-Pairing", it) }
            connection.outputStream.close()
            return when (val status = connection.responseCode) {
                201 -> connection.getHeaderField("QuickDrop-Token")
                    ?.takeIf { it.matches(Regex("[A-Za-z0-9_-]{43}")) }
                    ?: throw IOException("The Mac did not return an upload token.")
                403 -> throw IOException("The Mac declined or did not answer the request.")
                else -> throw IOException("The Mac could not accept the request (HTTP $status).")
            }
        } finally {
            disconnect(connection)
        }
    }

    internal fun connect(endpoint: URI, fingerprint: String): HttpsURLConnection {
        require(endpoint.scheme == "https" && endpoint.host != null && endpoint.userInfo == null)
        require(fingerprint.matches(Regex("[a-fA-F0-9]{64}")))
        val connection = endpoint.toURL().openConnection() as HttpsURLConnection
        val pinned = fingerprint.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        fun matches(certificate: X509Certificate): Boolean =
            MessageDigest.isEqual(pinned, MessageDigest.getInstance("SHA-256").digest(certificate.encoded))

        val trust = object : X509TrustManager {
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
                throw CertificateException("Client certificates are unsupported")
            }

            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                val certificate = chain.firstOrNull()
                    ?: throw CertificateException("Missing receiver certificate")
                certificate.checkValidity()
                if (!matches(certificate)) throw CertificateException("Wrong receiver certificate")
            }
        }
        connection.sslSocketFactory = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(trust), null)
        }.socketFactory
        connection.setHostnameVerifier { _, session ->
            (session.peerCertificates.firstOrNull() as? X509Certificate)?.let(::matches) == true
        }
        connection.instanceFollowRedirects = false
        connection.connectTimeout = 10_000
        connection.readTimeout = 30_000
        control?.track(connection)
        return connection
    }

    internal fun disconnect(connection: HttpsURLConnection) {
        control?.release(connection)
        connection.disconnect()
    }

    private fun open(source: Uri): InputStream =
        resolver.openInputStream(source) ?: throw IOException("Unable to open the selected file")

    private fun encode(bytes: ByteArray): String =
        Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
}
