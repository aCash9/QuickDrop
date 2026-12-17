package com.akash.quickdrop

import android.content.Context
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.spec.ECGenParameterSpec
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import javax.security.auth.x500.X500Principal

internal object PhoneIdentity {
    // The identity file is protected by Android's app-private storage.
    val password: CharArray get() = "quickdrop-local".toCharArray()
    const val alias = "quickdrop"

    @Synchronized
    fun load(context: Context): KeyStore {
        val file = android.util.AtomicFile(context.filesDir.resolve("receiver.p12"))
        val keys = KeyStore.getInstance("PKCS12")
        if (file.baseFile.exists()) {
            file.openRead().use { keys.load(it, password) }
            return keys
        }
        keys.load(null, password)
        val pair = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()

        // Minimal self-signed X.509 v3 certificate. QuickDrop authenticates the exact certificate.
        val signatureAlgorithm = der(0x30, byteArrayOf(6, 8, 42, -122, 72, -50, 61, 4, 3, 2))
        val subject = X500Principal("CN=QuickDrop Android").encoded
        val serial = ByteArray(16).also(SecureRandom()::nextBytes).also { it[0] = 1 }
        val now = System.currentTimeMillis()
        val time = SimpleDateFormat("yyyyMMddHHmmss'Z'", Locale.ROOT).apply { timeZone = TimeZone.getTimeZone("UTC") }
        val validity = der(0x30, der(0x18, time.format(Date(now - 300_000)).toByteArray()) +
            der(0x18, time.format(Date(now + 315_360_000_000L)).toByteArray()))
        val tbs = der(0x30, der(0xa0, der(2, byteArrayOf(2))) + der(2, serial) + signatureAlgorithm +
            subject + validity + subject + pair.public.encoded)
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private)
            update(tbs)
            sign()
        }
        val certificate = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(
            der(0x30, tbs + signatureAlgorithm + der(3, byteArrayOf(0) + signature)),
        ))
        keys.setKeyEntry(alias, pair.private, password, arrayOf(certificate))
        val output = file.startWrite()
        try {
            keys.store(output, password)
            file.finishWrite(output)
        } catch (failure: Exception) {
            file.failWrite(output)
            throw failure
        }
        return keys
    }

    private fun der(tag: Int, payload: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        val size = payload.size
        when {
            size < 128 -> out.write(size)
            size <= 255 -> { out.write(0x81); out.write(size) }
            else -> { out.write(0x82); out.write(size shr 8); out.write(size and 255) }
        }
        out.write(payload)
        return out.toByteArray()
    }
}
