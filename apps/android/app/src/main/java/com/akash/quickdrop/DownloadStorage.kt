package com.akash.quickdrop

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest

internal class DownloadIntegrityException : IOException("Invalid checksum")

/** A pending destination is published only after the declared bytes match their digest. */
internal interface PendingDownload {
    fun open(): OutputStream?
    fun publish(): Boolean
    fun delete()
}

internal fun saveDownload(destination: PendingDownload, size: Long, digest: ByteArray, input: InputStream) {
    var saved = false
    try {
        val hash = MessageDigest.getInstance("SHA-256")
        destination.open()?.use { output ->
            var remaining = size
            val buffer = ByteArray(65536)
            while (remaining > 0) {
                val count = input.read(buffer, 0, minOf(remaining, buffer.size.toLong()).toInt())
                if (count < 0) throw IOException("Incomplete file")
                hash.update(buffer, 0, count)
                output.write(buffer, 0, count)
                remaining -= count
            }
        } ?: throw IOException("Unable to open download")
        if (!MessageDigest.isEqual(digest, hash.digest())) throw DownloadIntegrityException()
        saved = destination.publish()
        if (!saved) throw IOException("Unable to publish download")
    } finally {
        if (!saved) destination.delete()
    }
}
