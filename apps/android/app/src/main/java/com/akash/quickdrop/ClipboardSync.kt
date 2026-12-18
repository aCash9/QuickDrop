package com.akash.quickdrop

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.os.PersistableBundle
import androidx.core.content.FileProvider
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.util.concurrent.CompletableFuture

internal enum class ClipboardResult(val message: String) {
    SENT("Copied to Mac"), RECEIVED("Copied from Mac"), UNCHANGED("Nothing new to sync"),
    UNSUPPORTED("Copy text or a smaller image and try again."),
}

internal fun shouldSendClipboard(timestamp: Long, previous: Long, received: Boolean) =
    timestamp != previous && !received

internal fun clipboardResult(sent: Boolean, received: Boolean) = when {
    received -> ClipboardResult.RECEIVED
    sent -> ClipboardResult.SENT
    else -> ClipboardResult.UNCHANGED
}

internal class ClipboardSync(private val context: Context) {
    private val board = context.getSystemService(ClipboardManager::class.java)
    private val prefs = context.getSharedPreferences("clipboard-sync", Context.MODE_PRIVATE)
    private val resolver = context.contentResolver
    val peer: String? get() = prefs.getString("peer", null)

    fun select(id: String?) {
        prefs.edit().putString("peer", id).putLong("timestamp", timestamp()).remove("cursor").apply()
    }

    private fun timestamp(): Long = board.primaryClipDescription?.timestamp ?: 0L

    suspend fun run(mac: NearbyMacs.Mac, selected: String, peers: VerifiedPeers,
                    once: Boolean = false, focused: () -> Boolean): ClipboardResult? {
        val upload = FileUpload(resolver)
        while (peer == selected) {
            var sessionId: String? = null
            try {
                val (identity, session) = withContext(Dispatchers.IO) {
                    val identity = SigningIdentity.load()
                    val (verified, session) = TrustClient(upload, identity, peers)
                        .authenticate(mac.endpoint, mac.fingerprint, knownOnly = true) { _, _, _, _ ->
                            CompletableFuture.completedFuture(false)
                        }
                    require(verified.deviceId == selected)
                    identity to session
                }
                sessionId = session.sessionId
                var sequence = 0
                while (peer == selected && peers.active(session.sessionId, android.os.SystemClock.elapsedRealtime()) != null) {
                    if (!focused()) {
                        delay(500)
                        continue
                    }
                    val count = timestamp()
                    val previous = prefs.getLong("timestamp", 0)
                    val changed = count != previous
                    val received = changed && board.primaryClipDescription?.extras?.getBoolean(MARKER) == true
                    val clip = if (shouldSendClipboard(count, previous, received)) board.primaryClip else null
                    val outgoing = withContext(Dispatchers.IO) { clip?.let(::read) }
                    if (!focused() || timestamp() != count || peer != selected) continue
                    if (changed && outgoing == null) prefs.edit().putLong("timestamp", count).apply()
                    sequence++
                    val (cursor, incoming) = withContext(Dispatchers.IO) {
                        exchange(upload, mac, identity, session.sessionId, sequence,
                            prefs.getString("cursor", "").orEmpty(), outgoing)
                    }
                    currentCoroutineContext().ensureActive()
                    if (peer == selected && focused() && timestamp() == count &&
                        peers.active(session.sessionId, android.os.SystemClock.elapsedRealtime()) != null) {
                        if (incoming != null) publish(incoming)
                        prefs.edit().putLong("timestamp", timestamp()).putString("cursor", cursor).apply()
                    } else if (once) return null
                    if (once) {
                        if (clip != null && outgoing == null && incoming == null) return ClipboardResult.UNSUPPORTED
                        return clipboardResult(outgoing != null, incoming != null)
                    }
                    delay(1200)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                if (once) return null
                delay(5000)
            } finally {
                sessionId?.let(peers::deactivate)
            }
        }
        return null
    }

    private fun exchange(upload: FileUpload, mac: NearbyMacs.Mac, identity: SigningIdentity,
                         session: String, sequence: Int, cursor: String, outgoing: Item?): Pair<String, Item?> {
        val request = TransferWire.envelope(identity, "clipboard", mapOf(
            "sessionId" to session, "sequence" to sequence.toString(), "cursor" to cursor,
            "kind" to (outgoing?.kind ?: "none"), "data" to TrustWire.encode(outgoing?.bytes ?: byteArrayOf()),
        ))
        val connection = upload.connect(mac.endpoint.resolve("/v2/clipboard"), mac.fingerprint)
        try {
            connection.requestMethod = "POST"
            connection.doOutput = true
            connection.connectTimeout = 2500
            connection.readTimeout = 5000
            connection.setFixedLengthStreamingMode(request.size)
            connection.setRequestProperty("Content-Type", "application/json")
            connection.setRequestProperty("Accept-Encoding", "identity")
            connection.outputStream.use { it.write(request) }
            if (connection.responseCode != 200) throw IOException("Clipboard sync is unavailable.")
            require(connection.getHeaderField("Transfer-Encoding") == null && connection.getHeaderField("Content-Encoding") == null)
            val length = connection.contentLength
            require(length in 1..TransferWire.LIMIT)
            val response = connection.inputStream.use { TrustWire.readExactly(it, length) }
            val fields = TransferWire.obj(TransferWire.parse(response), "cursor", "kind", "data")
            val next = TransferWire.id(TransferWire.text(fields, "cursor"))
            val kind = TransferWire.text(fields, "kind")
            val bytes = TrustWire.decode(TransferWire.text(fields, "data"))
            require(bytes.size <= LIMIT)
            val item = when (kind) {
                "none" -> null.also { require(bytes.isEmpty()) }
                "text" -> Item(kind, bytes).also { Charsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes)) }
                "image" -> Item(kind, bytes).also { imageType(bytes) }
                else -> error("Unsupported clipboard item.")
            }
            return next to item
        } finally {
            upload.disconnect(connection)
        }
    }

    private fun read(clip: ClipData): Item? {
        if (clip.itemCount == 0) return null
        val item = clip.getItemAt(0)
        val uri = item.uri
        if (uri?.scheme == "content" && clip.description.hasMimeType("image/*")) {
            return runCatching {
                val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                resolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
                if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
                var sample = 1
                while (maxOf(bounds.outWidth, bounds.outHeight) / sample > 2048) sample *= 2
                val bitmap = resolver.openInputStream(uri)?.use { input ->
                    BitmapFactory.decodeStream(input, null, BitmapFactory.Options().apply { inSampleSize = sample })
                } ?: return null
                try {
                    val output = ByteArrayOutputStream()
                    for (format in listOf(Bitmap.CompressFormat.PNG, Bitmap.CompressFormat.JPEG)) {
                        output.reset()
                        if (bitmap.compress(format, 80, output) && output.size() in 1..LIMIT) {
                            return Item("image", output.toByteArray())
                        }
                    }
                    null
                } finally {
                    bitmap.recycle()
                }
            }.getOrNull()
        }
        val text = item.text?.toString() ?: uri?.takeIf { it.scheme in setOf("http", "https") }?.toString()
        return text?.toByteArray()?.takeIf { it.size in 1..LIMIT }?.let { Item("text", it) }
    }

    private fun publish(item: Item) {
        val folder = File(context.cacheDir, "clipboard")
        val before = folder.listFiles().orEmpty()
        val clip = if (item.kind == "text") {
            ClipData.newPlainText("QuickDrop", item.bytes.toString(Charsets.UTF_8))
        } else {
            val extension = imageType(item.bytes)
            check(folder.isDirectory || folder.mkdirs())
            val file = File.createTempFile("image-", ".$extension", folder)
            try {
                file.writeBytes(item.bytes)
                val uri = FileProvider.getUriForFile(context, "${context.packageName}.clipboard", file)
                ClipData.newUri(resolver, "QuickDrop", uri)
            } catch (failure: Exception) {
                file.delete()
                throw failure
            }
        }
        clip.description.extras = PersistableBundle().apply { putBoolean(MARKER, true) }
        board.setPrimaryClip(clip)
        before.forEach { it.delete() }
    }

    private fun imageType(bytes: ByteArray): String {
        val options = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, options)
        require(options.outWidth in 1..2048 && options.outHeight in 1..2048)
        return when (options.outMimeType) {
            "image/png" -> "png"
            "image/jpeg" -> "jpg"
            else -> error("Unsupported clipboard image.")
        }
    }

    private data class Item(val kind: String, val bytes: ByteArray)

    private companion object {
        const val LIMIT = 2 * 1024 * 1024
        const val MARKER = "com.akash.quickdrop.receivedClipboard"
    }
}
