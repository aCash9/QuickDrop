package com.akash.quickdrop

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.util.concurrent.CompletableFuture
import javax.net.ssl.HttpsURLConnection

internal class RecoveryExpired : IOException("Recovery expired or the clock changed. Check the receiver before choosing files again.")

/** One private recovery slot, separate from history. Never persist sessions or grants. */
internal data class OutgoingTransfer(
    val id: String, val endpoint: String, val pin: String, val destination: String,
    val sources: List<String>, val legacy: Boolean = false,
    val senderId: String = "", val receiverId: String = "",
    val files: List<ManifestFile> = emptyList(), val receipts: Map<String, String> = emptyMap(),
    val state: String = "interrupted", val message: String = "Ready to send",
    val offeredAt: Long = 0, val lastWall: Long = 0, val activeFileId: String = "",
    val streamTags: List<String> = emptyList(),
) {
    val active get() = state in setOf("preparing", "waiting", "sending")
    fun failureSummary(): String {
        if (receipts.isEmpty()) return if (state == "cancelled") "Cancelled" else "Transfer interrupted"
        val (saved, remaining) = files.partition { it.fileId in receipts }
        return "Saved · ${saved.joinToString { it.displayName }}\nUnconfirmed · ${remaining.joinToString { it.displayName }}"
    }
    val manifest get() = TransferManifest.create(files, streamTags.isNotEmpty()).let {
        if (streamTags.isEmpty()) it else it.streaming(streamTags)
    }
    fun fileState(file: ManifestFile): String = when {
        file.fileId in receipts -> "saved"
        file.fileId != activeFileId -> "pending"
        active -> "sending"
        state == "cancelled" -> "cancelled"
        else -> "interrupted"
    }
    val savedBytes get() = files.filter { it.fileId in receipts }.sumOf { it.size }
    fun checkRetry(wall: Long) {
        check(!legacy) { "Legacy delivery has no durable receipts. Check the receiver before sending a new batch." }
        if (state == "expired" || offeredAt != 0L &&
            (wall < lastWall || wall < offeredAt || wall - offeredAt >= 7 * 86400000L)) throw RecoveryExpired()
    }
    fun wire(): Map<String, Any> = mapOf(
        "id" to id, "endpoint" to encoded(endpoint), "pin" to pin, "destination" to encoded(destination),
        "sources" to sources.map(::encoded), "legacy" to if (legacy) 1 else 0,
        "senderId" to senderId, "receiverId" to receiverId, "files" to files.map { it.wire() },
        "receipts" to receipts, "state" to state, "message" to encoded(message),
        "offeredAt" to offeredAt, "lastWall" to lastWall, "activeFileId" to activeFileId, "streamTags" to streamTags,
    )
    companion object {
        private fun encoded(s: String) = TrustWire.encode(s.toByteArray(Charsets.UTF_8))
        private fun decoded(s: String) = TrustWire.decode(s).toString(Charsets.UTF_8)
        fun read(m: Map<String, Any>): OutgoingTransfer {
            fun s(k: String) = TransferWire.text(m, k)
            val raw = m.getValue("files") as List<*>
            val tags = (m["streamTags"] as? List<*>)?.map { TransferWire.id(it as String) }.orEmpty()
            require(tags.isEmpty() || tags.size == raw.size)
            val files = if (raw.isEmpty()) emptyList() else TransferManifest.parse(raw,
                TrustWire.hash(TransferWire.json(raw)), tags.isNotEmpty()).files
            @Suppress("UNCHECKED_CAST") val receipts = m.getValue("receipts") as Map<String, String>
            require(receipts.keys.all { id -> files.any { it.fileId == id } })
            return OutgoingTransfer(TransferWire.id(s("id")), decoded(s("endpoint")), TransferWire.hash(s("pin")),
                decoded(s("destination")), (m.getValue("sources") as List<*>).map { decoded(it as String) },
                TransferWire.number(m, "legacy") == 1L, s("senderId"), s("receiverId"), files, receipts,
                s("state"), decoded(s("message")), TransferWire.number(m, "offeredAt"), TransferWire.number(m, "lastWall"), s("activeFileId"), tags)
        }
    }
}

internal class OutgoingJournal(private val root: File) {
    init { check(root.mkdirs() || root.isDirectory) }
    private val target = File(root, "current")
    @Synchronized fun load(): OutgoingTransfer? {
        if (!target.exists()) return null
        require(target.length() <= 32 * 1024 * 1024) { "Recovery record is too large." }
        @Suppress("UNCHECKED_CAST")
        return OutgoingTransfer.read(TransferWire.parse(target.readBytes(), 32 * 1024 * 1024) as Map<String, Any>)
    }
    @Synchronized fun save(value: OutgoingTransfer) {
        val next = File(root, "current.tmp")
        FileOutputStream(next).use { it.write(TransferWire.json(value.wire(), 32 * 1024 * 1024)); it.fd.sync() }
        check(next.renameTo(target)) { "Unable to save transfer recovery." }
        java.nio.channels.FileChannel.open(root.toPath(), java.nio.file.StandardOpenOption.READ).use { it.force(true) }
    }
    @Synchronized fun clear() {
        check(!target.exists() || target.delete())
        val temporary = File(root, "current.tmp")
        check(!temporary.exists() || temporary.delete())
        java.nio.channels.FileChannel.open(root.toPath(), java.nio.file.StandardOpenOption.READ).use { it.force(true) }
    }
}

/** Shared by hashing, TLS requests and comparison; cancellation closes blocking network I/O. */
internal class TransferControl {
    @Volatile var stopped = false; private set
    private val connections = mutableSetOf<HttpsURLConnection>()
    private var decision: CompletableFuture<Boolean>? = null
    private val sources = mutableSetOf<java.io.InputStream>()
    fun check() { if (stopped || Thread.currentThread().isInterrupted) throw IOException("Transfer stopped. Retry unfinished files when ready.") }
    @Synchronized fun track(connection: HttpsURLConnection) { check(); connections.add(connection) }
    @Synchronized fun release(connection: HttpsURLConnection) { connections.remove(connection) }
    @Synchronized fun comparison(value: CompletableFuture<Boolean>) { check(); decision = value }
    @Synchronized fun source(input: java.io.InputStream): java.io.InputStream {
        if (stopped) { input.close(); check() }
        sources.add(input)
        return object : java.io.FilterInputStream(input) {
            override fun close() {
                synchronized(this@TransferControl) { sources.remove(input) }
                super.close()
            }
        }
    }
    @Synchronized fun requestStop() { stopped = true; decision?.complete(false) }
    fun stop() {
        val close = synchronized(this) { stopped = true; decision?.complete(false); connections.toList().also { connections.clear() } }
        close.forEach { runCatching { it.disconnect() } }
        val inputs = synchronized(this) { sources.toList().also { sources.clear() } }
        inputs.forEach { runCatching { it.close() } }
    }
}

internal data class TransferMeter(val bytes: Long = 0, val total: Long = 0, val bytesPerSecond: Long = 0) {
    val etaSeconds: Long? get() = if (bytesPerSecond > 0) (total - bytes).coerceAtLeast(0) / bytesPerSecond else null
}

/** A restart can recover an enabled receiver, but must never override a durable pause. */
internal fun shouldRunReceiver(enabled: Boolean, stopping: Boolean) = enabled && !stopping

/** All recovery evidence is verified before it can suppress an upload. */
internal object OutgoingRecovery {
    fun bind(record: OutgoingTransfer, sender: String, peer: VerifiedPeer): OutgoingTransfer {
        require(record.senderId.isEmpty() || record.senderId == sender) { "Local identity changed. Recovery cannot inherit old trust." }
        require(record.receiverId.isEmpty() || record.receiverId == peer.deviceId) { "Receiver identity changed. Do not retry this batch with another identity." }
        record.receipts.forEach { (id, receipt) ->
            TransferReplies.receipt(TrustWire.decode(receipt), peer, sender, null, record.id,
                record.manifest, record.files.single { it.fileId == id })
        }
        return record.copy(senderId = sender, receiverId = peer.deviceId)
    }
    fun page(record: OutgoingTransfer, bytes: ByteArray, peer: VerifiedPeer, session: String, start: Int): OutgoingTransfer {
        val ids = TransferReplies.page(bytes, peer, record.senderId, session, record.id, record.manifest, start)
        val value = TransferWire.verified(bytes, peer.publicKey, record.manifest.receiptOperation) as Map<*, *>
        val receipts = (value["receipts"] as List<*>).associate { envelope ->
            val raw = TransferWire.json(requireNotNull(envelope))
            val payload = TransferWire.parse(TransferWire.open(raw).first) as Map<*, *>
            payload["fileId"] as String to TrustWire.encode(raw)
        }
        require(receipts.keys == ids)
        return record.copy(receipts = record.receipts + receipts,
            activeFileId = record.activeFileId.takeUnless { it in receipts }.orEmpty())
    }
    fun receipt(record: OutgoingTransfer, bytes: ByteArray, peer: VerifiedPeer, session: String, file: ManifestFile): OutgoingTransfer {
        TransferReplies.receipt(bytes, peer, record.senderId, session, record.id, record.manifest, file)
        return record.copy(receipts = record.receipts + (file.fileId to TrustWire.encode(bytes)), activeFileId = "")
    }
    fun unfinished(record: OutgoingTransfer) = record.files.filter { it.fileId !in record.receipts }
    fun interrupted(record: OutgoingTransfer) = if (record.active)
        record.copy(state = "interrupted", message = "Transfer interrupted. Retry unfinished files when ready.") else record
}

internal object TransferSource {
    fun open(source: () -> java.io.InputStream?): java.io.InputStream = try {
        source() ?: throw IOException("Unable to open selected file.")
    } catch (failure: Exception) {
        throw IOException("File access was lost. Check the receiver before choosing the files again.", failure)
    }
    fun copyApproved(input: java.io.InputStream, output: java.io.OutputStream, file: ManifestFile,
        check: () -> Unit, progress: (Long, Int) -> Unit) {
        val hash = java.security.MessageDigest.getInstance("SHA-256")
        var count = 0L
        val buffer = ByteArray(65536)
        while (true) {
            check()
            val n = input.read(buffer); if (n < 0) break
            count += n; require(count <= file.size) { "Source changed. Choose the files again." }
            hash.update(buffer, 0, n); output.write(buffer, 0, n); progress(count, n)
        }
        require(count == file.size && hash.digest().joinToString("") { "%02x".format(it) } == file.digest) {
            "Source changed. Choose the files again."
        }
    }
}
