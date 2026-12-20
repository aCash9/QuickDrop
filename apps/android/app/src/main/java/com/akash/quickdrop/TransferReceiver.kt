package com.akash.quickdrop

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

internal class TransferFailure(val http: Int, val code: String) : IOException(code)
internal data class ManifestConsent(val peer: VerifiedPeer, val manifest: TransferManifest,
    val saved: Int, val remaining: Long, val spaceUnknown: Boolean,
    val decision: CompletableFuture<Boolean> = CompletableFuture())

/** Private durable evidence. A crash in publication is quarantined, never silently republished. */
internal class TransferJournal(private val root: File) {
    init { check(root.mkdirs() || root.isDirectory) }
    fun key(sender: String, receiver: String, transfer: String) = "$sender-$receiver-$transfer"
    fun load(key: String): Map<String, Any>? = File(root, key).takeIf { it.exists() }?.let {
        @Suppress("UNCHECKED_CAST")
        run { require(it.length() <= 32 * 1024 * 1024)
            TransferWire.parse(it.readBytes(), 32 * 1024 * 1024) as Map<String, Any> }
    }
    fun save(key: String, value: Map<String, Any>) {
        val next = File(root, "$key.tmp")
        FileOutputStream(next).use { it.write(TransferWire.json(value, 32 * 1024 * 1024)); it.fd.sync() }
        check(next.renameTo(File(root, key)))
        // Persist directory entry ordering on Android/Linux before publication.
        java.nio.channels.FileChannel.open(root.toPath(), java.nio.file.StandardOpenOption.READ).use { it.force(true) }
    }
    fun capacity(sender: String) {
        val files = root.listFiles()?.filter { !it.name.endsWith(".tmp") } ?: emptyList()
        if (files.size >= 10000 || files.count { it.name.startsWith("$sender-") } >= 1000)
            throw TransferFailure(429, "recovery-capacity")
    }
}

internal interface TransferDestination : PendingDownload {
    /** Durable opaque local URI for cleanup after a process dies. Never sent on the wire. */
    val recoveryId: String
}

internal class TransferReceiver(
    private val identity: SigningIdentity,
    private val trust: TrustEngine,
    private val journal: TransferJournal,
    private val freeBytes: () -> Long?,
    private val destination: (String) -> TransferDestination,
    private val cleanup: (String) -> Unit,
    private val consent: (ManifestConsent) -> Unit,
    private val now: () -> Long,
    private val wall: () -> Long = System::currentTimeMillis,
) {
    private data class Grant(val session: String, val peer: String, val transfer: String,
        val manifest: TransferManifest, val id: String, val expires: Long,
        val remaining: java.util.concurrent.atomic.AtomicLong, var complete: Boolean)
    private val grants = java.util.concurrent.ConcurrentHashMap<String, Grant>()
    private val pending = mutableMapOf<String, ManifestConsent>()
    private val pendingBindings = mutableMapOf<String, Pair<String, String>>()
    private val busy = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
    @Volatile private var stopped = false
    private val reserve = 64L * 1024 * 1024

    private fun checkSpace(bytes: Long, except: String? = null) {
        val outstanding = grants.values.filter { it.id != except && now() < it.expires && trust.validSession(it.session, it.peer) }
            .sumOf { it.remaining.get() }
        val available = freeBytes()
        if (available != null && available < bytes + outstanding + reserve) throw TransferFailure(507, "insufficient-storage")
    }
    private fun bindings(m: Map<String, Any>, session: String, transfer: String, hash: String) {
        require(TransferWire.text(m, "sessionId") == session && TransferWire.text(m, "transferId") == transfer &&
            TransferWire.text(m, "manifestHash") == hash)
    }
    @Synchronized private fun record(peer: String, transfer: String, manifest: TransferManifest, writing: Boolean = false): Pair<String, MutableMap<String, Any>> {
        val key = journal.key(peer, identity.deviceId, transfer)
        if (!writing && key in busy) throw TransferFailure(409, "write-in-progress")
        val record = journal.load(key)?.toMutableMap() ?: run {
            journal.capacity(peer)
            mutableMapOf<String, Any>("manifest" to manifest.files.map { it.wire() }, "manifestHash" to manifest.hash,
                "receiverKey" to TrustWire.encode(identity.publicKey),
                "created" to wall(), "deadline" to wall() + 7 * 86400000L, "receipts" to emptyMap<String, Any>(),
                "staging" to emptyMap<String, Any>())
        }
        if (record["manifestHash"] != manifest.hash || !TransferWire.json(record.getValue("manifest"))
            .contentEquals(TransferWire.json(manifest.files.map { it.wire() })))
            throw TransferFailure(409, "manifest-conflict")
        val current = wall()
        if (record["expired"] == "expired" || current < record.getValue("created") as Long ||
            current >= record.getValue("deadline") as Long) {
            record["expired"] = "expired"; journal.save(key, record)
            throw TransferFailure(410, "expired-transfer")
        }
        @Suppress("UNCHECKED_CAST")
        val staging = record.getValue("staging") as Map<String, Any>
        // Never delete a published item; cleanup adapter deletes only IS_PENDING entries.
        staging.values.forEach { cleanup(it as String) }
        if (staging.isNotEmpty()) throw TransferFailure(409, "recovery-required")
        return key to record
    }
    private fun request(bytes: ByteArray, operation: String): Triple<Map<String, Any>, VerifiedPeer, Long> {
        val (payload, signature) = TransferWire.open(bytes)
        @Suppress("UNCHECKED_CAST") val map = TransferWire.parse(payload) as Map<String, Any>
        val session = TransferWire.id(TransferWire.text(map, "sessionId"))
        return try { trust.withSession(session) { peer, expires ->
            if (!TrustWire.verify(peer.publicKey, operation, payload, signature)) throw TransferFailure(401, "invalid-proof")
            Triple(map, peer, expires)
        } } catch (e: TransferFailure) { throw e }
        catch (_: Exception) { throw TransferFailure(401, "invalid-session") }
    }
    fun offer(bytes: ByteArray): Pair<Int, ByteArray> {
        val (raw, peer, sessionExpires) = request(bytes, "offers")
        val m = TransferWire.obj(raw, "files", "manifestHash", "sessionId", "transferId")
        val session = TransferWire.text(m, "sessionId")
        val transfer = TransferWire.id(TransferWire.text(m, "transferId"))
        val manifest = TransferManifest.parse(m.getValue("files"), TransferWire.text(m, "manifestHash"))
        val expires = minOf(now() + 60000, sessionExpires)
        val request: ManifestConsent
        synchronized(this) {
            if (stopped) throw TransferFailure(401, "paused")
            grants.entries.removeIf { it.value.complete || now() >= it.value.expires || !trust.validSession(it.value.session, it.value.peer) }
            if (peer.deviceId in pending || grants.values.any { it.peer == peer.deviceId && now() < it.expires &&
                    trust.validSession(it.session, it.peer) }) throw TransferFailure(409, "active-offer")
            if (pending.size >= 8) throw TransferFailure(429, "busy")
            val (_, record) = record(peer.deviceId, transfer, manifest)
            @Suppress("UNCHECKED_CAST") val receipts = record.getValue("receipts") as Map<String, Any>
            val remaining = manifest.files.filter { it.fileId !in receipts }.sumOf { it.size }
            checkSpace(remaining)
            request = ManifestConsent(peer, manifest, receipts.size, remaining, freeBytes() == null)
            pending[peer.deviceId] = request
            pendingBindings[peer.deviceId] = session to transfer
        }
        try {
            consent(request)
            // Poll only on this connection's worker; network accept and UI remain free.
            while (!request.decision.isDone && now() < expires) {
                if (!trust.validSession(session, peer.deviceId) || synchronized(this) { stopped }) {
                    request.decision.complete(false); break
                }
                try { request.decision.get(minOf(100, (expires - now()).coerceAtLeast(1)), TimeUnit.MILLISECONDS) }
                catch (_: java.util.concurrent.TimeoutException) { }
            }
            return synchronized(this) {
                trust.withSession(session) { _, _ ->
                    val base = mapOf("manifestHash" to manifest.hash, "sessionId" to session, "transferId" to transfer)
                    if (stopped || pending[peer.deviceId] !== request || now() >= expires || !request.decision.getNow(false)) {
                        403 to TransferWire.envelope(identity, "offers", base + ("decision" to
                            if (now() >= expires) "expired" else "declined"))
                    } else {
                        val seconds = ((sessionExpires - now()) / 1000).coerceAtMost(900)
                        require(seconds > 0)
                        checkSpace(request.remaining)
                        val (key, record) = record(peer.deviceId, transfer, manifest)
                        record["senderKey"] = TrustWire.encode(peer.publicKey)
                        journal.save(key, record)
                        val grant = Grant(session, peer.deviceId, transfer, manifest, TrustWire.randomId(), now() + seconds * 1000,
                            java.util.concurrent.atomic.AtomicLong(request.remaining), request.saved == manifest.files.size)
                        grants[grant.id] = grant
                        201 to TransferWire.envelope(identity, "offers", base + mapOf("expiresIn" to seconds, "grantId" to grant.id))
                    }
                }
            }
        } finally {
            synchronized(this) {
                if (pending.remove(peer.deviceId, request)) pendingBindings.remove(peer.deviceId)
            }
            request.decision.complete(false)
        }
    }
    data class Progress(val grantId: String, val sender: String, val bytes: Long, val total: Long, val stop: () -> Unit,
        val peerId: String, val betweenFiles: Boolean = false, val active: () -> Boolean = { true })

    fun file(proof: ByteArray, length: Long, input: InputStream,
        onSaved: (String, String, Int) -> Unit = { _, _, _ -> },
        progress: (Progress?) -> Unit = {}): Pair<Int, ByteArray> {
        val (raw, peer, _) = request(proof, "files")
        val m = TransferWire.obj(raw, "fileId", "grantId", "manifestHash", "sessionId", "transferId")
        val grant = grants[TransferWire.text(m, "grantId")] ?: throw TransferFailure(401, "invalid-grant")
        require(grant.peer == peer.deviceId)
        bindings(m, grant.session, grant.transfer, grant.manifest.hash)
        fun valid() {
            if (stopped || grants[grant.id] !== grant || now() >= grant.expires || !trust.validSession(grant.session, peer.deviceId))
                throw TransferFailure(401, "expired-grant")
        }
        valid()
        val file = grant.manifest.files.single { it.fileId == TransferWire.text(m, "fileId") }
        require(length == file.size)
        val key = journal.key(peer.deviceId, identity.deviceId, grant.transfer)
        if (!busy.add(key)) throw TransferFailure(409, "write-in-progress")
        val record = try { record(peer.deviceId, grant.transfer, grant.manifest, writing = true).second }
            catch (e: Exception) { busy.remove(key); throw e }
        @Suppress("UNCHECKED_CAST") val receipts = (record.getValue("receipts") as Map<String, Any>).toMutableMap()
        receipts[file.fileId]?.let { busy.remove(key); return 200 to TransferWire.json(it) }
        var target: TransferDestination? = null
        var published = false
        var waiting = false
        try {
            val remaining = grant.manifest.files.filter { it.fileId !in receipts }.sumOf { it.size }
            var written = 0L
            val total = grant.manifest.total
            var lastUpdate = now()
            val stop = { synchronized(this) { grants.remove(grant.id, grant); Unit } }
            fun report() = progress(Progress(grant.id, peer.verifiedName, total - remaining + written, total, stop, peer.deviceId))
            report()
            checkSpace(remaining, grant.id)
            target = destination(file.displayName)
            record["staging"] = mapOf(file.fileId to target.recoveryId)
            journal.save(key, record)
            val wrapped = object : PendingDownload {
                override fun open() = target.open()?.let { output -> object : java.io.FilterOutputStream(output) {
                    override fun write(b: ByteArray, off: Int, len: Int) {
                        valid()
                        checkSpace(remaining - written, grant.id)
                        out.write(b, off, len)
                        written += len
                        if (written == file.size || now() - lastUpdate >= 100) {
                            lastUpdate = now()
                            report()
                        }
                    }
                } }
                override fun delete() { if (!published) target.delete() }
                override fun publish(): Boolean = synchronized(this@TransferReceiver) { trust.withSession(grant.session) { _, _ ->
                    valid()
                    published = true // An exception may mean publication happened; retain the journal.
                    if (!target.publish()) { published = false; false } else {
                        val receipt = TransferWire.envelope(identity, "receipt", mapOf(
                            "digest" to file.digest, "fileId" to file.fileId, "manifestHash" to grant.manifest.hash,
                            "receiverId" to identity.deviceId, "senderId" to peer.deviceId, "sessionId" to grant.session,
                            "size" to file.size, "status" to "saved", "transferId" to grant.transfer))
                        receipts[file.fileId] = TransferWire.parse(receipt)
                        record["receipts"] = receipts; record["staging"] = emptyMap<String, Any>()
                        journal.save(key, record)
                        grant.remaining.addAndGet(-file.size)
                        grant.complete = receipts.size == grant.manifest.files.size
                        true
                    }
                } }
            }
            saveDownload(wrapped, file.size, file.digest.chunked(2).map { it.toInt(16).toByte() }.toByteArray(), input)
            if (grant.complete) {
                onSaved(file.displayName, target.recoveryId, receipts.size)
            } else {
                // Keep the batch visible after the file request has closed, even for empty files.
                progress(Progress(grant.id, peer.verifiedName, total - remaining + written, total, stop, peer.deviceId,
                    betweenFiles = true, active = { runCatching { valid() }.isSuccess }))
                waiting = true
            }
            return 201 to TransferWire.json(receipts.getValue(file.fileId))
        } finally {
            try {
                if (!published) {
                    target?.delete()
                    record["staging"] = emptyMap<String, Any>(); journal.save(key, record)
                }
            } finally {
                busy.remove(key)
                if (!waiting) progress(null)
            }
        }
    }
    fun receipts(bytes: ByteArray): Pair<Int, ByteArray> = synchronized(this) {
        val (raw, peer, _) = request(bytes, "receipts")
        val m = TransferWire.obj(raw, "manifestHash", "sessionId", "startIndex", "transferId")
        val transfer = TransferWire.id(TransferWire.text(m, "transferId"))
        val key = journal.key(peer.deviceId, identity.deviceId, transfer)
        if (key in busy) throw TransferFailure(409, "write-in-progress")
        val stored = journal.load(key) ?: throw TransferFailure(409, "unknown-transfer")
        val manifest = TransferManifest.parse(stored.getValue("manifest"), TransferWire.text(m, "manifestHash"))
        val (_, record) = record(peer.deviceId, transfer, manifest)
        val start = TransferWire.number(m, "startIndex"); require(start <= manifest.files.size)
        val next = minOf(start + 100, manifest.files.size.toLong())
        @Suppress("UNCHECKED_CAST") val saved = record.getValue("receipts") as Map<String, Any>
        val page = manifest.files.subList(start.toInt(), next.toInt()).mapNotNull { saved[it.fileId] }
        200 to TransferWire.envelope(identity, "receipts", m + mapOf("nextIndex" to next, "receipts" to page))
    }
    fun cancel(bytes: ByteArray): Pair<Int, ByteArray> = synchronized(this) {
        val (raw, peer, _) = request(bytes, "cancel")
        val m = TransferWire.obj(raw, "sessionId", "transferId")
        TransferWire.id(TransferWire.text(m, "transferId"))
        grants.entries.removeIf { it.value.peer == peer.deviceId && it.value.transfer == m["transferId"] }
        // A restarted sender uses a fresh session to cancel its own pending offer.
        if (pendingBindings[peer.deviceId]?.second == m["transferId"]) {
            pending.remove(peer.deviceId)?.decision?.complete(false)
            pendingBindings.remove(peer.deviceId)
        }
        200 to TransferWire.envelope(identity, "cancel", m)
    }
    fun error(bytes: ByteArray, operation: String, code: String): ByteArray = runCatching {
        val (m, _, _) = request(bytes, operation)
        TransferWire.envelope(identity, "error", mapOf("code" to code, "operation" to operation,
            "sessionId" to TransferWire.text(m, "sessionId")))
    }.getOrDefault(byteArrayOf())
    @Synchronized fun stop() {
        stopped = true; pending.values.forEach { it.decision.complete(false) }; grants.clear()
    }
}
