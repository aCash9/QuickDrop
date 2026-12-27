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
    fun streamDirectory(key: String, file: String) = File(root, "stream-" + TrustWire.hash("$key.$file".toByteArray()))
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
        val files = root.listFiles()?.filter { it.isFile && !it.name.endsWith(".tmp") } ?: emptyList()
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
        val remaining: java.util.concurrent.atomic.AtomicLong, var complete: Boolean, var started: Long = 0, var transferred: Long = 0)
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
    fun offer(bytes: ByteArray, streaming: Boolean = false): Pair<Int, ByteArray> {
        val (raw, peer, sessionExpires) = request(bytes, if (streaming) "stream-offers" else "offers")
        val m = if (streaming) raw else TransferWire.obj(raw, "files", "manifestHash", "sessionId", "transferId")
        val session = TransferWire.text(m, "sessionId")
        val transfer = TransferWire.id(TransferWire.text(m, "transferId"))
        val manifest = if (streaming) {
            val offer = StreamingOffer.open(bytes, peer.publicKey)
            val files = offer.files.map {
                ManifestFile("", it.fileId, TrustWire.encode(it.name.toByteArray()), it.size ?: throw TransferFailure(413, "stream-limit"))
            }
            TransferManifest(files, offer.manifestHash, offer.files.map { it.sourceTag })
        } else TransferManifest.parse(m.getValue("files"), TransferWire.text(m, "manifestHash"))
        val expires = minOf(now() + 60000, sessionExpires)
        val request: ManifestConsent
        synchronized(this) {
            if (stopped) throw TransferFailure(401, "paused")
            grants.entries.removeIf { it.value.complete || now() >= it.value.expires || !trust.validSession(it.value.session, it.value.peer) }
            if (streaming) grants.entries.removeIf { (_, old) ->
                old.peer == peer.deviceId && old.transfer == transfer && old.session != session &&
                    old.manifest.streaming && old.manifest.hash == manifest.hash
            }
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
                    val base = mapOf("manifestHash" to manifest.hash, "sessionId" to session, "transferId" to transfer) +
                        if (streaming) mapOf("mode" to StreamingOffer.MODE) else emptyMap()
                    if (stopped || pending[peer.deviceId] !== request || now() >= expires || !request.decision.getNow(false)) {
                        if (streaming) discardStream(peer, transfer)
                        403 to TransferWire.envelope(identity, if (streaming) "stream-decision" else "offers", base + ("decision" to
                            if (now() >= expires) "expired" else "declined"))
                    } else {
                        val seconds = ((sessionExpires - now()) / 1000).coerceAtMost(900)
                        require(seconds > 0)
                        checkSpace(request.remaining)
                        val (key, record) = record(peer.deviceId, transfer, manifest)
                        if (streaming) record["streamOffer"] = TrustWire.encode(bytes)
                        record["senderKey"] = TrustWire.encode(peer.publicKey)
                        journal.save(key, record)
                        val grant = Grant(session, peer.deviceId, transfer, manifest, TrustWire.randomId(), now() + seconds * 1000,
                            java.util.concurrent.atomic.AtomicLong(request.remaining), request.saved == manifest.files.size)
                        grants[grant.id] = grant
                        201 to TransferWire.envelope(identity, if (streaming) "stream-approved" else "offers",
                            base + (if (streaming) mapOf("chunkMax" to 1048576) else emptyMap()) + mapOf("expiresIn" to seconds, "grantId" to grant.id))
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
        val peerId: String, val betweenFiles: Boolean = false, val active: () -> Boolean = { true },
        val fileName: String = "", val index: Int = 0, val count: Int = 0, val speed: Long = 0)

    var onSenderCancelled: (String) -> Unit = {}
    var onStreamProgress: (String, Progress?) -> Unit = { _, _ -> }
    var onStreamSaved: (String, List<StreamingOffer.File>) -> Unit = { _, _ -> }

    fun file(proof: ByteArray, length: Long, input: InputStream,
        onSaved: (String, String, Int) -> Unit = { _, _, _ -> },
        progress: (Progress?) -> Unit = {}): Pair<Int, ByteArray> {
        val (raw, peer, _) = request(proof, "files")
        val m = TransferWire.obj(raw, "fileId", "grantId", "manifestHash", "sessionId", "transferId")
        val grant = grants[TransferWire.text(m, "grantId")] ?: throw TransferFailure(401, "invalid-grant")
        require(!grant.manifest.streaming && grant.peer == peer.deviceId)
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
    private val stages = java.util.concurrent.ConcurrentHashMap<String, Pair<String, StagedStream>>()

    private val discarding = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()

    private fun discardStream(peer: VerifiedPeer, transfer: String) {
        val key = journal.key(peer.deviceId, identity.deviceId, transfer)
        val stored = journal.load(key) ?: return
        val proof = stored["streamOffer"] as? String ?: return
        val offer = StreamingOffer.open(TrustWire.decode(proof), peer.publicKey)
        require(offer.transferId == transfer)
        if (key in busy) {
            discarding.add(key)
            return
        }
        stages.remove(key)
        for (file in offer.files) {
            val dir = journal.streamDirectory(key, file.fileId)
            if (dir.exists() && !File(dir, "publication").exists()) {
                check(dir.deleteRecursively()) { "Unable to clear cancelled staging" }
            }
        }
    }

    fun stream(op: String, proof: ByteArray, length: Int = 0, input: InputStream? = null,
               saved: (String, String, Int) -> Unit = { _, _, _ -> }): Pair<Int, ByteArray> {
        val (fields, peer, _) = request(proof, op)
        val transfer = TransferWire.id(TransferWire.text(fields, "transferId"))
        val session = TransferWire.text(fields, "sessionId")
        val key = journal.key(peer.deviceId, identity.deviceId, transfer)
        synchronized(this) {
            if (stopped || !busy.add(key)) throw TransferFailure(409, "write-in-progress")
        }
        try {
            val record = journal.load(key)?.toMutableMap() ?: throw TransferFailure(409, "unknown-transfer")
            val offer = StreamingOffer.open(TrustWire.decode(TransferWire.text(record, "streamOffer")), peer.publicKey)
            require(offer.transferId == transfer && record["receiverKey"] == TrustWire.encode(identity.publicKey))
            bindings(fields, session, transfer, offer.manifestHash)
            if (record["expired"] != null || wall() !in (record["created"] as Long) until (record["deadline"] as Long))
                throw TransferFailure(410, "expired-transfer")
            val grant = (fields["grantId"] as? String)?.let { grants[it] }
            fun valid() {
                if (stopped || grant == null || grants[grant.id] !== grant || grant.session != session ||
                    grant.peer != peer.deviceId || grant.transfer != transfer || grant.manifest.hash != offer.manifestHash ||
                    !grant.manifest.streaming || now() >= grant.expires || !trust.validSession(session, peer.deviceId))
                    throw TransferFailure(401, "expired-grant")
            }
            fun binding(f: StreamingOffer.File) = StagedStream.Grant(peer.publicKey, session, transfer,
                offer.manifestHash, f.fileId, grant?.id.orEmpty())
            fun directory(f: StreamingOffer.File) = journal.streamDirectory(key, f.fileId)
            @Suppress("UNCHECKED_CAST")
            val receipts = (record["receipts"] as Map<String, Any>).toMutableMap()
            if (op == "stream-receipts") {
                StreamingControl.RECEIPTS_REQUEST.open(proof, peer.publicKey)
                val start = TransferWire.number(fields, "startIndex").toInt()
                require(start <= offer.files.size)
                val end = minOf(start + 100, offer.files.size)
                val page = offer.files.subList(start, end).mapNotNull { f ->
                    if (File(directory(f), "publication").exists()) {
                        val receipt = StagedStream(directory(f), f.maxSize).savedReceipt(binding(f), f.sourceTag, identity)
                        if (receipt != null) receipts[f.fileId] = TransferWire.parse(receipt)
                    }
                    receipts[f.fileId]
                }
                record["receipts"] = receipts
                journal.save(key, record)
                return 200 to TransferWire.envelope(identity, op, fields + mapOf("nextIndex" to end, "receipts" to page))
            }
            val file = offer.files.single { it.fileId == fields["fileId"] }
            val slot = binding(file)
            val path = directory(file)
            if (op == "stream-chunks" || (op == "stream-finish" && !File(path, "publication").exists())) valid()
            if (file.fileId !in receipts && offer.files.firstOrNull { it.fileId !in receipts } != file)
                throw TransferFailure(409, "checkpoint-conflict")
            fun report(current: Grant, offset: Long, received: Int) {
                val done = offer.files.sumOf { if (it.fileId in receipts) it.maxSize else 0L }
                val elapsed = now()
                if (current.started == 0L) current.started = elapsed
                current.transferred += received
                val rate = if (elapsed - current.started >= 500) current.transferred * 1000 / (elapsed - current.started) else 0L
                val stop = {
                    synchronized(this) {
                        if (grants.remove(current.id, current)) {
                            onStreamProgress(current.id, null)
                            discardStream(peer, transfer)
                        }
                    }
                }
                onStreamProgress(current.id, Progress(current.id, peer.verifiedName, done + offset,
                    current.manifest.total, stop, peer.deviceId, betweenFiles = true,
                    active = { runCatching { valid() }.isSuccess }, fileName = file.name,
                    index = receipts.size + 1, count = offer.files.size, speed = rate))
            }
            val stage = stages[key]?.takeIf { it.first == file.fileId }?.second ?: StagedStream(path, file.maxSize)
            if (op == "stream-status") return 200 to stage.statusSigned(proof, slot, file.sourceTag, identity)
            if (op == "stream-chunks") {
                checkSpace(file.maxSize - stage.status().offset, grant?.id)
                stages.remove(key)
                val ack = try {
                    stage.appendSigned(proof, length, requireNotNull(input), slot, identity, ::valid)
                } catch (failure: Exception) {
                    onStreamProgress(slot.grantId, null)
                    throw failure
                }
                stages[key] = file.fileId to stage
                grant!!.remaining.addAndGet(-length.toLong())
                synchronized(this) {
                    if (grants[grant.id] === grant) report(grant, stage.status().offset, length)
                }
                return 200 to ack
            }
            require(op == "stream-finish")
            stages.remove(key)
            var targetId: String? = null
            val publishing = !File(path, "publication").exists()
            if (publishing) report(requireNotNull(grant), stage.status().offset, 0)
            var keepProgress = false
            try {
                val result = stage.finishSigned(proof, slot, file.sourceTag, file.size, identity, ::valid) { source, size, hash ->
                    checkSpace(size, grant?.id)
                    val target = destination(file.name)
                    val guarded = object : PendingDownload by target {
                        override fun publish() = synchronized(this@TransferReceiver) {
                            valid()
                            target.publish()
                        }
                    }
                    source.inputStream().use { saveDownload(guarded, size, hash.chunked(2).map { it.toInt(16).toByte() }.toByteArray(), it) }
                    targetId = target.recoveryId
                }
                receipts[file.fileId] = TransferWire.parse(result.second)
                record["receipts"] = receipts
                journal.save(key, record)
                if (receipts.size == offer.files.size) {
                    if (publishing) {
                        grant?.complete = true
                        onStreamSaved(peer.verifiedName, offer.files)
                    }
                } else keepProgress = true
                targetId?.let { saved(file.name, it, receipts.size) }
                return result
            } finally {
                if (publishing && !keepProgress) onStreamProgress(slot.grantId, null)
            }
        } finally {
            synchronized(this) {
                busy.remove(key)
                if (discarding.remove(key)) discardStream(peer, transfer)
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
        grants.entries.removeIf {
            val match = it.value.peer == peer.deviceId && it.value.transfer == m["transferId"]
            if (match && it.value.manifest.streaming) {
                if (!it.value.complete) onSenderCancelled(peer.verifiedName)
                onStreamProgress(it.key, null)
            }
            match
        }
        discardStream(peer, TransferWire.text(m, "transferId"))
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
        stopped = true; stages.clear(); pending.values.forEach { it.decision.complete(false) }; grants.clear()
    }
}

/** A single private staged file. Callers authorize the request before opening or changing it. */
internal class StagedStream(private val directory: File, private val maxBytes: Long) {
    data class Checkpoint(val id: String, val offset: Long, val prefixDigest: String)

    private val journal: TransferJournal
    private val payload = File(directory, "payload")
    private val digest = java.security.MessageDigest.getInstance("SHA-256")
    private var usable = true
    private var committed: Checkpoint

    init {
        require(maxBytes in 0..StreamingOffer.MAX_FILE_BYTES)
        val parent = directory.absoluteFile.parentFile ?: error("Staging directory requires a parent")
        require(parent.isDirectory)
        journal = TransferJournal(directory)
        if (journal.load("invalid") != null) throw TransferFailure(409, "recovery-required")
        val saved = journal.load("checkpoint")
        if (saved == null) {
            check(payload.createNewFile())
            committed = Checkpoint(TrustWire.randomId(), 0, TrustWire.hash(byteArrayOf()))
            persist(committed)
            java.nio.channels.FileChannel.open(parent.toPath(), java.nio.file.StandardOpenOption.READ).use { it.force(true) }
        } else {
            val fields = TransferWire.obj(saved, "id", "offset", "prefixDigest")
            committed = Checkpoint(TransferWire.id(TransferWire.text(fields, "id")),
                TransferWire.number(fields, "offset"), TransferWire.hash(TransferWire.text(fields, "prefixDigest")))
            if (journal.load("publication") != null) {
                usable = false
            } else {
                restorePayload()
            }
        }
    }

    private fun restorePayload() {
        if (!payload.isFile || committed.offset > maxBytes || payload.length() < committed.offset) {
            throw TransferFailure(409, "recovery-required")
        }
        java.io.RandomAccessFile(payload, "rw").use { file ->
            if (file.length() != committed.offset) {
                file.setLength(committed.offset)
                file.fd.sync()
            }
            val buffer = ByteArray(64 * 1024)
            var remaining = committed.offset
            while (remaining > 0) {
                val count = minOf(remaining, buffer.size.toLong()).toInt()
                file.readFully(buffer, 0, count)
                digest.update(buffer, 0, count)
                remaining -= count
            }
        }
        if (prefixDigest() != committed.prefixDigest) throw TransferFailure(409, "recovery-required")
    }

    @Synchronized fun status(): Checkpoint {
        check(usable)
        return committed
    }

    @Synchronized fun append(
        id: String, offset: Long, length: Int, chunkDigest: String, input: InputStream, validate: () -> Unit,
    ): Checkpoint {
        check(usable)
        if (id != committed.id || offset != committed.offset) throw TransferFailure(409, "checkpoint-conflict")
        if (length !in 1..1_048_576 || length.toLong() > maxBytes - offset) {
            throw TransferFailure(413, "stream-limit")
        }
        validate()
        val bytes = input.readNBytesCompat(length)
        if (bytes.size != length || TrustWire.hash(bytes) != chunkDigest) {
            throw TransferFailure(422, "digest-mismatch")
        }
        validate()

        // Any error during durability or journal replacement requires reopening from disk.
        usable = false
        java.io.RandomAccessFile(payload, "rw").use { file ->
            check(file.length() == offset)
            file.seek(offset)
            file.write(bytes)
            file.fd.sync()
            try {
                validate()
            } catch (failure: Exception) {
                file.setLength(offset)
                file.fd.sync()
                usable = true
                throw failure
            }
        }
        digest.update(bytes)
        val next = Checkpoint(TrustWire.randomId(), offset + length, prefixDigest())
        persist(next)
        committed = next
        usable = true
        return next
    }

    internal data class Grant(
        val senderKey: ByteArray, val sessionId: String, val transferId: String,
        val manifestHash: String, val fileId: String, val grantId: String,
    )

    @Synchronized fun savedReceipt(grant: Grant, tag: String, receiver: SigningIdentity): ByteArray? {
        val outcome = journal.load("publication") ?: return null
        val receipt = (outcome["receipt"] as? String)?.let(TrustWire::decode)
            ?: throw TransferFailure(409, "recovery-required")
        val saved = StreamingControl.RECEIPT.open(receipt, receiver.publicKey)
        if (saved["digest"] != committed.prefixDigest || saved["size"] != committed.offset ||
            saved["fileId"] != grant.fileId || saved["sourceTag"] != tag ||
            saved["transferId"] != grant.transferId || saved["manifestHash"] != grant.manifestHash ||
            saved["senderId"] != deviceId(grant.senderKey) || saved["receiverId"] != receiver.deviceId)
            throw TransferFailure(409, "recovery-required")
        return receipt
    }

    @Synchronized fun statusSigned(proof: ByteArray, grant: Grant, tag: String, receiver: SigningIdentity): ByteArray {
        val fields = StreamingControl.STATUS_REQUEST.open(proof, grant.senderKey)
        require(fields["sessionId"] == grant.sessionId && fields["transferId"] == grant.transferId &&
            fields["manifestHash"] == grant.manifestHash && fields["fileId"] == grant.fileId)
        val state = when {
            savedReceipt(grant, tag, receiver) != null -> "saved"
            !usable -> throw TransferFailure(409, "recovery-required")
            committed.offset == 0L -> "empty"
            else -> "staged"
        }
        return TransferWire.envelope(receiver, "stream-status", fields + mapOf("state" to state,
            "checkpointId" to committed.id, "offset" to committed.offset, "prefixDigest" to committed.prefixDigest))
    }

    fun appendSigned(
        proof: ByteArray, contentLength: Int, input: InputStream,
        grant: Grant, receiver: SigningIdentity, validate: () -> Unit,
    ): ByteArray {
        val fields = StreamingControl.CHUNKS.open(proof, grant.senderKey)
        if (fields["sessionId"] != grant.sessionId || fields["transferId"] != grant.transferId ||
            fields["manifestHash"] != grant.manifestHash || fields["fileId"] != grant.fileId ||
            fields["grantId"] != grant.grantId || fields["length"] != contentLength.toLong()) {
            throw TransferFailure(409, "chunk-binding")
        }
        val checkpoint = append(TransferWire.text(fields, "checkpointId"), TransferWire.number(fields, "offset"),
            contentLength, TransferWire.text(fields, "chunkDigest"), input, validate)
        return TransferWire.envelope(receiver, "stream-chunk", mapOf(
            "sessionId" to grant.sessionId, "transferId" to grant.transferId,
            "manifestHash" to grant.manifestHash, "fileId" to grant.fileId,
            "checkpointId" to checkpoint.id, "offset" to checkpoint.offset,
            "prefixDigest" to checkpoint.prefixDigest, "requestHash" to TrustWire.hash(TransferWire.json(fields)),
        ))
    }

    /** The transport authenticates the original peer and resolves the immutable file first. */
    @Synchronized fun finishSigned(
        proof: ByteArray, grant: Grant, sourceTag: String, declaredSize: Long?, receiver: SigningIdentity,
        validate: () -> Unit, publish: (File, Long, String) -> Unit,
    ): Pair<Int, ByteArray> {
        val fields = StreamingControl.FINISH.open(proof, grant.senderKey)
        if (fields["sessionId"] != grant.sessionId || fields["transferId"] != grant.transferId ||
            fields["manifestHash"] != grant.manifestHash || fields["fileId"] != grant.fileId ||
            fields["sourceTag"] != sourceTag) throw TransferFailure(409, "finish-binding")
        val size = TransferWire.number(fields, "size")
        val finalDigest = TransferWire.text(fields, "digest")
        val senderId = deviceId(grant.senderKey)
        savedReceipt(grant, sourceTag, receiver)?.let { receipt ->
            if (finalDigest != committed.prefixDigest || size != committed.offset) throw TransferFailure(409, "finish-binding")
            return 200 to receipt
        }
        check(usable)
        if (fields["grantId"] != grant.grantId || fields["checkpointId"] != committed.id) {
            throw TransferFailure(409, "checkpoint-conflict")
        }
        validate()
        val lengthMismatch = size != committed.offset || (declaredSize != null && declaredSize != size)
        if (lengthMismatch || finalDigest != committed.prefixDigest) {
            journal.save("invalid", emptyMap())
            usable = false
            payload.delete()
            if (lengthMismatch) throw TransferFailure(409, "length-mismatch")
            throw TransferFailure(422, "digest-mismatch")
        }
        val receipt = TransferWire.envelope(receiver, "stream-receipt", mapOf(
            "sessionId" to grant.sessionId, "transferId" to grant.transferId, "manifestHash" to grant.manifestHash,
            "fileId" to grant.fileId, "sourceTag" to sourceTag, "digest" to finalDigest, "size" to size,
            "senderId" to senderId, "receiverId" to receiver.deviceId, "mode" to StreamingOffer.MODE, "status" to "saved",
        ))
        usable = false
        journal.save("publication", emptyMap())
        validate()
        publish(payload, size, finalDigest)
        journal.save("publication", mapOf("receipt" to TrustWire.encode(receipt)))
        payload.delete()
        return 201 to receipt
    }

    private fun prefixDigest(): String {
        // Android's SHA-256 provider can be copied. Other providers can rehash the bounded-buffer file.
        val copy = try { digest.clone() as java.security.MessageDigest } catch (_: CloneNotSupportedException) {
            java.security.MessageDigest.getInstance("SHA-256").also { fallback ->
                payload.inputStream().use { source ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val count = source.read(buffer)
                        if (count < 0) break
                        fallback.update(buffer, 0, count)
                    }
                }
            }
        }
        return copy.digest().joinToString("") { "%02x".format(it) }
    }

    private fun persist(checkpoint: Checkpoint) {
        journal.save("checkpoint", mapOf("id" to checkpoint.id, "offset" to checkpoint.offset,
            "prefixDigest" to checkpoint.prefixDigest))
    }
}

/** One approved slot. The caller owns the immutable source and durable final metadata. */
internal class StreamSender(
    private val sender: SigningIdentity, private val receiverKey: ByteArray,
    private val grant: StagedStream.Grant, private val file: StreamingOffer.File,
) {
    private val base = mapOf("sessionId" to grant.sessionId, "transferId" to grant.transferId,
        "manifestHash" to grant.manifestHash, "fileId" to file.fileId)

    init {
        require(grant.senderKey.contentEquals(sender.publicKey) && grant.fileId == file.fileId)
    }

    fun send(source: InputStream, persistFinal: (Long, String) -> Unit,
             post: (String, ByteArray, ByteArray?) -> ByteArray): ByteArray {
        fun exchange(op: String, fields: Map<String, Any>, kind: StreamingControl, bytes: ByteArray? = null): Map<String, Any> {
            val response = post(op, TransferWire.envelope(sender, op, fields), bytes)
            return kind.open(response, receiverKey).also { reply -> require(base.all { reply[it.key] == it.value }) }
        }
        val nonce = TrustWire.randomId()
        val status = exchange("stream-status", base + ("requestId" to nonce), StreamingControl.STATUS_REPLY)
        require(status["requestId"] == nonce && status["state"] != "saved")
        var offset = TransferWire.number(status, "offset")
        require(offset <= file.maxSize && (status["state"] == "empty") == (offset == 0L))
        var checkpoint = TransferWire.text(status, "checkpointId")
        val hash = java.security.MessageDigest.getInstance("SHA-256")
        fun prefix() = (hash.clone() as java.security.MessageDigest).digest().joinToString("") { "%02x".format(it) }
        val buffer = ByteArray(1_048_576)
        var remaining = offset
        while (remaining > 0) {
            val count = source.read(buffer, 0, minOf(remaining, buffer.size.toLong()).toInt())
            require(count > 0)
            hash.update(buffer, 0, count)
            remaining -= count
        }
        require(prefix() == status["prefixDigest"])
        while (true) {
            val count = source.read(buffer)
            if (count < 0) break
            require(count > 0 && offset + count <= file.maxSize)
            val bytes = if (count == buffer.size) buffer else buffer.copyOf(count)
            hash.update(bytes)
            val fields = base + mapOf("grantId" to grant.grantId, "checkpointId" to checkpoint,
                "offset" to offset, "length" to count, "chunkDigest" to TrustWire.hash(bytes))
            val ack = exchange("stream-chunks", fields, StreamingControl.CHUNK, bytes)
            offset += count
            require(ack["requestHash"] == TrustWire.hash(TransferWire.json(fields)) &&
                ack["offset"] == offset && ack["prefixDigest"] == prefix() && ack["checkpointId"] != checkpoint)
            checkpoint = TransferWire.text(ack, "checkpointId")
        }
        require(file.size == null || offset == file.size)
        val digest = prefix()
        persistFinal(offset, digest)
        val final = base + mapOf("size" to offset, "digest" to digest, "sourceTag" to file.sourceTag)
        val proof = TransferWire.envelope(sender, "stream-finish", final +
            mapOf("checkpointId" to checkpoint, "grantId" to grant.grantId))
        val receipt = post("stream-finish", proof, null)
        val saved = StreamingControl.RECEIPT.open(receipt, receiverKey)
        require(final.all { saved[it.key] == it.value } && saved["senderId"] == sender.deviceId &&
            saved["receiverId"] == deviceId(receiverKey))
        return receipt
    }
}
