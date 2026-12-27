package com.akash.quickdrop

import android.content.ContentResolver
import android.net.Uri
import android.provider.OpenableColumns
import java.io.IOException
import java.net.URI
import java.security.MessageDigest
import java.util.concurrent.CompletableFuture

/** Service-owned v2 sender. Immutable IDs and signed receipts survive every attempt. */
internal class TransferClient(private val resolver: ContentResolver, private val identity: SigningIdentity,
    private val peers: VerifiedPeers, private val allowStreaming: Boolean, private val control: TransferControl = TransferControl()) {
    private val upload = FileUpload(resolver, control)
    private fun open(uri: String) = control.source(TransferSource.open { resolver.openInputStream(Uri.parse(uri)) })
    fun send(initial: OutgoingTransfer,
        compare: (String, String, String, Boolean) -> CompletableFuture<Boolean>,
        save: (OutgoingTransfer) -> Unit, progress: (TransferMeter) -> Unit) {
        var record = initial
        fun persist(next: OutgoingTransfer) { save(next); record = next }
        record.checkRetry(System.currentTimeMillis())
        require(record.sources.size in 1..10000 && record.sources.all { Uri.parse(it).scheme == ContentResolver.SCHEME_CONTENT })
        require(record.senderId.isEmpty() || record.senderId == identity.deviceId) { "Local identity changed. Recovery cannot inherit old trust." }
        val endpoint = URI(record.endpoint); val pin = record.pin
        val streaming: Boolean
        val capabilities = upload.connect(endpoint.resolve("/v2/capabilities"), pin)
        try {
            capabilities.setRequestProperty("Accept-Encoding", "identity")
            require(capabilities.responseCode == 200) { "This device does not support v2 file sharing yet." }
            require(capabilities.getHeaderField("Transfer-Encoding") == null && capabilities.getHeaderField("Content-Encoding") == null)
            require(capabilities.contentLength in 1..4096)
            val caps = TransferWire.obj(TransferWire.parse(capabilities.inputStream.use {
                it.readNBytesCompat(capabilities.contentLength)
            }), "features", "versions")
            require(caps["versions"] == listOf(2L))
            val features = caps["features"] as? List<*> ?: error("Invalid capabilities")
            require(features.all { it is String } && features.containsAll(listOf("mutual-p256", "manifest", "receipts")))
            val supported = allowStreaming && StreamingOffer.MODE in features
            streaming = record.streamTags.isNotEmpty() || (supported && record.files.isEmpty() && record.offeredAt == 0L)
            require(!streaming || supported) { "This transfer requires a streaming receiver." }
        } finally { upload.disconnect(capabilities) }
        if (record.files.isEmpty()) {
            require(record.sources.size <= 10_000) { "Choose up to 10,000 files." }
            var total = 0L
            val files = record.sources.map { source ->
                control.check()
                val uri = Uri.parse(source)
                val name = resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
                    if (it.moveToFirst()) it.getString(0) else null
                } ?: "QuickDrop file"
                val hash = MessageDigest.getInstance("SHA-256")
                var size = 0L
                open(source).use { input ->
                    val buffer = ByteArray(65536)
                    while (true) {
                        control.check()
                        val n = input.read(buffer); if (n < 0) break
                        size += n; require(size <= if (streaming) StreamingOffer.MAX_FILE_BYTES else 1_073_741_824L) { "File exceeds the negotiated size limit." }
                        total += n
                        require(total <= if (streaming) StreamingOffer.MAX_BATCH_BYTES else 10_737_418_240L) { "Selection exceeds the negotiated batch limit. Choose fewer files." }
                        hash.update(buffer, 0, n)
                    }
                }
                ManifestFile(hash.digest().joinToString("") { "%02x".format(it) }, TrustWire.randomId(),
                    TrustWire.encode(name.toByteArray(Charsets.UTF_8)), size)
            }
            TransferManifest.create(files, streaming) // Validate before any offer.
            persist(record.copy(files = files, senderId = identity.deviceId,
                streamTags = if (streaming) files.map { TrustWire.randomId() } else emptyList()))
        }
        control.check()
        persist(record.copy(state = "waiting", message = "Waiting for identity verification and file approval"))
        val (peer, session) = TrustClient(upload, identity, peers).authenticate(endpoint, pin, compare = compare)
        record = OutgoingRecovery.bind(record, identity.deviceId, peer)
        val manifest = record.manifest
        val wall = System.currentTimeMillis()
        persist(record.copy(receiverId = peer.deviceId, offeredAt = record.offeredAt.takeIf { it != 0L } ?: wall, lastWall = wall))
        val base = mapOf("manifestHash" to manifest.hash, "sessionId" to session.sessionId, "transferId" to record.id)
        fun valid() {
            control.check()
            require(peers.active(session.sessionId, android.os.SystemClock.elapsedRealtime()) != null) { "Trust session ended." }
        }
        fun post(operation: String, proof: ByteArray, accepted: Set<Int>, chunk: ByteArray? = null): ByteArray {
            valid()
            val bytes = chunk ?: proof
            val c = upload.connect(endpoint.resolve("/v2/$operation"), pin)
            try {
                c.requestMethod = "POST"; c.doOutput = true; c.readTimeout = 70000
                c.setFixedLengthStreamingMode(bytes.size)
                c.setRequestProperty("Content-Type", if (chunk == null) "application/json" else "application/octet-stream")
                if (chunk != null) c.setRequestProperty("QuickDrop-Proof", TrustWire.encode(proof))
                c.setRequestProperty("Accept-Encoding", "identity")
                c.outputStream.use { it.write(bytes) }
                val code = c.responseCode
                if (operation in setOf("offers", "stream-offers") && code == 403) {
                    require(c.getHeaderField("Transfer-Encoding") == null && c.getHeaderField("Content-Encoding") == null)
                    require(c.contentLength in 1..8192)
                    val response = requireNotNull(c.errorStream).use { it.readNBytesCompat(c.contentLength) }
                    if (streaming) {
                        val decision = StreamingControl.DECISION.open(response, peer.publicKey)
                        require(base.all { decision[it.key] == it.value })
                        throw TransferFailure(403, TransferWire.text(decision, "decision"))
                    }
                    throw TransferFailure(403, TransferReplies.rejection(response, peer, session.sessionId, record.id, manifest.hash))
                }
                if (code !in accepted) throw IOException("Request rejected (HTTP $code). No legacy fallback was attempted.")
                require(c.getHeaderField("Transfer-Encoding") == null && c.getHeaderField("Content-Encoding") == null)
                require(c.contentLength in 1..TransferWire.LIMIT)
                return c.inputStream.use { it.readNBytesCompat(c.contentLength) }
            } finally { upload.disconnect(c) }
        }
        fun request(operation: String, value: Any, accepted: Set<Int>) =
            post(operation, TransferWire.envelope(identity, operation, value), accepted)
        fun reconcile(start: Int) {
            val page = request(manifest.receiptOperation, base + ("startIndex" to start), setOf(200))
            persist(OutgoingRecovery.page(record, page, peer, session.sessionId, start))
        }
        val started = android.os.SystemClock.elapsedRealtime()
        var sentBytes = 0L
        fun meter(current: Long = 0) {
            val elapsed = (android.os.SystemClock.elapsedRealtime() - started).coerceAtLeast(1)
            progress(TransferMeter(record.savedBytes + current, manifest.total, sentBytes * 1000 / elapsed))
        }
        var finished = false
        try {
            if (!streaming && initial.offeredAt != 0L) {
                // A killed process cannot revoke its old grant. Fresh authentication can cancel
                // this identity-bound transfer before the explicit retry creates a new offer.
                val cancellation = mapOf("sessionId" to session.sessionId, "transferId" to record.id)
                val answer = request("cancel", cancellation, setOf(200))
                require(TransferWire.obj(TransferWire.verified(answer, peer.publicKey, "cancel"),
                    "sessionId", "transferId") == cancellation)
            }
            val response = if (streaming) request("stream-offers", base + mapOf("files" to manifest.streamFiles(),
                "mode" to StreamingOffer.MODE), setOf(201))
            else request("offers", base + ("files" to manifest.files.map { it.wire() }), setOf(201))
            val grant = if (streaming) StreamingControl.APPROVED.open(response, peer.publicKey)
            else TransferWire.obj(TransferWire.verified(response, peer.publicKey, "offers"),
                "expiresIn", "grantId", "manifestHash", "sessionId", "transferId")
            base.forEach { (k, v) -> require(grant[k] == v) }
            val grantId = TransferWire.id(TransferWire.text(grant, "grantId"))
            val seconds = TransferWire.number(grant, "expiresIn"); require(seconds in 1..900)
            val deadline = minOf(session.expires, android.os.SystemClock.elapsedRealtime() + seconds * 1000)
            // Reconcile every page before opening a source, including after a lost final reply or process death.
            manifest.files.indices.step(100).forEach(::reconcile)
            persist(record.copy(state = "sending", message = "Sending unfinished files")); meter()
            for ((index, file) in manifest.files.withIndex()) {
                if (file.fileId in record.receipts) continue
                valid(); require(android.os.SystemClock.elapsedRealtime() < deadline) { "Approval expired. Retry for fresh consent." }
                persist(record.copy(activeFileId = file.fileId, message = "Sending ${index + 1} of ${manifest.files.size}"))
                if (streaming) {
                    val slot = StagedStream.Grant(identity.publicKey, session.sessionId, record.id, manifest.hash, file.fileId, grantId)
                    val source = StreamingOffer.File(file.fileId, manifest.tags[index], file.displayName, file.size, file.size)
                    val sender = StreamSender(identity, peer.publicKey, slot, source)
                    try {
                        val receipt = open(record.sources[index]).use { input ->
                            sender.send(input, { size, digest ->
                                // The original size and digest are already durable in the outgoing journal.
                                require(size == file.size && digest == file.digest) { "Source changed. Select the file again." }
                            }) { op, signed, bytes ->
                                valid()
                                require(android.os.SystemClock.elapsedRealtime() < deadline)
                                val reply = post(op, signed, if (op == "stream-finish") setOf(200, 201) else setOf(200), bytes)
                                if (bytes != null) {
                                    sentBytes += bytes.size
                                    meter(TransferWire.number(StreamingControl.CHUNK.open(reply, peer.publicKey), "offset"))
                                }
                                reply
                            }
                        }
                        valid()
                        persist(OutgoingRecovery.receipt(record, receipt, peer, session.sessionId, file))
                    } catch (failure: Exception) {
                        runCatching { valid(); reconcile(index / 100 * 100) }
                        if (file.fileId !in record.receipts) throw failure
                    }
                    meter()
                    continue
                }
                val proof = TransferWire.envelope(identity, "files", base + mapOf("grantId" to grantId, "fileId" to file.fileId))
                val c = upload.connect(endpoint.resolve("/v2/files"), pin)
                try {
                    c.requestMethod = "POST"; c.doOutput = true; c.setFixedLengthStreamingMode(file.size)
                    c.setRequestProperty("Content-Type", "application/octet-stream")
                    c.setRequestProperty("QuickDrop-Proof", TrustWire.encode(proof))
                    c.setRequestProperty("Accept-Encoding", "identity")
                    open(record.sources[index]).use { input -> c.outputStream.use { out ->
                        TransferSource.copyApproved(input, out, file, {
                            valid(); require(android.os.SystemClock.elapsedRealtime() < deadline) { "Approval expired. Retry for fresh consent." }
                        }, { count, n -> sentBytes += n; meter(count) })
                    } }
                    require(c.responseCode in setOf(200, 201)) { "File was not saved (HTTP ${c.responseCode})." }
                    require(c.getHeaderField("Transfer-Encoding") == null && c.getHeaderField("Content-Encoding") == null)
                    require(c.contentLength in 1..8192)
                    val receipt = c.inputStream.use { it.readNBytesCompat(c.contentLength) }
                    valid()
                    persist(OutgoingRecovery.receipt(record, receipt, peer, session.sessionId, file))
                    meter()
                } catch (failure: Exception) {
                    try {
                        valid(); reconcile(index / 100 * 100)
                        require(file.fileId in record.receipts); meter()
                    } catch (recovery: Exception) { failure.addSuppressed(recovery); throw failure }
                } finally { upload.disconnect(c) }
            }
            valid(); finished = true
        } finally {
            // Best effort only. The durable cancelled/interrupted state never depends on this reply.
            if (!finished && (!streaming || control.stopped)) runCatching {
                val clean = FileUpload(resolver)
                val bytes = TransferWire.envelope(identity, "cancel", mapOf("sessionId" to session.sessionId, "transferId" to record.id))
                val c = clean.connect(endpoint.resolve("/v2/cancel"), pin)
                try {
                    c.requestMethod = "POST"; c.doOutput = true; c.connectTimeout = 2000; c.readTimeout = 2000
                    c.setRequestProperty("Content-Type", "application/json"); c.setFixedLengthStreamingMode(bytes.size)
                    c.outputStream.use { it.write(bytes) }; c.responseCode
                } finally { clean.disconnect(c) }
            }
        }
    }
}
