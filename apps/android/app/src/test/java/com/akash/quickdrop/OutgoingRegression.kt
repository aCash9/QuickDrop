package com.akash.quickdrop

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.file.Files
import java.util.concurrent.CompletableFuture

/** Real production journal, signatures, receiver and recovery logic; no Android installation. */
object OutgoingRegression {
    private var passed = 0
    private fun test(name: String, body: () -> Unit) {
        try { body(); passed++; println("PASS $name") } catch (e: Throwable) { throw AssertionError(name, e) }
    }
    private fun rejects(body: () -> Unit) { check(runCatching(body).isFailure) }
    private fun record(r: ConsentRegression.Rig, files: List<ManifestFile>) = OutgoingTransfer(
        r.transfer, "https://192.168.1.2:8765", "a".repeat(64), "Mac ☃",
        files.indices.map { "content://provider/file/$it" }, senderId = r.sender.deviceId,
        receiverId = r.receiver.deviceId, files = files, state = "sending", offeredAt = r.wall, lastWall = r.wall)
    private fun peer(r: ConsentRegression.Rig) = VerifiedPeer(r.receiver.deviceId, r.receiver.publicKey, "Mac", "", 1)
    private fun page(r: ConsentRegression.Rig, m: TransferManifest, start: Int) =
        r.engine.receipts(r.signed("receipts", r.base(m) + ("startIndex" to start))).second
    private fun journalTest(body: (OutgoingJournal) -> Unit) {
        val root = Files.createTempDirectory("quickdrop-outgoing").toFile()
        try { body(OutgoingJournal(root)) } finally { root.deleteRecursively() }
    }
    private fun streamingOfferFixture() {
        val fixture = Files.readString(java.nio.file.Path.of("../../../protocol/fixtures/streaming-v2-vectors.json"))
        fun field(text: String, name: String): String =
            Regex(""" "$name"\s*:\s*"([^"]+)" """.trim()).find(text)?.groupValues?.get(1)
                ?: error("Missing streaming fixture field $name")
        val key = TrustWire.decode(field(fixture.substringAfter("\"sender\""), "publicKey"))
        val vector = fixture.substringAfter("\"stream-offers\"").substringAfter("\"envelope\"")
        val envelope = mapOf("payload" to field(vector, "payload"), "signature" to field(vector, "signature"))
        val offer = StreamingOffer.open(TransferWire.json(envelope), key)
        check(offer.manifestHash == field(fixture, "manifestHash"))
        val file = offer.files.single()
        check(file.name == "abc.txt" && file.size == null && file.maxSize == 16L)
        val receiver = TrustWire.decode(field(fixture.substringAfter("\"receiver\""), "publicKey"))
        val controls = StreamingControl.entries
        val controlVectors = Regex("""\s*"operation"\s*:\s*""").split(fixture).drop(2)
        check(controlVectors.size == controls.size)
        for ((control, entry) in controls.zip(controlVectors)) {
            val sender = field(entry, "signer") == "sender"
            val controlEnvelope = entry.substringAfter("\"envelope\"")
            val body = TransferWire.json(mapOf("payload" to field(controlEnvelope, "payload"),
                "signature" to field(controlEnvelope, "signature")))
            val actual = control.open(body, if (sender) key else receiver)
            val expected = TrustWire.decode(field(controlEnvelope, "payload"))
            check(TransferWire.json(actual).contentEquals(expected))
            rejects { control.open(body, if (sender) receiver else key) }
        }
        val changed = envelope + ("payload" to TrustWire.encode("{}".toByteArray()))
        rejects { StreamingOffer.open(TransferWire.json(changed), key) }
    }

    private fun stagedStreamRecovery() {
        val directory = Files.createTempDirectory("quickdrop-stage-test").toFile()
        try {
            val stage = StagedStream(directory, 6)
            val empty = stage.status()
            val bytes = "abc".toByteArray()
            val digest = TrustWire.hash(bytes)
            val committed = stage.append(empty.id, 0, 3, digest, bytes.inputStream()) {}
            check(committed.offset == 3L && committed.id != empty.id && committed.prefixDigest == digest)
            rejects { stage.append(empty.id, 0, 3, digest, bytes.inputStream()) { error("authorized stale chunk") } }
            val payload = directory.resolve("payload")
            payload.appendText("tail")
            val recovered = StagedStream(directory, 6)
            check(recovered.status() == committed)
            var validations = 0
            rejects {
                recovered.append(committed.id, 3, 3, digest, bytes.inputStream()) {
                    if (++validations == 3) throw TransferFailure(403, "expired")
                }
            }
            check(validations == 3 && payload.readBytes().contentEquals(bytes))
            ConsentRegression.Rig().use { rig ->
                val grant = StagedStream.Grant(rig.sender.publicKey, TrustWire.randomId(), TrustWire.randomId(),
                    digest, TrustWire.randomId(), TrustWire.randomId())
                val fields = mapOf("sessionId" to grant.sessionId, "transferId" to grant.transferId,
                    "manifestHash" to grant.manifestHash, "fileId" to grant.fileId, "grantId" to grant.grantId,
                    "checkpointId" to committed.id, "offset" to committed.offset, "chunkDigest" to digest, "length" to 3)
                val proof = TransferWire.envelope(rig.sender, "stream-chunks", fields)
                rejects { recovered.appendSigned(proof, 2, bytes.inputStream(), grant, rig.receiver) {} }
                check(recovered.status() == committed)
                val ack = recovered.appendSigned(proof, 3, bytes.inputStream(), grant, rig.receiver) {}
                val reply = StreamingControl.CHUNK.open(ack, rig.receiver.publicKey)
                check(reply["offset"] == 6L && reply["prefixDigest"] == TrustWire.hash(bytes + bytes))
                check(reply["requestHash"] == TrustWire.hash(TransferWire.json(fields)))
            }
            payload.writeText("corrupt")
            rejects { StagedStream(directory, 6) }
        } finally {
            directory.deleteRecursively()
        }
    }

    private fun stagedPublicationRecovery() {
        ConsentRegression.Rig().use { rig ->
            val directory = rig.root.resolve("stream")
            val stage = StagedStream(directory, 0)
            val checkpoint = stage.status()
            val grant = StagedStream.Grant(rig.sender.publicKey, TrustWire.randomId(), TrustWire.randomId(),
                checkpoint.prefixDigest, TrustWire.randomId(), TrustWire.randomId())
            val sourceTag = TrustWire.randomId()
            val proof = TransferWire.envelope(rig.sender, "stream-finish", mapOf(
                "sessionId" to grant.sessionId, "transferId" to grant.transferId, "manifestHash" to grant.manifestHash,
                "fileId" to grant.fileId, "grantId" to grant.grantId, "checkpointId" to checkpoint.id,
                "size" to 0, "digest" to checkpoint.prefixDigest, "sourceTag" to sourceTag,
            ))
            var publications = 0
            val saved = stage.finishSigned(proof, grant, sourceTag, 0, rig.receiver, {}) { file, size, digest ->
                check(size == 0L && file.length() == 0L && digest == checkpoint.prefixDigest)
                publications++
            }
            val recovered = StagedStream(directory, 0).finishSigned(proof, grant, sourceTag, 0, rig.receiver,
                { error("old grant reused") }) { _, _, _ -> error("published twice") }
            check(saved.first == 201 && recovered.first == 200 && saved.second.contentEquals(recovered.second))
            check(publications == 1)
        }
    }

    private fun resumeStream() {
        ConsentRegression.Rig().use { rig ->
            val directory = rig.root.resolve("resume")
            val data = ByteArray(1_048_579) { it.toByte() }
            val size = data.size.toLong()
            val grant = StagedStream.Grant(rig.sender.publicKey, TrustWire.randomId(), TrustWire.randomId(),
                TrustWire.hash(data), TrustWire.randomId(), TrustWire.randomId())
            val file = StreamingOffer.File(grant.fileId, TrustWire.randomId(), "test", size, size)
            val sender = StreamSender(rig.sender, rig.receiver.publicKey, grant, file)
            var stage = StagedStream(directory, size)
            val sent = mutableListOf<Int>()
            var finalSaved = false
            fun attempt(source: ByteArray) = sender.send(source.inputStream(), { length, hash ->
                check(length == size && hash == TrustWire.hash(data))
                finalSaved = true
            }) { op, proof, chunk ->
                when (op) {
                    "stream-status" -> stage.statusSigned(proof, grant, file.sourceTag, rig.receiver)
                    "stream-chunks" -> {
                        sent.add(chunk!!.size)
                        val ack = stage.appendSigned(proof, chunk.size, chunk.inputStream(), grant, rig.receiver, {})
                        if (sent.size == 1) error("lost reply")
                        ack
                    }
                    "stream-finish" -> stage.finishSigned(proof, grant, file.sourceTag, size, rig.receiver, {}) { path, _, _ ->
                        check(finalSaved && path.readBytes().contentEquals(data))
                    }.second
                    else -> error(op)
                }
            }
            rejects { attempt(data) }
            stage = StagedStream(directory, size)
            rejects { attempt(data.clone().apply { this[0] = 1 }) }
            check(!finalSaved && sent == listOf(1_048_576))
            val receipt = attempt(data)
            check(sent == listOf(1_048_576, 3))
            check(receipt.contentEquals(StagedStream(directory, size).savedReceipt(grant, file.sourceTag, rig.receiver)))
        }
    }

    @JvmStatic fun main(args: Array<String>) {
        test("fresh consent retains a checkpoint while explicit cancellation discards it") {
            ConsentRegression.Rig().use { rig ->
                val bytes = "prefix".toByteArray()
                val file = rig.file(bytes)
                val manifest = TransferManifest.create(listOf(file)).streaming(listOf(TrustWire.randomId()))
                fun approve(): String {
                    val offer = rig.signed("stream-offers", rig.base(manifest) +
                        mapOf("mode" to StreamingOffer.MODE, "files" to manifest.streamFiles()))
                    val (code, approval) = rig.engine.offer(offer, streaming = true)
                    check(code == 201)
                    return TransferWire.text(StreamingControl.APPROVED.open(approval, rig.receiver.publicKey), "grantId")
                }
                fun status(): Map<String, Any> {
                    val proof = rig.signed("stream-status", rig.base(manifest) +
                        mapOf("fileId" to file.fileId, "requestId" to TrustWire.randomId()))
                    return StreamingControl.STATUS_REPLY.open(rig.engine.stream("stream-status", proof).second, rig.receiver.publicKey)
                }
                val grant = approve()
                val initial = status()
                val proof = rig.signed("stream-chunks", rig.base(manifest) + mapOf("fileId" to file.fileId,
                    "grantId" to grant, "offset" to 0, "checkpointId" to initial.getValue("checkpointId"),
                    "chunkDigest" to file.digest, "length" to bytes.size))
                rig.engine.stream("stream-chunks", proof, bytes.size, bytes.inputStream())
                rig.session = rig.authenticate()
                check(approve() != grant)
                check(status()["offset"] == file.size)
                rejects { rig.engine.stream("stream-chunks", proof, bytes.size, bytes.inputStream()) }
                val events = mutableListOf<String>()
                rig.engine.onSenderCancelled = { events.add("cancelled") }
                rig.engine.onStreamProgress = { _, value -> if (value == null) events.add("cleared") }
                repeat(2) {
                    rig.engine.cancel(rig.signed("cancel", mapOf("sessionId" to rig.session, "transferId" to rig.transfer)))
                }
                check(events == listOf("cancelled", "cleared"))
                approve()
                val reset = status()
                check(reset["offset"] == 0L && reset["checkpointId"] != initial["checkpointId"] && rig.publishes == 0)
            }
        }
        test("signed streaming offer, publication and fresh-session receipt recovery") {
            ConsentRegression.Rig().use { rig ->
                val bytes = ByteArray(1048600) { it.toByte() }
                val file = rig.file(bytes)
                val tags = listOf(TrustWire.randomId())
                val manifest = TransferManifest.create(listOf(file)).streaming(tags)
                val record = record(rig, listOf(file)).copy(streamTags = tags)
                val offer = rig.signed("stream-offers", rig.base(manifest) +
                    mapOf("mode" to StreamingOffer.MODE, "files" to manifest.streamFiles()))
                val (code, approval) = rig.engine.offer(offer, streaming = true)
                check(code == 201)
                val token = StreamingControl.APPROVED.open(approval, rig.receiver.publicKey)
                val grant = StagedStream.Grant(rig.sender.publicKey, rig.session, rig.transfer, manifest.hash,
                    file.fileId, TransferWire.text(token, "grantId"))
                val source = StreamingOffer.File(file.fileId, tags.single(), file.displayName, file.size, file.size)
                val sender = StreamSender(rig.sender, rig.receiver.publicKey, grant, source)
                val events = mutableListOf<TransferReceiver.Progress?>()
                rig.engine.onStreamProgress = { id, value ->
                    check(id == grant.grantId)
                    events.add(value)
                }
                val receipt = sender.send(bytes.inputStream(), { size, hash ->
                    check(size == file.size && hash == file.digest)
                }) { op, proof, chunk -> rig.engine.stream(op, proof, chunk?.size ?: 0, chunk?.inputStream()).second }
                check(events.first()?.bytes == 1_048_576L && events.last() == null)
                check(events.dropLast(1).all { it?.fileName == file.displayName && it.total == file.size })
                check(events[events.lastIndex - 1]?.bytes == file.size)
                check(rig.outputs.single().toByteArray().contentEquals(bytes))
                rig.engine = rig.newEngine()
                rig.session = rig.authenticate()
                val request = rig.signed("stream-receipts", rig.base(manifest) + ("startIndex" to 0))
                val page = rig.engine.stream("stream-receipts", request).second
                val restored = OutgoingRecovery.page(record, page, peer(rig), rig.session, 0)
                check(restored.receipts[file.fileId] == TrustWire.encode(receipt) && rig.publishes == 1)
                journalTest { journal ->
                    journal.save(restored)
                    check(OutgoingRecovery.bind(journal.load()!!, rig.sender.deviceId, peer(rig)) == restored)
                }
                rejects { OutgoingRecovery.page(record.copy(streamTags = emptyList()), page, peer(rig), rig.session, 0) }
            }
        }
        test("stream resume verifies prefix and sends only the missing suffix", ::resumeStream)
        test("streaming publication returns the durable receipt after reopening", ::stagedPublicationRecovery)
        test("streaming checkpoints survive crash tails and roll back expired writes", ::stagedStreamRecovery)
        test("signed streaming offer matches shared fixture and rejects mutation", ::streamingOfferFixture)
        test("100-file batch survives cancellation, restart and lost final receipt without duplicates") {
            ConsentRegression.Rig().use { r -> journalTest { journal ->
                val bodies = (0 until 100).map { i -> if (i % 10 == 0) byteArrayOf() else byteArrayOf(i.toByte(), 0, -1) }
                val files = bodies.mapIndexed { i, bytes -> r.file(bytes, "batch-$i-☃.bin") }
                val manifest = TransferManifest.create(files)
                var local = record(r, files)
                journal.save(local)
                val grant = r.grant(manifest)
                for (i in 0 until 47) {
                    val receipt = r.write(manifest, grant, files[i], bodies[i]).second
                    // Publication 46 survives even though the sender never checkpoints its reply.
                    if (i != 46) {
                        local = OutgoingRecovery.receipt(local, receipt, peer(r), r.session, files[i])
                        journal.save(local)
                    }
                }
                r.cancel()
                r.engine.stop(); r.engine = r.newEngine(); r.session = r.authenticate()
                local = OutgoingRecovery.bind(OutgoingRecovery.interrupted(journal.load()!!), r.sender.deviceId, peer(r))
                val retryGrant = r.grant(manifest)
                local = OutgoingRecovery.page(local, page(r, manifest, 0), peer(r), r.session, 0)
                check(local.receipts.size == 47)
                check(OutgoingRecovery.unfinished(local) == files.drop(47))
                for (i in 47 until 100) {
                    val receipt = r.write(manifest, retryGrant, files[i], bodies[i]).second
                    if (i != 99) local = OutgoingRecovery.receipt(local, receipt, peer(r), r.session, files[i])
                    journal.save(local)
                }
                // The final publication reply is lost; recover from durable receiver evidence.
                r.engine.stop(); r.engine = r.newEngine(); r.session = r.authenticate()
                local = OutgoingRecovery.bind(OutgoingRecovery.interrupted(journal.load()!!), r.sender.deviceId, peer(r))
                local = OutgoingRecovery.page(local, page(r, manifest, 0), peer(r), r.session, 0)
                journal.save(local)
                check(local.id == r.transfer && local.files == files)
                check(local.receipts.size == 100 && OutgoingRecovery.unfinished(local).isEmpty())
                check(journal.load()!!.receipts == local.receipts)
                check(r.publishes == 100 && r.outputs.size == 100)
                check(r.outputs.indices.all { r.outputs[it].toByteArray().contentEquals(bodies[it]) })
                check(local.savedBytes == bodies.sumOf { it.size.toLong() })
            } }
        }
        test("checkpoint reload preserves immutable bindings after an interrupted worker") {
            ConsentRegression.Rig().use { r -> journalTest { journal ->
                val file = r.file(); val original = record(r, listOf(file))
                journal.save(original)
                check(journal.load() == original)
                val restored = OutgoingRecovery.interrupted(journal.load()!!)
                check(!restored.active && restored.state == "interrupted")
                check(restored.id == original.id && restored.files == original.files && restored.sources == original.sources)
                journal.save(restored)
                check(OutgoingRecovery.interrupted(journal.load()!!) == restored)
            } }
        }
        test("lost final reply and process restart reconcile saved files without duplicate publication") {
            ConsentRegression.Rig().use { r -> journalTest { journal ->
                val files = listOf(r.file(), r.file(name = "empty.txt", bytes = byteArrayOf()), r.file(name = "last.txt"))
                val m = TransferManifest.create(files)
                var local = record(r, files); journal.save(local)
                val grant = r.grant(m)
                r.write(m, grant, files[0]) // Simulate publication followed by a lost reply.
                check(journal.load()!!.receipts.isEmpty())
                r.engine.stop(); r.engine = r.newEngine(); r.session = r.authenticate()
                local = OutgoingRecovery.bind(OutgoingRecovery.interrupted(journal.load()!!), r.sender.deviceId, peer(r))
                val retryGrant = r.grant(m)
                local = OutgoingRecovery.page(local, page(r, m, 0), peer(r), r.session, 0)
                check(OutgoingRecovery.unfinished(local).map { it.fileId } == files.drop(1).map { it.fileId })
                journal.save(local)
                for (file in OutgoingRecovery.unfinished(journal.load()!!)) {
                    val bytes = if (file.size == 0L) byteArrayOf() else "hello".toByteArray()
                    val receipt = r.write(m, retryGrant, file, bytes).second
                    local = OutgoingRecovery.receipt(local, receipt, peer(r), r.session, file)
                    journal.save(local)
                }
                check(r.publishes == 3 && journal.load()!!.receipts.size == 3)
                check(journal.load()!!.savedBytes == 10L)
                check(OutgoingRecovery.unfinished(journal.load()!!).isEmpty())
            } }
        }
        test("cancel preserves a completed file; new session cancels an old unfinished grant before retry") {
            ConsentRegression.Rig().use { r ->
                val files = listOf(r.file(), r.file(name = "second.txt")); val m = TransferManifest.create(files)
                var local = record(r, files)
                val grant = r.grant(m)
                local = OutgoingRecovery.receipt(local, r.write(m, grant, files[0]).second, peer(r), r.session, files[0])
                r.session = r.authenticate()
                r.cancel() // Cancel with the new authenticated session, as a restarted sender does.
                val retryGrant = r.grant(m)
                local = OutgoingRecovery.page(local, page(r, m, 0), peer(r), r.session, 0)
                check(OutgoingRecovery.unfinished(local) == listOf(files[1]))
                r.write(m, retryGrant, files[1]); check(r.publishes == 2)
            }
        }
        test("fresh-session cancellation retires the same peer's pending offer after sender restart") {
            ConsentRegression.Rig().use { r ->
                val m = TransferManifest.create(listOf(r.file()))
                r.decision = { request ->
                    r.session = r.authenticate()
                    r.cancel()
                    check(request.decision.isDone && !request.decision.get())
                }
                check(r.offer(m).first == 403)
                r.decision = { it.decision.complete(true) }
                val grant = r.grant(m)
                check(r.write(m, grant).first == 201 && r.publishes == 1)
            }
        }
        test("receipt scan continues across an empty first page and 100-file boundary") {
            ConsentRegression.Rig().use { r ->
                val files = (0..100).map { r.file(name = "$it.txt") }; val m = TransferManifest.create(files)
                var local = record(r, files)
                val grant = r.grant(m); r.write(m, grant, files.last())
                local = OutgoingRecovery.page(local, page(r, m, 0), peer(r), r.session, 0)
                check(local.receipts.isEmpty())
                local = OutgoingRecovery.page(local, page(r, m, 100), peer(r), r.session, 100)
                check(local.receipts.keys == setOf(files.last().fileId))
                check(OutgoingRecovery.unfinished(local).size == 100)
            }
        }
        test("wrong peer, session, transfer, signature and receipt tampering cannot mark a file saved") {
            ConsentRegression.Rig().use { r ->
                val files = listOf(r.file()); val m = TransferManifest.create(files); val local = record(r, files)
                val grant = r.grant(m); val receipt = r.write(m, grant).second
                val p = peer(r)
                rejects { OutgoingRecovery.receipt(local, receipt, p, TrustWire.randomId(), files[0]) }
                rejects { OutgoingRecovery.receipt(local.copy(id = TrustWire.randomId()), receipt, p, r.session, files[0]) }
                rejects { OutgoingRecovery.receipt(local, receipt + 32, p, r.session, files[0]) }
                rejects { OutgoingRecovery.receipt(local, receipt, p.copy(publicKey = r.sender.publicKey), r.session, files[0]) }
                rejects { OutgoingRecovery.page(local, page(r, m, 0), p, TrustWire.randomId(), 0) }
                val saved = OutgoingRecovery.receipt(local, receipt, p, r.session, files[0])
                rejects { OutgoingRecovery.bind(saved.copy(senderId = r.receiver.deviceId), r.sender.deviceId, p) }
                rejects { OutgoingRecovery.bind(saved, r.sender.deviceId, p.copy(deviceId = r.sender.deviceId)) }
                rejects { OutgoingRecovery.bind(saved.copy(receipts = mapOf(files[0].fileId to TrustWire.encode(receipt + 32))), r.sender.deviceId, p) }
            }
        }
        test("retention, clock rollback and legacy uncertainty fail closed without changing IDs") {
            ConsentRegression.Rig().use { r ->
                val local = record(r, listOf(r.file()))
                local.checkRetry(r.wall); local.checkRetry(r.wall + 7 * 86400000L - 1)
                rejects { local.checkRetry(r.wall - 1) }
                rejects { local.checkRetry(r.wall + 7 * 86400000L) }
                rejects { local.copy(lastWall = r.wall + 100).checkRetry(r.wall) }
                rejects { local.copy(legacy = true).checkRetry(r.wall) }
                rejects { local.copy(state = "expired").checkRetry(r.wall) }
                check(local.id == r.transfer)
            }
        }
        test("stopped and cancelled states survive recovery without automatic resending") {
            ConsentRegression.Rig().use { r -> journalTest { journal ->
                for (state in listOf("preparing", "waiting", "sending", "interrupted", "cancelled", "completed")) {
                    val local = record(r, listOf(r.file())).copy(state = state)
                    journal.save(local)
                    val restored = OutgoingRecovery.interrupted(journal.load()!!)
                    check(!restored.active)
                    check(restored.state == if (local.active) "interrupted" else state)
                }
            } }
        }
        test("source access loss is actionable and leaves existing receipts untouched") {
            ConsentRegression.Rig().use { r ->
                val local = record(r, listOf(r.file()))
                val failure = runCatching { TransferSource.open { throw SecurityException("permission revoked") } }.exceptionOrNull()!!
                check(failure.message!!.contains("File access was lost"))
                rejects { TransferSource.open { null } }
                check(local.receipts.isEmpty() && local.files.size == 1)
            }
        }
        test("changed, truncated and enlarged sources cannot complete; original and empty bytes pass") {
            ConsentRegression.Rig().use { r ->
                val file = r.file(); var bytes = 0L
                val out = ByteArrayOutputStream()
                TransferSource.copyApproved(ByteArrayInputStream("hello".toByteArray()), out, file, {}, { n, _ -> bytes = n })
                check(out.toByteArray().contentEquals("hello".toByteArray()) && bytes == 5L)
                for (source in listOf("jello", "hell", "hello!")) rejects {
                    TransferSource.copyApproved(ByteArrayInputStream(source.toByteArray()), ByteArrayOutputStream(), file, {}, { _, _ -> })
                }
                TransferSource.copyApproved(ByteArrayInputStream(byteArrayOf()), ByteArrayOutputStream(),
                    r.file(bytes = byteArrayOf()), {}, { _, _ -> error("No bytes expected") })
            }
        }
        test("cancellation stops streaming and pending identity decisions") {
            ConsentRegression.Rig().use { r ->
                val bytes = ByteArray(150000); val file = r.file(bytes)
                val control = TransferControl(); val decision = CompletableFuture<Boolean>(); control.comparison(decision)
                val out = ByteArrayOutputStream()
                rejects { TransferSource.copyApproved(ByteArrayInputStream(bytes), out, file, control::check,
                    { _, _ -> control.requestStop() }) }
                check(out.size() == 65536 && !decision.get())
                rejects { control.check() }; rejects { control.comparison(CompletableFuture()) }
                control.stop(); control.stop()
            }
        }
        test("cancel closes tracked network connections and provider streams") {
            val control = TransferControl()
            var disconnected = false; var closed = false
            val connection = object : javax.net.ssl.HttpsURLConnection(java.net.URL("https://127.0.0.1")) {
                override fun connect() {}
                override fun disconnect() { disconnected = true }
                override fun usingProxy() = false
                override fun getCipherSuite() = "test"
                override fun getLocalCertificates(): Array<java.security.cert.Certificate>? = null
                override fun getServerCertificates(): Array<java.security.cert.Certificate> = emptyArray()
            }
            control.track(connection)
            control.source(object : ByteArrayInputStream(byteArrayOf()) { override fun close() { closed = true } })
            control.requestStop(); control.stop()
            check(disconnected && closed)
            rejects { control.track(connection) }
        }
        test("per-file checkpoints distinguish pending, sending, interrupted, cancelled and saved") {
            ConsentRegression.Rig().use { r -> journalTest { journal ->
                val first = r.file(); val second = r.file(name = "second.txt")
                val local = record(r, listOf(first, second)).copy(activeFileId = first.fileId)
                journal.save(local)
                val loaded = journal.load()!!
                check(loaded.fileState(first) == "sending" && loaded.fileState(second) == "pending")
                check(OutgoingRecovery.interrupted(loaded).fileState(first) == "interrupted")
                check(loaded.copy(state = "cancelled").fileState(first) == "cancelled")
                val m = local.manifest; val grant = r.grant(m)
                val saved = OutgoingRecovery.receipt(loaded, r.write(m, grant, first).second, peer(r), r.session, first)
                journal.save(saved)
                check(journal.load()!!.fileState(first) == "saved" && journal.load()!!.activeFileId.isEmpty())
            } }
        }
        test("receiver restart policy honors durable pause for network events and service restart") {
            check(shouldRunReceiver(true, false))
            check(!shouldRunReceiver(false, false) && !shouldRunReceiver(false, true) && !shouldRunReceiver(true, true))
        }
        test("speed and ETA use remaining bytes and do not manufacture estimates without throughput") {
            check(TransferMeter(500, 1000, 100).etaSeconds == 5L)
            check(TransferMeter(1000, 1000, 100).etaSeconds == 0L)
            check(TransferMeter(0, 1000, 0).etaSeconds == null)
        }
        test("interrupted temporary journal writes retain the last durable recovery record") {
            ConsentRegression.Rig().use { r ->
                val root = Files.createTempDirectory("quickdrop-atomic").toFile()
                try {
                    val local = record(r, listOf(r.file())); val journal = OutgoingJournal(root); journal.save(local)
                    java.io.File(root, "current.tmp").writeText("incomplete")
                    check(OutgoingJournal(root).load() == local)
                    journal.clear()
                    check(journal.load() == null && !java.io.File(root, "current.tmp").exists())
                    journal.save(local)
                    java.io.File(root, "current").writeText("corrupt")
                    rejects { OutgoingJournal(root).load() }
                } finally { root.deleteRecursively() }
            }
        }
        println("$passed outgoing lifecycle regression groups passed")
    }
}
