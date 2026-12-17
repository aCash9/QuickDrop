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
    @JvmStatic fun main(args: Array<String>) {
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
