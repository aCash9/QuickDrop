package com.akash.quickdrop

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.CompletableFuture

/** Runs real signed requests through the production handshake and transfer receiver. */
object ConsentRegression {
    private var passed = 0
    private fun test(name: String, body: () -> Unit) {
        try { body(); passed++; println("PASS $name") } catch (e: Throwable) { throw AssertionError(name, e) }
    }
    private fun rejects(body: () -> Unit) { check(runCatching(body).isFailure) }
    private fun identity() = SigningIdentity.fromKeyPairForTest(KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair())
    internal class Records : PeerRecords {
        val peers = mutableMapOf<String, VerifiedPeer>()
        override fun all() = peers.values.toList()
        override fun get(id: String) = peers[id]
        override fun remember(peer: VerifiedPeer) { peers[peer.deviceId] = peer }
        override fun forget(id: String) { peers.remove(id) }
        override fun forgetAll() { peers.clear() }
    }
    internal class Rig : AutoCloseable {
        val root = Files.createTempDirectory("quickdrop-consent").toFile()
        val sender = identity(); val receiver = identity(); val records = Records()
        var time = 1000L; var wall = 1_800_000_000_000L
        var space: Long? = 1024L * 1024 * 1024
        var decision: (ManifestConsent) -> Unit = { it.decision.complete(true) }
        var targetFailure = ""; var publishes = 0; var deletes = 0
        val outputs = mutableListOf<ByteArrayOutputStream>()
        val trust = TrustEngine(receiver, records, "Phone", "a".repeat(64), { _, _, _ ->
            CompletableFuture.completedFuture(true)
        }, { time })
        var session = authenticate()
        val journal = TransferJournal(root)
        var engine = newEngine()
        fun newEngine() = TransferReceiver(receiver, trust, journal, { space }, { _ ->
            if (targetFailure == "insert") throw IllegalStateException("provider error")
            val out = ByteArrayOutputStream(); outputs.add(out)
            object : TransferDestination {
                override val recoveryId = "content://media/external/downloads/1"
                override fun open(): java.io.OutputStream {
                    if (targetFailure == "open") throw SecurityException("provider error")
                    return object : java.io.FilterOutputStream(out) {
                        override fun write(b: ByteArray, off: Int, len: Int) {
                            if (targetFailure == "write") throw IOException("disk full")
                            out.write(b, off, len)
                        }
                    }
                }
                override fun publish(): Boolean {
                    publishes++
                    if (targetFailure == "publish") throw IOException("unknown publication outcome")
                    return true
                }
                override fun delete() { deletes++ }
            }
        }, { _ -> }, { decision(it) }, { time }, { wall })
        fun authenticate(): String {
            val hello = TrustWire.json(mapOf("senderKey" to TrustWire.encode(sender.publicKey),
                "senderName" to TrustWire.name("Mac"), "senderNonce" to TrustWire.randomId(),
                "senderVerification" to "compare"))
            val (transcript, _) = TrustWire.openEnvelope(trust.hello(hello))
            trust.authenticate(TrustWire.envelope(transcript, sender.sign(TrustWire.signedBytes("authenticate", transcript))))
            return TrustWire.transcript(transcript).getValue("sessionId")
        }
        fun file(bytes: ByteArray = "hello".toByteArray(), name: String = "hello.txt") =
            ManifestFile(TrustWire.hash(bytes), TrustWire.randomId(), TrustWire.encode(name.toByteArray()), bytes.size.toLong())
        var transfer = TrustWire.randomId()
        fun base(manifest: TransferManifest) = mapOf("sessionId" to session, "transferId" to transfer, "manifestHash" to manifest.hash)
        fun signed(op: String, value: Any) = TransferWire.envelope(sender, op, value)
        fun offer(manifest: TransferManifest) = engine.offer(signed("offers", base(manifest) +
            ("files" to manifest.files.map { it.wire() })))
        fun grant(manifest: TransferManifest): String {
            val (code, bytes) = offer(manifest); check(code == 201)
            val value = TransferWire.obj(TransferWire.verified(bytes, receiver.publicKey, "offers"),
                "expiresIn", "grantId", "manifestHash", "sessionId", "transferId")
            return TransferWire.text(value, "grantId")
        }
        fun write(manifest: TransferManifest, grant: String, file: ManifestFile = manifest.files.first(),
            bytes: ByteArray = "hello".toByteArray()): Pair<Int, ByteArray> = engine.file(signed("files", base(manifest) +
            mapOf("grantId" to grant, "fileId" to file.fileId)), file.size, ByteArrayInputStream(bytes))
        fun cancel() { engine.cancel(signed("cancel", mapOf("sessionId" to session, "transferId" to transfer))) }
        override fun close() { root.deleteRecursively() }
    }
    @JvmStatic fun main(args: Array<String>) {
        test("canonical format rejects duplicate keys, types, whitespace, nesting and unsafe basenames") {
            for (body in listOf("{\"a\":1,\"a\":2}", "{ \"a\":1}", "{\"a\":01}", "{\"a\":true}",
                "{\"a\":1.0}", "{\"a\":9007199254740992}", "[[[[[[[[[[0]]]]]]]]]]"))
                rejects { TransferWire.parse(body.toByteArray()) }
            for (name in listOf(".", "..", "a/b", "a\\b", "a\u0000", "x".repeat(256)))
                rejects { TransferWire.basename(TrustWire.encode(name.toByteArray())) }
            check(TransferWire.basename(TrustWire.encode("snow-☃.txt".toByteArray())) == "snow-☃.txt")
        }
        test("shared Task 1 manifest cases") {
            val fixtures = Files.readString(Path.of("../../../protocol/fixtures/v2-manifest-cases.json"))
            val cases = Regex("\\\"files\\\": (\\[.*?\\]),\\s*\\\"accepted\\\": (true|false)", RegexOption.DOT_MATCHES_ALL)
                .findAll(fixtures).toList()
            check(cases.size >= 8)
            for (case in cases) {
                val bytes = case.groupValues[1].replace(Regex("\\s"), "").toByteArray()
                val result = runCatching { TransferManifest.parse(TransferWire.parse(bytes), TrustWire.hash(bytes)) }.isSuccess
                check(result == (case.groupValues[2] == "true"))
            }
        }
        test("revision 2 fixed signed offer, receipt and receipt-page fixtures") {
            val fixture = Files.readString(Path.of("../../../protocol/fixtures/v2-vectors.json"))
            fun field(name: String, text: String) = Regex("\\\"$name\\\"\\s*:\\s*\\\"([^\\\"]+)\\\"")
                .find(text)!!.groupValues[1]
            val senderKey = TrustWire.decode(field("publicKey", fixture.substring(fixture.indexOf("\"sender\""))))
            val receiverKey = TrustWire.decode(field("publicKey", fixture.substring(fixture.indexOf("\"receiver\""))))
            val starts = Regex("\\\"operation\\\"\\s*:").findAll(fixture).map { it.range.first }.toList()
            var manifest: TransferManifest? = null
            var transfer = ""; var session = ""
            val peer = VerifiedPeer(deviceId(receiverKey), receiverKey, "Mac", "", 1)
            var checked = 0
            for ((index, start) in starts.withIndex()) {
                val chunk = fixture.substring(start, starts.getOrElse(index + 1) { fixture.length })
                val op = field("operation", chunk)
                if (op !in listOf("offers", "receipt", "receipts")) continue
                val signed = TrustWire.decode(field("signedBytes", chunk))
                val payload = signed.copyOfRange("QuickDrop-v2/$op\n".length, signed.size)
                // The page payload contains a nested receipt signature; use the outer envelope's last field.
                val signature = TrustWire.decode(Regex("\\\"signature\\\"\\s*:\\s*\\\"([^\\\"]+)\\\"")
                    .findAll(chunk).last().groupValues[1])
                val envelope = TransferWire.json(mapOf("payload" to TrustWire.encode(payload), "signature" to TrustWire.encode(signature)))
                val key = if (field("signer", chunk) == "sender") senderKey else receiverKey
                val value = TransferWire.verified(envelope, key, op) as Map<*, *>
                check(!TrustWire.verify(key, op, payload + 32, signature))
                when (op) {
                    "offers" -> {
                        manifest = TransferManifest.parse(requireNotNull(value["files"]), value["manifestHash"] as String)
                        transfer = value["transferId"] as String; session = value["sessionId"] as String
                    }
                    "receipt" -> TransferReplies.receipt(envelope, peer, deviceId(senderKey), session, transfer,
                        requireNotNull(manifest), requireNotNull(manifest).files[0])
                    "receipts" -> if ("receipts" in value) check(TransferReplies.page(envelope, peer,
                        deviceId(senderKey), session, transfer, requireNotNull(manifest), 0).size == 1)
                }
                checked++
            }
            check(checked == 4)
        }
        test("decline and expiration are signed; subsequent offer succeeds") { Rig().use { r ->
            val m = TransferManifest.create(listOf(r.file()))
            r.decision = { it.decision.complete(false) }
            val declined = r.offer(m); check(declined.first == 403)
            check((TransferWire.verified(declined.second, r.receiver.publicKey, "offers") as Map<*, *>)["decision"] == "declined")
            r.decision = { r.time += 60000 }
            val expired = r.offer(m); check(expired.first == 403)
            check((TransferWire.verified(expired.second, r.receiver.publicKey, "offers") as Map<*, *>)["decision"] == "expired")
            r.decision = { it.decision.complete(true) }
            check(r.write(m, r.grant(m)).first == 201)
        } }
        test("validated verified identity, byte summary and unknown space precede consent") { Rig().use { r ->
            val m = TransferManifest.create(listOf(r.file()))
            r.space = null; r.decision = { check(it.peer.deviceId == r.sender.deviceId && it.manifest.total == 5L && it.spaceUnknown)
                it.decision.complete(true) }
            r.grant(m)
        } }
        test("consecutive batches wait for every receipt including empty files") { Rig().use { rig ->
            val empty = rig.file(byteArrayOf(), "empty.txt")
            val first = TransferManifest.create(listOf(rig.file(), empty))
            val second = TransferManifest.create(listOf(rig.file()))
            val firstId = rig.transfer
            val grant = rig.grant(first)
            val saved = rig.write(first, grant)
            rig.transfer = TrustWire.randomId()
            check((runCatching { rig.offer(second) }.exceptionOrNull() as TransferFailure).http == 409)
            rig.transfer = firstId
            check(rig.write(first, grant, empty, byteArrayOf()).first == 201)
            val replay = rig.write(first, grant)
            check(replay.first == 200 && replay.second.contentEquals(saved.second))
            rig.transfer = TrustWire.randomId()
            check(rig.write(second, rig.grant(second)).first == 201 && rig.publishes == 3)
        } }
        test("low storage rejects before prompt; restored capacity succeeds") { Rig().use { r ->
            val m = TransferManifest.create(listOf(r.file()))
            r.space = 64L * 1024 * 1024; r.decision = { error("must not prompt") }
            check((runCatching { r.offer(m) }.exceptionOrNull() as TransferFailure).http == 507)
            r.space = 1024L * 1024 * 1024; r.decision = { it.decision.complete(true) }
            r.write(m, r.grant(m)); check(r.publishes == 1)
        } }
        test("save receipts, duplicate request and paginated terminal query preserve one publication") { Rig().use { r ->
            val m = TransferManifest.create(listOf(r.file()))
            val grant = r.grant(m); val first = r.write(m, grant)
            val repeat = r.write(m, grant); check(repeat.first == 200 && first.second.contentEquals(repeat.second))
            check(r.publishes == 1)
            val receipt = TransferWire.verified(first.second, r.receiver.publicKey, "receipt") as Map<*, *>
            check(receipt["digest"] == m.files[0].digest && receipt["status"] == "saved")
            for (index in listOf(0L, 1L)) {
                val response = r.engine.receipts(r.signed("receipts", r.base(m) + ("startIndex" to index)))
                val page = TransferWire.verified(response.second, r.receiver.publicKey, "receipts") as Map<*, *>
                check(page["nextIndex"] == 1L && (page["receipts"] as List<*>).size == if (index == 0L) 1 else 0)
            }
        } }
        test("provider insertion, open, write, digest and interruption failures permit later receive") {
            for (failure in listOf("insert", "open", "write", "digest", "truncated")) Rig().use { r ->
                val m = TransferManifest.create(listOf(r.file())); val grant = r.grant(m)
                r.targetFailure = failure
                rejects { r.write(m, grant, bytes = when (failure) {
                    "digest" -> "wrong".toByteArray(); "truncated" -> byteArrayOf(); else -> "hello".toByteArray()
                }) }
                check(r.publishes == 0)
                r.targetFailure = ""; r.write(m, grant); check(r.publishes == 1)
            }
        }
        test("low space during staging cleans pending and preserves previously saved files") { Rig().use { r ->
            val a = r.file(); val b = r.file(name = "next.txt"); val m = TransferManifest.create(listOf(a, b))
            val grant = r.grant(m); r.write(m, grant, a)
            r.space = 0; rejects { r.write(m, grant, b) }; check(r.publishes == 1)
            r.space = 1024L * 1024 * 1024; r.write(m, grant, b); check(r.publishes == 2)
        } }
        test("cancel, forget and expired grants prevent writes") {
            for (action in listOf("cancel", "forget", "expiry")) Rig().use { r ->
                val m = TransferManifest.create(listOf(r.file())); val grant = r.grant(m)
                when (action) { "cancel" -> r.cancel(); "forget" -> r.trust.forget(r.sender.deviceId); else -> r.time += 900000 }
                rejects { r.write(m, grant) }; check(r.publishes == 0)
            }
        }
        test("ambiguous publication retains evidence and blocks duplicate after restart") { Rig().use { r ->
            val m = TransferManifest.create(listOf(r.file())); val grant = r.grant(m)
            r.targetFailure = "publish"; rejects { r.write(m, grant) }
            check(r.deletes == 0 && r.publishes == 1)
            r.targetFailure = ""; rejects { r.write(m, grant) }; check(r.publishes == 1)
            val key = r.journal.key(r.sender.deviceId, r.receiver.deviceId, r.transfer)
            check((TransferJournal(r.root).load(key)!!.getValue("staging") as Map<*, *>).isNotEmpty())
        } }
        test("restart uses fresh authentication and preserves original receipts without duplicate publication") { Rig().use { r ->
            val m = TransferManifest.create(listOf(r.file())); val first = r.write(m, r.grant(m)).second
            r.trust.stop(); r.session = r.authenticate()
            val restored = r.newEngine()
            val query = r.signed("receipts", r.base(m) + ("startIndex" to 0))
            val page = restored.receipts(query).second
            val peer = VerifiedPeer(r.receiver.deviceId, r.receiver.publicKey, "Phone", "", 1)
            check(TransferReplies.page(page, peer, r.sender.deviceId, r.session, r.transfer, m, 0) == setOf(m.files[0].fileId))
            r.decision = { check(it.saved == 1 && it.remaining == 0L); it.decision.complete(true) }
            val answer = restored.offer(r.signed("offers", r.base(m) + ("files" to m.files.map { it.wire() })))
            val grant = (TransferWire.verified(answer.second, r.receiver.publicKey, "offers") as Map<*, *>)["grantId"] as String
            val duplicate = restored.file(r.signed("files", r.base(m) + mapOf("grantId" to grant,
                "fileId" to m.files[0].fileId)), 5, ByteArrayInputStream(byteArrayOf()))
            check(duplicate.first == 200 && duplicate.second.contentEquals(first) && r.publishes == 1)
        } }
        test("batch progress survives file boundaries and finishes once after the empty last file") { Rig().use { r ->
            val first = r.file()
            val empty = r.file(byteArrayOf(), "empty.txt")
            val m = TransferManifest.create(listOf(first, empty))
            val grant = r.grant(m)
            val events = mutableListOf<TransferReceiver.Progress?>()
            val saved = mutableListOf<Int>()
            fun write(file: ManifestFile, bytes: ByteArray) = r.engine.file(
                r.signed("files", r.base(m) + mapOf("grantId" to grant, "fileId" to file.fileId)),
                file.size, ByteArrayInputStream(bytes), { _, _, count -> saved.add(count) }, { events.add(it) })
            write(first, "hello".toByteArray())
            check(saved.isEmpty() && null !in events && events.last()!!.betweenFiles)
            check(events.last()!!.active() && events.last()!!.bytes == m.total)
            write(empty, byteArrayOf())
            write(empty, byteArrayOf())
            check(events.last() == null && events.count { it == null } == 1 && saved == listOf(2))
        } }
        test("stop between requests invalidates the pending batch without success") { Rig().use { r ->
            val first = r.file()
            val next = r.file(name = "next.txt")
            val m = TransferManifest.create(listOf(first, next))
            val grant = r.grant(m)
            var last: TransferReceiver.Progress? = null
            r.engine.file(r.signed("files", r.base(m) + mapOf("grantId" to grant, "fileId" to first.fileId)),
                first.size, ByteArrayInputStream("hello".toByteArray()), { _, _, _ -> error("early success") }) { last = it }
            val waiting = requireNotNull(last)
            check(waiting.betweenFiles && waiting.active())
            waiting.stop()
            check(!waiting.active())
            rejects { r.write(m, grant, next) }
            check(r.publishes == 1)
        } }
        test("receiver progress and stop are scoped to the approved grant") { Rig().use { r ->
            val m = TransferManifest.create(listOf(r.file()))
            val grant = r.grant(m)
            val proof = r.signed("files", r.base(m) + mapOf("grantId" to grant, "fileId" to m.files[0].fileId))
            val events = mutableListOf<TransferReceiver.Progress?>()
            rejects {
                r.engine.file(proof, 5, ByteArrayInputStream("hello".toByteArray())) { progress ->
                    events.add(progress)
                    if (progress?.bytes == 5L) progress.stop()
                }
            }
            check(events.map { it?.bytes } == listOf(0L, 5L, null))
            check(events.first()?.total == 5L && r.publishes == 0 && r.deletes > 0)
            val fresh = r.grant(m)
            events.first()!!.stop()
            r.write(m, fresh)
            check(r.publishes == 1)
        } }
        test("cancel during an active write revokes publication and a subsequent offer succeeds") { Rig().use { r ->
            val m = TransferManifest.create(listOf(r.file())); val grant = r.grant(m)
            val proof = r.signed("files", r.base(m) + mapOf("grantId" to grant, "fileId" to m.files[0].fileId))
            val stream = object : java.io.InputStream() {
                var fired = false
                override fun read(): Int = error("bulk reads only")
                override fun read(b: ByteArray, off: Int, len: Int): Int {
                    if (fired) return -1
                    fired = true
                    CompletableFuture.runAsync { r.cancel() }.get(1, java.util.concurrent.TimeUnit.SECONDS)
                    "hello".toByteArray().copyInto(b, off); return 5
                }
            }
            rejects { r.engine.file(proof, 5, stream) }
            check(r.publishes == 0 && r.deletes > 0)
            r.write(m, r.grant(m)); check(r.publishes == 1)
        } }
        test("declined and expired offer screens require a signed decision for this exact transfer") { Rig().use { r ->
            val manifest = TransferManifest.create(listOf(r.file()))
            val peer = VerifiedPeer(r.receiver.deviceId, r.receiver.publicKey, "Phone", "", 1)
            for (reason in listOf("declined", "expired")) {
                val reply = TransferWire.envelope(r.receiver, "offers", r.base(manifest) + ("decision" to reason))
                check(TransferReplies.rejection(reply, peer, r.session, r.transfer, manifest.hash) == reason)
                rejects { TransferReplies.rejection(reply, peer, TrustWire.randomId(), r.transfer, manifest.hash) }
                rejects { TransferReplies.rejection(reply, peer, r.session, TrustWire.randomId(), manifest.hash) }
                rejects { TransferReplies.rejection(reply, peer, r.session, r.transfer, "0".repeat(64)) }
                rejects { TransferReplies.rejection(r.signed("offers", r.base(manifest) + ("decision" to reason)),
                    peer, r.session, r.transfer, manifest.hash) }
            }
        } }
        test("sender validates receipts and sparse pages; rejects wrong cursor, duplicate and mismatched receipts") { Rig().use { r ->
            val file = r.file(); val m = TransferManifest.create(listOf(file)); val grant = r.grant(m)
            val receipt = r.write(m, grant).second
            val peer = VerifiedPeer(r.receiver.deviceId, r.receiver.publicKey, "Phone", "", 1)
            TransferReplies.receipt(receipt, peer, r.sender.deviceId, r.session, r.transfer, m, file)
            rejects { TransferReplies.receipt(receipt, peer, r.sender.deviceId, r.session, TrustWire.randomId(), m, file) }
            rejects { TransferReplies.receipt(receipt, peer, r.sender.deviceId, TrustWire.randomId(), r.transfer, m, file) }
            fun page(next: Long = 1L, start: Long = 0L, receipts: List<Any> = listOf(TransferWire.parse(receipt))) =
                TransferWire.envelope(r.receiver, "receipts", r.base(m) + mapOf("startIndex" to start,
                    "nextIndex" to next, "receipts" to receipts))
            check(TransferReplies.page(page(), peer, r.sender.deviceId, r.session, r.transfer, m, 0) == setOf(file.fileId))
            rejects { TransferReplies.page(page(next = 0), peer, r.sender.deviceId, r.session, r.transfer, m, 0) }
            rejects { TransferReplies.page(page(start = 1), peer, r.sender.deviceId, r.session, r.transfer, m, 0) }
            rejects { TransferReplies.page(page(receipts = listOf(TransferWire.parse(receipt), TransferWire.parse(receipt))),
                peer, r.sender.deviceId, r.session, r.transfer, m, 0) }
            check(TransferReplies.page(page(receipts = emptyList()), peer, r.sender.deviceId, r.session, r.transfer, m, 0).isEmpty())
            check(TransferReplies.page(page(start = 1, receipts = emptyList()), peer, r.sender.deviceId, r.session, r.transfer, m, 1).isEmpty())
        } }
        test("pending duplicate offers do not replace consent; pause revokes and next receiver can start") { Rig().use { r ->
            val m = TransferManifest.create(listOf(r.file()))
            var calls = 0
            r.decision = { request ->
                calls++
                check((runCatching { r.offer(m) }.exceptionOrNull() as TransferFailure).http == 409)
                request.decision.complete(false)
            }
            check(r.offer(m).first == 403 && calls == 1)
            r.decision = { it.decision.complete(true) }
            val grant = r.grant(m)
            r.engine.stop(); rejects { r.write(m, grant) }
            check(r.publishes == 0)
        } }
        test("immutable bindings and expired durable transfer IDs fail closed") { Rig().use { r ->
            val m = TransferManifest.create(listOf(r.file())); r.grant(m); r.cancel()
            rejects { r.offer(TransferManifest.create(listOf(r.file(name = "changed.txt")))) }
            r.wall += 7 * 86400000L
            check((runCatching { r.offer(m) }.exceptionOrNull() as TransferFailure).http == 410)
            r.wall -= 7 * 86400000L
            check((runCatching { r.offer(m) }.exceptionOrNull() as TransferFailure).http == 410)
        } }
        println("$passed Android consent regression groups passed")
    }
}
