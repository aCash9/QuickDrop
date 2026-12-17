package com.akash.quickdrop

import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.util.concurrent.CompletableFuture

/** Host checks for the new trust primitives; AndroidKeyStore needs device verification. */
object TrustRegression {
    @JvmStatic fun main(args: Array<String>) {
        val sender = Base64.getUrlDecoder().decode(
            "BLt-7eL3QE4ArDjq-HLmOt3NNQeX-thInxBIeoeEFMVXNfZcSeGew7Zszc0-Oj_Cg6zQktsNxQoDPJo77eCLglg",
        )
        check(sender.size == 65 && sender[0] == 4.toByte())
        check(deviceId(sender) == "7d8d304f1f654a25b94513f401f790a0215ec1425ce06eea9342f88c03519e32")
        val key = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair().public as java.security.interfaces.ECPublicKey
        val point = p256Point(key)
        check(point.size == 65 && point[0] == 4.toByte())
        check(point.copyOfRange(1, 33).contentEquals(key.w.affineX.toFixed32()))
        check(point.copyOfRange(33, 65).contentEquals(key.w.affineY.toFixed32()))
        val fixture = Files.readString(Path.of("../../../protocol/fixtures/v2-vectors.json"))
        fun field(name: String, from: Int = 0): String = Regex("\\\"$name\\\"\\s*:\\s*\\\"([^\\\"]+)\\\"")
            .find(fixture, from)?.groupValues?.get(1) ?: error("Missing fixture $name")
        val receiverStart = fixture.indexOf("\"receiver\"")
        val receiver = TrustWire.decode(field("publicKey", receiverStart))
        val fixtureSender = TrustWire.decode(field("publicKey", fixture.indexOf("\"sender\"")))
        val signed = TrustWire.decode(field("signedBytes"))
        val payload = signed.drop("QuickDrop-v2/challenge\n".length).toByteArray()
        val signature = TrustWire.decode(field("signature", fixture.indexOf("\"vectors\"")))
        check(TrustWire.transcript(payload)["version"] == "2")
        check(TrustWire.comparisonCode(payload) == field("comparisonCode"))
        check(TrustWire.verify(receiver, "challenge", payload, signature))
        check(!TrustWire.verify(receiver, "authenticate", payload, signature))
        check(!TrustWire.verify(receiver, "challenge", payload + 0, signature))
        check(!TrustWire.verify(receiver, "challenge", payload, signature + 0))
        val signedVectors = Regex("\\\"signedBytes\\\"\\s*:\\s*\\\"([^\\\"]+)\\\"")
            .findAll(fixture.substring(fixture.indexOf("\"vectors\""))).map { it.groupValues[1] }.take(3).toList()
        val signatures = Regex("\\\"signature\\\"\\s*:\\s*\\\"([^\\\"]+)\\\"")
            .findAll(fixture.substring(fixture.indexOf("\"vectors\""))).map { it.groupValues[1] }.take(3).toList()
        check(signedVectors.size == 3 && signatures.size == 3)
        for ((index, operation) in listOf("challenge", "authenticate", "authenticated").withIndex()) {
            val signedBytes = TrustWire.decode(signedVectors[index])
            val prefix = "QuickDrop-v2/$operation\n".toByteArray()
            check(signedBytes.take(prefix.size).toByteArray().contentEquals(prefix))
            val key = if (operation == "authenticate") fixtureSender else receiver
            check(TrustWire.verify(key, operation, signedBytes.copyOfRange(prefix.size, signedBytes.size),
                TrustWire.decode(signatures[index])))
        }
        check(runCatching { TrustWire.publicKey(ByteArray(65)) }.isFailure)
        check(runCatching { TrustWire.decode("AA=") }.isFailure)
        check(runCatching { TrustWire.transcript(payload + 32) }.isFailure)
        lifecycle()
        senderAndReceiver()
        println("Android trust primitive, shared-fixture and lifecycle regression cases passed")
    }

    private class Records : TrustDirectory {
        val values = linkedMapOf<String, VerifiedPeer>()
        val routes = mutableMapOf<String, String>()
        val sessions = mutableMapOf<String, AuthenticatedTrustSession>()
        var version = 0L
        override fun all() = values.values.toList()
        override fun get(id: String) = values[id]
        override fun remember(peer: VerifiedPeer) { values[peer.deviceId] = peer }
        override fun forget(id: String) {
            version++
            values.remove(id)
            routes.entries.removeIf { it.value == id }
            sessions.entries.removeIf { it.value.peerId == id }
        }
        override fun forgetAll() { version++; values.clear(); routes.clear(); sessions.clear() }
        override fun revision() = version
        override fun rememberIfRevision(peer: VerifiedPeer, expected: Long) {
            check(version == expected)
            remember(peer)
        }
        override fun knownAt(pin: String) = routes[pin]?.let(::get)
        override fun bindRoute(pin: String, id: String) { check(get(id) != null); routes[pin] = id }
        override fun activate(session: AuthenticatedTrustSession) {
            check(session.revision == version && get(session.peerId) != null)
            sessions[session.sessionId] = session
        }
        override fun active(sessionId: String, now: Long): AuthenticatedTrustSession? =
            sessions[sessionId]?.takeIf { it.expires > now && it.revision == version && get(it.peerId) != null }
    }

    private fun keyPair(): KeyPair = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()

    private fun lifecycle() {
        val local = SigningIdentity.fromKeyPairForTest(keyPair())
        val sender = SigningIdentity.fromKeyPairForTest(keyPair())
        val replacement = SigningIdentity.fromKeyPairForTest(keyPair())
        val records = Records()
        var clock = 1_000L
        val decisions = mutableListOf<CompletableFuture<Boolean>>()
        val engine = TrustEngine(local, records, "Android", "a".repeat(64), { _, _, _ ->
            CompletableFuture<Boolean>().also(decisions::add)
        }, { clock })
        fun hello(peer: SigningIdentity, mode: String = "compare", name: String = "Mac"): ByteArray =
            TrustWire.json(mapOf("senderKey" to TrustWire.encode(peer.publicKey),
                "senderName" to TrustWire.name(name), "senderNonce" to TrustWire.randomId(),
                "senderVerification" to mode))
        fun challenge(peer: SigningIdentity, mode: String = "compare", name: String = "Mac"): ByteArray {
            val (transcript, proof) = TrustWire.openEnvelope(engine.hello(hello(peer, mode, name)))
            check(TrustWire.verify(local.publicKey, "challenge", transcript, proof))
            return transcript
        }
        fun auth(peer: SigningIdentity, transcript: ByteArray): ByteArray {
            val proof = TrustWire.envelope(transcript, peer.sign(TrustWire.signedBytes("authenticate", transcript)))
            return engine.authenticate(proof)
        }
        val first = challenge(sender)
        check(decisions.size == 1 && records.all().isEmpty())
        check(runCatching { challenge(sender) }.isFailure) // only one pending hello per identity
        val impostor = SigningIdentity.fromKeyPairForTest(keyPair())
        val wrongProof = TrustWire.envelope(first,
            impostor.sign(TrustWire.signedBytes("authenticate", first)))
        check(runCatching { engine.authenticate(wrongProof) }.isFailure)
        check(records.all().isEmpty())
        val firstRetry = challenge(sender)
        decisions.last().complete(true)
        val (reply, signature) = TrustWire.openEnvelope(auth(sender, firstRetry))
        check(TrustWire.verify(local.publicKey, "authenticated", reply, signature))
        check(TrustWire.authenticated(reply).getValue("transcriptHash") == TrustWire.hash(firstRetry))
        check(records.get(sender.deviceId)?.verifiedName == "Mac")
        val session = TrustWire.transcript(firstRetry).getValue("sessionId")
        check(engine.validSession(session, sender.deviceId))
        check(runCatching { auth(sender, firstRetry) }.isFailure)

        // A remembered sender with a changed label keeps its key-based record.
        val renamed = challenge(sender, "known", "Renamed Mac")
        check(TrustWire.transcript(renamed).getValue("receiverVerification") == "known")
        check(decisions.size == 2)
        auth(sender, renamed)
        check(records.all().size == 1 && records.get(sender.deviceId)?.verifiedName == "Renamed Mac")

        // Asymmetric trust forces both devices to compare again.
        val asymmetric = challenge(sender, "compare")
        check(TrustWire.transcript(asymmetric).getValue("receiverVerification") == "known")
        check(decisions.size == 3)
        decisions.last().complete(false)
        check(runCatching { auth(sender, asymmetric) }.isFailure)
        check(records.all().size == 1)

        // A second key with the same name is distinct, including after key replacement.
        val replaced = challenge(replacement, name = "Mac")
        check(TrustWire.transcript(replaced).getValue("receiverVerification") == "compare")
        decisions.last().complete(true)
        auth(replacement, replaced)
        check(records.all().size == 2)
        // Restart retains peer records but never resurrects a session.
        val restarted = TrustEngine(local, records, "Android", "a".repeat(64), { _, _, _ ->
            CompletableFuture.completedFuture(false)
        }, { clock })
        check(!restarted.validSession(session, sender.deviceId))
        engine.forget(sender.deviceId)
        check(!engine.validSession(session, sender.deviceId))
        check(records.get(sender.deviceId) == null && records.get(replacement.deviceId) != null)
        val forgotten = challenge(sender, "known")
        check(TrustWire.transcript(forgotten).getValue("receiverVerification") == "compare")
        engine.forgetAll()
        check(decisions.last().isDone && records.all().isEmpty())
        check(runCatching { auth(sender, forgotten) }.isFailure)

        // A pending comparison is revoked immediately, including while authenticate waits.
        val pending = challenge(sender)
        val waiting = Thread {
            check(runCatching { auth(sender, pending) }.isFailure)
        }
        waiting.start()
        engine.forget(sender.deviceId)
        waiting.join(1_000)
        check(!waiting.isAlive && records.all().isEmpty())

        val expired = challenge(sender)
        clock += 60_000
        check(runCatching { auth(sender, expired) }.isFailure)
        check(records.all().isEmpty())
        check(!engine.validSession(TrustWire.transcript(expired).getValue("sessionId"), sender.deviceId))
        // A legacy v1 name/certificate entry is never present in this key-only store.
        check(records.all().isEmpty())
    }

    private fun senderAndReceiver() {
        val phone = SigningIdentity.fromKeyPairForTest(keyPair())
        var mac = SigningIdentity.fromKeyPairForTest(keyPair())
        val phoneRecords = Records()
        var macRecords = Records()
        val pin = "b".repeat(64)
        var clock = 10_000L
        var macPrompts = 0
        var phonePrompts = 0
        var replacementWarnings = 0
        var receiver = TrustEngine(mac, macRecords, "Mac", pin, { _, _, _ ->
            macPrompts++
            CompletableFuture.completedFuture(true)
        }, { clock })
        fun client() = TrustHandshakeClient(phone, phoneRecords, "Android", { clock },
            { _, actualPin, operation, body ->
                check(actualPin == pin)
                when (operation) {
                    "hello" -> receiver.hello(body)
                    "authenticate" -> receiver.authenticate(body)
                    else -> error("Unexpected operation")
                }
            })
        val endpoint = java.net.URI("https://127.0.0.1:8765")
        fun pair(): VerifiedPeer = client().verify(endpoint, pin) { _, _, _, changed ->
            phonePrompts++
            if (changed) replacementWarnings++
            CompletableFuture.completedFuture(true)
        }
        check(pair().deviceId == mac.deviceId)
        check(phonePrompts == 1 && macPrompts == 1)
        check(macRecords.get(phone.deviceId) != null)
        val reversePin = "a".repeat(64)
        val reverse = TrustEngine(phone, phoneRecords, "Android", reversePin, { _, _, _ ->
            error("Paired receiver should not prompt again")
        }, { clock })
        macRecords.recognizeRoute("c".repeat(64), reverse.routeProof())
        check(macRecords.knownAt("c".repeat(64)) == null)
        macRecords.recognizeRoute(reversePin, reverse.routeProof())
        val reverseClient = TrustHandshakeClient(mac, macRecords, "Mac", { clock },
            { _, _, operation, body -> if (operation == "hello") reverse.hello(body) else reverse.authenticate(body) })
        check(reverseClient.verify(endpoint, reversePin) { _, _, _, _ ->
            error("Paired sender should not prompt again")
        }.deviceId == phone.deviceId)
        val firstSession = phoneRecords.sessions.values.single()
        check(phoneRecords.active(firstSession.sessionId, clock) != null)
        check(phoneRecords.active(firstSession.sessionId, firstSession.expires) == null)
        check(pair().deviceId == mac.deviceId)
        check(phonePrompts == 1 && macPrompts == 1) // both known
        macRecords.forget(phone.deviceId)
        check(pair().deviceId == mac.deviceId)
        check(phonePrompts == 2 && macPrompts == 2) // asymmetric trust
        val priorId = mac.deviceId
        mac = SigningIdentity.fromKeyPairForTest(keyPair())
        macRecords = Records()
        receiver = TrustEngine(mac, macRecords, "Mac", pin, { _, _, _ ->
            macPrompts++
            CompletableFuture.completedFuture(true)
        }, { clock })
        check(pair().deviceId == mac.deviceId)
        check(replacementWarnings == 1 && phoneRecords.get(priorId) != null)
        check(phoneRecords.all().size == 2) // key replacement stays separate
        phoneRecords.forget(mac.deviceId)
        check(phoneRecords.knownAt(pin) == null)
        check(phoneRecords.sessions.values.none { it.peerId == mac.deviceId })
    }

    private fun java.math.BigInteger.toFixed32(): ByteArray {
        val bytes = toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
        return ByteArray(32 - bytes.size) + bytes
    }
}
