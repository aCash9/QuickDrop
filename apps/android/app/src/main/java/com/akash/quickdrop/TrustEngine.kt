package com.akash.quickdrop

import java.security.MessageDigest
import java.util.concurrent.CompletableFuture

/** In-memory handshake state. A process restart discards every pending and active session. */
internal class TrustEngine(
    private val identity: SigningIdentity,
    private val peers: PeerRecords,
    private val localName: String,
    private val tlsPin: String,
    private val compare: (String, String, String) -> CompletableFuture<Boolean>,
    private val now: () -> Long = android.os.SystemClock::elapsedRealtime,
) {
    fun routeProof(): String = TrustWire.encode(identity.sign(TrustWire.signedBytes("route", tlsPin.toByteArray())))

    private data class Pending(
        val peerId: String,
        val transcript: ByteArray,
        val expires: Long,
        val decision: CompletableFuture<Boolean>?,
        val generation: Long,
        val peerGeneration: Long,
    )
    private data class Session(val peerId: String, val expires: Long, val generation: Long, val peerGeneration: Long)
    private val pending = linkedMapOf<String, Pending>()
    private val sessions = linkedMapOf<String, Session>()
    private var generation = 0L
    private val peerGenerations = mutableMapOf<String, Long>()
    private val authenticating = mutableSetOf<String>()

    @Synchronized fun hello(body: ByteArray): ByteArray {
        val hello = TrustWire.hello(body)
        val point = TrustWire.decode(hello.getValue("senderKey"))
        TrustWire.publicKey(point)
        val peerId = deviceId(point)
        require(peerId != identity.deviceId)
        val senderName = TrustWire.decodedName(hello.getValue("senderName"))
        require(TrustWire.decode(hello.getValue("senderNonce")).size == 32)
        val senderMode = hello.getValue("senderVerification")
        require(senderMode == "known" || senderMode == "compare")
        expire()
        val previous = pending.entries.firstOrNull { it.value.peerId == peerId }
        if (previous != null) {
            val oldFields = TrustWire.transcript(previous.value.transcript)
            // A sender that discovers a replaced receiver key must retry with a fresh compare hello.
            require(oldFields.getValue("senderVerification") == "known" && senderMode == "compare")
            previous.value.decision?.complete(false)
            pending.remove(previous.key)
        }
        require(pending.size < 8)
        val localRecord = peers.get(peerId)
        val receiverMode = if (localRecord != null && localRecord.publicKey.contentEquals(point)) "known" else "compare"
        val fields = mapOf(
            "expiresIn" to 60, "receiverKey" to TrustWire.encode(identity.publicKey),
            "receiverName" to TrustWire.name(localName), "receiverNonce" to TrustWire.randomId(),
            "receiverVerification" to receiverMode, "senderKey" to hello.getValue("senderKey"),
            "senderName" to hello.getValue("senderName"), "senderNonce" to hello.getValue("senderNonce"),
            "senderVerification" to senderMode, "sessionId" to TrustWire.randomId(),
            "tlsPin" to tlsPin, "version" to 2,
        )
        val transcript = TrustWire.json(fields)
        val code = TrustWire.comparisonCode(transcript)
        val decision = if (senderMode == "compare" || receiverMode == "compare")
            compare(senderName, peerId, code) else null
        val sessionId = fields.getValue("sessionId") as String
        pending[sessionId] = Pending(peerId, transcript, now() + 60_000, decision, generation,
            peerGenerations[peerId] ?: 0L)
        return TrustWire.envelope(transcript, identity.sign(TrustWire.signedBytes("challenge", transcript)))
    }

    /** Called after local comparison. The pending entry is consumed even when proof fails. */
    fun authenticate(body: ByteArray): ByteArray {
        val (transcript, signature) = TrustWire.openEnvelope(body)
        val fields = TrustWire.transcript(transcript)
        val sessionId = fields.getValue("sessionId")
        val entry = synchronized(this) {
            val current = pending[sessionId] ?: error("Unknown challenge")
            require(authenticating.add(sessionId))
            current
        }
        try {
            require(now() < entry.expires && entry.generation == synchronized(this) { generation })
            require(MessageDigest.isEqual(entry.transcript, transcript))
            val point = TrustWire.decode(fields.getValue("senderKey"))
            require(deviceId(point) == entry.peerId)
            require(TrustWire.verify(point, "authenticate", transcript, signature))
            require(entry.decision == null || awaitApproval(entry.decision, (entry.expires - now()).coerceAtLeast(0)))
            require(now() < entry.expires)
            synchronized(this) {
                require(entry.generation == generation)
                require(entry.peerGeneration == (peerGenerations[entry.peerId] ?: 0L))
                require(pending.remove(sessionId) === entry)
                val old = peers.get(entry.peerId)
                peers.remember(VerifiedPeer(entry.peerId, point,
                    TrustWire.decodedName(fields.getValue("senderName")), old?.localAlias.orEmpty(),
                    System.currentTimeMillis()))
                sessions[sessionId] = Session(entry.peerId, entry.expires + 14 * 60_000,
                    generation, entry.peerGeneration)
            }
            val reply = TrustWire.json(mapOf("sessionId" to sessionId, "transcriptHash" to TrustWire.hash(transcript)))
            return TrustWire.envelope(reply, identity.sign(TrustWire.signedBytes("authenticated", reply)))
        } finally {
            synchronized(this) {
                authenticating.remove(sessionId)
                pending.remove(sessionId)
            }
            entry.decision?.complete(false)
        }
    }

    @Synchronized fun validSession(sessionId: String, peerId: String): Boolean {
        expire()
        val session = sessions[sessionId]
        return session != null && session.peerId == peerId && session.generation == generation &&
            session.peerGeneration == (peerGenerations[peerId] ?: 0L)
    }

    /** Serialize revocation with the final publication/receipt transition. */
    @Synchronized fun <T> withSession(sessionId: String, action: (VerifiedPeer, Long) -> T): T {
        expire()
        val session = sessions[sessionId] ?: error("Expired session")
        require(validSession(sessionId, session.peerId))
        return action(peers.get(session.peerId) ?: error("Forgotten peer"), session.expires)
    }

    @Synchronized fun forget(id: String) {
        peerGenerations[id] = (peerGenerations[id] ?: 0L) + 1
        pending.entries.removeIf { (_, value) ->
            if (value.peerId == id) value.decision?.complete(false)
            value.peerId == id
        }
        sessions.entries.removeIf { it.value.peerId == id }
        peers.forget(id)
    }

    @Synchronized fun forgetAll() {
        generation++
        pending.values.forEach { it.decision?.complete(false) }
        pending.clear()
        authenticating.clear()
        sessions.clear()
        peers.forgetAll()
    }

    @Synchronized fun stop() {
        generation++
        pending.values.forEach { it.decision?.complete(false) }
        pending.clear()
        authenticating.clear()
        sessions.clear()
    }

    @Synchronized private fun expire() {
        val time = now()
        pending.entries.removeIf { (_, value) ->
            if (time >= value.expires) value.decision?.complete(false)
            time >= value.expires
        }
        sessions.entries.removeIf { time >= it.value.expires }
    }
}
