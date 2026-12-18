package com.akash.quickdrop

import android.os.Build
import java.io.IOException
import java.net.URI
import java.util.concurrent.CompletableFuture

/** Transport-independent sender handshake, tested against the production receiver state machine. */
internal class TrustHandshakeClient(
    private val identity: SigningIdentity,
    private val peers: TrustDirectory,
    private val localName: String,
    private val now: () -> Long,
    private val post: (URI, String, String, ByteArray) -> ByteArray,
) {
    var session: AuthenticatedTrustSession? = null
        private set

    fun verify(
        endpoint: URI, tlsPin: String,
        knownOnly: Boolean = false,
        compare: (String, String, String, Boolean) -> CompletableFuture<Boolean>,
    ): VerifiedPeer {
        require(tlsPin.matches(Regex("[a-f0-9]{64}")))
        val trustRevision = peers.revision()
        var expected = peers.knownAt(tlsPin)
        require(!knownOnly || expected != null)
        var identityChanged = false
        repeat(2) { attempt ->
            val hello = TrustWire.json(mapOf(
                "senderKey" to TrustWire.encode(identity.publicKey),
                "senderName" to TrustWire.name(localName),
                "senderNonce" to TrustWire.randomId(),
                "senderVerification" to if (expected != null && attempt == 0) "known" else "compare",
            ))
            val started = now()
            val (transcript, challengeSignature) = TrustWire.openEnvelope(post(endpoint, tlsPin, if (knownOnly) "clipboard-hello" else "hello", hello))
            val fields = TrustWire.transcript(transcript)
            val receiverPoint = TrustWire.decode(fields.getValue("receiverKey"))
            TrustWire.publicKey(receiverPoint)
            val receiverId = deviceId(receiverPoint)
            require(receiverId != identity.deviceId)
            require(fields.getValue("senderKey") == TrustWire.hello(hello).getValue("senderKey"))
            require(fields.getValue("senderName") == TrustWire.hello(hello).getValue("senderName"))
            require(fields.getValue("senderNonce") == TrustWire.hello(hello).getValue("senderNonce"))
            require(fields.getValue("senderVerification") == TrustWire.hello(hello).getValue("senderVerification"))
            require(fields.getValue("tlsPin") == tlsPin && fields.getValue("version") == "2" &&
                fields.getValue("expiresIn") == "60")
            require(TrustWire.decode(fields.getValue("receiverNonce")).size == 32)
            require(TrustWire.decode(fields.getValue("sessionId")).size == 32)
            val receiverName = TrustWire.decodedName(fields.getValue("receiverName"))
            require(TrustWire.verify(receiverPoint, "challenge", transcript, challengeSignature))
            val receiverMode = fields.getValue("receiverVerification")
            require(receiverMode == "known" || receiverMode == "compare")
            require(!knownOnly || receiverMode == "known")
            if (expected != null && !expected.publicKey.contentEquals(receiverPoint)) {
                require(!knownOnly) { "The device identity changed." }
                if (attempt == 0) {
                    identityChanged = true
                    expected = null
                    return@repeat
                }
                throw IOException("The device identity changed. Compare the new code before trusting it.")
            }
            val localRecord = peers.get(receiverId)
            val needsComparison = fields.getValue("senderVerification") == "compare" || receiverMode == "compare"
            if (needsComparison) {
                val warning = identityChanged || peers.all().any {
                    it.verifiedName == receiverName && it.deviceId != receiverId
                }
                val decision = compare(receiverName, receiverId, TrustWire.comparisonCode(transcript), warning)
                val remaining = (60_000 - (now() - started)).coerceAtLeast(0)
                if (!awaitApproval(decision, remaining)) throw IOException("Identity comparison was declined or expired.")
            } else {
                require(localRecord != null && localRecord.publicKey.contentEquals(receiverPoint))
            }
            require(now() - started < 60_000)
            val proof = TrustWire.envelope(transcript,
                identity.sign(TrustWire.signedBytes("authenticate", transcript)))
            val (authenticated, signature) = TrustWire.openEnvelope(post(endpoint, tlsPin, "authenticate", proof))
            val answer = TrustWire.authenticated(authenticated)
            require(answer.getValue("sessionId") == fields.getValue("sessionId"))
            require(answer.getValue("transcriptHash") == TrustWire.hash(transcript))
            require(TrustWire.verify(receiverPoint, "authenticated", authenticated, signature))
            val peer = VerifiedPeer(receiverId, receiverPoint, receiverName,
                localRecord?.localAlias.orEmpty(), System.currentTimeMillis())
            if (!knownOnly) {
                peers.rememberIfRevision(peer, trustRevision)
                peers.bindRoute(tlsPin, receiverId)
            }
            session = AuthenticatedTrustSession(fields.getValue("sessionId"), receiverId,
                tlsPin, started + 900_000, trustRevision)
            peers.activate(session!!)
            return peer
        }
        throw IOException("The device identity changed during verification.")
    }

}

/** Explicit identity verification, separate from legacy file upload and Task 6 offers. */
internal class TrustClient(
    private val upload: FileUpload,
    private val identity: SigningIdentity,
    private val peers: VerifiedPeers,
) {
    fun verify(endpoint: URI, tlsPin: String,
        compare: (String, String, String, Boolean) -> CompletableFuture<Boolean>): VerifiedPeer =
        TrustHandshakeClient(identity, peers, Build.MODEL, android.os.SystemClock::elapsedRealtime,
            ::post).verify(endpoint, tlsPin, compare = compare)

    fun authenticate(endpoint: URI, tlsPin: String,
        knownOnly: Boolean = false,
        compare: (String, String, String, Boolean) -> CompletableFuture<Boolean>): Pair<VerifiedPeer, AuthenticatedTrustSession> {
        val client = TrustHandshakeClient(identity, peers, Build.MODEL, android.os.SystemClock::elapsedRealtime, ::post)
        val peer = client.verify(endpoint, tlsPin, knownOnly, compare)
        return peer to requireNotNull(client.session)
    }

    private fun post(endpoint: URI, pin: String, operation: String, body: ByteArray): ByteArray {
        require(body.size in 1..4096)
        val connection = upload.connect(endpoint.resolve("/v2/$operation"), pin)
        try {
            connection.requestMethod = "POST"
            connection.doOutput = true
            connection.setFixedLengthStreamingMode(body.size)
            connection.setRequestProperty("Content-Type", "application/json")
            connection.setRequestProperty("Accept-Encoding", "identity")
            connection.readTimeout = if (operation == "clipboard-hello") 5000 else 70_000
            connection.outputStream.use { it.write(body) }
            if (connection.responseCode != 200) throw IOException("Verification failed (HTTP ${connection.responseCode}).")
            if (connection.getHeaderField("Transfer-Encoding") != null ||
                connection.getHeaderField("Content-Encoding") != null
            ) throw IOException("Unsupported verification response framing.")
            val length = connection.contentLength
            if (length !in 1..4096) throw IOException("Invalid verification response.")
            return connection.inputStream.use { TrustWire.readExactly(it, length) }
        } finally {
            upload.disconnect(connection)
        }
    }
}
