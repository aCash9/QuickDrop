package com.akash.quickdrop

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.Base64
import java.io.InputStream
import java.io.IOException

/** Strict, flat subset of the revision 2 canonical wire format used by the trust handshake. */
internal object TrustWire {
    private val alphabet = Regex("[A-Za-z0-9_.:/-]*")
    private val base64 = Regex("[A-Za-z0-9_-]*")
    private val number = Regex("0|[1-9][0-9]*")
    private val random = SecureRandom()

    fun randomId(): String = encode(ByteArray(32).also(random::nextBytes))
    fun readExactly(input: InputStream, length: Int): ByteArray {
        require(length in 1..4096)
        val body = ByteArray(length)
        var offset = 0
        while (offset < length) {
            val read = input.read(body, offset, length - offset)
            if (read < 0) throw IOException("Incomplete control message")
            if (read == 0) continue
            offset += read
        }
        return body
    }
    fun encode(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    fun decode(value: String): ByteArray {
        require(value.matches(base64) && value.length % 4 != 1)
        val decoded = Base64.getUrlDecoder().decode(value)
        require(encode(decoded) == value)
        return decoded
    }
    fun name(value: String): String {
        val bytes = value.toByteArray(Charsets.UTF_8)
        require(bytes.size in 1..128 && value.none(Char::isISOControl))
        return encode(bytes)
    }
    fun decodedName(value: String): String {
        val bytes = decode(value)
        val text = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes)).toString()
        require(name(text) == value)
        return text
    }
    fun json(fields: Map<String, Any>): ByteArray {
        val body = fields.toSortedMap().entries.joinToString(",", "{", "}") { (key, raw) ->
            require(key.matches(alphabet) && key.isNotEmpty())
            val value = when (raw) {
                is String -> { require(raw.matches(alphabet)); "\"$raw\"" }
                is Int -> { require(raw >= 0); raw.toString() }
                else -> error("Unsupported wire type")
            }
            "\"$key\":$value"
        }
        return body.toByteArray(Charsets.US_ASCII)
    }
    fun parse(bytes: ByteArray, fields: Set<String>): Map<String, String> {
        require(bytes.size <= 4096)
        val body = bytes.toString(Charsets.US_ASCII)
        require(body.toByteArray(Charsets.US_ASCII).contentEquals(bytes))
        require(body.startsWith('{') && body.endsWith('}'))
        val result = linkedMapOf<String, String>()
        val content = body.substring(1, body.length - 1)
        for (item in content.split(',')) {
            val match = Regex("\"([A-Za-z0-9_.:/-]+)\":(?:\"([A-Za-z0-9_.:/-]*)\"|([0-9]+))").matchEntire(item)
                ?: throw IllegalArgumentException("Noncanonical JSON")
            val key = match.groupValues[1]
            require(key in fields && key !in result)
            val value = match.groupValues[2].ifEmpty { match.groupValues[3] }
            if (match.groupValues[3].isNotEmpty()) require(value.matches(number) && value.toLongOrNull() != null)
            result[key] = value
        }
        require(result.keys == fields && json(result.mapValues { (key, value) ->
            if (key == "version" || key == "expiresIn") value.toInt() else value
        }).contentEquals(bytes))
        return result
    }
    private val helloFields = setOf("senderKey", "senderName", "senderNonce", "senderVerification")
    private val transcriptFields = setOf("expiresIn", "receiverKey", "receiverName", "receiverNonce",
        "receiverVerification", "senderKey", "senderName", "senderNonce", "senderVerification",
        "sessionId", "tlsPin", "version")
    private val authenticatedFields = setOf("sessionId", "transcriptHash")
    fun hello(bytes: ByteArray) = parse(bytes, helloFields)
    fun transcript(bytes: ByteArray) = parse(bytes, transcriptFields)
    fun authenticated(bytes: ByteArray) = parse(bytes, authenticatedFields)
    fun signedBytes(operation: String, payload: ByteArray): ByteArray =
        "QuickDrop-v2/$operation\n".toByteArray(Charsets.US_ASCII) + payload
    fun envelope(payload: ByteArray, signature: ByteArray): ByteArray =
        json(mapOf("payload" to encode(payload), "signature" to encode(signature)))
    fun openEnvelope(bytes: ByteArray): Pair<ByteArray, ByteArray> {
        val map = parse(bytes, setOf("payload", "signature"))
        return decode(map.getValue("payload")) to decode(map.getValue("signature"))
    }
    fun comparisonCode(transcript: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest("QuickDrop-v2/compare\n".toByteArray() + transcript)
            .take(16).joinToString("") { "%02X".format(it) }.chunked(4).joinToString(" ")
    fun hash(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256")
        .digest(bytes).joinToString("") { "%02x".format(it) }

    fun publicKey(point: ByteArray): PublicKey {
        require(point.size == 65 && point[0] == 4.toByte())
        val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
            .getParameterSpec(ECParameterSpec::class.java)
        val x = BigInteger(1, point.copyOfRange(1, 33))
        val y = BigInteger(1, point.copyOfRange(33, 65))
        val prime = (params.curve.field as java.security.spec.ECFieldFp).p
        require(x < prime && y < prime)
        val lhs = y.modPow(BigInteger.TWO, prime)
        val rhs = x.modPow(BigInteger.valueOf(3), prime)
            .add(params.curve.a.multiply(x)).add(params.curve.b).mod(prime)
        require(lhs == rhs)
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), params))
    }
    fun verify(point: ByteArray, operation: String, payload: ByteArray, signature: ByteArray): Boolean {
        if (!strictDer(signature)) return false
        return runCatching {
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(publicKey(point)); update(signedBytes(operation, payload)); verify(signature)
            }
        }.getOrDefault(false)
    }
    private fun strictDer(bytes: ByteArray): Boolean {
        if (bytes.size !in 8..72 || bytes[0] != 0x30.toByte() || bytes[1].toInt() != bytes.size - 2) return false
        var offset = 2
        repeat(2) {
            if (offset + 2 > bytes.size || bytes[offset++] != 0x02.toByte()) return false
            val length = bytes[offset++].toInt()
            if (length !in 1..33 || offset + length > bytes.size) return false
            val scalar = bytes.copyOfRange(offset, offset + length)
            if (scalar[0] < 0 || (length > 1 && scalar[0] == 0.toByte() && scalar[1] >= 0)) return false
            val value = BigInteger(1, scalar)
            val order = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
                .getParameterSpec(ECParameterSpec::class.java).order
            if (value <= BigInteger.ZERO || value >= order) return false
            offset += length
        }
        return offset == bytes.size
    }
}
