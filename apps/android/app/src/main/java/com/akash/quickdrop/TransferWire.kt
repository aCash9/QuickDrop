package com.akash.quickdrop

import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

/** Bounded recursive canonical JSON for v2 manifests and signed control messages. */
internal object TransferWire {
    const val LIMIT = 4 * 1024 * 1024
    private val alphabet = Regex("[A-Za-z0-9_.:/-]*")
    fun json(value: Any, limit: Int = LIMIT): ByteArray {
        fun encode(v: Any): String = when (v) {
            is String -> { require(v.matches(alphabet)); "\"$v\"" }
            is Int -> encode(v.toLong())
            is Long -> { require(v in 0..9007199254740991L); v.toString() }
            is List<*> -> v.joinToString(",", "[", "]") { encode(requireNotNull(it)) }
            is Map<*, *> -> v.keys.map { it as String }.sorted().joinToString(",", "{", "}") {
                encode(it) + ":" + encode(requireNotNull(v[it]))
            }
            else -> error("Unsupported JSON type")
        }
        return encode(value).toByteArray(Charsets.US_ASCII).also { require(it.size <= limit) }
    }
    fun parse(bytes: ByteArray, limit: Int = LIMIT): Any {
        require(bytes.size in 1..limit)
        val text = bytes.toString(Charsets.US_ASCII)
        require(text.toByteArray(Charsets.US_ASCII).contentEquals(bytes))
        var p = 0
        fun value(depth: Int): Any {
            require(depth <= 8 && p < text.length)
            return when (text[p++]) {
                '"' -> {
                    val end = text.indexOf('"', p); require(end >= p)
                    text.substring(p, end).also { require(it.matches(alphabet)); p = end + 1 }
                }
                '[' -> {
                    val result = mutableListOf<Any>()
                    if (p < text.length && text[p] != ']') while (true) {
                        result.add(value(depth + 1)); require(p < text.length)
                        if (text[p] != ',') break
                        p++
                    }
                    require(p < text.length && text[p++] == ']'); result
                }
                '{' -> {
                    val result = linkedMapOf<String, Any>()
                    if (p < text.length && text[p] != '}') while (true) {
                        val key = value(depth + 1) as? String ?: error("Invalid key")
                        require(key !in result && p < text.length && text[p++] == ':')
                        result[key] = value(depth + 1); require(p < text.length)
                        if (text[p] != ',') break
                        p++
                    }
                    require(p < text.length && text[p++] == '}'); result
                }
                else -> {
                    val start = p - 1
                    while (p < text.length && text[p] in '0'..'9') p++
                    val n = text.substring(start, p)
                    require(n.matches(Regex("0|[1-9][0-9]*")))
                    n.toLong().also { require(it <= 9007199254740991L) }
                }
            }
        }
        val result = value(0)
        require(p == text.length && json(result, limit).contentEquals(bytes))
        return result
    }
    @Suppress("UNCHECKED_CAST")
    fun obj(value: Any, vararg fields: String): Map<String, Any> = (value as? Map<String, Any>
        ?: error("Expected object")).also { require(it.keys == fields.toSet()) }
    fun text(map: Map<String, Any>, key: String) = map[key] as? String ?: error("Expected string")
    fun number(map: Map<String, Any>, key: String) = map[key] as? Long ?: error("Expected integer")
    fun id(value: String): String = value.also { require(TrustWire.decode(it).size == 32) }
    fun hash(value: String): String = value.also { require(it.matches(Regex("[a-f0-9]{64}"))) }
    fun basename(encoded: String): String {
        val bytes = TrustWire.decode(encoded)
        require(bytes.size in 1..255)
        val name = Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
        require(name != "." && name != ".." && name.none { it == '/' || it == '\\' || it.isISOControl() })
        return name
    }
    fun envelope(identity: SigningIdentity, operation: String, value: Any): ByteArray {
        val payload = json(value)
        return json(mapOf("payload" to TrustWire.encode(payload), "signature" to
            TrustWire.encode(identity.sign(TrustWire.signedBytes(operation, payload)))))
    }
    fun open(bytes: ByteArray): Pair<ByteArray, ByteArray> {
        val envelope = obj(parse(bytes), "payload", "signature")
        return TrustWire.decode(text(envelope, "payload")) to TrustWire.decode(text(envelope, "signature"))
    }
    fun verified(bytes: ByteArray, key: ByteArray, operation: String): Any {
        val (payload, signature) = open(bytes)
        require(TrustWire.verify(key, operation, payload, signature))
        return parse(payload)
    }
}

internal data class ManifestFile(val digest: String, val fileId: String, val name: String, val size: Long) {
    fun wire(): Map<String, Any> = mapOf("digest" to digest, "fileId" to fileId, "name" to name, "size" to size)
    val displayName get() = TransferWire.basename(name)
}
internal data class TransferManifest(val files: List<ManifestFile>, val hash: String, val tags: List<String> = emptyList()) {
    val streaming get() = tags.isNotEmpty()
    val receiptOperation get() = if (streaming) "stream-receipts" else "receipts"
    fun streamFiles() = files.mapIndexed { i, f -> mapOf("fileId" to f.fileId, "name" to f.name,
        "length" to mapOf("kind" to "known", "value" to f.size), "maxSize" to f.size, "sourceTag" to tags[i]) }
    fun streaming(tags: List<String>): TransferManifest {
        require(tags.size == files.size)
        tags.forEach { TransferWire.id(it) }
        val next = copy(tags = tags)
        return next.copy(hash = TrustWire.hash(TransferWire.json(mapOf("files" to next.streamFiles(), "mode" to StreamingOffer.MODE))))
    }
    val total get() = files.sumOf { it.size }
    companion object {
        fun parse(value: Any, hash: String, localStream: Boolean = false): TransferManifest {
            val list = value as? List<*> ?: error("Expected files")
            require(list.size in 1..10000)
            val files = list.map {
                val f = TransferWire.obj(requireNotNull(it), "digest", "fileId", "name", "size")
                ManifestFile(TransferWire.hash(TransferWire.text(f, "digest")),
                    TransferWire.id(TransferWire.text(f, "fileId")), TransferWire.text(f, "name"),
                    TransferWire.number(f, "size")).also { file ->
                    file.displayName; require(file.size in 0..(if (localStream) StreamingOffer.MAX_FILE_BYTES else 1_073_741_824L))
                }
            }
            require(files.map { it.fileId }.toSet().size == files.size)
            require(files.sumOf { it.size } <= if (localStream) StreamingOffer.MAX_BATCH_BYTES else 10_737_418_240L)
            require(TransferWire.hash(hash) == TrustWire.hash(TransferWire.json(list)))
            return TransferManifest(files, hash)
        }
        fun create(files: List<ManifestFile>, localStream: Boolean = false): TransferManifest {
            val value = files.map { it.wire() }
            return parse(TransferWire.parse(TransferWire.json(value)), TrustWire.hash(TransferWire.json(value)), localStream)
        }
    }
}

internal data class StreamingOffer(
    val transferId: String,
    val sessionId: String,
    val manifestHash: String,
    val files: List<File>,
) {
    data class File(val fileId: String, val sourceTag: String, val name: String, val size: Long?, val maxSize: Long)

    companion object {
        const val MODE = "stream-offset-v1"
        const val MAX_FILE_BYTES = 64L * 1024 * 1024 * 1024
        const val MAX_BATCH_BYTES = 2 * MAX_FILE_BYTES

        fun open(body: ByteArray, senderKey: ByteArray): StreamingOffer {
            val offer = TransferWire.obj(TransferWire.verified(body, senderKey, "stream-offers"),
                "files", "manifestHash", "mode", "sessionId", "transferId")
            require(offer["mode"] == MODE)
            val rawFiles = offer["files"] as? List<*> ?: error("Expected files")
            require(rawFiles.size in 1..10_000)
            val ids = mutableSetOf<String>()
            var total = 0L
            val files = rawFiles.map { value ->
                val file = TransferWire.obj(requireNotNull(value), "fileId", "length", "maxSize", "name", "sourceTag")
                val max = TransferWire.number(file, "maxSize")
                require(max <= MAX_FILE_BYTES && max <= MAX_BATCH_BYTES - total)
                total += max
                val length = file["length"]
                val size = when ((length as? Map<*, *>)?.get("kind")) {
                    "known" -> TransferWire.number(TransferWire.obj(length, "kind", "value"), "value")
                        .also { require(it == max) }
                    "unknown" -> {
                        TransferWire.obj(length, "kind")
                        null
                    }
                    else -> error("Invalid streaming length")
                }
                val id = TransferWire.id(TransferWire.text(file, "fileId"))
                require(ids.add(id))
                File(id, TransferWire.id(TransferWire.text(file, "sourceTag")),
                    TransferWire.basename(TransferWire.text(file, "name")), size, max)
            }
            val hash = TransferWire.hash(TransferWire.text(offer, "manifestHash"))
            require(hash == TrustWire.hash(TransferWire.json(mapOf("files" to rawFiles, "mode" to MODE))))
            return StreamingOffer(TransferWire.id(TransferWire.text(offer, "transferId")),
                TransferWire.id(TransferWire.text(offer, "sessionId")), hash, files)
        }
    }
}

/** Canonical control fields for streaming. Transfer state checks are separate from wire validation. */
internal enum class StreamingControl(
    val operation: String,
    private val ids: String = "",
    private val hashes: String = "",
    private val values: String = "",
) {
    APPROVED("stream-approved", "grantId", values = "chunkMax expiresIn mode"),
    DECISION("stream-decision", values = "decision mode"),
    CHUNKS("stream-chunks", "fileId checkpointId grantId", "chunkDigest", "length offset"),
    CHUNK("stream-chunk", "fileId checkpointId", "prefixDigest requestHash", "offset"),
    STATUS_REQUEST("stream-status", "fileId requestId"),
    STATUS_REPLY("stream-status", "fileId requestId checkpointId", "prefixDigest", "offset state"),
    FINISH("stream-finish", "fileId checkpointId grantId sourceTag", "digest", "size"),
    RECEIPT("stream-receipt", "fileId sourceTag", "digest receiverId senderId", "size mode status"),
    RECEIPTS_REQUEST("stream-receipts", values = "startIndex"),
    RECEIPTS_REPLY("stream-receipts", values = "startIndex nextIndex receipts");

    private val idFields = ("sessionId transferId " + ids).trim().split(' ')
    private val hashFields = ("manifestHash " + hashes).trim().split(' ')
    private val valueFields = values.split(' ').filter(String::isNotEmpty)
    private val keys = (idFields + hashFields + valueFields).toTypedArray()

    fun open(body: ByteArray, key: ByteArray): Map<String, Any> {
        val fields = TransferWire.obj(TransferWire.verified(body, key, operation), *keys)
        idFields.forEach { TransferWire.id(TransferWire.text(fields, it)) }
        hashFields.forEach { TransferWire.hash(TransferWire.text(fields, it)) }
        fun number(field: String) = TransferWire.number(fields, field)
        fun text(field: String) = TransferWire.text(fields, field)
        for (field in valueFields) {
            when (field) {
                "mode" -> require(text(field) == StreamingOffer.MODE)
                "chunkMax" -> require(number(field) == 1_048_576L)
                "expiresIn" -> require(number(field) in 1..900)
                "decision" -> require(text(field) in setOf("declined", "expired"))
                "length" -> require(number(field) in 1..1_048_576)
                "offset", "size" -> require(number(field) <= StreamingOffer.MAX_FILE_BYTES)
                "state" -> require(text(field) in setOf("empty", "staged", "saved"))
                "status" -> require(text(field) == "saved")
                "startIndex", "nextIndex" -> require(number(field) <= 10_000)
                "receipts" -> {
                    val entries = fields[field] as? List<*> ?: error("Expected receipts array")
                    require(entries.size <= 100)
                    entries.forEach { RECEIPT.open(TransferWire.json(requireNotNull(it)), key) }
                }
                else -> error("Invalid streaming field")
            }
        }
        return fields
    }
}
