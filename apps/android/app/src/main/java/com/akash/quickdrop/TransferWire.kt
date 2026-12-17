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
internal data class TransferManifest(val files: List<ManifestFile>, val hash: String) {
    val total get() = files.sumOf { it.size }
    companion object {
        fun parse(value: Any, hash: String): TransferManifest {
            val list = value as? List<*> ?: error("Expected files")
            require(list.size in 1..10000)
            val files = list.map {
                val f = TransferWire.obj(requireNotNull(it), "digest", "fileId", "name", "size")
                ManifestFile(TransferWire.hash(TransferWire.text(f, "digest")),
                    TransferWire.id(TransferWire.text(f, "fileId")), TransferWire.text(f, "name"),
                    TransferWire.number(f, "size")).also { file ->
                    file.displayName; require(file.size in 0..1_073_741_824)
                }
            }
            require(files.map { it.fileId }.toSet().size == files.size)
            require(files.sumOf { it.size } <= 10_737_418_240L)
            require(TransferWire.hash(hash) == TrustWire.hash(TransferWire.json(list)))
            return TransferManifest(files, hash)
        }
        fun create(files: List<ManifestFile>): TransferManifest {
            val value = files.map { it.wire() }
            return parse(TransferWire.parse(TransferWire.json(value)), TrustWire.hash(TransferWire.json(value)))
        }
    }
}
