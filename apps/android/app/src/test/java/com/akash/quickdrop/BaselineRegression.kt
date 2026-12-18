package com.akash.quickdrop

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.util.concurrent.CompletableFuture

/** Dependency-free JVM harness. Run :app:baselineRegression (also included in :app:check). */
object BaselineRegression {
    private var passed = 0

    @JvmStatic fun main(args: Array<String>) {
        test("clipboard shortcuts send new phone copies and poll for Mac copies without echoing them") {
            check(shouldSendClipboard(11, 10, received = false))
            check(!shouldSendClipboard(11, 11, received = false))
            check(!shouldSendClipboard(12, 11, received = true))
            check(clipboardResult(sent = true, received = false) == ClipboardResult.SENT)
            check(clipboardResult(sent = false, received = true) == ClipboardResult.RECEIVED)
            check(clipboardResult(sent = false, received = false) == ClipboardResult.UNCHANGED)
        }
        test("nearby hints use the local socket address and cannot redirect the phone") {
            val fields = mapOf("name" to TrustWire.name("Studio Mac"), "id" to "a".repeat(64),
                "proof" to TrustWire.encode(ByteArray(71)))
            val host = "192.168.1.2"
            val hint = requireNotNull(nearbyMac(host, TransferWire.json(fields)))
            check(hint.name == "Studio Mac" && hint.endpoint.toString() == "https://192.168.1.2:8765")
            for (invalid in listOf("127.0.0.1", "203.0.113.2", "10.0.0.01", "example.org", "::1"))
                check(nearbyMac(invalid, TransferWire.json(fields)) == null)
            for (change in listOf("host" to "10.0.0.3", "id" to "invalid", "proof" to "AA", "name" to ""))
                check(nearbyMac(host, TransferWire.json(fields + change)) == null)
            check(nearbyMac(host, ByteArray(1025)) == null)
        }
        test("pairing known vectors and grouping") {
            check(pairingCode("0".repeat(64), "0".repeat(32)) == "CB02 16E7 AE90")
            check(pairingCode("0123456789abcdef".repeat(4), "0123456789abcdef".repeat(2)) == "4153 AE9F 7E46")
        }
        test("approval accept, decline, failed decision, expiry and next offer") {
            check(awaitApproval(CompletableFuture.completedFuture(true), 0))
            check(!awaitApproval(CompletableFuture.completedFuture(false), 0))
            check(!awaitApproval(CompletableFuture<Boolean>().apply {
                completeExceptionally(IOException("service stopped"))
            }, 0))
            val expired = CompletableFuture<Boolean>()
            check(!awaitApproval(expired, 0))
            expired.complete(true) // A late decision cannot change the returned refusal.
            check(awaitApproval(CompletableFuture.completedFuture(true), 0))
        }
        test("single, multiple, duplicate, null, unsupported and empty share streams") {
            data class Stream(val name: String, val scheme: String)
            val photo = Stream("photo", "content")
            val file = Stream("file", "content")
            check(sharedFiles(listOf(photo)) { it.scheme } == listOf(photo))
            check(sharedFiles(listOf(photo, file, photo, null, Stream("unsafe", "file"))) { it.scheme } == listOf(photo, file))
            check(sharedFiles(emptyList<Stream>()) { it.scheme }.isEmpty())
            check(sharedFiles(listOf(Stream("text", "https"), null)) { it.scheme }.isEmpty())
        }
        for (bytes in listOf(byteArrayOf(), "original bytes".toByteArray(), ByteArray(131_083) { (it % 251).toByte() })) {
            test("verified download publishes ${bytes.size} original bytes") {
                val target = Download()
                saveDownload(target, bytes.size.toLong(), hash(bytes), ByteArrayInputStream(bytes))
                check(target.bytes.toByteArray().contentEquals(bytes))
                check(target.events == listOf("open", "close", "publish"))
            }
        }
        test("declared length bounds reads without consuming the next bytes") {
            val input = ByteArrayInputStream(byteArrayOf(1, 2, 3))
            val target = Download()
            saveDownload(target, 2, hash(byteArrayOf(1, 2)), input)
            check(input.read() == 3)
            check(target.bytes.toByteArray().contentEquals(byteArrayOf(1, 2)))
        }
        test("truncated download closes and deletes without publishing") {
            failure(Download(), 4, hash(byteArrayOf(1)), ByteArrayInputStream(byteArrayOf(1)))
        }
        test("wrong digest deletes without publishing") {
            failure(Download(), 1, hash(byteArrayOf(2)), ByteArrayInputStream(byteArrayOf(1)))
        }
        test("unavailable output deletes pending entry") {
            failure(Download(openMissing = true))
        }
        test("output open failure deletes pending entry") {
            failure(Download(failAt = "open"))
        }
        test("interrupted input closes output and deletes pending entry") {
            val input = object : InputStream() {
                override fun read(): Int = throw IOException("connection interrupted")
            }
            failure(Download(), 1, hash(byteArrayOf(1)), input)
        }
        test("write failure deletes pending entry") { failure(Download(failAt = "write")) }
        test("close failure deletes pending entry") { failure(Download(failAt = "close")) }
        test("failed publication deletes pending entry") { failure(Download(publishResult = false)) }
        test("publication exception deletes pending entry") { failure(Download(failAt = "publish")) }
        test("failed receive does not affect a previously published file or next receive") {
            val first = Download()
            saveDownload(first, 1, hash(byteArrayOf(7)), ByteArrayInputStream(byteArrayOf(7)))
            failure(Download(), input = ByteArrayInputStream(byteArrayOf()))
            val next = Download()
            saveDownload(next, 1, hash(byteArrayOf(8)), ByteArrayInputStream(byteArrayOf(8)))
            check(first.bytes.toByteArray().contentEquals(byteArrayOf(7)))
            check("delete" !in first.events && "delete" !in next.events)
        }
        println("$passed Android baseline regression cases passed")
    }

    private fun test(name: String, block: () -> Unit) {
        try { block() } catch (failure: Throwable) { throw AssertionError(name, failure) }
        passed++
        println("PASS: $name")
    }

    private fun hash(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)

    private fun failure(
        target: Download,
        size: Long = 1,
        digest: ByteArray = hash(byteArrayOf(1)),
        input: InputStream = ByteArrayInputStream(byteArrayOf(1)),
    ) {
        try {
            saveDownload(target, size, digest, input)
            error("Expected a failed receive")
        } catch (_: IOException) {
            check(target.events.last() == "delete")
            check(target.events.count { it == "delete" } == 1)
            if (!target.openMissing && target.failAt != "open") {
                check("close" in target.events)
                check(target.events.indexOf("close") < target.events.indexOf("delete"))
            }
            if (target.failAt != "publish" && target.publishResult) check("publish" !in target.events)
        }
    }

    private class Download(
        val openMissing: Boolean = false,
        val failAt: String? = null,
        val publishResult: Boolean = true,
    ) : PendingDownload {
        val bytes = ByteArrayOutputStream()
        val events = mutableListOf<String>()
        private fun event(name: String) {
            events += name
            if (failAt == name) throw IOException("Simulated $name failure")
        }
        override fun open(): OutputStream? {
            event("open")
            if (openMissing) return null
            return object : OutputStream() {
                override fun write(value: Int) { event("write"); bytes.write(value) }
                override fun write(buffer: ByteArray, offset: Int, length: Int) {
                    if (failAt == "write") event("write")
                    bytes.write(buffer, offset, length)
                }
                override fun close() { event("close") }
            }
        }
        override fun publish(): Boolean { event("publish"); return publishResult }
        override fun delete() { event("delete") }
    }
}
