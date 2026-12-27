package com.akash.quickdrop

import android.content.ContentValues
import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.util.Base64
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.CompletableFuture
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

internal class PhoneReceiver(
    private val context: Context,
    private val ready: (String, Int) -> Unit,
    private val approve: (String, Int, String?) -> Boolean,
    private val status: (String) -> Unit,
    private val progress: (String, TransferReceiver.Progress?) -> Unit,
    private val nearby: (NearbyMacs.Mac) -> Unit,
    private val saved: (String?, Int) -> Unit,
    private val streamBatch: (String, List<StreamingOffer.File>) -> Unit,
    private val issue: (String, String) -> Unit,
    private val approveManifest: (ManifestConsent) -> Unit,
    private val compareIdentity: (String, String, String) -> CompletableFuture<Boolean> = { _, _, _ ->
        CompletableFuture.completedFuture(false)
    },
) : AutoCloseable {
    private data class Grant(val token: String, var count: Int, val expires: Long)
    private val closed = AtomicBoolean()
    private val nsd = context.getSystemService(NsdManager::class.java)
    @Volatile private var server: SSLServerSocket? = null
    private var grant: Grant? = null
    private val legacyLock = Any()
    @Volatile private var transfers: TransferReceiver? = null
    private val workers = java.util.concurrent.Executors.newFixedThreadPool(8)
    private val sockets = java.util.concurrent.ConcurrentHashMap.newKeySet<SSLSocket>()
    @Volatile internal var trust: TrustEngine? = null
    private val advertisement = object : NsdManager.RegistrationListener {
        override fun onServiceRegistered(service: NsdServiceInfo) = Unit
        override fun onServiceUnregistered(service: NsdServiceInfo) = Unit
        override fun onUnregistrationFailed(service: NsdServiceInfo, error: Int) = Unit
        override fun onRegistrationFailed(service: NsdServiceInfo, error: Int) {
            status("Nearby advertising failed. You can still connect by address.")
        }
    }

    fun run() {
        try {
            require(Build.VERSION.SDK_INT >= 29) { "Receiving requires Android 10 or later." }
            cleanupInterruptedDownloads()
            val keys = PhoneIdentity.load(context)
            val fingerprint = MessageDigest.getInstance("SHA-256")
                .digest(keys.getCertificate(PhoneIdentity.alias).encoded)
                .joinToString("") { "%02x".format(it) }
            // Keystore failure disables only v2; the established v1 receiver still starts.
            trust = runCatching {
                val peers = VerifiedPeers(context)
                val identity = SigningIdentity.load()
                peers.bindLocalIdentity(identity.deviceId)
                TrustEngine(identity, peers, Build.MODEL, fingerprint, compareIdentity).also { engine ->
                    transfers = TransferReceiver(identity, engine,
                        TransferJournal(java.io.File(context.noBackupFilesDir, "v2-recovery")),
                        { runCatching { android.os.StatFs(Environment.getExternalStorageDirectory().path).availableBytes }.getOrNull() },
                        ::newDownload, ::cleanupPending, approveManifest, android.os.SystemClock::elapsedRealtime).also {
                            it.onSenderCancelled = { sender ->
                                issue("Transfer cancelled", "$sender cancelled the transfer. Files already saved are in Downloads.")
                            }
                            it.onStreamProgress = progress
                            it.onStreamSaved = streamBatch
                        }
                }
            }.getOrNull()
            val managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
                init(keys, PhoneIdentity.password)
            }
            val tls = SSLContext.getInstance("TLS").apply { init(managers.keyManagers, null, null) }
            (tls.serverSocketFactory.createServerSocket(8765) as SSLServerSocket).use { listener ->
                server = listener
                if (closed.get()) return
                nsd.registerService(NsdServiceInfo().apply {
                    serviceName = Build.MODEL
                    serviceType = "_quickdrop-phone._tcp."
                    port = listener.localPort
                    setAttribute("id", fingerprint)
                    if (transfers != null) {
                        setAttribute("versions", "1,2")
                        runCatching { trust?.routeProof() }.getOrNull()?.let { setAttribute("proof", it) }
                    }
                }, NsdManager.PROTOCOL_DNS_SD, advertisement)
                ready(fingerprint, listener.localPort)
                while (!closed.get()) {
                    val socket = listener.accept() as SSLSocket
                    if (sockets.size >= 8) { socket.close(); continue }
                    sockets.add(socket)
                    workers.execute {
                        socket.use {
                            try { if (!closed.get()) handle(it, fingerprint) }
                            catch (_: Exception) { /* Isolate a malformed request/provider failure. */ }
                            finally { sockets.remove(socket) }
                        }
                    }
                }
            }
        } catch (failure: Exception) {
            if (!closed.get()) status(failure.localizedMessage ?: "Could not start receiving.")
        } finally {
            close()
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        trust?.stop()
        sockets.forEach { runCatching { it.close() } }
        workers.shutdownNow()
        transfers?.stop()
        runCatching { nsd.unregisterService(advertisement) }
        runCatching { server?.close() }
    }

    private fun handle(socket: SSLSocket, fingerprint: String) {
        socket.soTimeout = 15_000
        val input = socket.inputStream.buffered()
        var remainingHeader = 16384
        fun line(): String {
            val bytes = ByteArrayOutputStream()
            while (remainingHeader-- > 0) {
                val value = input.read()
                if (value < 0) throw IOException("Incomplete request")
                if (value == 13) {
                    if (remainingHeader-- <= 0 || input.read() != 10) throw IOException("Invalid header")
                    return bytes.toString("UTF-8")
                }
                bytes.write(value)
            }
            throw IOException("Request headers too large")
        }
        val path = line()
        val fields = mutableMapOf<String, String>()
        while (true) {
            val header = line()
            if (header.isEmpty()) break
            val key = header.substringBefore(':').lowercase()
            if (':' !in header || fields.put(key, header.substringAfter(':').trim()) != null) return
        }
        fun reply(result: String, token: String? = null, body: ByteArray = byteArrayOf()) {
            val extra = token?.let { "QuickDrop-Token: $it\r\n" }.orEmpty()
            socket.outputStream.apply {
                write("HTTP/1.1 $result\r\n${extra}Content-Length: ${body.size}\r\nConnection: close\r\n\r\n".toByteArray())
                write(body)
                flush()
            }
        }
        if ("transfer-encoding" in fields) return reply("400 Bad Request")
        if (path == "POST /v2/nearby HTTP/1.1") {
            val host = socket.inetAddress.hostAddress ?: return reply("400 Bad Request")
            val length = fields["content-length"]?.toIntOrNull() ?: return reply("400 Bad Request")
            if (!isLocalAddress(host) || length !in 1..1024 || fields["content-type"] != "application/json" ||
                "content-encoding" in fields || "authorization" in fields) return reply("400 Bad Request")
            val candidate = nearbyMac(host, TrustWire.readExactly(input, length))
                ?: return reply("400 Bad Request")
            nearby(candidate)
            return reply("204 No Content")
        }
        if (path == "POST /v2/hello HTTP/1.1" || path == "POST /v2/authenticate HTTP/1.1") {
            val length = fields["content-length"]?.toIntOrNull()
            if (length == null || length !in 1..4096 || fields["content-type"] != "application/json" ||
                "content-encoding" in fields || "authorization" in fields
            ) return reply("400 Bad Request")
            val body = try { TrustWire.readExactly(input, length) }
                catch (_: IOException) { return reply("400 Bad Request") }
            return try {
                val response = if (path == "POST /v2/hello HTTP/1.1") trust?.hello(body)
                    else trust?.authenticate(body)
                if (response == null) reply("426 Upgrade Required")
                else reply("200 OK", body = response)
            } catch (_: IllegalArgumentException) {
                reply("400 Bad Request")
            } catch (_: Exception) {
                reply("401 Unauthorized")
            }
        }
        if (path == "GET /v2/capabilities HTTP/1.1") {
            if (transfers == null) return reply("426 Upgrade Required")
            return reply("200 OK", body = TransferWire.json(mapOf(
                "features" to listOf("mutual-p256", "manifest", "receipts", StreamingOffer.MODE), "versions" to listOf(2))))
        }
        if (path.startsWith("POST /v2/")) {
            val operation = path.removePrefix("POST /v2/").removeSuffix(" HTTP/1.1")
            if (operation !in setOf("offers", "files", "receipts", "cancel") &&
                !(operation in setOf("stream-offers", "stream-status", "stream-chunks", "stream-finish", "stream-receipts"))) return reply("400 Bad Request")
            if (operation.startsWith("stream-") && ("trailer" in fields || "expect" in fields ||
                    path != "POST /v2/$operation HTTP/1.1")) return reply("400 Bad Request")
            val engine = transfers ?: return reply("426 Upgrade Required")
            val length = fields["content-length"]?.takeIf { it.matches(Regex("0|[1-9][0-9]*")) }?.toLongOrNull()
                ?: return reply("400 Bad Request")
            if ("content-encoding" in fields || "authorization" in fields) return reply("400 Bad Request")
            var proof = byteArrayOf()
            var active: String? = null
            try {
                val result = if (operation == "stream-chunks") {
                    require(length in 1..1048576 && fields["content-type"] == "application/octet-stream")
                    proof = TrustWire.decode(requireNotNull(fields["quickdrop-proof"]))
                    require(proof.size <= 8192)
                    engine.stream(operation, proof, length.toInt(), input)
                } else if (operation == "files") {
                    require(length <= 1_073_741_824 && fields["content-type"] == "application/octet-stream")
                    proof = TrustWire.decode(fields["quickdrop-proof"] ?: error("Missing proof"))
                    require(proof.size <= 8192)
                    engine.file(proof, length, input, { name, id, count ->
                        reportSaved(name, id, count)
                        status("Saved to Downloads.")
                    }) { value ->
                        if (value != null) active = value.grantId
                        active?.let { progress(it, value) }
                    }
                } else {
                    require(length in 1..TransferWire.LIMIT && fields["content-type"] == "application/json")
                    proof = input.readNBytesCompat(length.toInt())
                    when (operation) {
                        "stream-offers" -> engine.offer(proof, streaming = true)
                        "stream-status", "stream-receipts", "stream-finish" -> engine.stream(operation, proof) { name, id, count ->
                            reportSaved(name, id, count)
                            status("Saved to Downloads.")
                        }
                        "offers" -> engine.offer(proof)
                        "receipts" -> engine.receipts(proof)
                        else -> engine.cancel(proof)
                    }
                }
                return reply("${result.first} Result", body = result.second)
            } catch (failure: Exception) {
                when {
                    failure is TransferFailure && failure.code == "insufficient-storage" ->
                        issue("Low storage", "Free up space in storage settings, then ask the sender to send again.")
                    failure is TransferFailure && failure.code in setOf("active-offer", "busy") ->
                        issue("Already receiving", "Finish the current request before accepting another.")
                    active != null && failure is DownloadIntegrityException ->
                        issue("File check failed", "The file wasn’t saved. Select the original and send it again.")
                    active != null && failure is TransferFailure && failure.code == "expired-grant" ->
                        issue("Sharing stopped", "Check Downloads for files saved before sharing stopped.")
                    active != null && (failure is java.net.SocketException || failure.message == "Incomplete file") ->
                        issue("Connection lost", "Completed files are in Downloads.")
                    active != null -> issue("Couldn’t save the file", "Check available space and Downloads access.")
                }
                val code = when (failure) {
                    is TransferFailure -> failure.http
                    is DownloadIntegrityException -> 422
                    is IllegalArgumentException -> 400
                    else -> 409
                }
                return reply("$code Rejected", body = engine.error(proof, operation,
                    (failure as? TransferFailure)?.code ?: "request-failed"))
            }
        }
        synchronized(legacyLock) {
        if (path == "POST /v1/offers HTTP/1.1") {
            val count = fields["quickdrop-count"]?.toIntOrNull()
            val sender = decode(fields["quickdrop-sender"])?.toString(Charsets.UTF_8)
            if (fields["content-length"] != "0" || count == null || count !in 1..10000 ||
                sender.isNullOrBlank() || sender.length > 120 || sender.any { it.isISOControl() }
            ) return reply("400 Bad Request")
            val challenge = fields["quickdrop-pairing"]
            if (challenge != null && !challenge.matches(Regex("[a-f0-9]{32}"))) return reply("400 Bad Request")
            val code = challenge?.let { pairingCode(fingerprint, it) }
            if (!approve(sender, count, code) || closed.get()) return reply("403 Forbidden")
            val token = Base64.encodeToString(ByteArray(32).also(SecureRandom()::nextBytes), 11)
            grant = Grant(token, count, android.os.SystemClock.elapsedRealtime() + 900_000)
            return reply("201 Created", token)
        }
        if (path != "POST /v1/files HTTP/1.1") return reply("400 Bad Request")
        val current = grant
        if (current == null || current.count == 0 || current.expires < android.os.SystemClock.elapsedRealtime() ||
            fields["authorization"] != "Bearer ${current.token}"
        ) return reply("401 Unauthorized")
        val size = fields["content-length"]?.toLongOrNull()
        val name = decode(fields["quickdrop-name"])?.toString(Charsets.UTF_8)
        val digest = decode(fields["quickdrop-sha256"])
        if (size == null || size < 0 || name.isNullOrBlank() || name.length > 255 || name == "." || name == ".." ||
            name.any { it == '/' || it == '\\' || it.isISOControl() } || digest?.size != 32 ||
            fields["content-type"] != "application/octet-stream"
        ) return reply("400 Bad Request")
        if (size > 1_073_741_824) return reply("413 Payload Too Large")
        current.count--
        try {
            save(name, size, digest, input)
            status("Saved $name to Downloads.")
            reply("201 Created")
        } catch (_: IOException) {
            status("Unable to save $name.")
            reply("422 Unprocessable Content")
        }
        }
    }

    private fun decode(value: String?): ByteArray? = value?.let {
        runCatching { Base64.decode(it, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING) }.getOrNull()
    }

    private fun save(name: String, size: Long, digest: ByteArray, input: BufferedInputStream) {
        val destination = newDownload(name)
        saveDownload(destination, size, digest, input)
        reportSaved(name, destination.recoveryId, 1)
    }

    private fun cleanupInterruptedDownloads() {
        // MediaStore restricts modifications to this app's rows; explicitly filter ownership too.
        runCatching {
            context.contentResolver.query(MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                arrayOf(MediaStore.MediaColumns._ID),
                "${MediaStore.MediaColumns.IS_PENDING}=1 AND ${MediaStore.MediaColumns.OWNER_PACKAGE_NAME}=?",
                arrayOf(context.packageName), null)?.use { cursor ->
                while (cursor.moveToNext()) cleanupPending(android.content.ContentUris.withAppendedId(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI, cursor.getLong(0)).toString())
            }
        }
    }

    private fun cleanupPending(value: String) {
        val uri = android.net.Uri.parse(value)
        require(uri.scheme == "content" && uri.authority == "media")
        context.contentResolver.query(uri, arrayOf(MediaStore.MediaColumns.IS_PENDING), null, null, null)?.use {
            if (it.moveToFirst() && it.getInt(0) == 1) context.contentResolver.delete(uri, null, null)
        }
    }

    private fun reportSaved(original: String, id: String, count: Int) {
        if (count > 1) return saved(null, count)
        val renamed = runCatching {
            context.contentResolver.query(android.net.Uri.parse(id),
                arrayOf(MediaStore.MediaColumns.DISPLAY_NAME), null, null, null)?.use {
                if (it.moveToFirst()) it.getString(0)?.takeIf { name -> name != original } else null
            }
        }.getOrNull()
        saved(renamed, count)
    }

    private fun newDownload(name: String): TransferDestination {
        val resolver = context.contentResolver
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, name)
            put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }) ?: throw IOException("Unable to create download")
        return object : TransferDestination {
            override val recoveryId = uri.toString()
            override fun open(): java.io.OutputStream? = resolver.openFileDescriptor(uri, "w")?.let { descriptor ->
                object : android.os.ParcelFileDescriptor.AutoCloseOutputStream(descriptor) {
                    override fun close() { try { flush(); fd.sync() } finally { super.close() } }
                }
            }
            override fun publish() = resolver.update(uri, ContentValues().apply {
                put(MediaStore.MediaColumns.IS_PENDING, 0)
            }, null, null) == 1
            override fun delete() { cleanupPending(uri.toString()) }
        }
    }
}

internal fun java.io.InputStream.readNBytesCompat(length: Int): ByteArray {
    require(length in 1..TransferWire.LIMIT)
    val bytes = ByteArray(length)
    var offset = 0
    while (offset < length) {
        val n = read(bytes, offset, length - offset)
        if (n < 0) throw IOException("Incomplete request")
        offset += n
    }
    return bytes
}
