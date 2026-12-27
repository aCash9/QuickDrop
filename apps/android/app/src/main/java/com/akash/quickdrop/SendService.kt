package com.akash.quickdrop

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.os.IBinder
import android.os.SystemClock
import android.provider.OpenableColumns
import android.net.Uri
import android.os.Build
import kotlinx.coroutines.flow.MutableStateFlow
import java.io.File
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors

/** Only explicit foreground user actions start a batch. Process restart exposes recovery, never resends. */
class SendService : Service() {
    internal data class Comparison(val name: String, val deviceId: String, val code: String,
        val changedIdentity: Boolean, val decision: CompletableFuture<Boolean>)
    private val worker = Executors.newSingleThreadExecutor()
    @Volatile private var control: TransferControl? = null
    private var running = false
    private var destroyed = false
    private var lastNotification = 0L
    @Volatile private var stopMessage: String? = null
    @Volatile private var userCancelled = false
    private val journal by lazy { journal(this) }
    private val notifications get() = getSystemService(NotificationManager::class.java)
    private var network: Network? = null
    private var sawNetwork = false
    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(value: Network) {
            if (sawNetwork && network != value) interrupt("Network changed. Retry unfinished files when connected.")
            sawNetwork = true; network = value
        }
        override fun onLost(value: Network) { if (network == value) interrupt("Connection lost. Retry unfinished files when connected.") }
    }
    override fun onBind(intent: Intent?): IBinder? = null
    override fun onCreate() {
        super.onCreate()
        notifications.createNotificationChannel(NotificationChannel("sending", "Outgoing transfers", NotificationManager.IMPORTANCE_LOW))
        getSystemService(ConnectivityManager::class.java).registerDefaultNetworkCallback(networkCallback)
    }
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == CANCEL) {
            interrupt("Cancelled. Saved files are preserved; retry unfinished files when ready.", true)
            if (!running) stopSelf()
            return START_NOT_STICKY
        }
        if (intent?.action != START) {
            if (!running) stopSelf()
            return START_NOT_STICKY
        }
        // Meet the foreground deadline even if loading recovery fails.
        startForeground(4, notification("Preparing transfer").build())
        if (running) return START_NOT_STICKY
        val record = try { journal.load() } catch (failure: Exception) {
            error.value = "Cannot read recovery. Keep app data and check saved files on the receiver."
            stopSelf(); return START_NOT_STICKY
        }
        if (record == null || record.state == "completed" || record.state == "expired") {
            current.value = record; stopSelf(); return START_NOT_STICKY
        }
        notifications.cancel(5)
        running = true; busy.value = true
        val attempt = TransferControl(); control = attempt
        val active = record.copy(state = "preparing", activeFileId = "", message = "Checking selected files")
        current.value = active
        worker.execute {
            var latest = active
            fun save(value: OutgoingTransfer) {
                // Cancellation wins over late network/progress completion.
                if (attempt.stopped) attempt.check()
                journal.save(value); latest = value; current.value = value
                updateNotification(if (value.state == "waiting") "Waiting for approval…" else "Sending to ${value.destination}")
            }
            try {
                journal.save(active)
                if (record.legacy && record.offeredAt != 0L) error("Legacy delivery is uncertain. Check the receiver before sending a new batch.")
                if (record.legacy) {
                    val upload = FileUpload(contentResolver, attempt)
                    val pin = record.pin
                    require(VerifiedPeers(this).knownAt(pin) == null) { "Verified devices require v2 sharing." }
                    val challenge = UUID.randomUUID().toString().replace("-", "")
                    legacyCode.value = pairingCode(pin, challenge)
                    save(latest.copy(offeredAt = System.currentTimeMillis(), state = "waiting", message = "Waiting for legacy approval"))
                    val token = upload.offer(java.net.URI(record.endpoint), pin, Build.MODEL, record.sources.size, challenge)
                    for ((index, source) in record.sources.withIndex()) {
                        attempt.check()
                        save(latest.copy(state = "sending", message = "Sending ${index + 1} of ${record.sources.size} (legacy)"))
                        val uri = Uri.parse(source)
                        val name = contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
                            if (it.moveToFirst()) it.getString(0) else null
                        } ?: "QuickDrop file"
                        upload.send(java.net.URI(record.endpoint), token, uri, name, pin)
                    }
                } else {
                    val identity = SigningIdentity.load(); val peers = VerifiedPeers(this)
                    peers.bindLocalIdentity(identity.deviceId)
                    TransferClient(contentResolver, identity, peers, true, attempt).send(active,
                        { name, id, code, changed ->
                            val decision = CompletableFuture<Boolean>(); attempt.comparison(decision)
                            comparison.value = Comparison(name, id, code, changed, decision)
                            decision.whenComplete { _, _ -> comparison.value = null }
                            updateNotification("Open QuickDrop to compare codes", true)
                            decision
                        }, ::save, { value ->
                            meter.value = value
                            updateNotification("Sending to ${record.destination} · ${android.text.format.Formatter.formatShortFileSize(this, value.bytes)} of ${android.text.format.Formatter.formatShortFileSize(this, value.total)}")
                        })
                }
                attempt.check()
                save(latest.copy(state = "completed", activeFileId = "", message = "${record.sources.size} files saved on ${record.destination}."))
                record.sources.forEach { source -> runCatching {
                    contentResolver.releasePersistableUriPermission(Uri.parse(source), Intent.FLAG_GRANT_READ_URI_PERMISSION)
                } }
            } catch (failure: Exception) {
                latest = latest.copy(state = if (failure is RecoveryExpired) "expired" else if (userCancelled) "cancelled" else "interrupted",
                    message = if (attempt.stopped) stopMessage ?: "Transfer interrupted. Retry unfinished files."
                        else failure.localizedMessage ?: "Transfer interrupted. Retry unfinished files.")
                try { journal.save(latest) } catch (_: Exception) {
                    error.value = "Unable to save recovery. Keep app data and check saved files on the receiver."
                }
                current.value = latest
            } finally {
                comparison.value?.decision?.complete(false); comparison.value = null; legacyCode.value = null
                mainExecutor.execute {
                    running = false; control = null
                    if (destroyed) busy.value = false
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    if (!destroyed) {
                        val result = when (current.value?.state) {
                            "completed" -> "Sent to ${record.destination}"
                            else -> current.value?.failureSummary() ?: "Transfer interrupted"
                        }
                        notifications.notify(5, notification(result, false).build())
                        stopSelf()
                    }
                }
            }
        }
        return START_NOT_STICKY
    }
    private fun interrupt(message: String, cancelled: Boolean = false) {
        val attempt = control ?: return
        if (attempt.stopped) return
        stopMessage = message; userCancelled = cancelled
        current.value = current.value?.copy(state = if (cancelled) "cancelled" else "interrupted", message = message)
        attempt.requestStop()
        // disconnect can block; never do that on the Android main/network callback thread.
        Thread({ attempt.stop() }, "QuickDrop cancel").start()
    }
    private fun updateNotification(text: String, force: Boolean = false) {
        val now = SystemClock.elapsedRealtime()
        if (force || now - lastNotification >= 500) {
            lastNotification = now; notifications.notify(4, notification(text).build())
        }
    }
    private fun notification(text: String, ongoing: Boolean = true): Notification.Builder {
        val open = PendingIntent.getActivity(this, 4, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(this, "sending").setSmallIcon(android.R.drawable.stat_sys_upload)
            .setContentTitle("QuickDrop").setContentText(text).setContentIntent(open).setOngoing(ongoing)
            .apply {
                if (ongoing) {
                    val progress = meter.value
                    val percent = if (progress.total > 0) (100.0 * progress.bytes / progress.total).toInt().coerceIn(0, 100) else 0
                    setProgress(100, percent, progress.total <= 0)
                } else setStyle(Notification.BigTextStyle().bigText(text))
            }
    }
    override fun onDestroy() {
        destroyed = true
        if (!running) busy.value = false
        interrupt("Service stopped. Retry unfinished files when ready.")
        runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(networkCallback) }
        worker.shutdown()
        super.onDestroy()
    }
    companion object {
        internal const val START = "com.akash.quickdrop.START_SEND"
        internal const val CANCEL = "com.akash.quickdrop.CANCEL_SEND"
        internal val busy = MutableStateFlow(false)
        internal val current = MutableStateFlow<OutgoingTransfer?>(null)
        internal val comparison = MutableStateFlow<Comparison?>(null)
        internal val legacyCode = MutableStateFlow<String?>(null)
        internal val meter = MutableStateFlow(TransferMeter())
        internal val error = MutableStateFlow<String?>(null)
        internal fun journal(context: Context) = OutgoingJournal(File(context.noBackupFilesDir, "outgoing-recovery"))
        internal fun restore(context: Context) {
            if (current.value?.active == true) return
            try {
                current.value = journal(context).load()?.let {
                    OutgoingRecovery.interrupted(it)
                }
            } catch (_: Exception) { error.value = "Cannot read recovery. Keep app data and check saved files on the receiver." }
        }
    }
}
