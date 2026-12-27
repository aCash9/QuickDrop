package com.akash.quickdrop

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.os.IBinder
import android.os.Handler
import android.os.Looper
import android.net.ConnectivityManager
import android.net.Network
import kotlinx.coroutines.flow.MutableStateFlow
import java.util.concurrent.CompletableFuture

class ReceiveService : Service() {
    internal data class Offer(
        val sender: String,
        val count: Int,
        val code: String?,
        val manifest: ManifestConsent? = null,
        val decision: CompletableFuture<Boolean> = CompletableFuture(),
    )
    internal data class Pairing(
        val name: String,
        val deviceId: String,
        val code: String,
        val decision: CompletableFuture<Boolean> = CompletableFuture(),
    )

    private var receiver: PhoneReceiver? = null
    private val main = Handler(Looper.getMainLooper())
    private var destroyed = false
    private var generation = 0
    private var currentNetwork: Network? = null
    private var sawNetwork = false
    private val reconnect = Runnable {
        if (!destroyed && shouldRunReceiver(getSharedPreferences("receive", MODE_PRIVATE).getBoolean("enabled", true), false)) {
            generation++
            receiving.value = emptyMap()
            hints.value = emptyMap()
            receiver?.close(); receiver = null; activeTrust = null; healthy.value = false
            onStartCommand(Intent(this, ReceiveService::class.java), 0, 0)
        }
    }
    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            main.post {
                if (destroyed) return@post
                if (currentNetwork != network) {
                    currentNetwork = network
                    if (sawNetwork || receiver == null) {
                        main.removeCallbacks(reconnect); main.postDelayed(reconnect, 1000)
                    }
                    sawNetwork = true
                }
            }
        }
        override fun onLost(network: Network) {
            main.post {
                if (destroyed) return@post
                if (currentNetwork == network) {
                    currentNetwork = null; healthy.value = false
                    availability.value = "Network lost. Waiting to reconnect…"
                    notifications.notify(1, notification("availability", availability.value).setOngoing(true).build())
                    generation++
                    receiving.value = emptyMap()
                    hints.value = emptyMap()
                    receiver?.close(); receiver = null; activeTrust = null
                }
            }
        }
    }
    override fun onCreate() {
        super.onCreate()
        getSystemService(ConnectivityManager::class.java).registerDefaultNetworkCallback(networkCallback)
    }
    private val notifications get() = getSystemService(NotificationManager::class.java)

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP) {
            getSharedPreferences("receive", MODE_PRIVATE).edit().putBoolean("enabled", false).commit()
            main.removeCallbacks(reconnect)
            healthy.value = false
            stopSelf()
            return START_NOT_STICKY
        }
        if (!shouldRunReceiver(getSharedPreferences("receive", MODE_PRIVATE).getBoolean("enabled", true), destroyed)) {
            stopSelf(); return START_NOT_STICKY
        }
        if (intent?.action == FORGET) {
            intent.getStringExtra("deviceId")?.let { receiver?.trust?.forget(it) }
            return START_NOT_STICKY
        }
        if (intent?.action == FORGET_ALL) {
            receiver?.trust?.forgetAll()
            return START_NOT_STICKY
        }
        if (receiver != null) return START_STICKY
        notifications.createNotificationChannel(NotificationChannel("availability", "Nearby availability", NotificationManager.IMPORTANCE_LOW))
        notifications.createNotificationChannel(NotificationChannel("offers", "Incoming files", NotificationManager.IMPORTANCE_HIGH))
        val stop = PendingIntent.getService(this, 2, Intent(this, ReceiveService::class.java).setAction(STOP),
            PendingIntent.FLAG_IMMUTABLE)
        startForeground(1, notification("availability", "Starting QuickDrop receiver…")
            .setOngoing(true).addAction(Notification.Action.Builder(null, "Pause", stop).build()).build())

        healthy.value = false
        availability.value = "Starting receiver…"
        val currentGeneration = ++generation
        receiving.value = emptyMap()
        hints.value = emptyMap()
        val server = PhoneReceiver(
            applicationContext,
            ready = { _, _ ->
                main.post {
                    if (!destroyed && generation == currentGeneration) {
                        activeTrust = receiver?.trust
                        healthy.value = currentNetwork != null
                        availability.value = if (healthy.value) "Available to nearby devices" else "Receiver ready. Waiting for a network…"
                        notifications.notify(1, notification("availability", availability.value)
                            .setOngoing(true).addAction(Notification.Action.Builder(null, "Pause", stop).build()).build())
                    }
                }
            },
            approve = { sender, count, code ->
                val offer = Offer(sender, count, code)
                if (!incoming.compareAndSet(null, offer)) offer.decision.complete(false)
                if (!offer.decision.isDone) notifications.notify(2, notification("offers", "Receive from $sender?")
                    .setContentText("$count ${if (count == 1) "file" else "files"}")
                    .setAutoCancel(true).build())
                val accepted = awaitApproval(offer.decision)
                if (incoming.compareAndSet(offer, null)) notifications.cancel(2)
                accepted
            },
            approveManifest = { request ->
                savedBatch.value = null
                val offer = Offer(request.peer.verifiedName, request.manifest.files.size, null, request, request.decision)
                if (!incoming.compareAndSet(null, offer)) offer.decision.complete(false)
                if (!offer.decision.isDone) notifications.notify(2, notification("offers", "Receive from ${request.peer.verifiedName}?")
                    .setContentText("${request.manifest.files.singleOrNull()?.displayName ?: "${request.manifest.files.size} files"} · ${android.text.format.Formatter.formatShortFileSize(this, request.manifest.total)}")
                    .setAutoCancel(true).build())
                request.decision.whenComplete { _, _ ->
                    if (incoming.compareAndSet(offer, null)) notifications.cancel(2)
                }
            },
            nearby = { mac -> main.post {
                if (!destroyed && generation == currentGeneration) {
                    val now = android.os.SystemClock.elapsedRealtime()
                    val host = mac.endpoint.host
                    val current = hints.value
                    if ((current[host]?.second ?: -5000L) + 5000L <= now && (host in current || current.size < 8)) {
                        hints.value = current + (host to (mac to now))
                        main.postDelayed({
                            if (hints.value[host]?.second == now) hints.value = hints.value - host
                        }, 30000)
                    }
                }
            } },
            progress = { id, value -> main.post {
                if (!destroyed && generation == currentGeneration) {
                    receiving.value = if (value == null) receiving.value - id else receiving.value + (id to value)
                    if (value?.betweenFiles == true) {
                        fun checkGrant() {
                            if (destroyed || generation != currentGeneration || receiving.value[id] !== value) return
                            if (value.active()) main.postDelayed(::checkGrant, 1000)
                            else {
                                receiving.value = receiving.value - id
                                receiveIssue.value = "Sharing stopped" to "Check Downloads for completed files."
                            }
                        }
                        main.postDelayed(::checkGrant, 1000)
                    }
                }
            } },
            streamBatch = { peer, files -> main.post {
                if (!destroyed && generation == currentGeneration) savedBatch.value = peer to files
            } },
            saved = { renamed, count -> main.post {
                if (!destroyed && generation == currentGeneration) {
                    savedName.value = renamed
                    savedCount.value = count
                }
            } },
            issue = { title, detail -> main.post {
                if (!destroyed && generation == currentGeneration) receiveIssue.value = title to detail
            } },
            status = { message -> main.post {
                if (!destroyed && generation == currentGeneration) availability.value = message
            } },
            compareIdentity = { name, id, code ->
                val request = Pairing(name, id, code)
                pairing.value = request
                notifications.notify(3, notification("offers", "Verify $name")
                    .setContentText("Compare codes on both devices").setAutoCancel(true).build())
                request.decision.whenComplete { _, _ ->
                    pairing.compareAndSet(request, null)
                    notifications.cancel(3)
                }
                request.decision
            },
        )
        receiver = server
        Thread({
            server.run()
            mainExecutor.execute {
                if (receiver === server) {
                    healthy.value = false; receiver = null; activeTrust = null
                    availability.value = "Receiver stopped. Reconnecting…"
                    notifications.notify(1, notification("availability", availability.value).setOngoing(true).build())
                    main.removeCallbacks(reconnect); main.postDelayed(reconnect, 3000)
                }
            }
        }, "QuickDrop receiver").start()
        return START_STICKY
    }

    override fun onDestroy() {
        destroyed = true
        receiving.value = emptyMap()
        hints.value = emptyMap()
        main.removeCallbacksAndMessages(null)
        runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(networkCallback) }
        healthy.value = false
        incoming.value?.decision?.complete(false)
        incoming.value = null
        pairing.value?.decision?.complete(false)
        pairing.value = null
        receiver?.close()
        receiver = null
        activeTrust = null
        availability.value = if (getSharedPreferences("receive", MODE_PRIVATE).getBoolean("enabled", true))
            "Receiver stopped. Reopen QuickDrop to resume." else "Receive in background is off"
        notifications.cancel(2)
        notifications.cancel(3)
        super.onDestroy()
    }

    private fun notification(channel: String, title: String): Notification.Builder {
        val open = PendingIntent.getActivity(this, 1,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(this, channel).apply {
            if (channel == "availability") {
                addAction(Notification.Action.Builder(null, getString(R.string.sync_clipboard),
                    ClipboardActivity.pendingIntent(this@ReceiveService)).build())
            }
        }
            .setSmallIcon(android.R.drawable.stat_sys_download)
            .setContentTitle(title).setContentIntent(open)
    }

    companion object {
        internal const val STOP = "com.akash.quickdrop.PAUSE"
        internal const val FORGET = "com.akash.quickdrop.FORGET"
        internal const val FORGET_ALL = "com.akash.quickdrop.FORGET_ALL"
        internal val hints = MutableStateFlow(emptyMap<String, Pair<NearbyMacs.Mac, Long>>())
        internal val receiving = MutableStateFlow(emptyMap<String, TransferReceiver.Progress>())
        internal val receiveIssue = MutableStateFlow<Pair<String, String>?>(null)
        internal val savedBatch = MutableStateFlow<Pair<String, List<StreamingOffer.File>>?>(null)
        internal val savedName = MutableStateFlow<String?>(null)
        internal val savedCount = MutableStateFlow(0)
        internal val incoming = MutableStateFlow<Offer?>(null)
        internal val pairing = MutableStateFlow<Pairing?>(null)
        @Volatile internal var activeTrust: TrustEngine? = null
        internal val healthy = MutableStateFlow(false)
        internal val availability = MutableStateFlow("Starting QuickDrop…")
    }
}
