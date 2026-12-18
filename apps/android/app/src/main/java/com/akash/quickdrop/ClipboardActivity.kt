package com.akash.quickdrop

import android.app.KeyguardManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.quicksettings.TileService
import android.widget.TextView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

class ClipboardTileService : TileService() {
    override fun onClick() {
        val open = Runnable {
            if (Build.VERSION.SDK_INT >= 34) startActivityAndCollapse(ClipboardActivity.pendingIntent(this))
            else openBeforeAndroid14()
        }
        if (isLocked) unlockAndRun(open) else open.run()
    }

    // The PendingIntent overload is only available from API 34.
    @android.annotation.SuppressLint("StartActivityAndCollapseDeprecated")
    @Suppress("DEPRECATION")
    private fun openBeforeAndroid14() = startActivityAndCollapse(ClipboardActivity.intent(this))
}

// A user-initiated, focused window is required to read the Android clipboard.
class ClipboardActivity : ComponentActivity() {
    companion object {
        internal fun intent(context: Context) = Intent(context, ClipboardActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

        internal fun pendingIntent(context: Context): PendingIntent =
            PendingIntent.getActivity(context, 0, intent(context), PendingIntent.FLAG_IMMUTABLE)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(TextView(this).apply {
            setText(R.string.syncing_clipboard)
            val inset = (24 * resources.displayMetrics.density).toInt()
            setPadding(inset, inset, inset, inset)
        })
        lifecycleScope.launch {
            delay(12_000)
            complete("Couldn’t reach your Mac. Check Wi-Fi and Clipboard Sync.")
        }
        lifecycleScope.launch {
            while (!hasWindowFocus()) delay(50)
            val settings = getSharedPreferences("receive", MODE_PRIVATE)
            fun enabled() = settings.getBoolean("enabled", true)
            if (!enabled()) return@launch complete("Resume sharing in QuickDrop first.")
            val clipboard = ClipboardSync(this@ClipboardActivity)
            val peers = VerifiedPeers(this@ClipboardActivity)
            val selected = clipboard.peer?.let(peers::get)
                ?: return@launch complete("Turn on Clipboard Sync in QuickDrop → Paired devices.")
            val mac = findMac(peers, selected)
            if (!enabled() || isFinishing || clipboard.peer != selected.deviceId) {
                return@launch finish()
            }
            val result = clipboard.run(mac, selected.deviceId, peers, once = true) {
                !isFinishing && hasWindowFocus() && enabled() && !getSystemService(KeyguardManager::class.java).isDeviceLocked
            }
            complete(result?.message ?: "Couldn’t sync. Check Clipboard Sync on your Mac.")
        }
    }

    private suspend fun findMac(peers: VerifiedPeers, selected: VerifiedPeer): NearbyMacs.Mac {
        var nearby = emptyList<NearbyMacs.Mac>()
        val upload = FileUpload(contentResolver)
        val remembered = listOfNotNull(peers.rememberedMac(selected))
        val browser = NearbyMacs(this, { nearby = it }, {})
        try {
            browser.start()
            while (true) {
                val candidates = nearby + ReceiveService.hints.value.values.map { it.first } + remembered
                for (mac in candidates.distinctBy { it.fingerprint to it.endpoint }) {
                    mac.proof?.let { peers.recognizeRoute(mac.fingerprint, it) }
                    if (peers.knownAt(mac.fingerprint)?.deviceId != selected.deviceId) continue
                    val live = withContext(Dispatchers.IO) {
                        runCatching { upload.probeMac(mac) }.getOrDefault(false)
                    }
                    if (live) return mac
                }
                delay(350)
            }
        } finally {
            browser.close()
        }
    }

    override fun onStop() {
        super.onStop()
        finish()
    }

    private fun complete(message: String) {
        if (isFinishing) return
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
        finish()
    }
}
