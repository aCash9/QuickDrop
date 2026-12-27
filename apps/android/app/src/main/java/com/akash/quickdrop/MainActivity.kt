package com.akash.quickdrop

import android.Manifest
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.util.Size
import android.net.Uri
import androidx.compose.foundation.Image
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.ensureActive
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.compose.setContent
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.Surface
import androidx.compose.runtime.collectAsState
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.IconButton
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.foundation.clickable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.core.app.ShareCompat
import androidx.core.os.BundleCompat
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import java.net.URI
import java.net.InetSocketAddress
import java.net.Socket
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import kotlinx.coroutines.Dispatchers
import androidx.compose.ui.semantics.contentDescription
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    private val notificationPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) {}
    private val receivePrefs by lazy { getSharedPreferences("receive", MODE_PRIVATE) }

    private var selectedPin by mutableStateOf<String?>(null)
    private var choosing by mutableStateOf(false)
    private var files by mutableStateOf<List<Uri>>(emptyList())
    private var linkedMac by mutableStateOf<NearbyMacs.Mac?>(null)
    private var linkError by mutableStateOf(false)
    private var scanError by mutableStateOf(false)
    private var scanning by mutableStateOf(false)

    private fun scanPairingCode(onLinked: () -> Unit) {
        if (scanning) return
        scanning = true
        scanError = false
        linkError = false
        val options = GmsBarcodeScannerOptions.Builder()
            .setBarcodeFormats(Barcode.FORMAT_QR_CODE)
            .enableAutoZoom()
            .build()
        GmsBarcodeScanning.getClient(this, options).startScan()
            .addOnSuccessListener { barcode ->
                if (!isDestroyed) {
                    readPairingLink(barcode.rawValue?.let(Uri::parse))
                    if (!linkError) onLinked()
                }
            }
            .addOnFailureListener { if (!isDestroyed) scanError = true }
            .addOnCompleteListener { if (!isDestroyed) scanning = false }
    }
    private fun retainAccess(uris: List<Uri>) {
        uris.forEach { uri -> runCatching {
            contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
        } }
    }
    private val photos = registerForActivityResult(ActivityResultContracts.PickMultipleVisualMedia()) {
        if (it.isNotEmpty()) files = it.distinct() else if (files.isEmpty()) choosing = true
    }
    private val documents = registerForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) {
        if (it.isNotEmpty()) files = it.distinct() else if (files.isEmpty()) choosing = true
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (intent.action == Intent.ACTION_MAIN) files = emptyList()
        loadIntent(intent)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putParcelableArrayList("files", ArrayList(files))
        outState.putString("selected-pin", selectedPin)
        outState.putString("pairing-link", linkedMac?.let {
            Uri.Builder().scheme("quickdrop").authority("pair")
                .appendQueryParameter("name", it.name)
                .appendQueryParameter("host", it.endpoint.host)
                .apply { it.proof?.let { proof -> appendQueryParameter("proof", proof) } }
                .appendQueryParameter("id", it.fingerprint).build().toString()
        })
    }

    private fun loadIntent(intent: Intent) {
        choosing = false
        selectedPin = null
        if (intent.action == Intent.ACTION_VIEW) {
            readPairingLink(intent.data)
            return
        }
        val share = ShareCompat.IntentReader(this)
        if (share.isShareIntent) {
            files = sharedFiles((0 until share.streamCount).map(share::getStream)) { it.scheme }
        }
    }

    private fun readPairingLink(link: Uri?) {
        linkError = true
        if (link == null || !link.isHierarchical || link.scheme != "quickdrop" || link.authority != "pair") return
        val host = link.getQueryParameter("host") ?: return
        if (!isLocalAddress(host)) return
        val pin = link.getQueryParameter("id")?.takeIf { it.matches(Regex("[a-f0-9]{64}")) } ?: return
        val name = link.getQueryParameter("name")?.take(80)
            ?.takeIf { value -> value.isNotBlank() && value.none { it.isISOControl() } } ?: return
        linkedMac = NearbyMacs.Mac(name, URI("https", null, host, 8765, null, null, null), pin,
            link.getQueryParameter("proof")?.takeIf { it.length <= 96 })
        linkError = false
    }

    override fun onStart() {
        super.onStart()
        if (Build.VERSION.SDK_INT >= 29 && receivePrefs.getBoolean("enabled", true)) {
            startForegroundService(Intent(this, ReceiveService::class.java))
        }
    }

    @OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) {
            loadIntent(intent)
        } else {
            files = BundleCompat.getParcelableArrayList(savedInstanceState, "files", Uri::class.java).orEmpty()
            selectedPin = savedInstanceState.getString("selected-pin")
            savedInstanceState.getString("pairing-link")?.let { readPairingLink(Uri.parse(it)) }
        }
        SendService.restore(this)
        val verifiedStore = VerifiedPeers(this)

        if (files.isEmpty() && Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED &&
            !receivePrefs.getBoolean("asked", false)
        ) {
            receivePrefs.edit().putBoolean("asked", true).apply()
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        setContent {
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) porcelainDark else porcelainLight) {
                var devices by remember { mutableStateOf<List<NearbyMacs.Mac>>(emptyList()) }
                val verificationCode by SendService.legacyCode.collectAsState()
                val transfer by SendService.current.collectAsState()
                val transferBusy by SendService.busy.collectAsState()
                val transferMeter by SendService.meter.collectAsState()
                val transferError by SendService.error.collectAsState()
                val serviceComparison by SendService.comparison.collectAsState()

                var stopping by remember { mutableStateOf<String?>(null) }
                val clipboard = remember { ClipboardSync(this@MainActivity) }
                var clipboardPeer by remember { mutableStateOf(clipboard.peer) }
                fun selectClipboard(id: String?) {
                    clipboard.select(id)
                    clipboardPeer = id
                }
                var options by remember { mutableStateOf(false) }
                var verifiedDevices by remember { mutableStateOf(verifiedStore.all()) }
                var legacyDestination by remember { mutableStateOf<NearbyMacs.Mac?>(null) }
                DisposableEffect(Unit) {
                    val preferences = getSharedPreferences("verified-v2-peers", MODE_PRIVATE)
                    val observer = SharedPreferences.OnSharedPreferenceChangeListener { _, _ ->
                        verifiedDevices = verifiedStore.all()
                    }
                    preferences.registerOnSharedPreferenceChangeListener(observer)
                    onDispose { preferences.unregisterOnSharedPreferenceChangeListener(observer) }
                }
                var available by remember { mutableStateOf(receivePrefs.getBoolean("enabled", true)) }
                DisposableEffect(Unit) {
                    val observer = SharedPreferences.OnSharedPreferenceChangeListener { preferences, key ->
                        if (key == "enabled") available = preferences.getBoolean(key, true)
                    }
                    receivePrefs.registerOnSharedPreferenceChangeListener(observer)
                    onDispose { receivePrefs.unregisterOnSharedPreferenceChangeListener(observer) }
                }
                val receiving by ReceiveService.receiving.collectAsState()
                val receiveIssue by ReceiveService.receiveIssue.collectAsState()
                val savedName by ReceiveService.savedName.collectAsState()
                val savedCount by ReceiveService.savedCount.collectAsState()
                val batch by ReceiveService.savedBatch.collectAsState()
                LaunchedEffect(savedCount, receiving.isEmpty()) {
                    if (savedCount > 0 && receiving.isEmpty()) {
                        delay(8000)
                        ReceiveService.savedCount.compareAndSet(savedCount, 0)
                    }
                }
                val incoming by ReceiveService.incoming.collectAsState()
                val incomingPairing by ReceiveService.pairing.collectAsState()
                val receiverHealthy by ReceiveService.healthy.collectAsState()
                var status by remember { mutableStateOf("") }
                var receipt by remember { mutableStateOf<String?>(null) }
                LaunchedEffect(receipt) {
                    if (receipt != null && (transfer?.state == "completed")) {
                        delay(4500)
                        receipt = null
                    }
                }
                fun sizeLabel(bytes: Long) = android.text.format.Formatter.formatShortFileSize(this@MainActivity, bytes)
                val sending = transferBusy || transfer?.active == true
                var observedTransferId by remember { mutableStateOf<String?>(null) }
                LaunchedEffect(transfer?.id, transfer?.state, sending) {
                    if (transfer?.active == true) observedTransferId = transfer?.id
                    if (!sending && observedTransferId != null && observedTransferId == transfer?.id && transfer?.state != "completed") {
                        receipt = transfer?.failureSummary()
                    }
                    if (transfer?.state == "completed") {
                        if (observedTransferId == transfer?.id) receipt = "Sent to ${transfer?.destination}"
                        if (observedTransferId == transfer?.id && files.map { it.toString() } == transfer?.sources) files = emptyList()
                    }
                }
                var pairing by remember { mutableStateOf<NearbyMacs.Mac?>(null) }
                var comparison by remember { mutableStateOf<SendService.Comparison?>(null) }
                var pairError by remember { mutableStateOf<String?>(null) }
                var notice by remember { mutableStateOf<Pair<String, String>?>(null) }
                var priorIncoming by remember { mutableStateOf<ReceiveService.Offer?>(null) }
                var requestStarted by remember { mutableStateOf(0L) }
                LaunchedEffect(incoming) {
                    if (incoming == null && priorIncoming != null &&
                        android.os.SystemClock.elapsedRealtime() - requestStarted >= 60000 &&
                        priorIncoming?.decision?.getNow(false) != true && notice == null) {
                        notice = "Request expired" to "The approval window closed. No files were sent."
                    }
                    priorIncoming = incoming
                    requestStarted = android.os.SystemClock.elapsedRealtime()
                }
                var retryPeer by remember { mutableStateOf<NearbyMacs.Mac?>(null) }
                val pairingControl = remember(pairing) { TransferControl() }
                var notificationsDismissed by remember { mutableStateOf(false) }
                var restored by remember { mutableStateOf(false) }
                var pendingConfirmation by remember { mutableStateOf<ReceiveService.Pairing?>(null) }
                LaunchedEffect(pendingConfirmation) {
                    val pending = pendingConfirmation ?: return@LaunchedEffect
                    delay(60000)
                    if (verifiedStore.get(pending.deviceId) == null) {
                        notice = "Pairing expired" to "Both devices need to confirm the same code in time."
                    }
                    pendingConfirmation = null
                }
                LaunchedEffect(verifiedDevices, pendingConfirmation) {
                    val pending = pendingConfirmation ?: return@LaunchedEffect
                    val peer = verifiedDevices.firstOrNull { it.deviceId == pending.deviceId } ?: return@LaunchedEffect
                    pendingConfirmation = null
                    notice = "Paired with ${peer.verifiedName}" to "You’ll still approve each incoming transfer."
                }
                val availability by ReceiveService.availability.collectAsState()
                LaunchedEffect(pairing) {
                    val mac = pairing ?: return@LaunchedEffect
                    pairError = null
                    retryPeer = mac
                    val started = android.os.SystemClock.elapsedRealtime()
                    try {
                        kotlinx.coroutines.runInterruptible(Dispatchers.IO) {
                            val identity = SigningIdentity.load()
                            verifiedStore.bindLocalIdentity(identity.deviceId)
                            TrustClient(FileUpload(contentResolver, pairingControl), identity, verifiedStore)
                                .verify(mac.endpoint, mac.fingerprint) { name, id, code, changed ->
                                    val decision = java.util.concurrent.CompletableFuture<Boolean>()
                                    pairingControl.comparison(decision)
                                    comparison = SendService.Comparison(name, id, code, changed, decision)
                                    decision
                                }
                        }
                        verifiedDevices = verifiedStore.all()
                        notice = "Paired with ${mac.name}" to "You’ll still approve each incoming transfer."
                    } catch (cancelled: kotlinx.coroutines.CancellationException) {
                        throw cancelled
                    } catch (_: Exception) {
                        if (!pairingControl.stopped && pairError == null) {
                            pairError = if (android.os.SystemClock.elapsedRealtime() - started >= 60000) "Pairing expired"
                                else "Can’t verify this device"
                        }
                    } finally {
                        comparison?.decision?.complete(false)
                        comparison = null
                        pairing = null
                    }
                }
                BackHandler(enabled = selectedPin != null && files.isEmpty() && !sending) { selectedPin = null }
                BackHandler(enabled = files.isNotEmpty() && !sending) {
                    if (selectedPin != null) selectedPin = null
                    else if (intent.action == Intent.ACTION_SEND || intent.action == Intent.ACTION_SEND_MULTIPLE) finish()
                    else {
                        files = emptyList()
                        status = ""
                    }
                }
                var permissionDenied by remember { mutableStateOf(false) }
                var discoveryFailed by remember { mutableStateOf(false) }
                var discoveryAttempt by remember { mutableStateOf(0) }
                var searchElapsed by remember { mutableStateOf(false) }
                val discoveryEnabled = available && Build.VERSION.SDK_INT >= 29
                var onScreen by remember { mutableStateOf(lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) }
                DisposableEffect(Unit) {
                    val observer = LifecycleEventObserver { _, _ ->
                        onScreen = lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
                    }
                    lifecycle.addObserver(observer)
                    onDispose { lifecycle.removeObserver(observer) }
                }
                val browsing = discoveryEnabled && onScreen
                LaunchedEffect(discoveryAttempt, browsing) {
                    searchElapsed = false
                    if (browsing) {
                        delay(6500)
                        searchElapsed = true
                    }
                }
                DisposableEffect(discoveryAttempt, browsing) {
                    devices = emptyList()
                    discoveryFailed = false
                    permissionDenied = false
                    val nearby = if (browsing) NearbyMacs(
                        this@MainActivity, { devices = it }, { denied ->
                            permissionDenied = denied
                            discoveryFailed = true
                        },
                    ).also { it.start() } else null
                    onDispose { nearby?.close() }
                }
                var reachable by remember { mutableStateOf<List<NearbyMacs.Mac>>(emptyList()) }
                // Cached addresses are hints. A stale IP must prove the saved TLS pin before it appears.
                val hints by ReceiveService.hints.collectAsState()
                val direct = hints.values.map { it.first }
                val advertised = devices + direct + listOfNotNull(linkedMac)
                val remembered = remember(verifiedDevices, discoveryAttempt, browsing, devices, linkedMac) {
                    verifiedDevices.mapNotNull { verifiedStore.rememberedMac(it) }
                }
                val candidates = (advertised + remembered).distinctBy { it.fingerprint to it.endpoint }
                var pairedNames by remember { mutableStateOf(emptyMap<String, String>()) }
                val pairedPins = pairedNames.keys
                LaunchedEffect(candidates, verifiedDevices, sending, pairing) {
                    for (mac in candidates.distinctBy { it.fingerprint }) {
                        mac.proof?.let { verifiedStore.recognizeRoute(mac.fingerprint, it) }
                    }
                    pairedNames = candidates.mapNotNull { mac ->
                        verifiedStore.knownAt(mac.fingerprint)?.let { peer ->
                            mac.fingerprint to peer.localAlias.ifEmpty { peer.verifiedName }
                        }
                    }.toMap()
                }
                LaunchedEffect(candidates, browsing, sending, discoveryAttempt, pairedNames, direct) {
                    if (!browsing) {
                        reachable = emptyList()
                    } else if (!sending) {
                        reachable = reachable.filter { it in candidates }
                        val upload = FileUpload(contentResolver)
                        while (candidates.isNotEmpty()) {
                            val previous = reachable
                            reachable = candidates.map { mac ->
                                async(Dispatchers.IO) {
                                    val known = mac.fingerprint in pairedPins
                                    fun probe() = runCatching {
                                        if (known || mac in direct) {
                                            upload.probeMac(mac)
                                        } else if (mac in advertised) {
                                            Socket().use { it.connect(InetSocketAddress(mac.endpoint.host, mac.endpoint.port), 850) }
                                            true
                                        } else false
                                    }.getOrDefault(false)
                                    val live = probe() || (mac in previous && run { delay(500); probe() })
                                    if (live && known && mac.endpoint.port == 8765 && isLocalAddress(mac.endpoint.host)) {
                                        verifiedStore.rememberAddress(mac.fingerprint, mac.endpoint.host, mac.isPhone)
                                    }
                                    mac.takeIf { live }
                                }
                            }.awaitAll().filterNotNull()
                            delay(if (reachable.isEmpty()) 3500 else 10000)
                        }
                    }
                }
                val clipboardMac = reachable.firstOrNull { mac ->
                    !mac.isPhone && clipboardPeer != null && verifiedStore.knownAt(mac.fingerprint)?.deviceId == clipboardPeer
                }
                LaunchedEffect(clipboardMac, clipboardPeer, browsing, verifiedDevices) {
                    val id = clipboardPeer ?: return@LaunchedEffect
                    if (verifiedDevices.none { it.deviceId == id }) {
                        selectClipboard(null)
                    } else if (browsing && clipboardMac != null) {
                        clipboard.run(clipboardMac, id, verifiedStore) { hasWindowFocus() }
                    }
                }
                fun refreshNearby() {
                    searchElapsed = false
                    discoveryFailed = false
                    reachable = emptyList()
                    discoveryAttempt++
                }

                fun beginAttempt(record: OutgoingTransfer) {
                    status = ""
                    try {
                        retainAccess(record.sources.map(Uri::parse))
                        SendService.journal(this@MainActivity).save(record)
                        SendService.error.value = null
                        SendService.current.value = record
                        SendService.meter.value = TransferMeter()
                        val service = Intent(this@MainActivity, SendService::class.java).setAction(SendService.START)
                        // Give the service its own temporary grant while it runs, even if this activity finishes.
                        require(record.sources.sumOf { it.toByteArray(Charsets.UTF_8).size.toLong() + 128 } < 400_000) {
                            "This selection is too large to hand to Android. Choose fewer files."
                        }
                        val uris = record.sources.map(Uri::parse)
                        service.clipData = android.content.ClipData.newRawUri("QuickDrop files", uris.first()).apply {
                            uris.drop(1).forEach { addItem(android.content.ClipData.Item(it)) }
                        }
                        service.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        startForegroundService(service)
                    } catch (failure: Exception) {
                        val reason = if (failure is SecurityException)
                            "File access was lost. Check the receiver before choosing the files again."
                            else failure.localizedMessage ?: "Unable to start transfer. Reopen QuickDrop and retry."
                        val failed = record.copy(state = "interrupted", message = reason)
                        SendService.current.value = failed
                        runCatching { SendService.journal(this@MainActivity).save(failed) }
                        status = failure.localizedMessage ?: failed.message
                    }
                }
                fun send(mac: NearbyMacs.Mac, legacy: Boolean = false) {
                    if (files.isEmpty() || sending || !discoveryEnabled) return
                    receipt = null
                    val id = TrustWire.randomId()
                    observedTransferId = id
                    beginAttempt(OutgoingTransfer(id, mac.endpoint.toString(), mac.fingerprint,
                        mac.name, files.map { it.toString() }, legacy, state = "preparing", message = "Preparing transfer"))
                }

                fun forgetDevice(id: String?) {
                    if (id == null) {
                        ReceiveService.activeTrust?.forgetAll() ?: verifiedStore.forgetAll()
                    } else {
                        ReceiveService.activeTrust?.forget(id) ?: verifiedStore.forget(id)
                    }
                    verifiedDevices = verifiedStore.all()
                }

                val phonePins = devices.filter { it.isPhone }.map { it.fingerprint }.toSet()
                val phoneIds = verifiedDevices.filter { verifiedStore.isPhone(it.deviceId) }.map { it.deviceId }.toSet() +
                    phonePins.mapNotNull { verifiedStore.knownAt(it)?.deviceId }
                fun isPhone(pin: String) = pin in phonePins || verifiedStore.knownAt(pin)?.deviceId in phoneIds
                val destinations = if (browsing) reachable.filter { it in candidates && (it in advertised || it.fingerprint in pairedPins) }.distinctBy { it.fingerprint }
                    .map { it.copy(name = pairedNames[it.fingerprint] ?: it.name, isPhone = isPhone(it.fingerprint)) } else emptyList()
                val searchingNearby = browsing && !sending && !searchElapsed && !discoveryFailed && destinations.isEmpty()

                val outgoingComparison = comparison ?: serviceComparison
                val selected = destinations.firstOrNull { it.fingerprint == selectedPin && it.fingerprint in pairedPins }
                val showingPrompt = incoming != null || incomingPairing != null || outgoingComparison != null
                LaunchedEffect(showingPrompt) { if (showingPrompt) options = false }
                fun leaveSelection() {
                    selectedPin = null
                    choosing = false
                }
                fun cancelShare() {
                    leaveSelection()
                    files = emptyList()
                    if (intent.action == Intent.ACTION_SEND || intent.action == Intent.ACTION_SEND_MULTIPLE) finish()
                }
                fun select(mac: NearbyMacs.Mac) {
                    if (verifiedStore.knownAt(mac.fingerprint) == null) pairing = mac
                    else {
                        selectedPin = mac.fingerprint
                        choosing = files.isEmpty()
                    }
                }
                fun scan() { scanPairingCode { refreshNearby() } }
                val alertOff = Build.VERSION.SDK_INT >= 33 && onScreen && !notificationsDismissed &&
                    checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                val incomingProgress = receiving.values.firstOrNull()
                val activeId = if (sending) transfer?.id else incomingProgress?.grantId
                var mini by remember(activeId) { mutableStateOf(false) }
                val canMinimize = activeId != null && !showingPrompt && stopping == null &&
                    (!sending || transfer?.state == "sending")
                val collapsed = mini && canMinimize
                if (canMinimize && !collapsed) BackHandler { mini = true }
                val home = receiveIssue == null && pendingConfirmation == null && (collapsed || (!sending && receiving.isEmpty())) && !showingPrompt && receipt == null && (collapsed || savedCount == 0) &&
                    pairing == null && pairError == null && notice == null && !choosing && selectedPin == null &&
                    legacyDestination == null && Build.VERSION.SDK_INT >= 29 && !linkError && !scanError && !alertOff
                fun toggleSharing() {
                    val enabled = !available
                    receivePrefs.edit().putBoolean("enabled", enabled).commit()
                    val service = Intent(this@MainActivity, ReceiveService::class.java)
                    if (enabled) {
                        restored = true
                        startForegroundService(service)
                    } else stopService(service)
                }
                val scroll = rememberScrollState()
                LaunchedEffect(showingPrompt, sending, selectedPin, notice, receipt, choosing, stopping, pairing) {
                    scroll.scrollTo(0)
                }
                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.surface) {
                    Column(
                        Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)
                            .verticalScroll(scroll).padding(horizontal = 20.dp, vertical = 16.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp),
                    ) {
                        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                            Text("QuickDrop", Modifier.weight(1f), fontFamily = FontFamily.Serif, fontSize = 36.sp, letterSpacing = (-1.8).sp)
                            if (canMinimize) IconButton(onClick = { mini = !mini }, modifier = Modifier
                                .background(Color(0x2884BFFF), CircleShape).semantics { contentDescription = "Current transfer" }) {
                                Text("⇅", fontSize = 24.sp, color = if (isSystemInDarkTheme()) Color(0xFF8EC5FF) else Color(0xFF165CB5))
                            }
                            if (home && !sending) IconButton(onClick = ::toggleSharing, modifier = Modifier
                                .background(MaterialTheme.colorScheme.surfaceVariant, CircleShape)
                                .semantics { contentDescription = if (available) "Pause sharing" else "Resume sharing" }) {
                                val ink = MaterialTheme.colorScheme.onSurface
                                Canvas(Modifier.size(24.dp)) {
                                    val u = size.width / 24f
                                    if (available) {
                                        for (x in listOf(8f, 16f)) drawLine(ink, Offset(x*u, 5*u), Offset(x*u, 19*u), 3*u)
                                    } else drawPath(androidx.compose.ui.graphics.Path().apply {
                                        moveTo(7*u, 4*u); lineTo(19*u, 12*u); lineTo(7*u, 20*u); close()
                                    }, ink)
                                }
                            }
                            if (home) IconButton(onClick = { options = true }, modifier = Modifier.padding(start = 8.dp)
                                .background(MaterialTheme.colorScheme.surfaceVariant, CircleShape)
                                .semantics { contentDescription = "Paired devices" }) {
                                val ink = MaterialTheme.colorScheme.onSurface
                                Canvas(Modifier.size(24.dp)) {
                                    for (offset in -1..1) drawCircle(ink, 1.8.dp.toPx(), center + Offset(offset * 7.dp.toPx(), 0f))
                                }
                            }
                        }
                        if (collapsed) {
                            val amount = if (sending) transferMeter.bytes else incomingProgress?.bytes ?: 0L
                            val total = if (sending) transferMeter.total else incomingProgress?.total ?: 0L
                            val label = if (sending) "Sending to ${transfer?.destination}" else "Receiving from ${incomingProgress?.sender}"
                            Surface(onClick = { mini = false }, shape = RoundedCornerShape(16.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant, modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Text(label + if (total > 0) " · ${amount * 100 / total}%" else "")
                                    androidx.compose.material3.LinearProgressIndicator(progress = { amount.toFloat() / total.coerceAtLeast(1) },
                                        modifier = Modifier.fillMaxWidth())
                                }
                            }
                        }
                        val current = transfer
                        val request = incoming
                        val verify = incomingPairing
                        val legacy = legacyDestination
                        val stoppingItem = receiving[stopping]
                        if (verify != null) {
                            ComparisonCard(verify.name, verify.code, false, verify.deviceId in phoneIds) {
                                if (it && verifiedStore.get(verify.deviceId) == null) pendingConfirmation = verify
                                verify.decision.complete(it)
                                if (!it) notice = "Pairing stopped" to "The codes didn’t match. No files were sent."
                            }
                        } else if (outgoingComparison != null) {
                            ComparisonCard(outgoingComparison.name, outgoingComparison.code, outgoingComparison.changedIdentity, pairing?.isPhone == true || outgoingComparison.deviceId in phoneIds) {
                                outgoingComparison.decision.complete(it)
                                if (comparison === outgoingComparison) {
                                    if (!it) pairError = "Pairing stopped"
                                    comparison = null
                                }
                            }
                        } else if (request != null) {
                            RequestCard(request, request.manifest?.peer?.deviceId in phoneIds) {
                                request.decision.complete(it)
                                if (!it) notice = "Request dismissed" to "No files were transferred."
                            }
                        } else if (stopping != null && (stoppingItem != null || (sending && stopping == current?.id))) {
                            MessageCard("Stop this transfer?", "Completed files stay in Downloads. The unfinished file will be removed.",
                                "Keep transferring", { stopping = null }, "Stop transfer") {
                                stopping = null
                                if (stoppingItem != null) Thread({ stoppingItem.stop() }, "Stop incoming transfer").start()
                                else startService(Intent(this@MainActivity, SendService::class.java).setAction(SendService.CANCEL))
                            }
                        } else if (sending && current != null && !collapsed) {
                            val uploading = current.state == "sending"
                            val waiting = current.state == "waiting" && (current.legacy || current.offeredAt != 0L)
                            val count = current.sources.size
                            val summary = fileCount(count) + if (current.files.isEmpty()) "" else " · ${sizeLabel(current.files.sumOf { it.size })}"
                            DeviceCard {
                                when {
                                    uploading -> TransferBody(current.destination, transferMeter.bytes, transferMeter.total,
                                        if (current.legacy) "Legacy sharing · Unverified" else current.files.firstOrNull { it.fileId == current.activeFileId }?.let {
                                            "${current.receipts.size + 1} of $count · ${it.displayName}"
                                        } ?: summary, false, isPhone(current.pin), transferMeter.bytesPerSecond, { mini = true }) { stopping = current.id }
                                    waiting -> {
                                        TransferRoute(isPhone = isPhone(current.pin))
                                        ScreenTitle("Waiting for approval")
                                        Hint("${current.destination} · $summary")
                                        verificationCode?.let { CodeBlock(it) }
                                        Quiet("Cancel") { stopping = current.id }
                                    }
                                    else -> {
                                        DeviceHeading(current.destination, if (current.legacy) "Unverified" else "Connecting…", isPhone(current.pin))
                                        ScreenTitle(if (current.state == "preparing") "Preparing files…" else "Connecting…")
                                        Hint(summary)
                                        Quiet("Cancel") { stopping = current.id }
                                    }
                                }
                            }
                        } else if (receiving.isNotEmpty() && !collapsed) {
                            val item = receiving.values.first()
                            DeviceCard {
                                TransferBody(item.sender, item.bytes, item.total,
                                    if (item.count > 0) "${item.index} of ${item.count} · ${item.fileName}" else sizeLabel(item.total),
                                    true, item.peerId in phoneIds, item.speed, { mini = true }) { stopping = item.grantId }
                            }
                        } else if (receipt != null && current != null) {
                            ResultCard(current, onDone = { receipt = null; cancelShare() }, onReview = {
                                receipt = null
                                selectedPin = current.pin
                            }, onChoose = {
                                receipt = null
                                selectedPin = current.pin
                                choosing = true
                            })
                        } else if (pendingConfirmation != null) {
                            val pending = requireNotNull(pendingConfirmation)
                            DeviceCard {
                                DeviceHeading(pending.name, "Verify this device", pending.deviceId in phoneIds)
                                ScreenTitle("Do the codes match?")
                                Hint("Compare every group on both screens.")
                                CodeBlock(pending.code)
                                Hint("Waiting for ${pending.name}…")
                            }
                        } else if (notice != null) {
                            val (title, detail) = requireNotNull(notice)
                            MessageCard(title, detail, "Done", { notice = null })
                        } else if (receiveIssue != null) {
                            val issue = requireNotNull(receiveIssue)
                            MessageCard(issue.first, issue.second, "Done", {
                                ReceiveService.receiveIssue.compareAndSet(issue, null)
                            })
                        } else if (!collapsed && savedCount > 0 && files.isEmpty() && pairing == null && !choosing) {
                            val saved = batch
                            fun done() { ReceiveService.savedCount.compareAndSet(savedCount, 0) }
                            BackHandler { done() }
                            DeviceCard {
                                ScreenTitle("Saved to Downloads")
                                if (saved != null && saved.second.size == savedCount) {
                                    Hint("From ${saved.first}")
                                    var expanded by remember(saved) { mutableStateOf(false) }
                                    FileSummary(fileCount(savedCount) + " · " + sizeLabel(saved.second.sumOf { it.maxSize }), expanded) { expanded = !expanded }
                                    if (expanded) androidx.compose.foundation.lazy.LazyColumn(Modifier.heightIn(max = 245.dp)) {
                                        items(savedCount) { i -> FileRow(saved.second[i].name, sizeLabel(saved.second[i].maxSize)) }
                                    }
                                } else Hint(fileCount(savedCount))
                                savedName?.let { Hint("Saved as $it to keep both copies.") }
                                ActionPair("Done", ::done, "Open Downloads", {
                                    runCatching { startActivity(Intent(android.app.DownloadManager.ACTION_VIEW_DOWNLOADS)) }
                                        .onFailure { android.widget.Toast.makeText(this@MainActivity,
                                            "Open Downloads in Files.", android.widget.Toast.LENGTH_SHORT).show() }
                                })
                            }
                        } else if (!discoveryEnabled) {
                            if (Build.VERSION.SDK_INT < 29) Text("Sharing requires Android 10 or later.")
                            else MessageCard("Sharing paused", "This device is hidden. Resume sharing to find nearby devices.",
                                "Resume sharing", ::toggleSharing)
                        } else if (legacy != null) {
                            MessageCard("Use legacy sharing?", "The sender is unverified and file details are hidden before approval. Compare the code on both devices.",
                                "Use legacy sharing", { legacyDestination = null; send(legacy, legacy = true) },
                                "Back") { legacyDestination = null }
                        } else if (pairing != null) {
                            DeviceCard {
                                DeviceHeading(pairing?.name.orEmpty(), "Connecting…", pairing?.isPhone == true)
                                Hint("Keep both devices nearby.")
                                Quiet("Cancel") {
                                    pairingControl.requestStop()
                                    Thread({ pairingControl.stop() }, "Cancel pairing").start()
                                    pairing = null
                                }
                            }
                        } else if (pairError != null) {
                            val error = requireNotNull(pairError)
                            MessageCard(error, when (error) {
                                "Pairing stopped" -> "The codes didn’t match. No files were sent."
                                "Pairing expired" -> "Both devices need to confirm the same code in time."
                                else -> "Unlock both devices and check the connection before trying again."
                            }, if (error == "Pairing expired") "Pair again" else "Start again",
                                { pairError = null; pairing = retryPeer }, "Back") { pairError = null }
                        } else if (scanError || linkError) {
                            MessageCard("Can’t read this code", "Scan a fresh QuickDrop code from your Mac.",
                                "Scan again", ::scan, "Back") { scanError = false; linkError = false }
                        } else if (selectedPin != null && (choosing || files.isNotEmpty())) {
                            if (selected == null) {
                                if (searchingNearby) SearchScreen("Reconnecting…", "Refresh", ::refreshNearby)
                                else MessageCard("Device left the network", "Bring your Mac back online before sending.",
                                    "Find device", { leaveSelection(); refreshNearby() }, "Back", ::leaveSelection)
                            } else if (choosing) {
                                fun closeChoice() {
                                    choosing = false
                                    if (files.isEmpty()) selectedPin = null
                                }
                                BackHandler { closeChoice() }
                                DeviceCard {
                                    DeviceHeading(selected.name, null, selected.isPhone)
                                    ScreenTitle("Choose files")
                                    PickerRow("Photos and videos", true) {
                                        choosing = false
                                        photos.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageAndVideo))
                                    }
                                    androidx.compose.material3.HorizontalDivider()
                                    PickerRow("Browse files", false) {
                                        choosing = false
                                        documents.launch(arrayOf("*/*"))
                                    }
                                    Quiet("Cancel", ::closeChoice)
                                }
                            } else {
                                SelectionSummary(files, selected, onChoose = { choosing = true }, onBack = ::leaveSelection) {
                                    send(selected)
                                    selectedPin = null
                                }
                            }
                        } else if (alertOff) {
                            MessageCard("Notifications are off", "Keep QuickDrop open to see incoming requests, or allow notifications in settings.",
                                "Open settings", {
                                    notificationsDismissed = true
                                    startActivity(Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                                        .putExtra(android.provider.Settings.EXTRA_APP_PACKAGE, packageName))
                                }, "Back") { notificationsDismissed = true }
                        } else if (permissionDenied && destinations.isEmpty()) {
                            MessageCard("Allow local access", "Open Settings and allow QuickDrop to find nearby devices.",
                                "Open settings", { startActivity(Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                    Uri.parse("package:$packageName"))) }, "Back", ::refreshNearby)
                        } else if (!receiverHealthy && searchElapsed && destinations.isEmpty()) {
                            val offline = availability.contains("network", ignoreCase = true)
                            MessageCard(if (offline) "No local network" else "Receiving unavailable",
                                if (offline) "Connect both devices to the same Wi-Fi or hotspot." else "Check your network and reopen QuickDrop.",
                                if (offline) "Check again" else "Try again", {
                                    restored = true
                                    if (!offline) startForegroundService(Intent(this@MainActivity, ReceiveService::class.java))
                                    refreshNearby()
                                })
                        } else if (collapsed && sending) {
                            Hint("Your transfer is running. Tap the progress bar for details.")
                        } else if (files.isNotEmpty() && destinations.isNotEmpty()) {
                            DeviceCard {
                                ScreenTitle("Send to")
                                SelectionSummary(files)
                                NearbyDeviceRows(destinations, ::select, pairedPins)
                                Quiet("Cancel", ::cancelShare)
                            }
                        } else {
                            if (destinations.isEmpty()) {
                                SearchScreen(when {
                                    !searchingNearby -> "No devices found"
                                    restored -> "Reconnecting…"
                                    else -> "Looking nearby…"
                                }, if (searchingNearby) "Refresh" else "Search again", ::refreshNearby)
                            } else {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text("Nearby devices", Modifier.weight(1f), fontSize = 18.sp, fontWeight = FontWeight.SemiBold)
                                    IconButton(onClick = ::refreshNearby, modifier = Modifier.background(
                                        MaterialTheme.colorScheme.surfaceVariant, CircleShape).semantics {
                                        contentDescription = "Refresh nearby devices"
                                    }) {
                                        val ink = MaterialTheme.colorScheme.onSurface
                                        Canvas(Modifier.size(24.dp)) {
                                            val u = size.width / 24f
                                            drawArc(ink, 0f, 315f, false, Offset(4*u, 4*u),
                                                androidx.compose.ui.geometry.Size(16*u, 16*u), style = Stroke(2*u))
                                            drawLine(ink, Offset(18*u, 1*u), Offset(18*u, 7*u), 2*u)
                                            drawLine(ink, Offset(12*u, 6*u), Offset(18*u, 6*u), 2*u)
                                        }
                                    }
                                }
                                DeviceCard(contentPadding = if (destinations.size == 1) 17.dp else 0.dp) {
                                    if (destinations.size == 1) {
                                        val mac = destinations.single()
                                        val known = mac.fingerprint in pairedPins
                                        DeviceHeading(mac.name, if (known) null else "New device", mac.isPhone)
                                        PrimaryAction(if (known) "Choose files to send" else "Pair") { select(mac) }
                                    } else NearbyDeviceRows(destinations, ::select, pairedPins)
                                }
                            }
                            if (files.isNotEmpty()) destinations.filter { it.fingerprint !in pairedPins }.forEach { peer ->
                                Quiet("Legacy sharing… " + peer.name) { legacyDestination = peer }
                            }
                            Row(Modifier.fillMaxWidth().clickable(enabled = !scanning, onClick = ::scan).heightIn(min = 56.dp),
                                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                PairingGlyph()
                                Text("Scan Mac QR code", Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                                Text("›", fontSize = 24.sp)
                            }
                            if (transferError != null || status.isNotEmpty()) Text("Couldn’t send. Check the connection and file access.")
                        }
                    }
                }
                if (options && !showingPrompt) SharingOptions(
                    phoneIds = phoneIds,
                    peers = verifiedDevices,
                    clipboardPeer = clipboardPeer,
                    onClipboard = ::selectClipboard,
                    onForget = ::forgetDevice,
                    onClose = { options = false },
                )

            }
        }
    }
}

@Composable
private fun SelectionSummary(files: List<Uri>, destination: NearbyMacs.Mac? = null,
    onChoose: () -> Unit = {}, onBack: () -> Unit = {}, onSend: () -> Unit = {}) {
    val context = LocalContext.current
    val resolver = context.contentResolver
    var preview by remember(files) { mutableStateOf<ImageBitmap?>(null) }
    var details by remember(files) { mutableStateOf<List<Pair<String, Long?>>>(emptyList()) }
    var photo by remember(files) { mutableStateOf(false) }
    val detailed = destination != null
    LaunchedEffect(files, detailed) {
        val first = files.first()
        val rows = withContext(Dispatchers.IO) {
            files.mapIndexed { index, uri ->
                kotlinx.coroutines.currentCoroutineContext().ensureActive()
                val fallback = "File ${index + 1}"
                runCatching {
                    resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use {
                        if (!it.moveToFirst()) return@use null
                        val size = it.getColumnIndex(OpenableColumns.SIZE)
                        val name = it.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        (if (name >= 0) it.getString(name) ?: fallback else fallback) to
                            if (size < 0 || it.isNull(size)) null else it.getLong(size).takeIf { n -> n >= 0 }
                    }
                }.getOrNull() ?: (fallback to null)
            }
        }
        details = rows
        if (detailed && files.size == 1) {
            photo = files.size == 1 && withContext(Dispatchers.IO) {
                runCatching { resolver.getType(first)?.startsWith("image/") == true }.getOrDefault(false)
            }
            if (Build.VERSION.SDK_INT >= 29) preview = withContext(Dispatchers.IO) {
                runCatching { resolver.loadThumbnail(first, Size(840, 480), null).asImageBitmap() }.getOrNull()
            }
        }
    }
    fun size(n: Long) = android.text.format.Formatter.formatShortFileSize(context, n)
    val summary = fileCount(files.size) + if (details.isNotEmpty() && details.all { it.second != null })
        " · ${size(details.sumOf { it.second ?: 0L })}" else ""
    val fileLimit = 64
    val batchLimit = 128
    val large = details.firstOrNull { (it.second ?: 0L) > fileLimit * 1_073_741_824L }
    if (destination == null) {
        Hint(summary)
    } else if (large != null) {
        MessageCard("File too large", "${large.first} exceeds the $fileLimit GiB limit. Choose a smaller file.",
            "Choose files", onChoose, "Back", onBack)
    } else if (files.size > 10_000 || details.sumOf { it.second ?: 0L } > batchLimit * 1_073_741_824L) {
        MessageCard("Selection too large", "Choose up to 10,000 files totaling at most $batchLimit GiB.",
            "Change selection", onChoose, "Back", onBack)
    } else DeviceCard {
        var expanded by remember(files) { mutableStateOf(false) }
        DeviceHeading(destination.name, null, destination.isPhone)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.weight(1f)) { ScreenTitle("Selected files") }
            androidx.compose.material3.FilledTonalButton(onClick = onChoose) { Text("Edit") }
        }
        preview?.let {
            Image(it, null, Modifier.fillMaxWidth().heightIn(min = 92.dp, max = 92.dp).clip(RoundedCornerShape(14.dp)),
                contentScale = ContentScale.Crop)
        }
        if (files.size > 1) FileSummary(summary, expanded) { expanded = !expanded }
        if (expanded || files.size == 1) androidx.compose.foundation.lazy.LazyColumn(Modifier.fillMaxWidth().heightIn(max = 245.dp)) {
            items(details.size) { index ->
                val (name, bytes) = details[index]
                FileRow(name, bytes?.let { size(it) }.orEmpty())
            }
        }
        ActionPair("Back", onBack, if (photo) "Send photo" else "Send " + fileCount(files.size), onSend, details.size == files.size)
    }
}

@Composable
internal fun VerifiedBadge() {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        val accent = if (isSystemInDarkTheme()) Color(0xFF8EC5FF) else Color(0xFF165CB5)
        Canvas(Modifier.size(16.dp)) {
            drawCircle(accent, style = Stroke(1.2.dp.toPx()))
            drawLine(accent, Offset(size.width*.25f, center.y), Offset(center.x*.9f, size.height*.68f), 1.4.dp.toPx())
            drawLine(accent, Offset(center.x*.9f, size.height*.68f), Offset(size.width*.76f, size.height*.32f), 1.4.dp.toPx())
        }
        Text("Verified", fontSize = 14.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun NearbyDeviceRows(
    devices: List<NearbyMacs.Mac>,
    onSelect: (NearbyMacs.Mac) -> Unit,
    verifiedPins: Set<String>,
) {
    Column {
        devices.forEachIndexed { index, mac ->
            if (index > 0) androidx.compose.material3.HorizontalDivider(Modifier.padding(horizontal = 16.dp))
            val row = Modifier.heightIn(min = 68.dp)
            ListItem(
                headlineContent = { Text(mac.name, fontWeight = FontWeight.SemiBold) },
                supportingContent = { if (mac.fingerprint in verifiedPins) VerifiedBadge() else Text("New device") },
                leadingContent = { DeviceGlyph(mac.isPhone) },
                trailingContent = {
                    if (mac.fingerprint in verifiedPins) Text("›", fontSize = 22.sp)
                    else Text("Pair", fontWeight = FontWeight.Bold)
                },
                colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                modifier = row.clickable { onSelect(mac) },
            )
        }
    }
}

@Composable
private fun PairingGlyph() {
    val ink = MaterialTheme.colorScheme.onSurface
    Box(
        Modifier.size(44.dp).background(MaterialTheme.colorScheme.surface, CircleShape),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(Modifier.size(20.dp)) {
            val unit = size.width / 9
            val finder = androidx.compose.ui.geometry.Size(unit * 3, unit * 3)
            for (position in listOf(Offset(unit, unit), Offset(unit * 5, unit), Offset(unit, unit * 5))) {
                drawRect(ink, topLeft = position, size = finder, style = Stroke(unit * .65f))
                drawRect(ink, topLeft = position + Offset(unit, unit), size = androidx.compose.ui.geometry.Size(unit, unit))
            }
            drawRect(ink, topLeft = Offset(unit * 6, unit * 6), size = androidx.compose.ui.geometry.Size(unit, unit))
            drawRect(ink, topLeft = Offset(unit * 7.5f, unit * 7.5f), size = androidx.compose.ui.geometry.Size(unit, unit))
        }
    }
}

@Composable
internal fun DeviceGlyph(isPhone: Boolean = false) {
    val ink = MaterialTheme.colorScheme.onSurface
    Box(Modifier.size(44.dp), contentAlignment = Alignment.Center) {
        Canvas(Modifier.size(44.dp)) {
            if (isPhone) {
                val u = size.width / 44f
                drawRoundRect(ink, Offset(12*u, 3*u), androidx.compose.ui.geometry.Size(20*u, 38*u),
                    CornerRadius(4*u), style = Stroke(1.7f*u))
                drawRoundRect(ink, Offset(19*u, 5*u), androidx.compose.ui.geometry.Size(6*u, 2*u), CornerRadius(u))
                drawLine(ink, Offset(18*u, 38*u), Offset(26*u, 38*u), 1.5f*u)
                return@Canvas
            }
            drawRoundRect(ink, Offset(size.width * .14f, size.height * .17f),
                size.copy(width = size.width * .72f, height = size.height * .53f),
                CornerRadius(2.dp.toPx()), style = Stroke(1.5.dp.toPx()))
            drawLine(ink, Offset(size.width * .05f, size.height * .84f),
                Offset(size.width * .95f, size.height * .84f), 1.5.dp.toPx())
        }
    }
}
private val porcelainLight = lightColorScheme(
    primary = Color(0xFF171717),
    onPrimary = Color.White,
    surface = Color(0xFFF7F7F7),
    onSurface = Color(0xFF171717),
    surfaceVariant = Color.White,
    onSurfaceVariant = Color(0xFF535353),
    surfaceContainer = Color(0xFFF7F7F7),
    surfaceContainerHighest = Color(0xFFEAEAEA),
    outline = Color(0xFF535353),
    outlineVariant = Color(0xFFD5D5D5),
)

private val porcelainDark = darkColorScheme(
    primary = Color(0xFFF4F4F4),
    onPrimary = Color(0xFF171717),
    surface = Color(0xFF111111),
    onSurface = Color(0xFFF4F4F4),
    surfaceVariant = Color(0xFF222222),
    onSurfaceVariant = Color(0xFFB7B7B7),
    surfaceContainer = Color(0xFF111111),
    surfaceContainerHighest = Color(0xFF181818),
    outline = Color(0xFFB7B7B7),
    outlineVariant = Color(0xFF414141),
)

@Composable
internal fun DeviceCard(contentPadding: Dp = 17.dp, content: @Composable ColumnScope.() -> Unit) {
    Surface(Modifier.fillMaxWidth(), shape = RoundedCornerShape(22.dp), color = MaterialTheme.colorScheme.surfaceVariant,
        contentColor = MaterialTheme.colorScheme.onSurface) {
        Column(Modifier.padding(contentPadding), verticalArrangement = Arrangement.spacedBy(12.dp), content = content)
    }
}

@Composable
internal fun PrimaryAction(label: String, action: () -> Unit) {
    Button(onClick = action, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
        Text(label, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
internal fun DeviceHeading(name: String, detail: String?, isPhone: Boolean = false) {
    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(16.dp)) {
        DeviceGlyph(isPhone)
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(name, fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
            if (detail == null) VerifiedBadge() else Text(detail, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
internal fun DiscoveryRings(searching: Boolean) {
    val ink = MaterialTheme.colorScheme.onSurface
    val pulse = remember { androidx.compose.animation.core.Animatable(0f) }
    LaunchedEffect(searching) {
        if (searching) pulse.animateTo(1f, androidx.compose.animation.core.infiniteRepeatable(
            androidx.compose.animation.core.tween(1600), androidx.compose.animation.core.RepeatMode.Reverse))
        else pulse.snapTo(0f)
    }
    Box(Modifier.size(154.dp), contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            drawCircle(ink.copy(alpha = .07f), radius = 45.dp.toPx())
            repeat(2) { index ->
                drawCircle(ink.copy(alpha = .17f), radius = (58 + index * 15).dp.toPx() + pulse.value * 2.dp.toPx(),
                    style = Stroke(1.dp.toPx()))
            }
        }
        DeviceGlyph()
    }
}

@Composable
private fun PickerRow(label: String, photo: Boolean, action: () -> Unit) {
    val ink = MaterialTheme.colorScheme.onSurface
    Row(Modifier.fillMaxWidth().clickable(onClick = action).heightIn(min = 56.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Canvas(Modifier.size(42.dp).background(MaterialTheme.colorScheme.surface, RoundedCornerShape(13.dp)).padding(10.dp)) {
            val line = 1.6.dp.toPx()
            val w = size.width
            drawRoundRect(ink, Offset(0f, w*.2f), size.copy(height = w*.7f), CornerRadius(line), style = Stroke(line))
            if (photo) {
                drawCircle(ink, line, Offset(w*.28f, w*.42f))
                drawLine(ink, Offset(w*.13f, w*.88f), Offset(w*.6f, w*.48f), line)
                drawLine(ink, Offset(w*.6f, w*.48f), Offset(w, w*.84f), line)
            } else drawLine(ink, Offset(0f, w*.12f), Offset(w*.45f, w*.12f), line*2)
        }
        Text(label, Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
        Text("›", fontSize = 24.sp)
    }
}


@Composable
internal fun TransferRoute(incoming: Boolean = false, isPhone: Boolean = false) {
    val ink = MaterialTheme.colorScheme.onSurface
    Row(Modifier.fillMaxWidth().padding(vertical = 16.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp, Alignment.CenterHorizontally)) {
        Canvas(Modifier.size(42.dp)) {
            drawRoundRect(ink, Offset(size.width * .22f, 0f), size.copy(width = size.width * .56f),
                CornerRadius(3.dp.toPx()), style = Stroke(1.5.dp.toPx()))
            drawCircle(ink, 1.dp.toPx(), Offset(center.x, size.height * .88f))
        }
        Text(if (incoming) "··· ← ···" else "··· → ···", fontSize = 20.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        DeviceGlyph(isPhone)
    }
}
