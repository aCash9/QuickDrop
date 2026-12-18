package com.akash.quickdrop

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import android.os.Handler
import android.os.Looper
import java.net.URI
import java.net.Inet4Address

internal class NearbyMacs(
    context: Context,
    private val changed: (List<Mac>) -> Unit,
    private val failed: (permissionDenied: Boolean) -> Unit,
) {
    data class Mac(val name: String, val endpoint: URI, val fingerprint: String, val proof: String? = null)

    private val nsd = context.getSystemService(NsdManager::class.java)
    private val main = Handler(Looper.getMainLooper())
    private val pending = linkedMapOf<String, NsdServiceInfo>()
    private val available = linkedMapOf<String, List<Mac>>()
    private val visible = mutableMapOf<String, NsdServiceInfo>()
    private val retries = mutableMapOf<String, Int>()
    private var resolving = false
    private var closed = false

    private val discovery = object : NsdManager.DiscoveryListener {
        override fun onDiscoveryStarted(type: String) = Unit
        override fun onDiscoveryStopped(type: String) = Unit
        override fun onStartDiscoveryFailed(type: String, error: Int) { main.post { if (!closed) failed(false) } }
        override fun onStopDiscoveryFailed(type: String, error: Int) = Unit
        override fun onServiceFound(service: NsdServiceInfo) {
            main.post {
                if (!closed) {
                    visible[service.serviceName] = service
                    retries.remove(service.serviceName)
                    pending[service.serviceName] = service
                    resolveNext()
                }
            }
        }
        override fun onServiceLost(service: NsdServiceInfo) {
            main.post {
                visible.remove(service.serviceName)
                retries.remove(service.serviceName)
                pending.remove(service.serviceName)
                main.postDelayed({
                    if (!closed && service.serviceName !in visible) {
                        available.remove(service.serviceName)
                        changed(available.values.flatten())
                    }
                }, 1500)
            }
        }
    }

    fun start() {
        try {
            nsd.discoverServices("_quickdrop._tcp.", NsdManager.PROTOCOL_DNS_SD, discovery)
        } catch (_: SecurityException) {
            failed(true)
        }
    }

    fun close() {
        closed = true
        runCatching { nsd.stopServiceDiscovery(discovery) }
    }

    // The compatibility API permits only one resolution at a time.
    @Suppress("DEPRECATION")
    private fun resolveNext() {
        if (closed || resolving) return
        val entry = pending.entries.firstOrNull() ?: return
        val service = entry.value
        pending.remove(entry.key)
        resolving = true
        nsd.resolveService(service, object : NsdManager.ResolveListener {
            override fun onResolveFailed(service: NsdServiceInfo, error: Int) = done(null)
            override fun onServiceResolved(service: NsdServiceInfo) = done(service)
            private fun done(info: NsdServiceInfo?) {
                main.post {
                    resolving = false
                    if (closed) return@post
                    if (visible[service.serviceName] === service && info != null && info.serviceName == service.serviceName) {
                        val addresses = if (Build.VERSION.SDK_INT >= 34) info.hostAddresses
                            else listOfNotNull(info.host)
                        val pin = info.attributes["id"]?.toString(Charsets.US_ASCII)
                        if (pin != null && pin.matches(Regex("[a-f0-9]{64}"))) {
                            available[info.serviceName] = addresses
                                .sortedBy { it !is Inet4Address }
                                .mapNotNull { address ->
                                    val host = address.hostAddress ?: return@mapNotNull null
                                    val endpoint = runCatching {
                                        URI("https", null, host, info.port, null, null, null)
                                    }.getOrNull() ?: return@mapNotNull null
                                    Mac(info.serviceName, endpoint, pin, info.attributes["proof"]?.toString(Charsets.US_ASCII))
                                }
                            if (!available[info.serviceName].isNullOrEmpty()) {
                                retries.remove(info.serviceName)
                                changed(available.values.flatten())
                                resolveNext()
                                return@post
                            }
                        }
                    }
                    val name = service.serviceName
                    val attempt = retries[name] ?: 0
                    if (visible[name] === service && attempt < 3) {
                        retries[name] = attempt + 1
                        main.postDelayed({
                            if (!closed && visible[name] === service) {
                                pending[name] = service
                                resolveNext()
                            }
                        }, 500L shl attempt)
                    }
                    resolveNext()
                }
            }
        })
    }
}

internal fun isLocalAddress(host: String): Boolean {
    val segments = host.split('.')
    val octets = segments.mapNotNull { it.toIntOrNull() }
    if (segments.size != 4 || octets.size != 4 || octets.any { it !in 0..255 } ||
        octets.joinToString(".") != host) return false
    return octets[0] == 10 || octets[0] == 192 && octets[1] == 168 ||
        octets[0] == 172 && octets[1] in 16..31 || octets[0] == 169 && octets[1] == 254
}

// The peer cannot nominate another host or port for the reachability check.
internal fun nearbyMac(host: String, body: ByteArray): NearbyMacs.Mac? = runCatching {
    require(isLocalAddress(host) && body.size in 1..1024)
    val data = TransferWire.obj(TransferWire.parse(body), "name", "id", "proof")
    val pin = TransferWire.text(data, "id")
    require(pin.matches(Regex("[a-f0-9]{64}")))
    val proof = TransferWire.text(data, "proof")
    require(TrustWire.decode(proof).size in 8..72)
    NearbyMacs.Mac(TrustWire.decodedName(TransferWire.text(data, "name")),
        URI("https", null, host, 8765, null, null, null), pin, proof)
}.getOrNull()

internal fun VerifiedPeers.rememberedMac(peer: VerifiedPeer): NearbyMacs.Mac? {
    val (pin, host) = lastAddress(peer.deviceId) ?: return null
    if (!isLocalAddress(host)) return null
    return NearbyMacs.Mac(peer.localAlias.ifEmpty { peer.verifiedName },
        URI("https", null, host, 8765, null, null, null), pin)
}

internal fun FileUpload.probeMac(mac: NearbyMacs.Mac): Boolean {
    val connection = connect(mac.endpoint.resolve("/v2/capabilities"), mac.fingerprint)
    return try {
        connection.connectTimeout = 1500
        connection.readTimeout = 1500
        connection.responseCode == 200
    } finally {
        disconnect(connection)
    }
}
