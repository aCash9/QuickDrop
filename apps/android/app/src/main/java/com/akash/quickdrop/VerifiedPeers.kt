package com.akash.quickdrop

import android.content.Context
import android.util.Base64
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/** Separate from the legacy TLS identity. A missing or broken key never inherits old trust. */
internal class SigningIdentity private constructor(private val pair: KeyPair) {
    val publicKey: ByteArray = p256Point(pair.public as java.security.interfaces.ECPublicKey)
    val deviceId: String = deviceId(publicKey)

    fun sign(message: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
        initSign(pair.private)
        update(message)
        sign()
    }

    companion object {
        private const val ALIAS = "quickdrop-v2-signing"

        internal fun fromKeyPairForTest(pair: KeyPair) = SigningIdentity(pair)

        @Synchronized fun load(): SigningIdentity {
            val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (!store.containsAlias(ALIAS)) {
                KeyPairGenerator.getInstance("EC", "AndroidKeyStore").apply {
                    initialize(
                        android.security.keystore.KeyGenParameterSpec.Builder(
                            ALIAS, android.security.keystore.KeyProperties.PURPOSE_SIGN,
                        ).setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                            .setDigests(android.security.keystore.KeyProperties.DIGEST_SHA256)
                            .build(),
                    )
                }.generateKeyPair()
            }
            val entry = store.getEntry(ALIAS, null) as? KeyStore.PrivateKeyEntry
                ?: error("Signing identity unavailable")
            return SigningIdentity(KeyPair(entry.certificate.publicKey, entry.privateKey))
        }
    }
}

internal fun p256Point(key: java.security.interfaces.ECPublicKey): ByteArray {
    fun coordinate(value: java.math.BigInteger): ByteArray {
        val raw = value.toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
        require(raw.size <= 32)
        return ByteArray(32 - raw.size) + raw
    }
    return byteArrayOf(4) + coordinate(key.w.affineX) + coordinate(key.w.affineY)
}

internal fun deviceId(point: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(point).joinToString("") { "%02x".format(it) }

internal data class VerifiedPeer(
    val deviceId: String,
    val publicKey: ByteArray,
    val verifiedName: String,
    val localAlias: String,
    val verifiedAt: Long,
) {
    override fun equals(other: Any?): Boolean = other is VerifiedPeer &&
        deviceId == other.deviceId && publicKey.contentEquals(other.publicKey) &&
        verifiedName == other.verifiedName && localAlias == other.localAlias && verifiedAt == other.verifiedAt

    override fun hashCode(): Int = deviceId.hashCode()
}

internal interface PeerRecords {
    fun all(): List<VerifiedPeer>
    fun get(id: String): VerifiedPeer?
    fun remember(peer: VerifiedPeer)
    fun forget(id: String)
    fun forgetAll()
}

internal interface TrustDirectory : PeerRecords {
    fun revision(): Long
    fun rememberIfRevision(peer: VerifiedPeer, expected: Long)
    fun knownAt(pin: String): VerifiedPeer?
    fun bindRoute(pin: String, id: String)
    fun activate(session: AuthenticatedTrustSession)
    fun active(sessionId: String, now: Long): AuthenticatedTrustSession?
}

internal fun TrustDirectory.recognizeRoute(pin: String, proof: String) {
    if (knownAt(pin) != null) return
    val signature = runCatching { TrustWire.decode(proof) }.getOrNull() ?: return
    val peer = all().firstOrNull { TrustWire.verify(it.publicKey, "route", pin.toByteArray(), signature) } ?: return
    bindRoute(pin, peer.deviceId)
}

internal data class AuthenticatedTrustSession(
    val sessionId: String,
    val peerId: String,
    val tlsPin: String,
    val expires: Long,
    val revision: Long,
)

/** The v1 name-to-certificate preference file is deliberately never read here. */
internal class VerifiedPeers(context: Context) : TrustDirectory {
    private val prefs = context.getSharedPreferences("verified-v2-peers", Context.MODE_PRIVATE)
    private val routes = context.getSharedPreferences("verified-v2-routes", Context.MODE_PRIVATE)
    private val sessions = mutableMapOf<String, AuthenticatedTrustSession>()

    /** A restored preference file cannot confer trust on a newly provisioned local key. */
    @Synchronized fun bindLocalIdentity(localId: String) {
        val old = prefs.getString("local-id", null)
        if (old != localId) {
            sessions.clear()
            val next = revision() + 1
            check(prefs.edit().clear().putString("local-id", localId).putLong("revision", next).commit())
            check(routes.edit().clear().commit())
        }
    }

    @Synchronized override fun revision(): Long = prefs.getLong("revision", 0)

    @Synchronized override fun rememberIfRevision(peer: VerifiedPeer, expected: Long) {
        require(revision() == expected) { "Trust changed during verification" }
        remember(peer)
    }

    @Synchronized override fun all(): List<VerifiedPeer> = prefs.all.keys.filter { it != "local-id" && it != "revision" }.mapNotNull(::get).sortedWith(
        compareBy<VerifiedPeer> { it.localAlias.ifEmpty { it.verifiedName } }.thenBy { it.deviceId },
    )

    @Synchronized override fun get(id: String): VerifiedPeer? {
        if (!id.matches(Regex("[a-f0-9]{64}"))) return null
        val fields = prefs.getString(id, null)?.split('|') ?: return null
        if (fields.size != 4) return null
        val point = runCatching { Base64.decode(fields[0], Base64.NO_WRAP or Base64.URL_SAFE) }.getOrNull()
            ?: return null
        if (runCatching { TrustWire.publicKey(point) }.isFailure || deviceId(point) != id) return null
        val name = decodeName(fields[1]) ?: return null
        val alias = decodeName(fields[2], allowEmpty = true) ?: return null
        val time = fields[3].toLongOrNull() ?: return null
        return VerifiedPeer(id, point, name, alias, time)
    }

    @Synchronized override fun remember(peer: VerifiedPeer) {
        TrustWire.publicKey(peer.publicKey)
        require(deviceId(peer.publicKey) == peer.deviceId)
        require(validName(peer.verifiedName) && validName(peer.localAlias, allowEmpty = true))
        require(peer.verifiedAt > 0)
        fun encode(value: String) = Base64.encodeToString(value.toByteArray(), Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        val value = listOf(
            Base64.encodeToString(peer.publicKey, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING),
            encode(peer.verifiedName), encode(peer.localAlias), peer.verifiedAt,
        ).joinToString("|")
        check(prefs.edit().putString(peer.deviceId, value).commit())
    }

    override fun knownAt(pin: String): VerifiedPeer? = routes.getString(pin, null)?.let(::get)
    fun lastAddress(id: String): Pair<String, String>? {
        val value = routes.getString("address-$id", null) ?: return null
        val pin = value.substringBefore('|')
        if (knownAt(pin)?.deviceId != id) return null
        return pin to value.substringAfter('|')
    }

    fun isPhone(id: String) = routes.getBoolean("phone-$id", false)

    fun rememberAddress(pin: String, host: String, isPhone: Boolean) {
        val id = knownAt(pin)?.deviceId ?: return
        if (isPhone && !this.isPhone(id)) routes.edit().putBoolean("phone-$id", true).apply()
        val address = "$pin|$host"
        if (routes.getString("address-$id", null) != address) {
            routes.edit().putString("address-$id", address).apply()
        }
    }

    @Synchronized override fun bindRoute(pin: String, id: String) {
        require(pin.matches(Regex("[a-f0-9]{64}")) && get(id) != null)
        check(routes.edit().putString(pin, id).commit())
    }
    @Synchronized override fun activate(session: AuthenticatedTrustSession) {
        require(session.revision == revision() && get(session.peerId) != null)
        sessions[session.sessionId] = session
    }
    @Synchronized fun deactivate(sessionId: String) {
        sessions.remove(sessionId)
    }
    @Synchronized override fun active(sessionId: String, now: Long): AuthenticatedTrustSession? {
        val session = sessions[sessionId] ?: return null
        if (now >= session.expires || session.revision != revision() || get(session.peerId) == null) {
            sessions.remove(sessionId)
            return null
        }
        return session
    }
    @Synchronized override fun forget(id: String) {
        sessions.entries.removeIf { it.value.peerId == id }
        check(prefs.edit().remove(id).putLong("revision", revision() + 1).commit())
        val edit = routes.edit().remove("address-$id").remove("phone-$id")
        routes.all.filterValues { it == id }.keys.forEach(edit::remove)
        check(edit.commit())
    }
    @Synchronized override fun forgetAll() {
        sessions.clear()
        val local = prefs.getString("local-id", null)
        val next = revision() + 1
        check(prefs.edit().clear().putLong("revision", next)
            .apply { if (local != null) putString("local-id", local) }.commit())
        check(routes.edit().clear().commit())
    }

    private fun decodeName(value: String, allowEmpty: Boolean = false): String? = runCatching {
        val bytes = Base64.decode(value, Base64.URL_SAFE or Base64.NO_WRAP)
        val text = Charsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes)).toString()
        text.takeIf { validName(it, allowEmpty) }
    }.getOrNull()

    private fun validName(value: String, allowEmpty: Boolean = false): Boolean =
        (allowEmpty || value.isNotEmpty()) && value.toByteArray().size <= 128 && value.none(Char::isISOControl)
}
