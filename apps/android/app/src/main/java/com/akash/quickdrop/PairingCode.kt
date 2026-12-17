package com.akash.quickdrop

import java.security.MessageDigest

internal fun pairingCode(fingerprint: String, challenge: String): String =
    MessageDigest.getInstance("SHA-256").digest((fingerprint + challenge).toByteArray(Charsets.US_ASCII))
        .take(6).joinToString("") { "%02X".format(it) }.chunked(4).joinToString(" ")

