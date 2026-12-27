package com.akash.quickdrop

/** Exact response bindings shared by normal completion and lost-reply recovery. */
internal object TransferReplies {
    fun rejection(bytes: ByteArray, peer: VerifiedPeer, session: String, transfer: String, hash: String): String {
        val fields = TransferWire.obj(TransferWire.verified(bytes, peer.publicKey, "offers"),
            "decision", "manifestHash", "sessionId", "transferId")
        require(fields["manifestHash"] == hash && fields["sessionId"] == session && fields["transferId"] == transfer)
        return TransferWire.text(fields, "decision").also { require(it == "declined" || it == "expired") }
    }

    fun receipt(bytes: ByteArray, peer: VerifiedPeer, senderId: String, session: String?, transfer: String,
        manifest: TransferManifest, file: ManifestFile) {
        val value = if (manifest.streaming) StreamingControl.RECEIPT.open(bytes, peer.publicKey)
        else TransferWire.obj(TransferWire.verified(bytes, peer.publicKey, "receipt"),
            "digest", "fileId", "manifestHash", "receiverId", "senderId", "sessionId", "size", "status", "transferId")
        TransferWire.id(TransferWire.text(value, "sessionId"))
        val expected = mapOf("digest" to file.digest, "fileId" to file.fileId, "manifestHash" to manifest.hash,
            "receiverId" to peer.deviceId, "senderId" to senderId, "sessionId" to (session ?: value.getValue("sessionId")),
            "size" to file.size, "status" to "saved", "transferId" to transfer)
        val additional = if (manifest.streaming) mapOf("mode" to StreamingOffer.MODE,
            "sourceTag" to manifest.tags[manifest.files.indexOf(file)]) else emptyMap()
        require(value == expected + additional) { "Invalid save receipt." }
    }
    fun page(bytes: ByteArray, peer: VerifiedPeer, senderId: String, session: String, transfer: String,
        manifest: TransferManifest, start: Int): Set<String> {
        require(start in 0..manifest.files.size)
        val value = TransferWire.obj(TransferWire.verified(bytes, peer.publicKey, manifest.receiptOperation),
            "manifestHash", "nextIndex", "receipts", "sessionId", "startIndex", "transferId")
        val next = minOf(start + 100, manifest.files.size)
        require(value["manifestHash"] == manifest.hash && value["transferId"] == transfer && value["sessionId"] == session &&
            value["startIndex"] == start.toLong() && value["nextIndex"] == next.toLong())
        val receipts = value["receipts"] as? List<*> ?: error("Invalid receipt page")
        require(receipts.size <= 100)
        val positions = manifest.files.mapIndexed { index, file -> file.fileId to index }.toMap()
        var previous = start - 1
        return receipts.map { envelope ->
            val receiptBytes = TransferWire.json(requireNotNull(envelope))
            val (payload, _) = TransferWire.open(receiptBytes)
            @Suppress("UNCHECKED_CAST") val raw = TransferWire.parse(payload) as Map<String, Any>
            val id = TransferWire.text(raw, "fileId")
            val position = positions[id] ?: error("Unknown receipt file")
            require(position in start until next && position > previous)
            previous = position
            receipt(receiptBytes, peer, senderId, null, transfer, manifest, manifest.files[position])
            id
        }.toSet()
    }
}
