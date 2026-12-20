package com.akash.quickdrop

import android.text.format.Formatter
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

internal fun fileCount(count: Int) = if (count == 1) "1 file" else "$count files"

@Composable
internal fun ScreenTitle(text: String) {
    Text(text, Modifier.semantics { liveRegion = LiveRegionMode.Polite }, fontSize = 24.sp,
        lineHeight = 29.sp, letterSpacing = (-.8).sp, fontWeight = FontWeight.SemiBold)
}

@Composable
internal fun Hint(text: String) {
    Text(text, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 14.sp, lineHeight = 20.sp)
}

@Composable
internal fun Quiet(label: String, action: () -> Unit) {
    TextButton(onClick = action, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
        Text(label, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
internal fun SearchScreen(title: String, action: String, refresh: () -> Unit) {
    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp)) {
        DiscoveryRings(action == "Refresh")
        ScreenTitle(title)
        Text("Open QuickDrop on both devices and connect to the same Wi-Fi.",
            color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center,
            fontSize = 14.sp, lineHeight = 20.sp)
        OutlinedButton(onClick = refresh, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
            Text(action, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
internal fun MessageCard(title: String, detail: String, primary: String, action: () -> Unit,
    secondary: String? = null, back: () -> Unit = action) {
    if (secondary != null || primary == "Done") BackHandler { back() }
    DeviceCard {
        Box(Modifier.size(44.dp).background(MaterialTheme.colorScheme.onSurface.copy(alpha = .07f), CircleShape),
            contentAlignment = Alignment.Center) {
            Text(when {
                title.startsWith("Paired with") || title.startsWith("Sent to") || title == "Saved to Downloads" -> "✓"
                title == "Sharing paused" || title == "Stop this transfer?" || title == "Transfer cancelled" -> "Ⅱ"
                title == "Request dismissed" || title == "Request declined" -> "↓"
                else -> "!"
            }, fontSize = 23.sp, fontWeight = FontWeight.Medium)
        }
        ScreenTitle(title)
        Hint(detail)
        PrimaryAction(primary, action)
        if (secondary != null) Quiet(secondary, back)
    }
}

@Composable
internal fun CodeBlock(code: String) {
    Text(code.split(" ").chunked(4).joinToString("\n") { it.joinToString(" ") },
        Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surface, RoundedCornerShape(14.dp)).padding(vertical = 12.dp),
        fontFamily = FontFamily.Monospace, fontSize = 17.sp, fontWeight = FontWeight.SemiBold,
        lineHeight = 28.sp, textAlign = TextAlign.Center)
}

@Composable
internal fun ComparisonCard(name: String, code: String, changed: Boolean, isPhone: Boolean, decide: (Boolean) -> Unit) {
    var warning by remember(code) { mutableStateOf(changed) }
    BackHandler { decide(false) }
    if (warning) {
        MessageCard("Device identity changed", "Only continue if you expected this change. Compare a fresh code with $name.",
            "Compare again", { warning = false }, "Back") { decide(false) }
    } else DeviceCard {
        DeviceHeading(name, "Verify this device", isPhone)
        ScreenTitle("Do the codes match?")
        Hint("Compare every group on both screens.")
        CodeBlock(code)
        PrimaryAction("Codes match") { decide(true) }
        Quiet("Codes differ") { decide(false) }
    }
}

@Composable
internal fun RequestCard(request: ReceiveService.Offer, isPhone: Boolean, decide: (Boolean) -> Unit) {
    val context = LocalContext.current
    val offer = request.manifest
    var inspect by remember(request) { mutableStateOf(false) }
    BackHandler { if (inspect) inspect = false else decide(false) }
    DeviceCard {
        if (offer == null) {
            ScreenTitle("Receive from ${request.sender}?")
            Hint("Unverified sender · ${fileCount(request.count)}")
            request.code?.let {
                Hint("Compare this code on both devices.")
                CodeBlock(it)
            }
        } else {
            DeviceHeading(request.sender, null, isPhone)
            val single = offer.manifest.files.singleOrNull()
            val photo = single?.displayName?.substringAfterLast('.')?.lowercase() in listOf("jpg", "jpeg", "png", "webp", "heic")
            ScreenTitle(when {
                photo -> "Receive this photo?"
                single != null -> "Receive this file?"
                else -> "Receive ${request.count} files?"
            })
            Hint("${single?.displayName ?: fileCount(request.count)} · ${Formatter.formatShortFileSize(context, offer.manifest.total)}")
            if (inspect) {
                LazyColumn(Modifier.fillMaxWidth().heightIn(max = 245.dp)) {
                    items(offer.manifest.files.size) { index ->
                        val file = offer.manifest.files[index]
                        FileRow(file.displayName, Formatter.formatShortFileSize(context, file.size))
                    }
                }
            }
            if (single == null) TextButton(onClick = { inspect = !inspect }) { Text(if (inspect) "Hide files" else "View all files") }
            Hint("Files go to Downloads.")
            if (offer.spaceUnknown) Hint("Free space is unknown. Saving may fail.")
        }
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Box(Modifier.weight(1f)) { Quiet("Decline") { decide(false) } }
            Box(Modifier.weight(1f)) { PrimaryAction("Receive") { decide(true) } }
        }
    }
}

@Composable
internal fun FileRow(name: String, size: String) {
    Row(Modifier.fillMaxWidth().heightIn(min = 56.dp), verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Box(Modifier.size(42.dp).background(MaterialTheme.colorScheme.surface, RoundedCornerShape(13.dp)),
            contentAlignment = Alignment.Center) {
            Text("▤", fontSize = 21.sp)
        }
        Column {
            Text(name, fontWeight = FontWeight.SemiBold)
            if (size.isNotEmpty()) Hint(size)
        }
    }
}

@Composable
internal fun TransferBody(peer: String, bytes: Long, total: Long, summary: String, incoming: Boolean, isPhone: Boolean, stop: () -> Unit) {
    val context = LocalContext.current
    TransferRoute(incoming, isPhone)
    if (total > 0 && bytes >= total) {
        ScreenTitle(if (incoming) "Checking files…" else "Confirming delivery…")
        Hint("Waiting for the save to finish.")
    } else {
        ScreenTitle(if (incoming) "Receiving from $peer" else "Sending to $peer")
        Hint(summary)
        if (total > 0) {
            LinearProgressIndicator(progress = { (bytes.toFloat() / total).coerceIn(0f, 1f) },
                modifier = Modifier.fillMaxWidth().height(7.dp))
            Text("${Formatter.formatShortFileSize(context, bytes)} of ${Formatter.formatShortFileSize(context, total)}",
                fontWeight = FontWeight.SemiBold)
        } else LinearProgressIndicator(Modifier.fillMaxWidth())
        Quiet("Cancel transfer", stop)
    }
}

@Composable
internal fun ResultCard(current: OutgoingTransfer, onDone: () -> Unit, onReview: () -> Unit, onChoose: () -> Unit) {
    val context = LocalContext.current
    val (saved, pending) = current.files.partition { it.fileId in current.receipts }
    val uncertain = "Check Downloads on ${current.destination} before sending again."
    when {
        current.state == "completed" -> MessageCard("Sent to ${current.destination}", fileCount(current.sources.size) +
            if (current.files.isEmpty()) "" else " · ${Formatter.formatShortFileSize(context, current.files.sumOf { it.size })}", "Done", onDone)
        saved.isNotEmpty() && pending.isNotEmpty() -> DeviceCard {
            ScreenTitle(if (current.state == "cancelled") "Transfer cancelled" else "Connection lost")
            Hint(uncertain)
            listOf("Saved" to saved, "Unconfirmed" to pending).forEach { (label, files) ->
                HorizontalDivider()
                Text(label, fontWeight = FontWeight.SemiBold)
                LazyColumn(Modifier.fillMaxWidth().heightIn(max = 210.dp)) {
                    items(files.size) { i -> FileRow(files[i].displayName, Formatter.formatShortFileSize(context, files[i].size)) }
                }
            }
            PrimaryAction("Done", onDone)
        }
        current.state == "cancelled" -> MessageCard("Transfer cancelled", "Check Downloads for any files saved before cancellation.", "Done", onDone)
        current.message == "expired" -> MessageCard("Request expired", "The approval window closed. No files were sent.", "Review files", onReview, "Back", onDone)
        current.message == "declined" -> MessageCard("Request declined", "No files were transferred.", "Done", onDone)
        current.message.startsWith("Source changed") -> MessageCard("File changed", "Select the original and review it before sending again.", "Choose files", onChoose, "Back", onDone)
        current.message.startsWith("File access") || current.message.startsWith("Unable to open selected") ->
            MessageCard("File access lost", "Select the original file again and review it before sending.", "Choose files", onChoose, "Back", onDone)
        current.activeFileId.isNotEmpty() || current.legacy || current.receipts.isNotEmpty() ->
            MessageCard("Delivery unconfirmed", "$uncertain The final confirmation didn’t arrive.", "Done", onDone)
        current.message.contains("HTTP 507") -> MessageCard("Transfer declined", "The other device needs more free space.", "Done", onDone)
        current.message.contains("HTTP 409") || current.message.contains("HTTP 429") ->
            MessageCard("Device busy", "${current.destination} is handling another request. Try again shortly.", "Review files", onReview, "Back", onDone)
        current.message.contains("HTTP 403") -> MessageCard("Declined or timed out", "No files were transferred.", "Done", onDone)
        current.message.contains("10 GiB") || current.message.contains("10,000 files") ->
            MessageCard("Selection too large", current.message, "Choose files", onChoose, "Back", onDone)
        current.message.contains("1 GiB") -> MessageCard("File too large", "Choose files of 1 GiB or smaller.", "Choose files", onChoose, "Back", onDone)
        else -> MessageCard("Transfer interrupted", "Check Downloads before starting a new transfer. Files may have been saved.", "Done", onDone)
    }
}
