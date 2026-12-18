package com.akash.quickdrop

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun SharingOptions(
    available: Boolean,
    canToggle: Boolean,
    peers: List<VerifiedPeer>,
    clipboardPeer: String?,
    onClipboard: (String?) -> Unit,
    legacy: List<NearbyMacs.Mac>,
    onToggle: () -> Unit,
    onLegacy: (NearbyMacs.Mac) -> Unit,
    onForget: (String) -> Unit,
    onClose: () -> Unit,
) {
    var removed by remember { mutableStateOf(false) }
    var devices by remember { mutableStateOf(false) }
    var selectedId by remember { mutableStateOf<String?>(null) }
    val selected = peers.firstOrNull { it.deviceId == selectedId }
    fun back() {
        if (selected != null) selectedId = null else devices = false
    }
    ModalBottomSheet(
        onDismissRequest = onClose,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = MaterialTheme.colorScheme.surface,
        contentColor = MaterialTheme.colorScheme.onSurface,
    ) {
        BackHandler(enabled = devices) { if (removed) onClose() else back() }
        if (removed) {
            Column(Modifier.padding(22.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                Text("Pairing removed", fontSize = 24.sp, fontWeight = FontWeight.SemiBold)
                Text("You can pair again from Nearby devices.")
                PrimaryAction("Done", onClose)
            }
            return@ModalBottomSheet
        }
        Column(
            Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 22.dp).padding(bottom = 20.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp),
        ) {
            Text(when {
                selected != null -> "Forget device?"
                devices -> "Paired devices"
                else -> "Sharing options"
            }, fontSize = 24.sp, fontWeight = FontWeight.SemiBold)
            Surface(shape = RoundedCornerShape(22.dp), color = MaterialTheme.colorScheme.surfaceVariant,
                contentColor = MaterialTheme.colorScheme.onSurface) {
                Column(Modifier.fillMaxWidth()) {
                    when {
                        selected != null -> {
                            PeerRow(selected)
                            Text("Pair again before sharing with this device. Saved files stay in Downloads.",
                                Modifier.padding(horizontal = 18.dp).padding(bottom = 18.dp),
                                color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
                        }
                        devices && peers.isEmpty() -> Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            DeviceGlyph()
                            Text("No paired devices", fontWeight = FontWeight.SemiBold)
                            Text("Pair with a nearby Mac to see it here.", color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        devices -> peers.forEachIndexed { index, peer ->
                            if (index > 0) RowDivider()
                            PeerRow(peer) { selectedId = peer.deviceId }
                            Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp),
                                verticalAlignment = Alignment.CenterVertically) {
                                Text("Clipboard Sync", Modifier.weight(1f))
                                Switch(checked = clipboardPeer == peer.deviceId,
                                    onCheckedChange = { onClipboard(if (it) peer.deviceId else null) })
                            }
                        }
                        else -> {
                            OptionRow(if (available) OptionIcon.Pause else OptionIcon.Resume,
                                if (available) "Pause sharing" else "Resume sharing",
                                if (canToggle) null else "Finish the current activity first", canToggle) {
                                onClose()
                                onToggle()
                            }
                            RowDivider()
                            OptionRow(OptionIcon.Shield, "Paired devices", peers.size.toString()) { devices = true }
                            legacy.forEach { mac ->
                                RowDivider()
                                OptionRow(OptionIcon.Send, "Legacy sharing…", mac.name) {
                                    onClose()
                                    onLegacy(mac)
                                }
                            }
                        }
                    }
                }
            }
            if (selected != null) {
                PrimaryAction("Cancel", ::back)
                TextButton(onClick = { onForget(selected.deviceId); selectedId = null; removed = true }, modifier = Modifier.fillMaxWidth()) {
                    Text("Forget device")
                }
            } else if (devices) {
                PrimaryAction(if (peers.isEmpty()) "Find devices" else "Done", onClose)
            }
        }
    }
}

@Composable
private fun PeerRow(peer: VerifiedPeer, forget: (() -> Unit)? = null) {
    Row(Modifier.fillMaxWidth().padding(16.dp), verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        DeviceGlyph()
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            Text(peer.localAlias.ifEmpty { peer.verifiedName }, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
            VerifiedBadge()
        }
        if (forget != null) TextButton(onClick = forget) { Text("Forget") }
    }
}

@Composable
private fun RowDivider() = HorizontalDivider(Modifier.padding(horizontal = 16.dp),
    color = MaterialTheme.colorScheme.outlineVariant)

private enum class OptionIcon { Pause, Resume, Shield, Send }

@Composable
private fun OptionRow(icon: OptionIcon, title: String, detail: String?, enabled: Boolean = true, action: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val ink = if (enabled) colors.onSurface else colors.onSurfaceVariant
    Row(Modifier.fillMaxWidth().clickable(enabled = enabled, onClick = action).padding(16.dp),
        horizontalArrangement = Arrangement.spacedBy(14.dp), verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.size(44.dp).background(colors.surface, RoundedCornerShape(14.dp)), contentAlignment = Alignment.Center) {
            Canvas(Modifier.size(24.dp)) {
                val unit = size.width / 24
                val line = Stroke(1.8f * unit, cap = StrokeCap.Round)
                fun point(x: Int, y: Int) = Offset(x * unit, y * unit)
                when (icon) {
                    OptionIcon.Pause -> {
                        drawCircle(ink, 10 * unit, style = line)
                        for (x in listOf(10, 14)) drawLine(ink, point(x, 9), point(x, 15), line.width, StrokeCap.Round)
                    }
                    OptionIcon.Resume -> {
                        drawCircle(ink, 10 * unit, style = line)
                        drawPath(Path().apply {
                            moveTo(10 * unit, 8 * unit); lineTo(16 * unit, 12 * unit); lineTo(10 * unit, 16 * unit); close()
                        }, ink)
                    }
                    OptionIcon.Shield -> {
                        drawPath(Path().apply {
                            moveTo(12 * unit, 2 * unit); lineTo(20 * unit, 5 * unit)
                            cubicTo(20 * unit, 14 * unit, 20 * unit, 17 * unit, 12 * unit, 22 * unit)
                            cubicTo(4 * unit, 17 * unit, 4 * unit, 14 * unit, 4 * unit, 5 * unit); close()
                        }, ink, style = line)
                        drawLine(ink, point(8, 12), point(11, 15), line.width, StrokeCap.Round)
                        drawLine(ink, point(11, 15), point(16, 9), line.width, StrokeCap.Round)
                    }
                    OptionIcon.Send -> {
                        drawLine(ink, point(4, 20), point(19, 5), line.width)
                        drawLine(ink, point(6, 5), point(19, 5), line.width)
                        drawLine(ink, point(19, 5), point(19, 18), line.width)
                    }
                }
            }
        }
        Column(Modifier.weight(1f)) {
            Text(title, fontWeight = FontWeight.SemiBold, color = ink)
            if (detail != null && icon != OptionIcon.Shield) Text(detail, style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
        }
        if (icon == OptionIcon.Shield) {
            Text(detail.orEmpty(), color = colors.onSurfaceVariant)
            Text("›", color = colors.onSurfaceVariant, fontSize = 22.sp)
        }
    }
}
