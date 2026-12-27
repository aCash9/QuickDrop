package com.akash.quickdrop

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun SharingOptions(
    phoneIds: Set<String>,
    peers: List<VerifiedPeer>,
    clipboardPeer: String?,
    onClipboard: (String?) -> Unit,
    onForget: (String) -> Unit,
    onClose: () -> Unit,
) {
    var removed by remember { mutableStateOf(false) }
    var selectedId by remember { mutableStateOf<String?>(null) }
    val selected = peers.firstOrNull { it.deviceId == selectedId }
    ModalBottomSheet(
        onDismissRequest = onClose,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = MaterialTheme.colorScheme.surface,
        contentColor = MaterialTheme.colorScheme.onSurface,
    ) {
        BackHandler(enabled = selected != null) { selectedId = null }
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
            if (selected == null) ScreenTitle("Paired devices")
            if (selected != null) {
                DeviceCard {
                    PeerRow(selected, selected.deviceId in phoneIds)
                    ScreenTitle("Forget this device?")
                    Hint("Active transfers will stop. Saved files will stay in Downloads. Pair again to resume sharing.")
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Box(Modifier.weight(1f)) { Quiet("Cancel") { selectedId = null } }
                        Button(onClick = { onForget(selected.deviceId); selectedId = null; removed = true },
                            colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.errorContainer,
                                contentColor = MaterialTheme.colorScheme.onErrorContainer),
                            modifier = Modifier.weight(1.5f).heightIn(min = 48.dp)) { Text("Forget device") }
                    }
                }
            } else if (peers.isEmpty()) {
                Text("No paired devices")
                Text("Pair with a nearby device to see it here.")
            } else peers.forEach { peer ->
                Surface(shape = RoundedCornerShape(22.dp), color = MaterialTheme.colorScheme.surfaceVariant,
                    contentColor = MaterialTheme.colorScheme.onSurface) {
                    Column(Modifier.fillMaxWidth()) {
                        PeerRow(peer, peer.deviceId in phoneIds) { selectedId = peer.deviceId }
                        if (peer.deviceId !in phoneIds) {
                            HorizontalDivider(Modifier.padding(horizontal = 16.dp))
                            Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically) {
                                Text("Clipboard Sync", Modifier.weight(1f))
                                Switch(checked = clipboardPeer == peer.deviceId,
                                    onCheckedChange = { onClipboard(if (it) peer.deviceId else null) })
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PeerRow(peer: VerifiedPeer, isPhone: Boolean, forget: (() -> Unit)? = null) {
    Row(Modifier.fillMaxWidth().padding(16.dp), verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        DeviceGlyph(isPhone)
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            Text(peer.localAlias.ifEmpty { peer.verifiedName }, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
            VerifiedBadge()
        }
        if (forget != null) {
            IconButton(onClick = forget) {
                Icon(
                    painter = painterResource(R.drawable.ic_forget_device),
                    contentDescription = "Forget ${peer.localAlias.ifEmpty { peer.verifiedName }}",
                    tint = MaterialTheme.colorScheme.error,
                )
            }
        }
    }
}
