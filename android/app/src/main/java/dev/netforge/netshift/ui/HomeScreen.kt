package dev.netforge.netshift.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.netforge.netshift.NetShiftViewModel
import dev.netforge.netshift.ProfileDto

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun HomeScreen(
    vm: NetShiftViewModel,
    p: NsPalette,
    onRequestConnect: (String) -> Unit
) {
    val status = vm.status
    val clipboard = LocalClipboardManager.current
    var showResetStatsConfirm by remember { mutableStateOf(false) }

    val quickProfiles = remember(vm.profiles, vm.profileUsage, status.activeProfile) {
        vm.profiles.sortedWith(
            compareBy<ProfileDto>(
                { it.name != status.activeProfile },
                { !it.pinned },
                { -(vm.profileUsage[it.name] ?: 0L) }
            )
        ).take(6)
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Hero Connection Card
        item {
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = if (status.running) p.bgActive else p.bgSurface
                ),
                border = BorderStroke(
                    1.dp,
                    if (status.running) p.success.copy(alpha = 0.5f) else p.border
                ),
                shape = RoundedCornerShape(16.dp)
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Box(
                                    modifier = Modifier
                                        .size(10.dp)
                                        .clip(CircleShape)
                                        .background(if (status.running) p.success else p.textMuted)
                                )
                                Text(
                                    text = when {
                                        status.running && status.vpnAttached -> "VPN DNS Active"
                                        status.running -> "Local DNS Listener Active"
                                        else -> "Engine Stopped"
                                    },
                                    color = if (status.running) p.success else p.textPrimary,
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 17.sp
                                )
                            }
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = when {
                                    status.running -> {
                                        val v6Note = if (!status.ipv6Reachable && vm.settings.ipPriority == "prefer_v6") {
                                            " · No WAN v6 (v4 fallback)"
                                        } else ""
                                        "${status.activeProfile ?: "Hosts Only"} · ${status.boundAddr}$v6Note"
                                    }
                                    vm.useVpnService -> "Ready · Mode: VPN Intercept (${vm.selectedProfile.ifBlank { "Default" }})"
                                    else -> "Ready · Mode: Local Listener 127.0.0.1:${vm.localPort}"
                                },
                                color = p.textMuted,
                                fontSize = 12.5.sp,
                                fontFamily = FontFamily.Monospace,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }

                        FilledTonalIconButton(
                            onClick = {
                                if (status.running) vm.stopEngine()
                                else onRequestConnect(vm.selectedProfile)
                            },
                            modifier = Modifier.size(52.dp),
                            colors = IconButtonDefaults.filledTonalIconButtonColors(
                                containerColor = if (status.running) p.danger.copy(alpha = 0.2f) else p.primary,
                                contentColor = if (status.running) p.danger else androidx.compose.ui.graphics.Color.White
                            )
                        ) {
                            Icon(
                                Icons.Rounded.PowerSettingsNew,
                                contentDescription = if (status.running) "Disconnect" else "Connect",
                                modifier = Modifier.size(28.dp)
                            )
                        }
                    }

                    HorizontalDivider(color = p.border.copy(alpha = 0.5f))

                    // Toggleable VpnService vs Local Listener Only Mode
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                            Text(
                                text = "Use Android VpnService",
                                color = p.textPrimary,
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 14.sp
                            )
                            Text(
                                text = if (vm.useVpnService) {
                                    "Intercepts device DNS directly via local TUN"
                                } else {
                                    "OFF: Coexists with v2rayNG/NekoBox via 127.0.0.1:${vm.localPort}"
                                },
                                color = p.textMuted,
                                fontSize = 11.5.sp
                            )
                        }
                        Switch(
                            checked = vm.useVpnService,
                            onCheckedChange = { vm.setEngineMode(it) }
                        )
                    }

                    if (!vm.useVpnService || status.boundAddr.isNotEmpty()) {
                        val addr = status.boundAddr.ifBlank { "127.0.0.1:${vm.localPort}" }
                        FlowRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            AssistChip(
                                onClick = {
                                    clipboard.setText(AnnotatedString(addr))
                                    vm.showToast("Copied $addr")
                                },
                                leadingIcon = { Icon(Icons.Rounded.ContentCopy, null, Modifier.size(15.dp)) },
                                label = {
                                    Text(
                                        "Local: $addr",
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.5.sp,
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                }
                            )
                            if (status.running) {
                                AssistChip(
                                    onClick = { vm.flushCaches() },
                                    leadingIcon = { Icon(Icons.Rounded.Refresh, null, Modifier.size(15.dp)) },
                                    label = {
                                        Text(
                                            "Flush Cache",
                                            fontSize = 11.5.sp,
                                            maxLines = 1,
                                            softWrap = false
                                        )
                                    }
                                )
                            }
                        }
                    }
                }
            }
        }

        // Engine KPI 2x2 Grid
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("ENGINE METRICS", color = p.textMuted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                TextButton(onClick = { showResetStatsConfirm = true }, contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp)) {
                    Text("Reset Stats", color = p.danger, fontSize = 12.sp)
                }
            }
            val hitPct = if (status.queries > 0) (status.cacheHits * 100 / status.queries) else 0
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatTile(Modifier.weight(1f), p, "TOTAL QUERIES", status.queries.toString(), "Async DNS", p.textPrimary)
                    StatTile(Modifier.weight(1f), p, "CACHE HIT", "$hitPct%", "${status.cacheHits} hits", p.success)
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatTile(Modifier.weight(1f), p, "SPLIT-DNS", status.hostsHits.toString(), "Rule matches", p.accent)
                    StatTile(Modifier.weight(1f), p, "BLOCKED", status.blockedHits.toString(), "Adblock & filter", p.danger)
                }
            }
        }

        // Quick Switch Profiles
        item {
            Text("QUICK SWITCH PROFILES", color = p.textMuted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
        }
        items(quickProfiles, key = { it.name }) { prof ->
            val isAct = status.running && status.activeProfile == prof.name
            Card(
                colors = CardDefaults.cardColors(containerColor = if (isAct) p.bgActive else p.bgSurface),
                border = BorderStroke(1.dp, if (isAct) p.success.copy(alpha = 0.55f) else p.border),
                shape = RoundedCornerShape(12.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = prof.name,
                            color = if (isAct) p.success else p.textPrimary,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 14.5.sp
                        )
                        Text(
                            text = prof.summary(),
                            color = p.textMuted,
                            fontSize = 11.5.sp,
                            fontFamily = FontFamily.Monospace,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Button(
                        onClick = { if (isAct) vm.stopEngine() else onRequestConnect(prof.name) },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (isAct) p.danger.copy(alpha = 0.18f) else p.success.copy(alpha = 0.18f),
                            contentColor = if (isAct) p.danger else p.success
                        ),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp)
                    ) {
                        Text(if (isAct) "Stop" else "Apply", fontSize = 12.5.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
    }

    if (showResetStatsConfirm) {
        NsConfirmDialog(
            title = "Reset Engine Statistics?",
            body = "Clear cumulative query, cache, Split-DNS, and blocked counters?",
            confirmLabel = "Reset",
            confirmColor = p.danger,
            onConfirm = {
                showResetStatsConfirm = false
                vm.resetStats()
            },
            onDismiss = { showResetStatsConfirm = false }
        )
    }
}

@Composable
private fun StatTile(
    modifier: Modifier,
    p: NsPalette,
    label: String,
    value: String,
    sub: String,
    valueColor: androidx.compose.ui.graphics.Color
) {
    Card(
        modifier = modifier,
        colors = CardDefaults.cardColors(containerColor = p.bgSurface),
        border = BorderStroke(1.dp, p.border),
        shape = RoundedCornerShape(12.dp)
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp, horizontal = 8.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(label, color = p.textMuted, fontSize = 10.sp, fontWeight = FontWeight.Bold)
            Text(value, color = valueColor, fontSize = 18.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
            Text(sub, color = p.textMuted, fontSize = 10.5.sp)
        }
    }
}