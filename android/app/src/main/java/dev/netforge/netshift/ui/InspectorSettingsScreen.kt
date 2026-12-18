package dev.netforge.netshift.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.netforge.netshift.NetShiftViewModel

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun InspectorSettingsScreen(
    vm: NetShiftViewModel,
    p: NsPalette,
    onExportBackup: () -> Unit,
    onImportBackup: () -> Unit
) {
    var subTab by remember { mutableStateOf(0) } // 0=Inspector, 1=Settings

    Column(
        modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
            SegmentedButton(selected = subTab == 0, onClick = { subTab = 0 }, shape = SegmentedButtonDefaults.itemShape(0, 2)) {
                Text("DNS Inspector")
            }
            SegmentedButton(selected = subTab == 1, onClick = { subTab = 1 }, shape = SegmentedButtonDefaults.itemShape(1, 2)) {
                Text("Settings")
            }
        }

        if (subTab == 0) {
            InspectorTab(vm, p)
        } else {
            SettingsTab(vm, p, onExportBackup, onImportBackup)
        }
    }
}

@Composable
private fun InspectorTab(vm: NetShiftViewModel, p: NsPalette) {
    var lookupDomain by remember { mutableStateOf("") }
    var logSearch by remember { mutableStateOf("") }
    var logFilter by remember { mutableStateOf(0) } // 0=All, 1=Blocked, 2=Errors, 3=Hosts

    val filteredLogs = remember(vm.logs, logSearch, logFilter) {
        val q = logSearch.trim().lowercase()
        vm.logs.filter { e ->
            val fOk = when (logFilter) {
                1 -> e.status == "BLK" || e.route == "BLOCK" || e.route == "ADBLOCK"
                2 -> e.status !in listOf("OK", "NXD", "BLK")
                3 -> e.route.startsWith("HOST") || e.route.startsWith("LIST") || e.route == "BYPASS"
                else -> true
            }
            fOk && (q.isEmpty() || e.domain.lowercase().contains(q) || e.answer.lowercase().contains(q))
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(8.dp),
        contentPadding = PaddingValues(bottom = 24.dp)
    ) {
        item {
            Card(colors = CardDefaults.cardColors(containerColor = p.bgSurface), border = BorderStroke(1.dp, p.border)) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                        OutlinedTextField(
                            value = lookupDomain,
                            onValueChange = { lookupDomain = it },
                            modifier = Modifier.weight(1f),
                            placeholder = { Text("Lookup domain...") },
                            singleLine = true
                        )
                        Button(onClick = { vm.runLookup(lookupDomain, 1) }, enabled = !vm.busy) { Text("A") }
                        FilledTonalButton(onClick = { vm.runLineQuality() }, enabled = !vm.busy) { Text("Line") }
                    }
                    if (vm.lookupResult.isNotEmpty()) {
                        Text(vm.lookupResult, color = p.accent, fontFamily = FontFamily.Monospace, fontSize = 11.5.sp)
                    }
                    if (vm.diagResult.isNotEmpty()) {
                        Text(vm.diagResult, color = p.success, fontFamily = FontFamily.Monospace, fontSize = 11.5.sp)
                    }
                }
            }
        }

        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Switch(checked = vm.status.logEnabled, onCheckedChange = { vm.toggleCaptureLogs(it) })
                    Text("Capture Live Queries", color = p.textPrimary, fontSize = 13.5.sp)
                }
                TextButton(onClick = { vm.clearLogs() }) { Text("Clear") }
            }
            OutlinedTextField(
                value = logSearch,
                onValueChange = { logSearch = it },
                modifier = Modifier.fillMaxWidth(),
                placeholder = { Text("Filter live queries...") },
                singleLine = true
            )
            Row(modifier = Modifier.fillMaxWidth().padding(top = 4.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf(0 to "All", 1 to "Blocked", 2 to "Errors", 3 to "Rules").forEach { (id, lbl) ->
                    FilterChip(selected = logFilter == id, onClick = { logFilter = id }, label = { Text(lbl, fontSize = 11.5.sp) })
                }
            }
        }

        items(filteredLogs) { row ->
            Card(colors = CardDefaults.cardColors(containerColor = p.bgSurface), border = BorderStroke(1.dp, p.border)) {
                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text(row.domain, color = p.textPrimary, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 13.sp, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text("${row.elapsedMs}ms", color = if (row.elapsedMs <= 40) p.success else p.warning, fontFamily = FontFamily.Monospace, fontSize = 11.5.sp)
                    }
                    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("${row.time} · ${row.qtype} · ${row.route}", color = p.accent, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                        Text(row.answer, color = p.textMuted, fontFamily = FontFamily.Monospace, fontSize = 11.sp, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                        TextButton(onClick = { vm.quickRuleFromLog(row.domain, "block") }, contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp)) {
                            Text("Block", color = p.danger, fontSize = 11.5.sp)
                        }
                        TextButton(onClick = { vm.quickRuleFromLog(row.domain, "bypass") }, contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp)) {
                            Text("Bypass", color = p.accent, fontSize = 11.5.sp)
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SettingsTab(
    vm: NetShiftViewModel,
    p: NsPalette,
    onExportBackup: () -> Unit,
    onImportBackup: () -> Unit
) {
    var portText by remember(vm.localPort) { mutableStateOf(vm.localPort.toString()) }
    var ecsText by remember(vm.settings.ecsSubnet) { mutableStateOf(vm.settings.ecsSubnet) }
    var proxyText by remember(vm.settings.appProxy) { mutableStateOf(vm.settings.appProxy) }
    var poisonText by remember(vm.settings.poisonIps) { mutableStateOf(vm.settings.poisonIps.joinToString("\n")) }
    var showBypassAppsSheet by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(bottom = 30.dp)
    ) {
        // Themes
        item {
            Card(colors = CardDefaults.cardColors(containerColor = p.bgSurface), border = BorderStroke(1.dp, p.border)) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Theme", fontWeight = FontWeight.Bold, color = p.textPrimary)
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("fluent_dark" to "Dark", "true_dark" to "AMOLED", "fluent_light" to "Light").forEach { (id, lbl) ->
                            FilterChip(
                                selected = vm.settings.theme == id,
                                onClick = { vm.updateSettings(vm.settings.copy(theme = id)) },
                                label = { Text(lbl, fontSize = 12.sp) }
                            )
                        }
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("midnight" to "Midnight", "nord" to "Nord").forEach { (id, lbl) ->
                            FilterChip(
                                selected = vm.settings.theme == id,
                                onClick = { vm.updateSettings(vm.settings.copy(theme = id)) },
                                label = { Text(lbl, fontSize = 12.sp) }
                            )
                        }
                    }
                }
            }
        }

        // Engine & Per-App Bypass
        item {
            Card(colors = CardDefaults.cardColors(containerColor = p.bgSurface), border = BorderStroke(1.dp, p.border)) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Android Engine & VPN Bypass", fontWeight = FontWeight.Bold, color = p.textPrimary)
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        OutlinedTextField(
                            value = portText,
                            onValueChange = { portText = it.filter { c -> c.isDigit() } },
                            label = { Text("Local Port (1024-65535)") },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        FilledTonalButton(onClick = { vm.updateLocalPort(portText.toIntOrNull() ?: 1053) }) { Text("Save") }
                    }
                    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("Start Automatically on Boot", color = p.textPrimary, fontSize = 13.5.sp)
                        Switch(checked = vm.autoStartOnBoot, onCheckedChange = { vm.toggleBootAutostart(it) })
                    }
                    OutlinedButton(
                        onClick = {
                            vm.loadInstalledApps()
                            showBypassAppsSheet = true
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Rounded.Apps, null)
                        Spacer(Modifier.width(6.dp))
                        Text("Per-App VPN Bypass (${vm.bypassApps.size} apps exempted)")
                    }
                }
            }
        }

        // Speed, ECS & Proxy
        item {
            Card(colors = CardDefaults.cardColors(containerColor = p.bgSurface), border = BorderStroke(1.dp, p.border)) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Speed, ECS & Privacy", fontWeight = FontWeight.Bold, color = p.textPrimary)
                    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("Serve-Stale + Prefetch Cache", color = p.textPrimary, fontSize = 13.5.sp)
                        Switch(checked = vm.settings.serveStaleCache, onCheckedChange = { vm.updateSettings(vm.settings.copy(serveStaleCache = it)) })
                    }
                    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("Zero-Latency Multi-IP Optimizer", color = p.textPrimary, fontSize = 13.5.sp)
                        Switch(checked = vm.settings.optimizeFastestIp, onCheckedChange = { vm.updateSettings(vm.settings.copy(optimizeFastestIp = it)) })
                    }
                    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("Fast-Skip HTTPS/SVCB (QTYPE 65)", color = p.textPrimary, fontSize = 13.5.sp)
                        Switch(checked = vm.settings.skipHttpsSvcb, onCheckedChange = { vm.updateSettings(vm.settings.copy(skipHttpsSvcb = it)) })
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                        OutlinedTextField(
                            value = ecsText,
                            onValueChange = { ecsText = it },
                            label = { Text("EDNS Subnet (ISP IPv4/24)") },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        FilledTonalButton(onClick = { vm.detectEcsSubnet() }) { Text("Detect") }
                        FilledTonalButton(onClick = { vm.updateSettings(vm.settings.copy(ecsSubnet = ecsText.trim()), "ECS saved") }) { Text("Save") }
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                        OutlinedTextField(
                            value = proxyText,
                            onValueChange = { proxyText = it },
                            label = { Text("Blocklist Download Proxy") },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        FilledTonalButton(onClick = { vm.updateSettings(vm.settings.copy(appProxy = proxyText.trim()), "Proxy saved") }) { Text("Save") }
                    }
                    OutlinedTextField(
                        value = poisonText,
                        onValueChange = { poisonText = it },
                        label = { Text("Poisoned / Filter IPs (one per line)") },
                        minLines = 2,
                        maxLines = 4,
                        modifier = Modifier.fillMaxWidth()
                    )
                    FilledTonalButton(onClick = {
                        val list = poisonText.split("\n", ",", ";", " ").map { it.trim() }.filter { it.isNotEmpty() }
                        vm.updateSettings(vm.settings.copy(poisonIps = list), "Saved ${list.size} filter IPs")
                    }) { Text("Save Filter IPs") }
                }
            }
        }

        // Backup & Restore
        item {
            Card(colors = CardDefaults.cardColors(containerColor = p.bgSurface), border = BorderStroke(1.dp, p.border)) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Backup & Restore", fontWeight = FontWeight.Bold, color = p.textPrimary)
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = onExportBackup, modifier = Modifier.weight(1f)) { Text("Export JSON") }
                        OutlinedButton(onClick = onImportBackup, modifier = Modifier.weight(1f)) { Text("Restore JSON") }
                    }
                }
            }
        }
    }

    if (showBypassAppsSheet) {
        ModalBottomSheet(
            onDismissRequest = { showBypassAppsSheet = false },
            containerColor = p.bgSurface
        ) {
            var appQuery by remember { mutableStateOf("") }
            val apps = remember(vm.installedApps, appQuery) {
                val q = appQuery.trim().lowercase()
                vm.installedApps.filter { q.isEmpty() || it.label.lowercase().contains(q) || it.packageName.lowercase().contains(q) }
            }
            Column(modifier = Modifier.fillMaxWidth().heightIn(max = 520.dp).padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Per-App VPN Bypass", fontWeight = FontWeight.Bold, fontSize = 17.sp, color = p.textPrimary)
                Text("Selected apps skip NetShift's VpnService and use the system DNS directly.", fontSize = 12.sp, color = p.textMuted)
                OutlinedTextField(value = appQuery, onValueChange = { appQuery = it }, placeholder = { Text("Search apps...") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                LazyColumn(modifier = Modifier.weight(1f)) {
                    items(apps, key = { it.packageName }) { app ->
                        Row(modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(checked = app.packageName in vm.bypassApps, onCheckedChange = { vm.toggleBypassApp(app.packageName) })
                            Column(modifier = Modifier.weight(1f)) {
                                Text(app.label, color = p.textPrimary, fontSize = 14.sp)
                                Text(app.packageName, color = p.textMuted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                            }
                        }
                    }
                }
            }
        }
    }
}