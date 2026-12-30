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
import androidx.compose.ui.platform.LocalUriHandler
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
        modifier = Modifier.fillMaxSize().padding(horizontal = 14.dp)
    ) {
        SingleChoiceSegmentedButtonRow(
            modifier = Modifier.fillMaxWidth().padding(top = 8.dp, bottom = 6.dp)
        ) {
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
    var showLogSizeMenu by remember { mutableStateOf(false) }
    var pendingQuickRule by remember { mutableStateOf<Pair<String, String>?>(null) } // domain to kind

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
        contentPadding = PaddingValues(top = 4.dp, bottom = 16.dp)
    ) {
        item {
            Card(colors = CardDefaults.cardColors(containerColor = p.bgSurface), border = BorderStroke(1.dp, p.border)) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                        NsTextInput(
                            value = lookupDomain,
                            onValueChange = { lookupDomain = it },
                            p = p,
                            mono = true,
                            modifier = Modifier.weight(1f),
                            placeholder = "Lookup domain..."
                        )
                        Button(onClick = { vm.runLookup(lookupDomain, 1) }, enabled = !vm.busy, modifier = Modifier.height(42.dp)) { Text("A") }
                        FilledTonalButton(onClick = { vm.runLineQuality() }, enabled = !vm.busy, modifier = Modifier.height(42.dp)) { Text("Line") }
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
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Switch(checked = vm.status.logEnabled, onCheckedChange = { vm.toggleCaptureLogs(it) })
                    Text("Live Log", color = p.textPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                }
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    Box {
                        AssistChip(
                            onClick = { showLogSizeMenu = true },
                            label = { Text("Keep: ${vm.settings.maxLogEntries}", fontSize = 11.5.sp) }
                        )
                        DropdownMenu(expanded = showLogSizeMenu, onDismissRequest = { showLogSizeMenu = false }) {
                            listOf(100, 250, 500, 1000, 2000).forEach { cap ->
                                DropdownMenuItem(
                                    text = { Text("Keep $cap queries") },
                                    onClick = {
                                        showLogSizeMenu = false
                                        vm.updateSettings(vm.settings.copy(maxLogEntries = cap), "Log capacity set to $cap")
                                    }
                                )
                            }
                        }
                    }
                    TextButton(onClick = { vm.clearLogs() }, contentPadding = PaddingValues(horizontal = 8.dp)) {
                        Text("Clear", fontSize = 12.sp)
                    }
                }
            }
            NsTextInput(
                value = logSearch,
                onValueChange = { logSearch = it },
                p = p,
                modifier = Modifier.fillMaxWidth(),
                placeholder = "Filter live queries...",
                leadingSearch = true
            )
            Row(modifier = Modifier.fillMaxWidth().padding(top = 4.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf(0 to "All", 1 to "Blocked", 2 to "Errors", 3 to "Rules").forEach { (id, lbl) ->
                    FilterChip(selected = logFilter == id, onClick = { logFilter = id }, label = { Text(lbl, fontSize = 11.5.sp) })
                }
            }
        }

        items(filteredLogs) { row ->
            val routeColor = when {
                row.status in listOf("BLK", "FAIL", "ERR") || row.route in listOf("ADBLOCK", "BLOCK") -> p.danger
                row.route in listOf("CACHE", "PREFETCH", "HOSTS", "HOST-ALIAS", "LIST-ALIAS", "ALIAS+DNS", "ALIAS+PRX", "ALIAS+BYP", "PREF-V4", "PREF-V6") -> p.success
                row.route in listOf("BYPASS", "LIST-BYP") -> p.warning
                else -> p.accent
            }
            Card(
                colors = CardDefaults.cardColors(containerColor = p.bgSurface),
                border = BorderStroke(1.dp, p.border),
                shape = RoundedCornerShape(10.dp)
            ) {
                Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            row.domain,
                            color = p.textPrimary,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.5.sp,
                            modifier = Modifier.weight(1f),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        NsPillBadge(label = row.route, color = routeColor, mono = true)
                        Text(
                            "${row.elapsedMs}ms",
                            color = when {
                                row.elapsedMs <= 30 -> p.success
                                row.elapsedMs <= 120 -> p.warning
                                else -> p.danger
                            },
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            softWrap = false
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            "${row.time} · ${row.qtype} · ${row.answer}",
                            color = p.textMuted,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            modifier = Modifier.weight(1f),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Surface(
                            onClick = { pendingQuickRule = row.domain to "block" },
                            color = p.danger.copy(alpha = 0.14f),
                            shape = RoundedCornerShape(5.dp)
                        ) {
                            Text("Block", color = p.danger, fontSize = 10.5.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp))
                        }
                        Surface(
                            onClick = { pendingQuickRule = row.domain to "bypass" },
                            color = p.accent.copy(alpha = 0.14f),
                            shape = RoundedCornerShape(5.dp)
                        ) {
                            Text("Bypass", color = p.accent, fontSize = 10.5.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp))
                        }
                    }
                }
            }
        }
    }

    pendingQuickRule?.let { (domain, kind) ->
        val actionLabel = if (kind == "block") "Block" else "Bypass"
        NsConfirmDialog(
            title = "$actionLabel Domain?",
            body = "Add a Split-DNS $actionLabel rule for '$domain'?",
            confirmLabel = actionLabel,
            confirmColor = if (kind == "block") p.danger else p.primary,
            onConfirm = {
                vm.quickRuleFromLog(domain, kind)
                pendingQuickRule = null
            },
            onDismiss = { pendingQuickRule = null }
        )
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
    val uriHandler = LocalUriHandler.current
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val appVer = remember(ctx) {
        try {
            ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName ?: "0.0.0"
        } catch (_: Throwable) {
            "0.0.0"
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(top = 4.dp, bottom = 16.dp)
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
            NsCard(p = p) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Android Engine & VPN Bypass", fontWeight = FontWeight.Bold, color = p.textPrimary)
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.Bottom) {
                        NsTextInput(
                            value = portText,
                            onValueChange = { portText = it },
                            p = p,
                            mono = true,
                            digitsOnly = true,
                            label = "Local Port (1024-65535)",
                            modifier = Modifier.weight(1f)
                        )
                        FilledTonalButton(
                            onClick = { vm.updateLocalPort(portText.toIntOrNull() ?: 1053) },
                            modifier = Modifier.height(42.dp)
                        ) { Text("Save") }
                    }
                    NsToggleRow("Start Automatically on Boot", vm.autoStartOnBoot, { vm.toggleBootAutostart(it) }, p)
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
            NsCard(p = p) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Speed, ECS & Privacy", fontWeight = FontWeight.Bold, color = p.textPrimary)
                    NsToggleRow("Serve-Stale + Prefetch Cache", vm.settings.serveStaleCache, { vm.updateSettings(vm.settings.copy(serveStaleCache = it)) }, p)
                    NsToggleRow("Zero-Latency Multi-IP Optimizer", vm.settings.optimizeFastestIp, { vm.updateSettings(vm.settings.copy(optimizeFastestIp = it)) }, p)
                    NsToggleRow("Fast-Skip HTTPS/SVCB (QTYPE 65)", vm.settings.skipHttpsSvcb, { vm.updateSettings(vm.settings.copy(skipHttpsSvcb = it)) }, p)
                    Text("IP Family Priority (Safe Fallback)", color = p.textMuted, fontSize = 11.5.sp, fontWeight = FontWeight.Medium)
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("auto" to "Auto", "prefer_v4" to "Prefer IPv4", "prefer_v6" to "Prefer IPv6").forEach { (id, lbl) ->
                            NsSelectChip(
                                label = lbl,
                                selected = vm.settings.ipPriority == id,
                                onClick = { vm.updateSettings(vm.settings.copy(ipPriority = id), "IP priority: $lbl") },
                                p = p,
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }

                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.Bottom) {
                        NsTextInput(
                            value = ecsText,
                            onValueChange = { ecsText = it },
                            p = p,
                            mono = true,
                            label = "EDNS Subnet (ISP IPv4/24)",
                            placeholder = "e.g., 5.237.213.0/24",
                            modifier = Modifier.weight(1f)
                        )
                        FilledTonalButton(onClick = { vm.detectEcsSubnet() }, modifier = Modifier.height(42.dp)) { Text("Detect") }
                        FilledTonalButton(onClick = { vm.updateSettings(vm.settings.copy(ecsSubnet = ecsText.trim()), "ECS saved") }, modifier = Modifier.height(42.dp)) { Text("Save") }
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.Bottom) {
                        NsTextInput(
                            value = proxyText,
                            onValueChange = { proxyText = it },
                            p = p,
                            mono = true,
                            label = "Blocklist & Update Proxy",
                            placeholder = "socks5://127.0.0.1:10808",
                            modifier = Modifier.weight(1f)
                        )
                        FilledTonalButton(onClick = { vm.updateSettings(vm.settings.copy(appProxy = proxyText.trim()), "Proxy saved") }, modifier = Modifier.height(42.dp)) { Text("Save") }
                    }
                    NsTextInput(
                        value = poisonText,
                        onValueChange = { poisonText = it },
                        p = p,
                        mono = true,
                        maxLines = 4,
                        label = "Poisoned / Filter IPs (one per line)",
                        placeholder = "10.10.34.35",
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

        // Updates & About
        item {
            NsCard(p = p) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Updates & About", fontWeight = FontWeight.Bold, color = p.textPrimary)
                    Text(vm.updateInfoText, color = p.textMuted, fontSize = 12.sp)
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilledTonalButton(
                            onClick = { vm.checkForUpdates() },
                            enabled = !vm.busy,
                            modifier = Modifier.weight(1f)
                        ) { Text("Check Updates") }
                        val dlUrl = vm.updateDownloadUrl
                        if (!dlUrl.isNullOrBlank()) {
                            Button(
                                onClick = { uriHandler.openUri(dlUrl) },
                                modifier = Modifier.weight(1f)
                            ) { Text("Download v${vm.updateVersion ?: ""}") }
                        }
                    }
                    HorizontalDivider(color = p.border.copy(alpha = 0.5f))
                    Text("NetShift Android v$appVer · GPL-3.0-only", color = p.textPrimary, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
                    Text("Shared Pure-Async Rust Core + Jetpack Compose Material 3", color = p.textMuted, fontSize = 11.5.sp)
                    OutlinedButton(
                        onClick = { uriHandler.openUri("https://github.com/NetForgeDev/NetShift") },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Rounded.Language, null, Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Open GitHub Repository")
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
                NsTextInput(value = appQuery, onValueChange = { appQuery = it }, p = p, placeholder = "Search apps...", leadingSearch = true, modifier = Modifier.fillMaxWidth())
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