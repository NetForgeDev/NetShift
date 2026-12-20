package dev.netforge.netshift.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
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
import dev.netforge.netshift.HostRuleDto
import dev.netforge.netshift.NetShiftViewModel
import dev.netforge.netshift.RuleGroupDto
import org.json.JSONObject

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun RulesScreen(vm: NetShiftViewModel, p: NsPalette) {
    var subTab by remember { mutableStateOf(0) } // 0=Split-DNS, 1=Adblock & Lists
    var showRuleEditor by remember { mutableStateOf(false) }
    var editingRuleIdx by remember { mutableStateOf<Int?>(null) }
    var deleteRuleIdx by remember { mutableStateOf<Int?>(null) }

    var showGroupEditor by remember { mutableStateOf(false) }
    var editingGroup by remember { mutableStateOf<RuleGroupDto?>(null) }
    var deleteGroupIdx by remember { mutableStateOf<Int?>(null) }
    var testDomain by remember { mutableStateOf("") }
    var showBulkEditor by remember { mutableStateOf(false) }
    var bulkText by remember { mutableStateOf("") }
    var showAutoUpdateMenu by remember { mutableStateOf(false) }
    var showPresetsMenu by remember { mutableStateOf(false) }

    Box(modifier = Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier.fillMaxSize().padding(horizontal = 14.dp)
        ) {
            SingleChoiceSegmentedButtonRow(
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp, bottom = 6.dp)
            ) {
                SegmentedButton(
                    selected = subTab == 0,
                    onClick = { subTab = 0 },
                    shape = SegmentedButtonDefaults.itemShape(0, 2)
                ) { Text("Split-DNS (${vm.hostRules.size})") }
                SegmentedButton(
                    selected = subTab == 1,
                    onClick = { subTab = 1 },
                    shape = SegmentedButtonDefaults.itemShape(1, 2)
                ) { Text("Adblock & Lists (${vm.ruleGroups.size})") }
            }

            if (subTab == 0) {
                // Master Split-DNS Toggle + Live Tester
                Card(
                    modifier = Modifier.padding(bottom = 4.dp),
                    colors = CardDefaults.cardColors(containerColor = p.bgSurface),
                    border = BorderStroke(1.dp, p.border)
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(
                                if (vm.settings.splitDnsEnabled) "Split-DNS & Hosts: Enabled" else "Split-DNS & Hosts: Paused",
                                color = if (vm.settings.splitDnsEnabled) p.success else p.warning,
                                fontWeight = FontWeight.SemiBold
                            )
                            Switch(
                                checked = vm.settings.splitDnsEnabled,
                                onCheckedChange = { vm.updateSettings(vm.settings.copy(splitDnsEnabled = it)) }
                            )
                        }
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                            NsTextInput(
                                value = testDomain,
                                onValueChange = { testDomain = it },
                                p = p,
                                mono = true,
                                modifier = Modifier.weight(1f),
                                placeholder = "Test domain..."
                            )
                            FilledTonalButton(
                                onClick = { vm.testHostMatch(testDomain) },
                                modifier = Modifier.height(42.dp),
                                contentPadding = PaddingValues(horizontal = 10.dp)
                            ) { Text("Test", fontSize = 12.sp) }
                            FilledTonalButton(
                                onClick = {
                                    bulkText = vm.exportHostRulesBulk()
                                    showBulkEditor = true
                                },
                                modifier = Modifier.height(42.dp),
                                contentPadding = PaddingValues(horizontal = 10.dp)
                            ) { Text("Bulk", fontSize = 12.sp) }
                        }
                        if (vm.testMatchResult.isNotEmpty()) {
                            Text(vm.testMatchResult, color = p.accent, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                        }
                    }
                }

                LazyColumn(
                    modifier = Modifier.weight(1f).fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    contentPadding = PaddingValues(top = 4.dp, bottom = 84.dp)
                ) {
                    itemsIndexed(vm.hostRules) { idx, rule ->
                        Card(
                            colors = CardDefaults.cardColors(containerColor = if (rule.enabled) p.bgActive else p.bgSurface),
                            border = BorderStroke(1.dp, p.border),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Checkbox(checked = rule.enabled, onCheckedChange = { vm.toggleHostRule(idx, it) })
                                Column(modifier = Modifier.weight(1f)) {
                                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                                        Text(rule.pattern, color = p.textPrimary, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                                        Surface(color = p.accent.copy(alpha = 0.16f), shape = RoundedCornerShape(5.dp)) {
                                            Text(rule.kindTag(), color = p.accent, fontSize = 10.sp, fontWeight = FontWeight.Bold, maxLines = 1, softWrap = false, modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp))
                                        }
                                    }
                                    Text(rule.summary(), color = p.textMuted, fontFamily = FontFamily.Monospace, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                }
                                IconButton(modifier = Modifier.size(34.dp), onClick = {
                                    editingRuleIdx = idx
                                    showRuleEditor = true
                                }) { Icon(Icons.Rounded.Edit, null, modifier = Modifier.size(18.dp), tint = p.textMuted) }
                                IconButton(modifier = Modifier.size(34.dp), onClick = { deleteRuleIdx = idx }) {
                                    Icon(Icons.Rounded.Delete, null, modifier = Modifier.size(18.dp), tint = p.danger)
                                }
                            }
                        }
                    }
                }
            } else {
                // Compact Adblock & Multi-Action Lists header (~92dp instead of ~230dp)
                Card(
                    modifier = Modifier.padding(bottom = 4.dp),
                    colors = CardDefaults.cardColors(containerColor = p.bgSurface),
                    border = BorderStroke(1.dp, p.border),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            val activeDomains = vm.ruleGroups.filter { it.enabled }.sumOf { it.ruleCount }
                            val compactCount = if (activeDomains >= 1000) "${activeDomains / 1000}k" else "$activeDomains"
                            Text(
                                if (vm.settings.adblockEnabled) "Adblock · $compactCount domains" else "Adblock Paused",
                                color = if (vm.settings.adblockEnabled) p.success else p.warning,
                                fontWeight = FontWeight.Bold,
                                fontSize = 13.5.sp,
                                modifier = Modifier.weight(1f),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Switch(
                                checked = vm.settings.adblockEnabled,
                                onCheckedChange = { vm.updateSettings(vm.settings.copy(adblockEnabled = it)) }
                            )
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            val scheduleLabel = when (vm.settings.blocklistAutoUpdateHours) {
                                0L -> "Auto: Off"
                                6L -> "Auto: 6h"
                                12L -> "Auto: 12h"
                                24L -> "Auto: Daily"
                                72L -> "Auto: 3d"
                                else -> "Auto: Weekly"
                            }
                            Box(modifier = Modifier.weight(1f)) {
                                OutlinedButton(
                                    onClick = { showAutoUpdateMenu = true },
                                    modifier = Modifier.fillMaxWidth().height(34.dp),
                                    border = BorderStroke(1.dp, p.border),
                                    shape = RoundedCornerShape(8.dp),
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp)
                                ) {
                                    Text(scheduleLabel, color = p.textPrimary, fontSize = 11.5.sp, maxLines = 1, softWrap = false)
                                }
                                DropdownMenu(expanded = showAutoUpdateMenu, onDismissRequest = { showAutoUpdateMenu = false }) {
                                    listOf(
                                        0L to "Auto-update: Off",
                                        6L to "Every 6 hours",
                                        12L to "Every 12 hours",
                                        24L to "Daily (24h)",
                                        72L to "Every 3 days",
                                        168L to "Weekly (7d)"
                                    ).forEach { (hrs, lbl) ->
                                        DropdownMenuItem(
                                            text = { Text(lbl) },
                                            onClick = {
                                                showAutoUpdateMenu = false
                                                val toast = if (hrs == 0L) "Auto-update disabled" else "Auto-update set: $lbl"
                                                vm.updateSettings(vm.settings.copy(blocklistAutoUpdateHours = hrs), toast)
                                            }
                                        )
                                    }
                                }
                            }
                            Box(modifier = Modifier.weight(1f)) {
                                OutlinedButton(
                                    onClick = { showPresetsMenu = true },
                                    enabled = !vm.busy,
                                    modifier = Modifier.fillMaxWidth().height(34.dp),
                                    border = BorderStroke(1.dp, p.border),
                                    shape = RoundedCornerShape(8.dp),
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp)
                                ) {
                                    Text("+ Presets", color = p.textPrimary, fontSize = 11.5.sp, maxLines = 1, softWrap = false)
                                }
                                DropdownMenu(expanded = showPresetsMenu, onDismissRequest = { showPresetsMenu = false }) {
                                    listOf(
                                        Triple("oisd_small", "OISD Small", "https://small.oisd.nl/domainswild2"),
                                        Triple("stevenblack", "StevenBlack Unified", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
                                        Triple("adguard_dns", "AdGuard DNS Filter", "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"),
                                        Triple("hagezi_light", "HaGeZi Multi Light", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt")
                                    ).forEach { (id, lbl, url) ->
                                        DropdownMenuItem(
                                            text = { Text("+ $lbl") },
                                            onClick = {
                                                showPresetsMenu = false
                                                vm.fetchOrUpdateGroup(id, lbl, url, JSONObject().put("kind", "block"))
                                            }
                                        )
                                    }
                                }
                            }
                            Button(
                                onClick = { vm.updateAllGroups() },
                                enabled = !vm.busy && vm.ruleGroups.isNotEmpty(),
                                modifier = Modifier.weight(1f).height(34.dp),
                                shape = RoundedCornerShape(8.dp),
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp)
                            ) {
                                Text(
                                    if (vm.busy) "..." else "Update All",
                                    fontSize = 11.5.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    softWrap = false
                                )
                            }
                        }
                    }
                }

                LazyColumn(
                    modifier = Modifier.weight(1f).fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    contentPadding = PaddingValues(top = 4.dp, bottom = 84.dp)
                ) {
                    itemsIndexed(vm.ruleGroups) { idx, grp ->
                        Card(
                            colors = CardDefaults.cardColors(containerColor = if (grp.enabled) p.bgActive else p.bgSurface),
                            border = BorderStroke(1.dp, p.border),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    Checkbox(checked = grp.enabled, onCheckedChange = { vm.toggleGroup(idx, it) }, modifier = Modifier.size(32.dp))
                                    Text(
                                        grp.name,
                                        color = p.textPrimary,
                                        fontWeight = FontWeight.Bold,
                                        fontSize = 14.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f)
                                    )
                                    Surface(color = p.accent.copy(alpha = 0.16f), shape = RoundedCornerShape(5.dp)) {
                                        Text(
                                            grp.actionTag(),
                                            color = p.accent,
                                            fontSize = 10.sp,
                                            fontWeight = FontWeight.Bold,
                                            maxLines = 1,
                                            softWrap = false,
                                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                        )
                                    }
                                    Surface(color = p.success.copy(alpha = 0.14f), shape = RoundedCornerShape(5.dp)) {
                                        Text(
                                            "${grp.ruleCount}",
                                            color = p.success,
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.Bold,
                                            fontFamily = FontFamily.Monospace,
                                            maxLines = 1,
                                            softWrap = false,
                                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                        )
                                    }
                                }
                                Row(
                                    modifier = Modifier.fillMaxWidth().padding(start = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(2.dp)
                                ) {
                                    Text(
                                        grp.sourceUrl,
                                        color = p.textMuted,
                                        fontSize = 11.sp,
                                        fontFamily = FontFamily.Monospace,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f)
                                    )
                                    IconButton(modifier = Modifier.size(32.dp), enabled = !vm.busy, onClick = {
                                        vm.fetchOrUpdateGroup(grp.id, grp.name, grp.sourceUrl, grp.actionJson())
                                    }) { Icon(Icons.Rounded.Refresh, null, modifier = Modifier.size(18.dp), tint = p.primary) }
                                    IconButton(modifier = Modifier.size(32.dp), onClick = {
                                        editingGroup = grp
                                        showGroupEditor = true
                                    }) { Icon(Icons.Rounded.Edit, null, modifier = Modifier.size(18.dp), tint = p.textMuted) }
                                    IconButton(modifier = Modifier.size(32.dp), onClick = { deleteGroupIdx = idx }) {
                                        Icon(Icons.Rounded.Delete, null, modifier = Modifier.size(18.dp), tint = p.danger)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        FloatingActionButton(
            onClick = {
                if (subTab == 0) {
                    editingRuleIdx = null
                    showRuleEditor = true
                } else {
                    editingGroup = null
                    showGroupEditor = true
                }
            },
            modifier = Modifier.align(Alignment.BottomEnd).padding(16.dp),
            containerColor = p.primary
        ) {
            Icon(Icons.Rounded.Add, "Add", tint = androidx.compose.ui.graphics.Color.White)
        }
    }

    if (showRuleEditor) {
        val existing = editingRuleIdx?.let { vm.hostRules.getOrNull(it) }
        HostRuleEditorDialog(
            initial = existing,
            p = p,
            onDismiss = { showRuleEditor = false },
            onSave = { rule ->
                vm.saveHostRule(editingRuleIdx, rule)
                showRuleEditor = false
            }
        )
    }

    if (showGroupEditor) {
        RuleGroupDialog(
            initial = editingGroup,
            p = p,
            onDismiss = { showGroupEditor = false },
            onSave = { id, name, url, actionJson ->
                vm.fetchOrUpdateGroup(id, name, url, actionJson)
                showGroupEditor = false
            }
        )
    }

    if (showBulkEditor) {
        ModalBottomSheet(
            onDismissRequest = { showBulkEditor = false },
            containerColor = p.bgSurface,
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text("Bulk Split-DNS & Hosts Editor", fontWeight = FontWeight.Bold, fontSize = 17.sp, color = p.textPrimary)
                Text(
                    "Syntax: IP1,IP2 dom | block dom | bypass dom | dns://srv dom | proxy://url|up dom | alias://t1,t2 dom | prefer://v4|v6|auto dom | #! = disabled",
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    color = p.textMuted
                )
                NsTextInput(
                    value = bulkText,
                    onValueChange = { bulkText = it },
                    p = p,
                    mono = true,
                    maxLines = 40,
                    minHeight = 340.dp,
                    maxHeight = 520.dp,
                    containerColor = p.bgRoot,
                    placeholder = "IP1,IP2 example.com",
                    modifier = Modifier.fillMaxWidth()
                )
                Row(
                    modifier = Modifier.fillMaxWidth().padding(bottom = 16.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(onClick = { showBulkEditor = false }, modifier = Modifier.weight(1f)) {
                        Text("Cancel")
                    }
                    Button(
                        onClick = { vm.saveHostRulesBulk(bulkText) { showBulkEditor = false } },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Save All Rules")
                    }
                }
            }
        }
    }

    deleteRuleIdx?.let { idx ->
        NsConfirmDialog(
            title = "Delete Split-DNS Rule",
            body = "Remove rule for '${vm.hostRules.getOrNull(idx)?.pattern}'?",
            confirmLabel = "Delete",
            confirmColor = p.danger,
            onConfirm = {
                vm.deleteHostRule(idx)
                deleteRuleIdx = null
            },
            onDismiss = { deleteRuleIdx = null }
        )
    }

    deleteGroupIdx?.let { idx ->
        NsConfirmDialog(
            title = "Remove List",
            body = "Delete '${vm.ruleGroups.getOrNull(idx)?.name}' and its cached domain file?",
            confirmLabel = "Remove",
            confirmColor = p.danger,
            onConfirm = {
                vm.deleteGroup(idx)
                deleteGroupIdx = null
            },
            onDismiss = { deleteGroupIdx = null }
        )
    }
}

@Composable
private fun HostRuleEditorDialog(
    initial: HostRuleDto?,
    p: NsPalette,
    onDismiss: () -> Unit,
    onSave: (HostRuleDto) -> Unit
) {
    var pattern by remember { mutableStateOf(initial?.pattern ?: "") }
    var kind by remember { mutableStateOf(initial?.kind ?: "block") }
    var target by remember { mutableStateOf(initial?.target ?: if (kind == "prefer_ip") "prefer_v4" else "") }
    var secondary by remember { mutableStateOf(initial?.secondary ?: "") }
    var note by remember { mutableStateOf(initial?.note ?: "") }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = p.bgSurface,
        shape = RoundedCornerShape(18.dp),
        title = {
            Text(
                if (initial == null) "Add Split-DNS Rule" else "Edit Split-DNS Rule",
                color = p.textPrimary,
                fontWeight = FontWeight.Bold,
                fontSize = 18.sp
            )
        },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                NsTextInput(
                    value = pattern,
                    onValueChange = { pattern = it },
                    p = p,
                    mono = true,
                    containerColor = p.bgRoot,
                    label = "Domain Pattern (*.sub, **.all, ~kw)",
                    placeholder = "**.example.com"
                )
                Text("Action", color = p.textMuted, fontSize = 11.5.sp, fontWeight = FontWeight.Medium)
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("block" to "Block", "bypass" to "Bypass", "resolve_alias" to "Alias").forEach { (k, l) ->
                            NsSelectChip(l, kind == k, { kind = k }, p, Modifier.weight(1f))
                        }
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("static_ips" to "Static IP", "forward_dns" to "DNS", "forward_proxy" to "Proxy").forEach { (k, l) ->
                            NsSelectChip(l, kind == k, { kind = k }, p, Modifier.weight(1f))
                        }
                    }
                    NsSelectChip(
                        label = "IP Priority (v4 / v6)",
                        selected = kind == "prefer_ip",
                        onClick = {
                            kind = "prefer_ip"
                            if (target !in listOf("auto", "prefer_v4", "prefer_v6")) target = "prefer_v4"
                        },
                        p = p,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                if (kind == "prefer_ip") {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("auto" to "Auto", "prefer_v4" to "Prefer v4", "prefer_v6" to "Prefer v6").forEach { (m, l) ->
                            NsSelectChip(l, target == m, { target = m }, p, Modifier.weight(1f))
                        }
                    }
                } else if (kind !in listOf("block", "bypass")) {
                    NsTextInput(
                        value = target,
                        onValueChange = { target = it },
                        p = p,
                        mono = true,
                        containerColor = p.bgRoot,
                        label = when (kind) {
                            "resolve_alias" -> "Target CDN domain(s)"
                            "forward_dns" -> "Custom DNS IP / DoH URL"
                            "forward_proxy" -> "Proxy URL (socks5://...)"
                            else -> "IP(s) comma-separated"
                        }
                    )
                }
                if (kind == "forward_proxy") {
                    NsTextInput(value = secondary, onValueChange = { secondary = it }, p = p, mono = true, containerColor = p.bgRoot, label = "Upstream DNS")
                }
                NsTextInput(value = note, onValueChange = { note = it }, p = p, containerColor = p.bgRoot, label = "Note (optional)", placeholder = "Optional description")
            }
        },
        confirmButton = {
            Button(
                enabled = pattern.isNotBlank(),
                onClick = {
                    val cleanPattern = pattern
                        .split(",", ";", " ", "\t", "|")
                        .map { it.trim().trimEnd('.').lowercase() }
                        .filter { it.isNotEmpty() }
                        .joinToString(",")
                    onSave(HostRuleDto(cleanPattern, kind, target.trim(), secondary.trim(), true, note.trim()))
                },
                shape = RoundedCornerShape(10.dp)
            ) { Text("Save", fontWeight = FontWeight.SemiBold) }
        },
        dismissButton = {
            OutlinedButton(
                onClick = onDismiss,
                border = BorderStroke(1.dp, p.border),
                shape = RoundedCornerShape(10.dp)
            ) { Text("Cancel", color = p.textPrimary) }
        }
    )
}

@Composable
private fun RuleGroupDialog(
    initial: RuleGroupDto?,
    p: NsPalette,
    onDismiss: () -> Unit,
    onSave: (String, String, String, JSONObject) -> Unit
) {
    var name by remember { mutableStateOf(initial?.name ?: "") }
    var url by remember { mutableStateOf(initial?.sourceUrl ?: "") }
    var kind by remember { mutableStateOf(initial?.actionKind ?: "block") }
    var target by remember { mutableStateOf(initial?.actionTarget ?: "") }
    var secondary by remember { mutableStateOf(initial?.actionSecondary ?: "") }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = p.bgSurface,
        shape = RoundedCornerShape(18.dp),
        title = {
            Text(
                if (initial == null) "Subscribe List" else "Edit List",
                color = p.textPrimary,
                fontWeight = FontWeight.Bold,
                fontSize = 18.sp
            )
        },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                NsTextInput(value = name, onValueChange = { name = it }, p = p, containerColor = p.bgRoot, label = "List Name", placeholder = "e.g., OISD Small")
                NsTextInput(value = url, onValueChange = { url = it }, p = p, mono = true, containerColor = p.bgRoot, label = "HTTPS URL", placeholder = "https://...")
                Text("Action", color = p.textMuted, fontSize = 11.5.sp, fontWeight = FontWeight.Medium)
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("block" to "Block", "bypass" to "Bypass", "resolve_alias" to "Alias").forEach { (k, l) ->
                            NsSelectChip(l, kind == k, { kind = k }, p, Modifier.weight(1f))
                        }
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("forward_dns" to "DNS", "forward_proxy" to "Proxy").forEach { (k, l) ->
                            NsSelectChip(l, kind == k, { kind = k }, p, Modifier.weight(1f))
                        }
                    }
                }
                if (kind !in listOf("block", "bypass")) {
                    NsTextInput(value = target, onValueChange = { target = it }, p = p, mono = true, containerColor = p.bgRoot, label = "Target / Proxy / Alias")
                }
                if (kind == "forward_proxy") {
                    NsTextInput(value = secondary, onValueChange = { secondary = it }, p = p, mono = true, containerColor = p.bgRoot, label = "Upstream DNS")
                }
            }
        },
        confirmButton = {
            Button(
                enabled = name.isNotBlank() && url.isNotBlank(),
                onClick = {
                    val tmp = RuleGroupDto(initial?.id ?: "", name.trim(), true, kind, target, secondary, url.trim(), 0, "")
                    onSave(tmp.id, tmp.name, tmp.sourceUrl, tmp.actionJson())
                },
                shape = RoundedCornerShape(10.dp)
            ) { Text("Fetch & Save", fontWeight = FontWeight.SemiBold) }
        },
        dismissButton = {
            OutlinedButton(
                onClick = onDismiss,
                border = BorderStroke(1.dp, p.border),
                shape = RoundedCornerShape(10.dp)
            ) { Text("Cancel", color = p.textPrimary) }
        }
    )
}