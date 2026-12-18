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

    Box(modifier = Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier.fillMaxSize().padding(horizontal = 14.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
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
                Card(colors = CardDefaults.cardColors(containerColor = p.bgSurface), border = BorderStroke(1.dp, p.border)) {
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
                            OutlinedTextField(
                                value = testDomain,
                                onValueChange = { testDomain = it },
                                modifier = Modifier.weight(1f),
                                placeholder = { Text("Test domain...", fontSize = 12.5.sp) },
                                singleLine = true
                            )
                            FilledTonalButton(
                                onClick = { vm.testHostMatch(testDomain) },
                                contentPadding = PaddingValues(horizontal = 10.dp)
                            ) { Text("Test", fontSize = 12.sp) }
                            FilledTonalButton(
                                onClick = {
                                    bulkText = vm.exportHostRulesBulk()
                                    showBulkEditor = true
                                },
                                contentPadding = PaddingValues(horizontal = 10.dp)
                            ) { Text("Bulk", fontSize = 12.sp) }
                        }
                        if (vm.testMatchResult.isNotEmpty()) {
                            Text(vm.testMatchResult, color = p.accent, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                        }
                    }
                }

                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    contentPadding = PaddingValues(bottom = 80.dp)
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
                // Adblock & Multi-Action Lists
                Card(colors = CardDefaults.cardColors(containerColor = p.bgSurface), border = BorderStroke(1.dp, p.border)) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                            val activeDomains = vm.ruleGroups.filter { it.enabled }.sumOf { it.ruleCount }
                            Text(
                                if (vm.settings.adblockEnabled) "Adblock Active · $activeDomains domains" else "Adblock Paused (RAM freed)",
                                color = if (vm.settings.adblockEnabled) p.success else p.warning,
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 13.5.sp
                            )
                            Switch(
                                checked = vm.settings.adblockEnabled,
                                onCheckedChange = { vm.updateSettings(vm.settings.copy(adblockEnabled = it)) }
                            )
                        }
                        Text("Quick-Add Global Presets:", color = p.textMuted, fontSize = 11.5.sp)
                        FlowRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            listOf(
                                Triple("oisd_small", "OISD", "https://small.oisd.nl/domainswild2"),
                                Triple("stevenblack", "StevenBlack", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
                                Triple("adguard_dns", "AdGuard", "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"),
                                Triple("hagezi_light", "HaGeZi", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt")
                            ).forEach { (id, lbl, url) ->
                                AssistChip(
                                    onClick = {
                                        vm.fetchOrUpdateGroup(id, lbl, url, JSONObject().put("kind", "block"))
                                    },
                                    enabled = !vm.busy,
                                    label = { Text("+ $lbl", fontSize = 11.5.sp) }
                                )
                            }
                        }
                    }
                }

                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    contentPadding = PaddingValues(bottom = 80.dp)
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
                    "Syntax: IP1,IP2 dom | block dom | bypass dom | dns://srv dom | proxy://url|up dom | alias://t1,t2 dom | #! = disabled",
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    color = p.textMuted
                )
                OutlinedTextField(
                    value = bulkText,
                    onValueChange = { bulkText = it },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 240.dp, max = 380.dp),
                    textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 12.sp)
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
    onDismiss: () -> Unit,
    onSave: (HostRuleDto) -> Unit
) {
    var pattern by remember { mutableStateOf(initial?.pattern ?: "") }
    var kind by remember { mutableStateOf(initial?.kind ?: "block") }
    var target by remember { mutableStateOf(initial?.target ?: "") }
    var secondary by remember { mutableStateOf(initial?.secondary ?: "") }
    var note by remember { mutableStateOf(initial?.note ?: "") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (initial == null) "Add Split-DNS Rule" else "Edit Rule") },
        text = {
            Column(modifier = Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(value = pattern, onValueChange = { pattern = it }, label = { Text("Pattern (*.sub, **.all, ~kw)") }, singleLine = true)
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    listOf("block" to "Block", "bypass" to "Bypass", "resolve_alias" to "Alias").forEach { (k, l) ->
                        FilterChip(selected = kind == k, onClick = { kind = k }, label = { Text(l, fontSize = 11.sp) })
                    }
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    listOf("static_ips" to "IP", "forward_dns" to "DNS", "forward_proxy" to "Proxy").forEach { (k, l) ->
                        FilterChip(selected = kind == k, onClick = { kind = k }, label = { Text(l, fontSize = 11.sp) })
                    }
                }
                if (kind !in listOf("block", "bypass")) {
                    OutlinedTextField(
                        value = target,
                        onValueChange = { target = it },
                        label = {
                            Text(
                                when (kind) {
                                    "resolve_alias" -> "Target CDN domain(s)"
                                    "forward_dns" -> "Custom DNS IP / DoH URL"
                                    "forward_proxy" -> "Proxy URL (socks5://...)"
                                    else -> "IP(s) comma-separated"
                                }
                            )
                        },
                        singleLine = true
                    )
                }
                if (kind == "forward_proxy") {
                    OutlinedTextField(value = secondary, onValueChange = { secondary = it }, label = { Text("Upstream DNS") }, singleLine = true)
                }
                OutlinedTextField(value = note, onValueChange = { note = it }, label = { Text("Note (optional)") }, singleLine = true)
            }
        },
        confirmButton = {
            TextButton(
                enabled = pattern.isNotBlank(),
                onClick = { onSave(HostRuleDto(pattern.trim(), kind, target.trim(), secondary.trim(), true, note.trim())) }
            ) { Text("Save") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

@Composable
private fun RuleGroupDialog(
    initial: RuleGroupDto?,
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
        title = { Text(if (initial == null) "Subscribe List" else "Edit List") },
        text = {
            Column(modifier = Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(value = name, onValueChange = { name = it }, label = { Text("List Name") }, singleLine = true)
                OutlinedTextField(value = url, onValueChange = { url = it }, label = { Text("HTTPS URL") }, singleLine = true)
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    listOf("block" to "Block", "bypass" to "Bypass", "resolve_alias" to "Alias").forEach { (k, l) ->
                        FilterChip(selected = kind == k, onClick = { kind = k }, label = { Text(l, fontSize = 11.sp) })
                    }
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    listOf("forward_dns" to "DNS", "forward_proxy" to "Proxy").forEach { (k, l) ->
                        FilterChip(selected = kind == k, onClick = { kind = k }, label = { Text(l, fontSize = 11.sp) })
                    }
                }
                if (kind !in listOf("block", "bypass")) {
                    OutlinedTextField(value = target, onValueChange = { target = it }, label = { Text("Target / Proxy / Alias") }, singleLine = true)
                }
                if (kind == "forward_proxy") {
                    OutlinedTextField(value = secondary, onValueChange = { secondary = it }, label = { Text("Upstream DNS") }, singleLine = true)
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = name.isNotBlank() && url.isNotBlank(),
                onClick = {
                    val tmp = RuleGroupDto(initial?.id ?: "", name.trim(), true, kind, target, secondary, url.trim(), 0, "")
                    onSave(tmp.id, tmp.name, tmp.sourceUrl, tmp.actionJson())
                }
            ) { Text("Fetch & Save") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}