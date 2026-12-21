package dev.netforge.netshift.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.input.nestedscroll.NestedScrollConnection
import androidx.compose.ui.input.nestedscroll.NestedScrollSource
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.unit.Velocity
import kotlinx.coroutines.launch
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.zIndex
import dev.netforge.netshift.DnsEndpointDto
import dev.netforge.netshift.NetShiftViewModel
import dev.netforge.netshift.ProfileDto

@Composable
fun ProfilesScreen(
    vm: NetShiftViewModel,
    p: NsPalette,
    onRequestConnect: (String) -> Unit
) {
    var search by remember { mutableStateOf("") }
    var sortByPing by remember { mutableStateOf(false) }
    var editingOriginal by remember { mutableStateOf<String?>(null) }
    var showEditor by remember { mutableStateOf(false) }
    var deleteConfirmName by remember { mutableStateOf<String?>(null) }
    val listState = rememberLazyListState()
    var lastSortState by remember { mutableStateOf(sortByPing) }
    var wasBenching by remember { mutableStateOf(vm.benching) }
    // Keep viewport at the top when sorting reorders keys (LazyColumn otherwise anchors the old first key)
    LaunchedEffect(sortByPing, vm.benching) {
        val benchFinished = wasBenching && !vm.benching
        wasBenching = vm.benching
        if (lastSortState != sortByPing || (sortByPing && benchFinished)) {
            lastSortState = sortByPing
            listState.scrollToItem(0)
        }
    }

    val filtered = remember(vm.profiles, search, sortByPing, vm.latencies) {
        val q = search.trim().lowercase()
        val list = vm.profiles.filter {
            q.isEmpty() || it.name.lowercase().contains(q) || it.summary().lowercase().contains(q)
        }
        if (sortByPing) {
            list.sortedBy { prof ->
                when (val ms = vm.latencies[prof.name]) {
                    null -> if (vm.latencies.containsKey(prof.name)) Int.MAX_VALUE - 1 else Int.MAX_VALUE
                    else -> ms
                }
            }
        } else list
    }

    Box(modifier = Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier.fillMaxSize().padding(horizontal = 14.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp, bottom = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                NsTextInput(
                    value = search,
                    onValueChange = { search = it },
                    p = p,
                    modifier = Modifier.weight(1f),
                    placeholder = "Search profiles...",
                    leadingSearch = true
                )
                Surface(
                    onClick = { if (!vm.benching && vm.profiles.isNotEmpty()) vm.runBenchmark() },
                    modifier = Modifier.height(42.dp),
                    color = p.bgElevated,
                    border = BorderStroke(1.dp, p.border),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 11.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        Icon(Icons.Rounded.Speed, null, modifier = Modifier.size(16.dp), tint = p.accent)
                        Text(if (vm.benching) "..." else "Ping", color = p.textPrimary, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
                    }
                }
                Surface(
                    onClick = { sortByPing = !sortByPing },
                    modifier = Modifier.height(42.dp),
                    color = if (sortByPing) p.primary.copy(alpha = 0.2f) else p.bgElevated,
                    border = BorderStroke(1.dp, if (sortByPing) p.primary else p.border),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 11.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            if (sortByPing) "Ping ↑" else "Sort",
                            color = if (sortByPing) p.accent else p.textPrimary,
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1
                        )
                    }
                }
            }

            LazyColumn(
                state = listState,
                modifier = Modifier.weight(1f).fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(6.dp),
                contentPadding = PaddingValues(top = 4.dp, bottom = 84.dp)
            ) {
                items(filtered, key = { it.name }) { prof ->
                    val isAct = vm.status.running && vm.status.activeProfile == prof.name
                    val pingMs = vm.latencies[prof.name]
                    Card(
                        colors = CardDefaults.cardColors(containerColor = if (isAct) p.bgActive else p.bgSurface),
                        border = BorderStroke(1.dp, if (isAct) p.success.copy(alpha = 0.55f) else p.border),
                        shape = RoundedCornerShape(12.dp)
                    ) {
                        Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Text(
                                    text = prof.name,
                                    color = if (isAct) p.success else p.textPrimary,
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 14.sp,
                                    modifier = Modifier.weight(1f),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Surface(color = p.primary.copy(alpha = 0.16f), shape = RoundedCornerShape(6.dp)) {
                                    Text(prof.strategyLabel(), color = p.accent, fontSize = 10.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp))
                                }
                                if (vm.latencies.containsKey(prof.name)) {
                                    val txt = if (pingMs != null) "${pingMs}ms" else "Timeout"
                                    val col = when {
                                        pingMs == null -> p.danger
                                        pingMs <= 70 -> p.success
                                        pingMs <= 140 -> p.warning
                                        else -> p.danger
                                    }
                                    Surface(color = col.copy(alpha = 0.15f), shape = RoundedCornerShape(6.dp)) {
                                        Text(txt, color = col, fontSize = 10.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp))
                                    }
                                }
                            }
                            Text(
                                text = prof.summary(),
                                color = p.textMuted,
                                fontSize = 11.5.sp,
                                fontFamily = FontFamily.Monospace,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Row(horizontalArrangement = Arrangement.spacedBy(2.dp)) {
                                    IconButton(modifier = Modifier.size(34.dp), onClick = { vm.togglePin(prof.name) }) {
                                        Icon(Icons.Rounded.PushPin, "Pin", modifier = Modifier.size(18.dp), tint = if (prof.pinned) p.primary else p.textMuted)
                                    }
                                    IconButton(modifier = Modifier.size(34.dp), onClick = {
                                        editingOriginal = prof.name
                                        showEditor = true
                                    }) {
                                        Icon(Icons.Rounded.Edit, "Edit", modifier = Modifier.size(18.dp), tint = p.textMuted)
                                    }
                                    IconButton(modifier = Modifier.size(34.dp), onClick = { deleteConfirmName = prof.name }) {
                                        Icon(Icons.Rounded.Delete, "Delete", modifier = Modifier.size(18.dp), tint = p.danger.copy(alpha = 0.85f))
                                    }
                                }
                                Button(
                                    onClick = { if (isAct) vm.stopEngine() else onRequestConnect(prof.name) },
                                    modifier = Modifier.height(32.dp),
                                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = if (isAct) p.danger.copy(alpha = 0.18f) else p.success.copy(alpha = 0.18f),
                                        contentColor = if (isAct) p.danger else p.success
                                    )
                                ) {
                                    Text(if (isAct) "Stop" else "Apply", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                                }
                            }
                        }
                    }
                }
            }
        }

        FloatingActionButton(
            onClick = {
                editingOriginal = null
                showEditor = true
            },
            modifier = Modifier.align(Alignment.BottomEnd).padding(16.dp),
            containerColor = p.primary
        ) {
            Icon(Icons.Rounded.Add, "New Profile", tint = androidx.compose.ui.graphics.Color.White)
        }
    }

    if (showEditor) {
        val initial = editingOriginal?.let { n -> vm.profiles.find { it.name == n } }
        ProfileEditorSheet(
            initial = initial,
            vm = vm,
            p = p,
            onDismiss = { showEditor = false },
            onSave = { saved ->
                vm.saveProfile(editingOriginal, saved)
                showEditor = false
            }
        )
    }

    deleteConfirmName?.let { target ->
        NsConfirmDialog(
            title = "Delete Profile",
            body = "Permanently delete '$target'?",
            confirmLabel = "Delete",
            confirmColor = p.danger,
            onConfirm = {
                vm.deleteProfile(target)
                deleteConfirmName = null
            },
            onDismiss = { deleteConfirmName = null }
        )
    }
}

private data class DraggableEndpoint(val id: Long, val ep: DnsEndpointDto)

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
private fun ProfileEditorSheet(
    initial: ProfileDto?,
    vm: NetShiftViewModel,
    p: NsPalette,
    onDismiss: () -> Unit,
    onSave: (ProfileDto) -> Unit
) {
    var name by remember { mutableStateOf(initial?.name ?: "") }
    var strategy by remember { mutableStateOf(initial?.strategy ?: "failover") }
    var pinned by remember { mutableStateOf(initial?.pinned ?: false) }
    var nextId by remember { mutableLongStateOf((initial?.dnsList?.size ?: 0).toLong() + 1L) }
    val seedList: List<DraggableEndpoint> = remember(initial) {
        initial?.dnsList?.mapIndexed { idx, ep -> DraggableEndpoint(idx.toLong(), ep) }.orEmpty()
    }
    var dnsList by remember { mutableStateOf<List<DraggableEndpoint>>(seedList) }
    var draggingId by remember { mutableStateOf<Long?>(null) }
    var dragOffsetY by remember { mutableFloatStateOf(0f) }

    var newKind by remember { mutableStateOf("plain") }
    var newTarget by remember { mutableStateOf("") }
    var newSecondary by remember { mutableStateOf("") }
    var errText by remember { mutableStateOf<String?>(null) }
    var editingId by remember { mutableStateOf<Long?>(null) }
    val scope = rememberCoroutineScope()

    val spacingPx = with(LocalDensity.current) { 6.dp.toPx() }
    val initRowStepPx = with(LocalDensity.current) { 64.dp.toPx() }
    var rowStepPx by remember { mutableFloatStateOf(initRowStepPx) }
    val editorScroll = rememberScrollState()
    // Block nested downward scroll/fling from leaking to ModalBottomSheet drag-to-dismiss
    val blockSheetDrag = remember {
        object : NestedScrollConnection {
            override fun onPostScroll(
                consumed: Offset,
                available: Offset,
                source: NestedScrollSource
            ): Offset = available

            override suspend fun onPostFling(consumed: Velocity, available: Velocity): Velocity =
                available
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        modifier = Modifier.statusBarsPadding(),
        containerColor = p.bgSurface,
        dragHandle = null,
        sheetState = rememberModalBottomSheetState(
            skipPartiallyExpanded = true,
            confirmValueChange = { it != SheetValue.Hidden }
        )
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .nestedScroll(blockSheetDrag)
                .verticalScroll(editorScroll, enabled = draggingId == null)
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    if (initial == null) "New Profile" else "Edit: ${initial.name}",
                    fontWeight = FontWeight.Bold,
                    fontSize = 18.sp,
                    color = p.textPrimary,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                IconButton(modifier = Modifier.size(34.dp), onClick = onDismiss) {
                    Icon(Icons.Rounded.Close, "Close", tint = p.textMuted)
                }
            }
            NsTextInput(
                value = name,
                onValueChange = { name = it },
                p = p,
                label = "Profile Name",
                placeholder = "e.g., Cloudflare DoH",
                modifier = Modifier.fillMaxWidth()
            )
            Text("Upstream Strategy", color = p.textMuted, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                listOf(
                    "failover" to "Failover",
                    "parallel" to "Parallel",
                    "load_balance" to "Round-Robin",
                    "adaptive" to "Adaptive"
                ).forEach { (id, lbl) ->
                    FilterChip(
                        selected = strategy == id,
                        onClick = { strategy = id },
                        label = { Text(lbl, fontSize = 11.5.sp) }
                    )
                }
            }

            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                Text("Pin to Home Quick Switch", color = p.textPrimary, fontSize = 14.sp)
                Switch(checked = pinned, onCheckedChange = { pinned = it })
            }

            HorizontalDivider(color = p.border)
            Text("DNS Chain (${dnsList.size}) · Drag ≡ to reorder", fontWeight = FontWeight.SemiBold, color = p.textPrimary, fontSize = 13.sp)
            LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                val quickPresets = listOf(
                    Triple("Cloudflare", "1.1.1.1", "https://cloudflare-dns.com/dns-query"),
                    Triple("Google", "8.8.8.8", "https://dns.google/dns-query"),
                    Triple("Quad9", "9.9.9.9", "https://dns.quad9.net/dns-query"),
                    Triple("AdGuard", "94.140.14.14", "https://dns.adguard-dns.com/dns-query"),
                    Triple("Mullvad", "194.242.2.2", "https://dns.mullvad.net/dns-query")
                )
                items(quickPresets) { (lbl, ip4, doh) ->
                    NsSelectChip(
                        label = "+ $lbl",
                        selected = false,
                        onClick = {
                            if (name.isBlank()) name = lbl
                            val ep = if (newKind == "do_h") {
                                DnsEndpointDto(true, "do_h", doh, ip4)
                            } else {
                                DnsEndpointDto(true, "plain", ip4, "")
                            }
                            dnsList = dnsList + DraggableEndpoint(nextId++, ep)
                        },
                        p = p
                    )
                }
            }

            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                dnsList.forEachIndexed { idx, item ->
                    key(item.id) {
                        val isDragging = draggingId == item.id
                        val isEditing = editingId == item.id
                        val currentIdx by rememberUpdatedState(idx)
                        val currentList by rememberUpdatedState(dnsList)

                        Card(
                            modifier = Modifier
                                .fillMaxWidth()
                                .zIndex(if (isDragging) 2f else 0f)
                                .graphicsLayer {
                                    translationY = if (isDragging) dragOffsetY.coerceIn(-rowStepPx, rowStepPx) else 0f
                                }
                                .onGloballyPositioned { coords ->
                                    if (coords.size.height > 0) {
                                        rowStepPx = coords.size.height.toFloat() + spacingPx
                                    }
                                },
                            colors = CardDefaults.cardColors(
                                containerColor = if (isDragging || isEditing) p.bgActive else p.bgElevated
                            ),
                            border = BorderStroke(
                                if (isDragging || isEditing) 1.5.dp else 1.dp,
                                if (isDragging || isEditing) p.primary else p.border
                            ),
                            shape = RoundedCornerShape(8.dp)
                        ) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 6.dp, vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                Icons.Rounded.DragHandle,
                                contentDescription = "Reorder",
                                tint = if (isDragging) p.primary else p.textMuted,
                                modifier = Modifier
                                    .padding(horizontal = 6.dp, vertical = 8.dp)
                                    .size(20.dp)
                                    .pointerInput(item.id) {
                                        detectDragGestures(
                                            onDragStart = {
                                                draggingId = item.id
                                                dragOffsetY = 0f
                                            },
                                            onDrag = { change, dragAmount ->
                                                change.consume()
                                                dragOffsetY += dragAmount.y
                                                val list = currentList.toMutableList()
                                                val cur = currentIdx
                                                if (dragOffsetY > rowStepPx * 0.55f && cur + 1 < list.size) {
                                                    val moved = list.removeAt(cur)
                                                    list.add(cur + 1, moved)
                                                    dnsList = list
                                                    dragOffsetY -= rowStepPx
                                                } else if (dragOffsetY < -rowStepPx * 0.55f && cur > 0) {
                                                    val moved = list.removeAt(cur)
                                                    list.add(cur - 1, moved)
                                                    dnsList = list
                                                    dragOffsetY += rowStepPx
                                                }
                                            },
                                            onDragEnd = {
                                                draggingId = null
                                                dragOffsetY = 0f
                                            },
                                            onDragCancel = {
                                                draggingId = null
                                                dragOffsetY = 0f
                                            }
                                        )
                                    }
                            )
                            Checkbox(
                                checked = item.ep.enabled,
                                onCheckedChange = { v ->
                                    dnsList = dnsList.map { d -> if (d.id == item.id) d.copy(ep = d.ep.copy(enabled = v)) else d }
                                }
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text("${item.ep.kindTag()} · ${item.ep.target}", fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = p.textPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                if (item.ep.secondary.isNotEmpty()) {
                                    Text(item.ep.secondary, fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = p.textMuted, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                }
                            }
                            IconButton(
                                modifier = Modifier.size(32.dp),
                                onClick = {
                                    editingId = item.id
                                    newKind = item.ep.kind
                                    newTarget = item.ep.target
                                    newSecondary = item.ep.secondary
                                    errText = null
                                    scope.launch { editorScroll.animateScrollTo(editorScroll.maxValue) }
                                }
                            ) {
                                Icon(
                                    Icons.Rounded.Edit,
                                    "Edit endpoint",
                                    tint = if (isEditing) p.primary else p.textMuted,
                                    modifier = Modifier.size(17.dp)
                                )
                            }
                            IconButton(
                                modifier = Modifier.size(32.dp),
                                onClick = {
                                    if (editingId == item.id) {
                                        editingId = null
                                        newTarget = ""
                                        newSecondary = ""
                                    }
                                    dnsList = dnsList.filterNot { it.id == item.id }
                                }
                            ) {
                                Icon(Icons.Rounded.Close, null, tint = p.danger, modifier = Modifier.size(18.dp))
                            }
                        }
                        }
                    }
                }
            }

            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                listOf("plain" to "IP", "do_h" to "DoH", "do_t" to "DoT", "do_q" to "DoQ", "proxy" to "Proxy").forEach { (k, lbl) ->
                    FilterChip(
                        selected = newKind == k,
                        onClick = { newKind = k },
                        label = { Text(lbl, fontSize = 11.5.sp) }
                    )
                }
            }

            NsTextInput(
                value = newTarget,
                onValueChange = { newTarget = it },
                p = p,
                mono = true,
                label = when (newKind) {
                    "do_h" -> "DoH URL (https://...)"
                    "proxy" -> "Proxy URL (socks5://127.0.0.1:10808)"
                    "do_t", "do_q" -> "Host:Port"
                    else -> "IPv4 / IPv6 DNS"
                },
                placeholder = when (newKind) {
                    "do_h" -> "https://cloudflare-dns.com/dns-query"
                    "proxy" -> "socks5://127.0.0.1:10808"
                    "do_t", "do_q" -> "one.one.one.one:853"
                    else -> "1.1.1.1"
                },
                modifier = Modifier.fillMaxWidth()
            )
            val targetSuggestions = remember(newKind, newTarget, vm.profiles) {
                vm.endpointSuggestions(newKind, false, newTarget)
            }
            if (targetSuggestions.isNotEmpty()) {
                LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    items(targetSuggestions) { sug ->
                        NsSelectChip(
                            label = sug,
                            selected = newTarget.trim() == sug,
                            onClick = { newTarget = sug },
                            p = p
                        )
                    }
                }
            }
            NsTextInput(
                value = newSecondary,
                onValueChange = { newSecondary = it },
                p = p,
                mono = true,
                label = if (newKind == "proxy") "Upstream DNS" else "Alt IP / Bootstrap IP (Optional)",
                placeholder = if (newKind == "proxy") "https://1.1.1.1/dns-query" else "Optional",
                modifier = Modifier.fillMaxWidth()
            )
            val secSuggestions = remember(newKind, newSecondary, vm.profiles) {
                vm.endpointSuggestions(newKind, true, newSecondary)
            }
            if (secSuggestions.isNotEmpty()) {
                LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    items(secSuggestions) { sug ->
                        NsSelectChip(
                            label = sug,
                            selected = newSecondary.trim() == sug,
                            onClick = { newSecondary = sug },
                            p = p
                        )
                    }
                }
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = {
                        if (newTarget.isBlank() && newSecondary.isBlank()) {
                            errText = "Enter a DNS endpoint target first"
                        } else {
                            val targetEditId = editingId
                            if (targetEditId != null) {
                                dnsList = dnsList.map { d ->
                                    if (d.id == targetEditId) {
                                        d.copy(ep = DnsEndpointDto(d.ep.enabled, newKind, newTarget.trim(), newSecondary.trim()))
                                    } else d
                                }
                                editingId = null
                            } else {
                                val id = nextId
                                nextId += 1L
                                dnsList = dnsList + DraggableEndpoint(
                                    id,
                                    DnsEndpointDto(true, newKind, newTarget.trim(), newSecondary.trim())
                                )
                            }
                            newTarget = ""
                            newSecondary = ""
                            errText = null
                        }
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(if (editingId != null) Icons.Rounded.Check else Icons.Rounded.Add, null)
                    Spacer(Modifier.width(6.dp))
                    Text(if (editingId != null) "Update DNS Endpoint" else "Add DNS Endpoint to Chain")
                }
                if (editingId != null) {
                    OutlinedButton(
                        onClick = {
                            editingId = null
                            newTarget = ""
                            newSecondary = ""
                            errText = null
                        }
                    ) {
                        Text("Cancel")
                    }
                }
            }

            errText?.let { Text(it, color = p.danger, fontSize = 12.sp) }

            Row(modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = onDismiss, modifier = Modifier.weight(1f)) { Text("Cancel") }
                Button(
                    onClick = {
                        val finalName = name.trim()
                        val rawEndpoints = dnsList.map { it.ep }
                        val pendingEditId = editingId
                        val finalList = if (newTarget.isNotBlank() || newSecondary.isNotBlank()) {
                            val draft = DnsEndpointDto(true, newKind, newTarget.trim(), newSecondary.trim())
                            if (pendingEditId != null) {
                                dnsList.map { d -> if (d.id == pendingEditId) draft.copy(enabled = d.ep.enabled) else d.ep }
                            } else {
                                rawEndpoints + draft
                            }
                        } else rawEndpoints
                        if (finalName.isEmpty()) {
                            errText = "Profile name cannot be empty"
                        } else {
                            onSave(
                                ProfileDto(
                                    name = finalName,
                                    strategy = strategy,
                                    useLocalEngine = true,
                                    pinned = pinned,
                                    dnsList = finalList,
                                    rawObj = initial?.rawObj
                                )
                            )
                        }
                    },
                    modifier = Modifier.weight(1f)
                ) { Text("Save Profile") }
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}