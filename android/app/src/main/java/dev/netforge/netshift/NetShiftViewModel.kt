package dev.netforge.netshift

import android.app.Application
import android.content.Intent
import android.content.pm.PackageManager
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

class NetShiftViewModel(app: Application) : AndroidViewModel(app) {
    private val ctx get() = getApplication<Application>()

    var status by mutableStateOf(EngineStatusDto())
        private set
    var useVpnService by mutableStateOf(EnginePreferences.isUseVpnService(ctx))
        private set
    var localPort by mutableStateOf(EnginePreferences.getLocalPort(ctx))
        private set
    var autoStartOnBoot by mutableStateOf(EnginePreferences.isAutoStartOnBoot(ctx))
        private set
    var selectedProfile by mutableStateOf(EnginePreferences.getSelectedProfile(ctx))
        private set

    var profiles by mutableStateOf<List<ProfileDto>>(emptyList())
        private set
    var profileUsage by mutableStateOf<Map<String, Long>>(emptyMap())
        private set
    var latencies by mutableStateOf<Map<String, Int?>>(emptyMap())
        private set
    var benching by mutableStateOf(false)
        private set

    var hostRules by mutableStateOf<List<HostRuleDto>>(emptyList())
        private set
    var ruleGroups by mutableStateOf<List<RuleGroupDto>>(emptyList())
        private set
    var settings by mutableStateOf(CoreSettingsDto())
        private set
    var logs by mutableStateOf<List<LogEntryDto>>(emptyList())
        private set

    var installedApps by mutableStateOf<List<InstalledAppItem>>(emptyList())
        private set
    var bypassApps by mutableStateOf(EnginePreferences.getBypassApps(ctx))
        private set

    var lookupResult by mutableStateOf("")
        private set
    var diagResult by mutableStateOf("")
        private set
    var testMatchResult by mutableStateOf("")
        private set
    var updateInfoText by mutableStateOf("Check GitHub for new Android releases.")
        private set
    var updateDownloadUrl by mutableStateOf<String?>(null)
        private set
    var updateVersion by mutableStateOf<String?>(null)
        private set
    var toastMessage by mutableStateOf<String?>(null)
        private set
    var busy by mutableStateOf(false)
        private set

    private var rawStoreObj = JSONObject()

    init {
        NativeBridge.init(ctx.filesDir.absolutePath)
        refreshAll()
        checkDueBlocklistUpdates()
        viewModelScope.launch {
            var ticks = 0
            while (true) {
                delay(1200)
                pollTelemetry()
                ticks += 1
                // Check scheduled blocklist updates roughly every 10 minutes while open
                if (ticks % 500 == 0) {
                    checkDueBlocklistUpdates()
                }
            }
        }
    }

    fun showToast(msg: String) {
        toastMessage = msg
    }

    fun clearToast() {
        toastMessage = null
    }

    private fun parseStore(raw: String) {
        val obj = JSONObject(raw)
        rawStoreObj = obj

        val pList = mutableListOf<ProfileDto>()
        val pArr = obj.optJSONArray("profiles") ?: JSONArray()
        for (i in 0 until pArr.length()) pList.add(ProfileDto.fromJson(pArr.getJSONObject(i)))
        profiles = pList
        if (selectedProfile.isBlank() && pList.isNotEmpty()) {
            selectedProfile = pList.first().name
            EnginePreferences.setSelectedProfile(ctx, selectedProfile)
        }

        val hList = mutableListOf<HostRuleDto>()
        val hArr = obj.optJSONArray("host_rules") ?: JSONArray()
        for (i in 0 until hArr.length()) hList.add(HostRuleDto.fromJson(hArr.getJSONObject(i)))
        hostRules = hList

        val gList = mutableListOf<RuleGroupDto>()
        val gArr = obj.optJSONArray("rule_groups") ?: JSONArray()
        for (i in 0 until gArr.length()) gList.add(RuleGroupDto.fromJson(gArr.getJSONObject(i)))
        ruleGroups = gList

        val st = obj.optJSONObject("settings") ?: JSONObject()
        val poisonArr = st.optJSONArray("poison_ips") ?: JSONArray()
        val poisons = (0 until poisonArr.length()).map { poisonArr.optString(it) }
        settings = CoreSettingsDto(
            theme = st.optString("theme", "fluent_dark"),
            optimizeFastestIp = st.optBoolean("optimize_fastest_ip", false),
            serveStaleCache = st.optBoolean("serve_stale_cache", true),
            skipHttpsSvcb = st.optBoolean("skip_https_svcb", false),
            splitDnsEnabled = st.optBoolean("split_dns_enabled", true),
            adblockEnabled = st.optBoolean("adblock_enabled", true),
            ecsSubnet = st.optString("ecs_subnet", ""),
            ipPriority = st.optString("ip_priority", "auto"),
            appProxy = st.optString("app_proxy", ""),
            poisonIps = poisons,
            maxLogEntries = st.optInt("max_log_entries", 250),
            blocklistAutoUpdateHours = st.optLong("blocklist_auto_update_hours", 24L)
        )
    }

    fun refreshAll() {
        viewModelScope.launch(Dispatchers.IO) {
            val storeRaw = NativeBridge.getStoreJson()
            val usageRaw = NativeBridge.getProfileUsageJson()
            val statusRaw = NativeBridge.getStatusJson()
            withContext(Dispatchers.Main) {
                parseStore(storeRaw)
                val uObj = JSONObject(usageRaw)
                profileUsage = uObj.keys().asSequence().associateWith { uObj.optLong(it, 0L) }
                parseStatus(statusRaw)
            }
        }
    }

    private fun parseStatus(raw: String) {
        val o = JSONObject(raw)
        status = EngineStatusDto(
            running = o.optBoolean("running", false),
            vpnAttached = o.optBoolean("vpn_attached", false),
            boundAddr = o.optString("bound_addr", ""),
            activeProfile = o.optString("active_profile", "").takeIf { it.isNotEmpty() },
            queries = o.optLong("queries", 0),
            hostsHits = o.optLong("hosts_hits", 0),
            cacheHits = o.optLong("cache_hits", 0),
            blockedHits = o.optLong("blocked_hits", 0),
            logEnabled = o.optBoolean("log_enabled", false),
            ipv6Reachable = o.optBoolean("ipv6_reachable", false)
        )
    }

    private suspend fun pollTelemetry() {
        val (sRaw, lRaw) = withContext(Dispatchers.IO) {
            val s = NativeBridge.getStatusJson()
            val sObj = JSONObject(s)
            val l = if (sObj.optBoolean("running", false) && sObj.optBoolean("log_enabled", false)) {
                NativeBridge.getLogsJson()
            } else {
                null
            }
            s to l
        }
        parseStatus(sRaw)
        if (lRaw != null) {
            val arr = JSONArray(lRaw)
            val list = ArrayList<LogEntryDto>(arr.length())
            for (i in 0 until arr.length()) {
                val e = arr.getJSONObject(i)
                list.add(
                    LogEntryDto(
                        time = e.optString("time"),
                        domain = e.optString("domain"),
                        qtype = e.optString("qtype"),
                        route = e.optString("route"),
                        status = e.optString("status"),
                        elapsedMs = e.optInt("elapsed_ms"),
                        answer = e.optString("answer")
                    )
                )
            }
            logs = list
        }
    }

    private fun appVersionName(): String = try {
        ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName ?: "0.0.0"
    } catch (_: Throwable) {
        "0.0.0"
    }

    private fun persistStore(updateGroups: Boolean = false, onSaved: (() -> Unit)? = null) {
        val pArr = JSONArray().apply { profiles.forEach { put(it.toJson()) } }
        val hArr = JSONArray().apply { hostRules.forEach { put(it.toJson()) } }
        val gArr = if (updateGroups) JSONArray().apply { ruleGroups.forEach { put(it.toJson()) } } else null
        val stObj = rawStoreObj.optJSONObject("settings") ?: JSONObject()
        stObj.put("theme", settings.theme)
        stObj.put("optimize_fastest_ip", settings.optimizeFastestIp)
        stObj.put("serve_stale_cache", settings.serveStaleCache)
        stObj.put("skip_https_svcb", settings.skipHttpsSvcb)
        stObj.put("split_dns_enabled", settings.splitDnsEnabled)
        stObj.put("adblock_enabled", settings.adblockEnabled)
        stObj.put("ecs_subnet", settings.ecsSubnet)
        stObj.put("ip_priority", settings.ipPriority)
        stObj.put("app_proxy", settings.appProxy)
        stObj.put("max_log_entries", settings.maxLogEntries)
        stObj.put("blocklist_auto_update_hours", settings.blocklistAutoUpdateHours)
        val poisonArr = JSONArray().apply { settings.poisonIps.forEach { put(it) } }
        stObj.put("poison_ips", poisonArr)

        rawStoreObj.put("profiles", pArr)
        rawStoreObj.put("host_rules", hArr)
        if (gArr != null) rawStoreObj.put("rule_groups", gArr)
        rawStoreObj.put("settings", stObj)

        val serialized = rawStoreObj.toString()
        viewModelScope.launch(Dispatchers.IO) {
            if (!updateGroups) {
                try {
                    val fresh = JSONObject(NativeBridge.getStoreJson())
                    val merged = JSONObject(serialized)
                    fresh.optJSONArray("rule_groups")?.let { merged.put("rule_groups", it) }
                    NativeBridge.saveStoreJson(merged.toString())
                } catch (_: Throwable) {
                    NativeBridge.saveStoreJson(serialized)
                }
            } else {
                NativeBridge.saveStoreJson(serialized)
            }
            if (onSaved != null) {
                withContext(Dispatchers.Main) { onSaved() }
            }
        }
    }

    fun setEngineMode(vpnEnabled: Boolean) {
        useVpnService = vpnEnabled
        EnginePreferences.setUseVpnService(ctx, vpnEnabled)
        if (status.running) {
            showToast(
                if (vpnEnabled) "Mode set to VPN Intercept (reconnect to apply)"
                else "Switched to Local DNS Listener Only"
            )
        }
    }

    fun updateLocalPort(port: Int) {
        localPort = port.coerceIn(1024, 65535)
        EnginePreferences.setLocalPort(ctx, localPort)
        showToast("Local listener port saved ($localPort)")
    }

    fun toggleBootAutostart(on: Boolean) {
        autoStartOnBoot = on
        EnginePreferences.setAutoStartOnBoot(ctx, on)
    }

    fun startEngine(profileName: String = selectedProfile) {
        selectedProfile = profileName
        EnginePreferences.setSelectedProfile(ctx, profileName)
        ServiceHelper.startSelectedMode(ctx, profileName)
        viewModelScope.launch {
            delay(300)
            refreshAll()
        }
    }

    fun stopEngine() {
        ServiceHelper.stopAll(ctx)
        status = status.copy(running = false, vpnAttached = false, boundAddr = "")
        viewModelScope.launch {
            delay(250)
            refreshAll()
        }
    }

    fun saveProfile(originalName: String?, profile: ProfileDto) {
        val list = profiles.toMutableList()
        val idx = originalName?.let { o -> list.indexOfFirst { it.name == o } } ?: -1
        if (idx >= 0) list[idx] = profile else list.add(profile)
        profiles = list
        val shouldRestart = status.running && status.activeProfile == (originalName ?: profile.name)
        persistStore(onSaved = if (shouldRestart) { { startEngine(profile.name) } } else null)
        showToast("Saved '${profile.name}'")
    }

    fun deleteProfile(name: String) {
        profiles = profiles.filterNot { it.name == name }
        persistStore()
        showToast("Deleted '$name'")
    }

    fun togglePin(name: String) {
        profiles = profiles.map { if (it.name == name) it.copy(pinned = !it.pinned) else it }
        persistStore()
    }

    fun runBenchmark() {
        benching = true
        viewModelScope.launch(Dispatchers.IO) {
            val raw = NativeBridge.benchmarkProfiles()
            val obj = JSONObject(raw)
            val map = mutableMapOf<String, Int?>()
            obj.keys().forEach { k ->
                map[k] = if (obj.isNull(k)) null else obj.optInt(k)
            }
            withContext(Dispatchers.Main) {
                latencies = map
                benching = false
                showToast("Benchmark completed")
            }
        }
    }

    fun saveHostRule(editIdx: Int?, rule: HostRuleDto) {
        val list = hostRules.toMutableList()
        if (editIdx != null && editIdx in list.indices) list[editIdx] = rule else list.add(rule)
        hostRules = list
        persistStore()
        showToast("Rule saved")
    }

    fun toggleHostRule(idx: Int, enabled: Boolean) {
        hostRules = hostRules.mapIndexed { i, r -> if (i == idx) r.copy(enabled = enabled) else r }
        persistStore()
    }

    fun deleteHostRule(idx: Int) {
        hostRules = hostRules.filterIndexed { i, _ -> i != idx }
        persistStore()
        showToast("Rule removed")
    }

    fun testHostMatch(domain: String) {
        viewModelScope.launch(Dispatchers.IO) {
            val res = NativeBridge.testHostMatch(domain)
            withContext(Dispatchers.Main) { testMatchResult = res }
        }
    }

    fun endpointSuggestions(kind: String, secondary: Boolean, query: String): List<String> {
        return try {
            val arr = JSONArray(NativeBridge.getEndpointSuggestions(kind, secondary, query))
            (0 until arr.length()).map { arr.optString(it) }.filter { it.isNotEmpty() }
        } catch (_: Throwable) {
            emptyList()
        }
    }

    fun quickRuleFromLog(domain: String, kind: String) {
        val clean = domain.trim().trimEnd('.').lowercase()
        if (clean.isEmpty()) return
        saveHostRule(
            null,
            HostRuleDto(pattern = clean, kind = kind, note = "Added from Inspector")
        )
    }

    fun fetchOrUpdateGroup(id: String, name: String, url: String, actionJson: JSONObject) {
        busy = true
        showToast("Fetching '$name'...")
        viewModelScope.launch(Dispatchers.IO) {
            val res = JSONObject(NativeBridge.fetchBlocklist(id, name, url, actionJson.toString()))
            val fresh = NativeBridge.getStoreJson()
            withContext(Dispatchers.Main) {
                busy = false
                if (res.optBoolean("ok", false)) {
                    parseStore(fresh)
                    showToast("Synced '$name' (${res.optInt("count")} domains)")
                } else {
                    showToast(res.optString("error", "Fetch failed"))
                }
            }
        }
    }

    fun toggleGroup(idx: Int, enabled: Boolean) {
        ruleGroups = ruleGroups.mapIndexed { i, g -> if (i == idx) g.copy(enabled = enabled) else g }
        persistStore(updateGroups = true)
    }

    fun deleteGroup(idx: Int) {
        val g = ruleGroups.getOrNull(idx) ?: return
        ruleGroups = ruleGroups.filterIndexed { i, _ -> i != idx }
        persistStore(updateGroups = true)
        viewModelScope.launch(Dispatchers.IO) { NativeBridge.deleteBlocklistFile(g.id) }
        showToast("Removed '${g.name}'")
    }

    fun updateAllGroups() {
        if (busy || ruleGroups.isEmpty()) return
        busy = true
        showToast("Updating all ${ruleGroups.size} list(s)...")
        viewModelScope.launch(Dispatchers.IO) {
            val res = JSONObject(NativeBridge.updateAllBlocklists())
            val fresh = NativeBridge.getStoreJson()
            withContext(Dispatchers.Main) {
                busy = false
                if (res.optBoolean("ok", false)) {
                    parseStore(fresh)
                    showToast("Updated ${res.optInt("updated")} of ${res.optInt("total")} list(s)")
                } else {
                    showToast(res.optString("error", "Update failed"))
                }
            }
        }
    }

    private fun checkDueBlocklistUpdates() {
        viewModelScope.launch(Dispatchers.IO) {
            val res = JSONObject(NativeBridge.runDueBlocklistUpdates())
            if (res.optBoolean("updated", false)) {
                val fresh = NativeBridge.getStoreJson()
                withContext(Dispatchers.Main) {
                    parseStore(fresh)
                    showToast("Blocklists auto-updated")
                }
            }
        }
    }

    fun updateSettings(updated: CoreSettingsDto, toast: String? = null) {
        settings = updated
        persistStore()
        if (toast != null) showToast(toast)
    }

    fun toggleCaptureLogs(on: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            NativeBridge.setLogEnabled(on)
            val s = NativeBridge.getStatusJson()
            withContext(Dispatchers.Main) { parseStatus(s) }
        }
    }

    fun clearLogs() {
        logs = emptyList()
        viewModelScope.launch(Dispatchers.IO) { NativeBridge.clearLogs() }
    }

    fun resetStats() {
        viewModelScope.launch(Dispatchers.IO) {
            NativeBridge.resetStats()
            val s = NativeBridge.getStatusJson()
            withContext(Dispatchers.Main) {
                parseStatus(s)
                showToast("Statistics reset")
            }
        }
    }

    fun flushCaches() {
        viewModelScope.launch(Dispatchers.IO) {
            val res = JSONObject(NativeBridge.flushCaches())
            withContext(Dispatchers.Main) { showToast(res.optString("message", "Caches flushed")) }
        }
    }

    fun runLookup(domain: String, qtype: Int) {
        if (domain.isBlank()) return
        busy = true
        viewModelScope.launch(Dispatchers.IO) {
            val o = JSONObject(NativeBridge.lookupDomain(domain.trim(), qtype))
            val txt = if (o.optBoolean("ok", false)) {
                val arr = o.optJSONArray("answers") ?: JSONArray()
                val ans = (0 until arr.length()).joinToString(", ") { arr.optString(it) }
                "[${o.optString("route")} · ${o.optString("status")} · ${o.optInt("elapsed_ms")}ms] -> $ans"
            } else {
                "Error: ${o.optString("error")}"
            }
            withContext(Dispatchers.Main) {
                busy = false
                lookupResult = txt
            }
        }
    }

    fun runLineQuality() {
        busy = true
        viewModelScope.launch(Dispatchers.IO) {
            val o = JSONObject(NativeBridge.runLineQualityDiag())
            val txt = "Net: ${o.optString("internet")} | Visible DNS: ${o.optString("resolver")}"
            withContext(Dispatchers.Main) {
                busy = false
                diagResult = txt
            }
        }
    }

    fun detectEcsSubnet() {
        showToast("Detecting ISP /24 subnet...")
        viewModelScope.launch(Dispatchers.IO) {
            val o = JSONObject(NativeBridge.detectEcsSubnet())
            withContext(Dispatchers.Main) {
                if (o.optBoolean("ok", false)) {
                    val cidr = o.optString("cidr")
                    updateSettings(settings.copy(ecsSubnet = cidr), "Detected ECS: $cidr")
                } else {
                    showToast(o.optString("error", "Detection failed"))
                }
            }
        }
    }

    fun loadInstalledApps() {
        if (installedApps.isNotEmpty()) return
        viewModelScope.launch(Dispatchers.IO) {
            val pm = ctx.packageManager
            val queryIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            val resolved = pm.queryIntentActivities(queryIntent, PackageManager.MATCH_ALL)
            val list = resolved
                .mapNotNull { info ->
                    val pkg = info.activityInfo?.packageName ?: return@mapNotNull null
                    if (pkg == ctx.packageName) return@mapNotNull null
                    val lbl = info.loadLabel(pm)?.toString() ?: pkg
                    InstalledAppItem(lbl, pkg)
                }
                .distinctBy { it.packageName }
                .sortedBy { it.label.lowercase() }
            withContext(Dispatchers.Main) { installedApps = list }
        }
    }

    fun toggleBypassApp(pkg: String) {
        val next = bypassApps.toMutableSet()
        if (!next.add(pkg)) next.remove(pkg)
        bypassApps = next
        EnginePreferences.setBypassApps(ctx, next)
        if (status.running && useVpnService) {
            startEngine(selectedProfile)
        }
    }

    fun exportHostRulesBulk(): String = NativeBridge.exportHostRulesBulk()

    fun saveHostRulesBulk(rawText: String, onSuccess: () -> Unit) {
        viewModelScope.launch(Dispatchers.IO) {
            val res = JSONObject(NativeBridge.saveHostRulesBulk(rawText))
            val fresh = NativeBridge.getStoreJson()
            withContext(Dispatchers.Main) {
                if (res.optBoolean("ok", false)) {
                    parseStore(fresh)
                    onSuccess()
                    showToast("Saved ${res.optInt("count")} Split-DNS rules")
                } else {
                    showToast(res.optString("error", "Invalid rule syntax"))
                }
            }
        }
    }

    fun exportBackup(): String = NativeBridge.exportBackupJson()

    fun importBackup(raw: String) {
        viewModelScope.launch(Dispatchers.IO) {
            val res = JSONObject(NativeBridge.importBackupJson(raw))
            val fresh = NativeBridge.getStoreJson()
            withContext(Dispatchers.Main) {
                if (res.optBoolean("ok", false)) {
                    parseStore(fresh)
                    val enabledGroups = ruleGroups.filter { it.enabled && it.sourceUrl.isNotBlank() }
                    if (enabledGroups.isEmpty()) {
                        showToast("Portable backup restored")
                    } else {
                        syncGroupsSequentially(enabledGroups, "Backup restored")
                    }
                } else {
                    showToast(res.optString("error", "Restore failed"))
                }
            }
        }
    }

    private fun syncGroupsSequentially(groups: List<RuleGroupDto>, toastPrefix: String) {
        if (groups.isEmpty()) return
        busy = true
        showToast("$toastPrefix · syncing ${groups.size} list(s)...")
        viewModelScope.launch(Dispatchers.IO) {
            var synced = 0
            groups.forEach { g ->
                val res = JSONObject(
                    NativeBridge.fetchBlocklist(g.id, g.name, g.sourceUrl, g.actionJson().toString())
                )
                if (res.optBoolean("ok", false)) synced += 1
            }
            val fresh = NativeBridge.getStoreJson()
            withContext(Dispatchers.Main) {
                busy = false
                parseStore(fresh)
                showToast("Synced $synced of ${groups.size} list(s)")
            }
        }
    }

    fun checkForUpdates() {
        busy = true
        updateInfoText = "Checking GitHub Releases..."
        val abi = android.os.Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a"
        viewModelScope.launch(Dispatchers.IO) {
            val res = JSONObject(NativeBridge.checkLatestRelease(abi))
            withContext(Dispatchers.Main) {
                busy = false
                if (!res.optBoolean("ok", false)) {
                    updateInfoText = res.optString("error", "Update check failed")
                } else if (res.optBoolean("available", false)) {
                    val ver = res.optString("version")
                    updateVersion = ver
                    updateDownloadUrl = res.optString("download_url")
                    updateInfoText = "New release v$ver is available!"
                } else {
                    updateVersion = null
                    updateDownloadUrl = null
                    updateInfoText = "You are on the latest version (v${res.optString("current", appVersionName())})."
                }
            }
        }
    }
}