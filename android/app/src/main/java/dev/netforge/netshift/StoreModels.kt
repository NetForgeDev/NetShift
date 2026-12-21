package dev.netforge.netshift

import org.json.JSONArray
import org.json.JSONObject

data class DnsEndpointDto(
    val enabled: Boolean = true,
    val kind: String = "plain", // plain | do_h | do_t | do_q | proxy
    val target: String = "",
    val secondary: String = ""
) {
    fun kindTag(): String = when (kind) {
        "do_h" -> "DoH"
        "do_t" -> "DoT"
        "do_q" -> "DoQ"
        "proxy" -> "PROXY"
        else -> "PLAIN"
    }

    fun toJson(): JSONObject = JSONObject().apply {
        put("enabled", enabled)
        put("kind", kind)
        put("target", target)
        put("secondary", secondary)
    }

    companion object {
        fun fromJson(o: JSONObject): DnsEndpointDto = DnsEndpointDto(
            enabled = o.optBoolean("enabled", true),
            kind = o.optString("kind", "plain"),
            target = o.optString("target", ""),
            secondary = o.optString("secondary", "")
        )
    }
}

data class ProfileDto(
    val name: String,
    val strategy: String = "failover", // failover | parallel | load_balance | adaptive
    val useLocalEngine: Boolean = true,
    val pinned: Boolean = false,
    val dnsList: List<DnsEndpointDto> = emptyList(),
    val rawObj: JSONObject? = null
) {
    fun summary(): String {
        val enabled = dnsList.filter { it.enabled }
        if (enabled.isEmpty()) return "Local Hosts / System DNS"
        val head = enabled.take(2).joinToString(" · ") {
            if (it.secondary.isEmpty()) "[${it.kindTag()}] ${it.target}"
            else "[${it.kindTag()}] ${it.target} (${it.secondary})"
        }
        return if (enabled.size > 2) "$head · +${enabled.size - 2} more" else head
    }

    fun strategyLabel(): String = when (strategy) {
        "parallel" -> "PARALLEL"
        "load_balance" -> "LB"
        "adaptive" -> "EWMA"
        else -> "FAILOVER"
    }

    fun toJson(): JSONObject {
        val obj = rawObj?.let { JSONObject(it.toString()) } ?: JSONObject()
        obj.put("name", name)
        obj.put("mode", obj.optString("mode", "dns_only"))
        obj.put("strategy", strategy)
        obj.put("use_local_engine", useLocalEngine)
        obj.put("pinned", pinned)
        val arr = JSONArray()
        dnsList.forEach { arr.put(it.toJson()) }
        obj.put("dns_list", arr)
        return obj
    }

    companion object {
        fun fromJson(o: JSONObject): ProfileDto {
            val eps = mutableListOf<DnsEndpointDto>()
            val arr = o.optJSONArray("dns_list") ?: JSONArray()
            for (i in 0 until arr.length()) {
                eps.add(DnsEndpointDto.fromJson(arr.getJSONObject(i)))
            }
            return ProfileDto(
                name = o.optString("name", ""),
                strategy = o.optString("strategy", "failover"),
                useLocalEngine = o.optBoolean("use_local_engine", false),
                pinned = o.optBoolean("pinned", false),
                dnsList = eps,
                rawObj = o
            )
        }
    }
}

data class HostRuleDto(
    val pattern: String,
    val kind: String, // static_ips | block | forward_dns | forward_proxy | resolve_alias | bypass
    val target: String = "",
    val secondary: String = "",
    val enabled: Boolean = true,
    val note: String = ""
) {
    fun kindTag(): String = when (kind) {
        "static_ips" -> "IP"
        "block" -> "BLOCK"
        "forward_dns" -> "DNS"
        "forward_proxy" -> "PROXY"
        "resolve_alias" -> "ALIAS"
        "prefer_ip" -> "IP-PREF"
        else -> "BYPASS"
    }

    fun summary(): String = when (kind) {
        "block" -> "0.0.0.0 / :: / NXDOMAIN"
        "bypass" -> "Direct System DNS"
        "forward_proxy" -> "$target -> $secondary"
        "resolve_alias" -> "-> $target"
        "prefer_ip" -> when (target) {
            "prefer_v4" -> "Prefer IPv4 (fallback v6)"
            "prefer_v6" -> "Prefer IPv6 (fallback v4)"
            else -> "Auto (v4 / v6)"
        }
        else -> target
    }

    fun toJson(): JSONObject {
        val actionObj = JSONObject().apply {
            put("kind", kind)
            when (kind) {
                "static_ips" -> {
                    val v4 = JSONArray()
                    val v6 = JSONArray()
                    target.split(",", " ", ";").map { it.trim() }.filter { it.isNotEmpty() }.forEach {
                        if (it.contains(":")) v6.put(it) else v4.put(it)
                    }
                    put("ipv4", v4)
                    put("ipv6", v6)
                }
                "forward_dns" -> put("server", target.trim())
                "forward_proxy" -> {
                    put("proxy_url", target.trim())
                    put("upstream", secondary.trim())
                }
                "resolve_alias" -> {
                    val arr = JSONArray()
                    target.split(",", " ", ";", "|").map { it.trim() }.filter { it.isNotEmpty() }.forEach {
                        arr.put(it)
                    }
                    put("targets", arr)
                }
                "prefer_ip" -> put("priority", target.ifBlank { "auto" })
            }
        }
        return JSONObject().apply {
            put("pattern", pattern)
            put("action", actionObj)
            put("enabled", enabled)
            put("note", note)
        }
    }

    companion object {
        fun fromJson(o: JSONObject): HostRuleDto {
            val act = o.optJSONObject("action") ?: JSONObject()
            val kind = act.optString("kind", "bypass")
            var target = ""
            var sec = ""
            when (kind) {
                "static_ips" -> {
                    val ips = mutableListOf<String>()
                    val v4 = act.optJSONArray("ipv4") ?: JSONArray()
                    val v6 = act.optJSONArray("ipv6") ?: JSONArray()
                    for (i in 0 until v4.length()) ips.add(v4.optString(i))
                    for (i in 0 until v6.length()) ips.add(v6.optString(i))
                    target = ips.joinToString(", ")
                }
                "forward_dns" -> target = act.optString("server", "")
                "forward_proxy" -> {
                    target = act.optString("proxy_url", "")
                    sec = act.optString("upstream", "")
                }
                "resolve_alias" -> {
                    val ts = mutableListOf<String>()
                    val arr = act.optJSONArray("targets") ?: JSONArray()
                    for (i in 0 until arr.length()) ts.add(arr.optString(i))
                    target = ts.joinToString(", ")
                }
                "prefer_ip" -> target = act.optString("priority", "prefer_v4")
            }
            return HostRuleDto(
                pattern = o.optString("pattern", ""),
                kind = kind,
                target = target,
                secondary = sec,
                enabled = o.optBoolean("enabled", true),
                note = o.optString("note", "")
            )
        }
    }
}

data class RuleGroupDto(
    val id: String,
    val name: String,
    val enabled: Boolean,
    val actionKind: String,
    val actionTarget: String,
    val actionSecondary: String,
    val sourceUrl: String,
    val ruleCount: Int,
    val lastUpdated: String
) {
    fun actionTag(): String = when (actionKind) {
        "bypass" -> "BYPASS"
        "forward_dns" -> "DNS"
        "forward_proxy" -> "PROXY"
        "resolve_alias" -> "ALIAS"
        else -> "BLOCK"
    }

    fun actionJson(): JSONObject = JSONObject().apply {
        put("kind", actionKind)
        when (actionKind) {
            "forward_dns" -> put("server", actionTarget.trim())
            "forward_proxy" -> {
                put("proxy_url", actionTarget.trim())
                put("upstream", actionSecondary.trim())
            }
            "resolve_alias" -> {
                val arr = JSONArray()
                actionTarget.split(",", " ", ";", "|").map { it.trim() }.filter { it.isNotEmpty() }.forEach {
                    arr.put(it)
                }
                put("targets", arr)
            }
        }
    }

    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("name", name)
        put("enabled", enabled)
        put("action", actionJson())
        put("source_url", sourceUrl)
        put("rule_count", ruleCount)
        put("last_updated", lastUpdated)
    }

    companion object {
        fun fromJson(o: JSONObject): RuleGroupDto {
            val act = o.optJSONObject("action") ?: JSONObject()
            val kind = act.optString("kind", "block")
            var target = ""
            var sec = ""
            when (kind) {
                "forward_dns" -> target = act.optString("server", "")
                "forward_proxy" -> {
                    target = act.optString("proxy_url", "")
                    sec = act.optString("upstream", "")
                }
                "resolve_alias" -> {
                    val ts = mutableListOf<String>()
                    val arr = act.optJSONArray("targets") ?: JSONArray()
                    for (i in 0 until arr.length()) ts.add(arr.optString(i))
                    target = ts.joinToString(", ")
                }
            }
            return RuleGroupDto(
                id = o.optString("id", ""),
                name = o.optString("name", ""),
                enabled = o.optBoolean("enabled", true),
                actionKind = kind,
                actionTarget = target,
                actionSecondary = sec,
                sourceUrl = o.optString("source_url", ""),
                ruleCount = o.optInt("rule_count", 0),
                lastUpdated = o.optString("last_updated", "")
            )
        }
    }
}

data class EngineStatusDto(
    val running: Boolean = false,
    val vpnAttached: Boolean = false,
    val boundAddr: String = "",
    val activeProfile: String? = null,
    val queries: Long = 0,
    val hostsHits: Long = 0,
    val cacheHits: Long = 0,
    val blockedHits: Long = 0,
    val logEnabled: Boolean = false,
    val ipv6Reachable: Boolean = false
)

data class LogEntryDto(
    val time: String,
    val domain: String,
    val qtype: String,
    val route: String,
    val status: String,
    val elapsedMs: Int,
    val answer: String
)

data class CoreSettingsDto(
    val theme: String = "fluent_dark",
    val optimizeFastestIp: Boolean = false,
    val serveStaleCache: Boolean = true,
    val skipHttpsSvcb: Boolean = false,
    val splitDnsEnabled: Boolean = true,
    val adblockEnabled: Boolean = true,
    val ecsSubnet: String = "",
    val ipPriority: String = "auto",
    val appProxy: String = "",
    val poisonIps: List<String> = emptyList(),
    val maxLogEntries: Int = 250,
    val blocklistAutoUpdateHours: Long = 24L
)

data class InstalledAppItem(
    val label: String,
    val packageName: String
)