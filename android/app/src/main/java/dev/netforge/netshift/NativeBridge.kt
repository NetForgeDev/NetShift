package dev.netforge.netshift

object NativeBridge {
    init {
        System.loadLibrary("netshift_android")
    }

    external fun init(dataDir: String): String
    external fun startLocalListener(profileName: String, port: Int, hasIpv6: Boolean): String
    external fun attachTunFd(tunFd: Int): String
    external fun detachTunFd(): String
    external fun stopEngine(): String
    external fun reloadConfig(): String
    external fun onNetworkChange(hasIpv6: Boolean): String
    external fun getStatusJson(): String
    external fun getLogsJson(): String
    external fun setLogEnabled(enabled: Boolean): String
    external fun clearLogs(): String
    external fun resetStats(): String
    external fun flushCaches(): String
    external fun getStoreJson(): String
    external fun saveStoreJson(rawJson: String): String
    external fun getProfileUsageJson(): String
    external fun getEndpointSuggestions(kind: String, secondary: Boolean, query: String): String
    external fun fetchBlocklist(
        groupId: String,
        name: String,
        sourceUrl: String,
        actionJson: String
    ): String
    external fun deleteBlocklistFile(groupId: String): String
    external fun updateAllBlocklists(): String
    external fun runDueBlocklistUpdates(): String
    external fun testHostMatch(domain: String): String
    external fun lookupDomain(domain: String, qtype: Int): String
    external fun benchmarkProfiles(): String
    external fun detectEcsSubnet(): String
    external fun runLineQualityDiag(): String
    external fun importBackupJson(rawJson: String): String
    external fun exportHostRulesBulk(): String
    external fun saveHostRulesBulk(rawText: String): String
    external fun exportBackupJson(): String
    external fun checkLatestRelease(abi: String): String
}