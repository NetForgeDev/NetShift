use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct EngineStatusDto {
    pub host_mode: String,
    pub running: bool,
    pub bound_ip: String,
    pub lan_ips: Vec<String>,
    pub active_profile: Option<String>,
    pub active_adapter: Option<String>,
    pub queries: u64,
    pub hosts_hits: u64,
    pub cache_hits: u64,
    pub blocked_hits: u64,
    pub log_enabled: bool,
    pub uptime_secs: u64,
    #[serde(default)]
    pub ipv6_reachable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsLogDto {
    pub time: String,
    pub domain: String,
    pub qtype: String,
    pub route: String,
    pub status: String,
    pub elapsed_ms: u32,
    pub answer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LookupResultDto {
    pub domain: String,
    pub qtype: String,
    pub route: String,
    pub status: String,
    pub elapsed_ms: u32,
    pub answers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    GetStatus,
    GetLogs,
    SetLogEnabled {
        enabled: bool,
    },
    ClearLogs,
    ReloadConfig,
    ApplyProfile {
        name: String,
    },
    ResetAdapter {
        adapter: String,
        reset_ip: bool,
        reset_dns: bool,
    },
    Lookup {
        domain: String,
        qtype: u16,
    },
    FlushDns,
    ResetStats,
    HandoffStop,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "res", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong,
    Status(EngineStatusDto),
    Logs { entries: Vec<DnsLogDto> },
    LookupResult(LookupResultDto),
    Ok { message: String },
    Error { message: String },
}
