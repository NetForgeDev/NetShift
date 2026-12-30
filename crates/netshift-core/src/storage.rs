use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);
use crate::dns_engine::log::local_hm;
use crate::domain::hosts::{
    CompactBlocklist, GroupAction, domain_hash128, normalize_blocklist_url, parse_blocklist_domains,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::domain::hosts::{HostRule, RuleGroup};
use crate::domain::matcher::AdapterState;
use crate::domain::presets::GLOBAL_DNS_PRESETS;
use crate::domain::profile::{
    AdapterTarget, DnsEndpoint, DnsEndpointKind, IpPriority, NetworkProfile, ProfileMode,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemePreset {
    #[default]
    FluentDark,
    FluentLight,
    Midnight,
    Nord,
    TrueDark,
}

impl ThemePreset {
    pub const ALL: [Self; 5] = [
        Self::FluentDark,
        Self::FluentLight,
        Self::Midnight,
        Self::Nord,
        Self::TrueDark,
    ];

    pub const fn index(self) -> usize {
        match self {
            Self::FluentDark => 0,
            Self::FluentLight => 1,
            Self::Midnight => 2,
            Self::Nord => 3,
            Self::TrueDark => 4,
        }
    }

    pub const fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::FluentLight,
            2 => Self::Midnight,
            3 => Self::Nord,
            4 => Self::TrueDark,
            _ => Self::FluentDark,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::FluentDark => "Fluent Dark",
            Self::FluentLight => "Fluent Light",
            Self::Midnight => "Midnight Blue",
            Self::Nord => "Nord Slate",
            Self::TrueDark => "True Dark",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BackgroundMode {
    #[default]
    TrayWorker,
    WindowsService,
}

impl BackgroundMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::TrayWorker => "Lightweight Tray Worker (~4 MB RAM)",
            Self::WindowsService => "Windows Service (Headless Background)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct LearnedHistory {
    pub subnets: Vec<String>,
    pub gateways: Vec<String>,
    pub dns4: Vec<String>,
    pub dns6: Vec<String>,
    pub doh_urls: Vec<String>,
    pub dot_hosts: Vec<String>,
    pub proxies: Vec<String>,
}

fn push_unique(list: &mut Vec<String>, val: String) {
    let clean = val.trim().to_string();
    if clean.is_empty() {
        return;
    }
    list.retain(|x| !x.eq_ignore_ascii_case(&clean));
    list.insert(0, clean);
    list.truncate(12);
}

impl LearnedHistory {
    pub fn learn_from(&mut self, p: &NetworkProfile) {
        if let Some(m) = p.ipv4.subnet_mask {
            push_unique(&mut self.subnets, m.to_string());
        }
        if let Some(g) = p.ipv4.gateway {
            push_unique(&mut self.gateways, g.to_string());
        }
        for ep in &p.dns_list {
            match ep.kind {
                DnsEndpointKind::Plain => {
                    for val in [&ep.target, &ep.secondary] {
                        if !val.trim().is_empty() {
                            if val.contains(':') {
                                push_unique(&mut self.dns6, val.clone());
                            } else {
                                push_unique(&mut self.dns4, val.clone());
                            }
                        }
                    }
                }
                DnsEndpointKind::DoH => push_unique(&mut self.doh_urls, ep.target.clone()),
                DnsEndpointKind::DoT | DnsEndpointKind::DoQ => {
                    push_unique(&mut self.dot_hosts, ep.target.clone())
                }
                DnsEndpointKind::Proxy => push_unique(&mut self.proxies, ep.target.clone()),
            }
        }
    }

    pub fn endpoint_suggestions(
        &self,
        kind: DnsEndpointKind,
        secondary: bool,
        query: &str,
    ) -> Vec<String> {
        let (learned_slice, defaults): (&[String], &[&str]) = if secondary {
            match kind {
                DnsEndpointKind::Proxy => (
                    &self.doh_urls,
                    &[
                        "https://1.1.1.1/dns-query",
                        "https://cloudflare-dns.com/dns-query",
                        "8.8.8.8",
                        "1.1.1.1",
                    ],
                ),
                DnsEndpointKind::DoH | DnsEndpointKind::DoT | DnsEndpointKind::DoQ => (
                    &self.dns4,
                    &["1.1.1.1", "8.8.8.8", "9.9.9.9", "94.140.14.14"],
                ),
                DnsEndpointKind::Plain => (
                    &self.dns6,
                    &[
                        "2606:4700:4700::1111",
                        "2606:4700:4700::1001",
                        "2001:4860:4860::8888",
                        "2620:fe::fe",
                    ],
                ),
            }
        } else {
            match kind {
                DnsEndpointKind::Plain => (
                    &self.dns4,
                    &[
                        "1.1.1.1",
                        "1.0.0.1",
                        "8.8.8.8",
                        "8.8.4.4",
                        "9.9.9.9",
                        "94.140.14.14",
                    ],
                ),
                DnsEndpointKind::DoH => (
                    &self.doh_urls,
                    &[
                        "https://cloudflare-dns.com/dns-query",
                        "https://dns.google/dns-query",
                        "https://dns.quad9.net/dns-query",
                        "https://dns.adguard-dns.com/dns-query",
                    ],
                ),
                DnsEndpointKind::DoT | DnsEndpointKind::DoQ => (
                    &self.dot_hosts,
                    &[
                        "one.one.one.one:853",
                        "dns.google:853",
                        "dns.quad9.net:853",
                        "dns.adguard-dns.com:853",
                    ],
                ),
                DnsEndpointKind::Proxy => (
                    &self.proxies,
                    &[
                        "socks5://127.0.0.1:10808",
                        "socks5://127.0.0.1:2080",
                        "socks5://127.0.0.1:3080",
                        "http://127.0.0.1:10809",
                    ],
                ),
            }
        };

        let q = query.trim().to_ascii_lowercase();
        let mut out = Vec::new();
        for item in learned_slice
            .iter()
            .map(String::as_str)
            .chain(defaults.iter().copied())
        {
            if (q.is_empty() || item.to_ascii_lowercase().contains(&q))
                && !out.iter().any(|x: &String| x.eq_ignore_ascii_case(item))
            {
                out.push(item.to_string());
                if out.len() >= 6 {
                    break;
                }
            }
        }
        out
    }
}

fn default_scale() -> f32 {
    1.0
}
fn default_true() -> bool {
    true
}
fn default_local_ip() -> String {
    "127.53.53.1".into()
}
fn default_rollback_secs() -> u64 {
    15
}
fn default_blocklist_hours() -> u64 {
    24
}
fn default_max_log_entries() -> usize {
    250
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    #[serde(default = "default_rollback_secs")]
    pub rollback_confirm_secs: u64,
    pub theme: ThemePreset,
    #[serde(default = "default_scale")]
    pub ui_scale: f32,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    pub background_mode: BackgroundMode,
    pub start_with_windows: bool,
    #[serde(default = "default_local_ip")]
    pub local_dns_ip: String,
    #[serde(default)]
    pub poison_ips: Vec<String>,
    #[serde(default)]
    pub optimize_fastest_ip: bool,
    #[serde(default)]
    pub fallback_profile: Option<String>,
    #[serde(default)]
    pub app_proxy: String,
    #[serde(default)]
    pub allow_lan_dns: bool,
    #[serde(default = "default_blocklist_hours")]
    pub blocklist_auto_update_hours: u64,
    #[serde(default)]
    pub last_blocklist_auto_update_epoch: u64,
    #[serde(default = "default_max_log_entries")]
    pub max_log_entries: usize,
    #[serde(default = "default_true")]
    pub split_dns_enabled: bool,
    #[serde(default = "default_true")]
    pub adblock_enabled: bool,
    #[serde(default = "default_true")]
    pub serve_stale_cache: bool,
    #[serde(default)]
    pub skip_https_svcb: bool,
    #[serde(default)]
    pub ecs_subnet: String,
    #[serde(default)]
    pub ip_priority: IpPriority,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            rollback_confirm_secs: default_rollback_secs(),
            theme: ThemePreset::FluentDark,
            ui_scale: default_scale(),
            auto_check_updates: true,
            background_mode: BackgroundMode::TrayWorker,
            start_with_windows: false,
            local_dns_ip: default_local_ip(),
            poison_ips: Vec::new(),
            optimize_fastest_ip: false,
            fallback_profile: None,
            app_proxy: String::new(),
            allow_lan_dns: false,
            blocklist_auto_update_hours: default_blocklist_hours(),
            last_blocklist_auto_update_epoch: 0,
            max_log_entries: default_max_log_entries(),
            split_dns_enabled: true,
            adblock_enabled: true,
            serve_stale_cache: true,
            skip_https_svcb: false,
            ecs_subnet: String::new(),
            ip_priority: IpPriority::Auto,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ProfileStore {
    pub profiles: Vec<NetworkProfile>,
    pub host_rules: Vec<HostRule>,
    pub rule_groups: Vec<RuleGroup>,
    pub active_local_profile: Option<String>,
    pub active_local_adapter: Option<String>,
    pub last_system_dns: Option<std::net::IpAddr>,
    pub settings: AppSettings,
    pub learned: LearnedHistory,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencySnapshot {
    pub adapter_name: String,
    pub previous_state: AdapterState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PersistedStats {
    pub total_queries: u64,
    pub hosts_hits: u64,
    pub cache_hits: u64,
    pub blocked_hits: u64,
    pub profile_usage: HashMap<String, u64>,
}

pub fn stats_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("stats.json")
}

pub fn load_stats(config_path: &Path) -> PersistedStats {
    let p = stats_path(config_path);
    fs::read_to_string(p)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn atomic_write_bytes(path: &Path, ext: &str, bytes: &[u8]) -> Result<(), StorageError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("{ext}.tmp.{}.{seq}", std::process::id()));
    fs::write(&tmp, bytes)?;
    if let Err(err) = atomic_replace(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(StorageError::Io(err));
    }
    Ok(())
}

pub fn save_stats(config_path: &Path, stats: &PersistedStats) -> Result<(), StorageError> {
    let p = stats_path(config_path);
    let json = serde_json::to_string_pretty(stats)?;
    atomic_write_bytes(&p, "json", json.as_bytes())
}

pub fn record_profile_usage(config_path: &Path, profile_name: &str) {
    let mut stats = load_stats(config_path);
    *stats
        .profile_usage
        .entry(profile_name.to_string())
        .or_insert(0) += 1;
    let _ = save_stats(config_path, &stats);
}

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("I/O error accessing config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid JSON in config file: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn is_portable_mode() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let Some(dir) = exe.parent() else {
        return false;
    };
    dir.join(".portable").exists() || dir.join("netshift.json").exists()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_unix_root() -> bool {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() == 0 }
}

pub fn default_config_path() -> PathBuf {
    if is_portable_mode()
        && let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        return dir.join("netshift.json");
    }
    #[cfg(windows)]
    {
        if let Some(pd) = std::env::var_os("ProgramData") {
            return PathBuf::from(pd).join("NetShift").join("config.json");
        }
    }
    #[cfg(target_os = "macos")]
    {
        let sys_cfg = PathBuf::from("/Library/Application Support/NetShift/config.json");
        if sys_cfg.exists() || is_unix_root() {
            return sys_cfg;
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("NetShift")
                .join("config.json");
        }
    }
    #[cfg(target_os = "linux")]
    {
        let sys_cfg = PathBuf::from("/var/lib/netshift/config.json");
        if sys_cfg.exists() || is_unix_root() {
            return sys_cfg;
        }
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            return PathBuf::from(xdg).join("netshift").join("config.json");
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join(".config")
                .join("netshift")
                .join("config.json");
        }
    }
    PathBuf::from("netshift_config.json")
}

pub fn emergency_snapshot_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("emergency_snapshot.json")
}

pub fn load_store(path: &Path) -> Result<ProfileStore, StorageError> {
    if !path.exists() {
        #[cfg(windows)]
        if !is_portable_mode()
            && let Some(ad) = std::env::var_os("APPDATA")
        {
            let legacy = PathBuf::from(ad).join("NetShift").join("config.json");
            if legacy.exists() {
                let raw = fs::read_to_string(legacy)?;
                let mut val: serde_json::Value = serde_json::from_str(&raw)?;
                migrate_legacy_json(&mut val);
                let store: ProfileStore = serde_json::from_value(val)?;
                let _ = save_store(path, &store);
                return Ok(store);
            }
        }
        return Ok(ProfileStore::default());
    }
    let raw = fs::read_to_string(path)?;
    let mut val: serde_json::Value = serde_json::from_str(&raw)?;
    migrate_legacy_json(&mut val);
    Ok(serde_json::from_value(val)?)
}

pub fn migrate_legacy_json(root: &mut serde_json::Value) {
    if let Some(st) = root.get_mut("settings").and_then(|s| s.as_object_mut()) {
        let gui = st
            .remove("start_gui_with_windows")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let svc = st
            .remove("start_service_with_windows")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !st.contains_key("start_with_windows") && (gui || svc) {
            st.insert("start_with_windows".into(), serde_json::Value::Bool(true));
        }
        if let Some(theme) = st.get("theme").and_then(|v| v.as_str()) {
            let mapped = match theme {
                "obsidian" => Some("fluent_dark"),
                "daylight" => Some("fluent_light"),
                _ => None,
            };
            if let Some(m) = mapped {
                st.insert("theme".into(), serde_json::Value::String(m.into()));
            }
        }
        if let Some(bg) = st.get("background_mode").and_then(|v| v.as_str())
            && bg == "tray_when_engine_active"
        {
            st.insert(
                "background_mode".into(),
                serde_json::Value::String("tray_worker".into()),
            );
        }
    }

    let Some(arr) = root.get_mut("profiles").and_then(|p| p.as_array_mut()) else {
        return;
    };
    for prof in arr {
        let Some(obj) = prof.as_object_mut() else {
            continue;
        };
        if obj.contains_key("dns_list") {
            continue;
        }
        let mut list = Vec::new();
        if let Some(tr) = obj.get("transport").and_then(|t| t.as_object()) {
            let kind = tr.get("kind").and_then(|k| k.as_str()).unwrap_or("plain");
            let boot = obj
                .get("dns4")
                .and_then(|d| d.get("primary"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            match kind {
                "do_h" => {
                    if let Some(u) = tr.get("url").and_then(|v| v.as_str()) {
                        list.push(serde_json::json!({
                            "enabled": true, "kind": "do_h", "target": u, "secondary": boot
                        }));
                    }
                }
                "do_t" | "do_q" => {
                    if let Some(h) = tr.get("host").and_then(|v| v.as_str()) {
                        let port = tr.get("port").and_then(|v| v.as_u64()).unwrap_or(853);
                        list.push(serde_json::json!({
                            "enabled": true, "kind": kind, "target": format!("{h}:{port}"), "secondary": boot
                        }));
                    }
                }
                "proxy" => {
                    if let Some(p) = tr.get("proxy_url").and_then(|v| v.as_str()) {
                        let up = tr.get("upstream").and_then(|v| v.as_str()).unwrap_or("");
                        list.push(serde_json::json!({
                            "enabled": true, "kind": "proxy", "target": p, "secondary": up
                        }));
                    }
                }
                _ => {}
            }
        }
        for key in ["dns4", "dns6"] {
            if let Some(pair) = obj.get(key) {
                for slot in ["primary", "secondary"] {
                    if let Some(ip) = pair.get(slot).and_then(|v| v.as_str()) {
                        list.push(serde_json::json!({
                            "enabled": true, "kind": "plain", "target": ip, "secondary": ""
                        }));
                    }
                }
            }
        }
        obj.insert("dns_list".into(), serde_json::Value::Array(list));
    }
}

fn atomic_replace(tmp_path: &Path, dst_path: &Path) -> Result<(), std::io::Error> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };
        use windows::core::PCWSTR;

        let src: Vec<u16> = tmp_path.as_os_str().encode_wide().chain(Some(0)).collect();
        let dst: Vec<u16> = dst_path.as_os_str().encode_wide().chain(Some(0)).collect();
        for attempt in 0..3 {
            let res = unsafe {
                MoveFileExW(
                    PCWSTR(src.as_ptr()),
                    PCWSTR(dst.as_ptr()),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
            };
            if res.is_ok() {
                return Ok(());
            }
            if attempt < 2 {
                std::thread::sleep(std::time::Duration::from_millis(25));
            } else {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(tmp_path, dst_path)
    }
}

pub fn save_store(path: &Path, store: &ProfileStore) -> Result<(), StorageError> {
    let json = serde_json::to_string_pretty(store)?;
    atomic_write_bytes(path, "json", json.as_bytes())
}

pub fn save_emergency_snapshot(
    config_path: &Path,
    snap: &EmergencySnapshot,
) -> Result<(), StorageError> {
    let p = emergency_snapshot_path(config_path);
    if p.exists() {
        return Ok(());
    }
    let json = serde_json::to_string_pretty(snap)?;
    atomic_write_bytes(&p, "json", json.as_bytes())
}

pub fn load_emergency_snapshot(config_path: &Path) -> Option<EmergencySnapshot> {
    let p = emergency_snapshot_path(config_path);
    let raw = fs::read_to_string(p).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn clear_emergency_snapshot(config_path: &Path) {
    let _ = fs::remove_file(emergency_snapshot_path(config_path));
}

pub fn import_global_presets(store: &mut ProfileStore) -> usize {
    let mut added = 0;
    for preset in GLOBAL_DNS_PRESETS {
        if store
            .profiles
            .iter()
            .any(|p| p.name.eq_ignore_ascii_case(preset.name))
        {
            continue;
        }
        let (v4s, v6s) = (preset.dns4.servers(), preset.dns6.servers());
        let dns_list: Vec<DnsEndpoint> = (0..v4s.len().max(v6s.len()))
            .map(|i| DnsEndpoint {
                enabled: true,
                kind: DnsEndpointKind::Plain,
                target: v4s.get(i).map_or_else(String::new, ToString::to_string),
                secondary: v6s.get(i).map_or_else(String::new, ToString::to_string),
            })
            .collect();
        store.profiles.push(NetworkProfile {
            name: preset.name.into(),
            target: AdapterTarget::Auto,
            mode: ProfileMode::DnsOnly,
            dns_list,
            ..Default::default()
        });
        added += 1;
    }
    added
}

pub fn export_profile_json(profile: &NetworkProfile) -> Result<String, StorageError> {
    Ok(serde_json::to_string_pretty(profile)?)
}

pub fn import_profile_json(raw: &str) -> Result<NetworkProfile, String> {
    let parsed: NetworkProfile =
        serde_json::from_str(raw).map_err(|e| format!("Invalid JSON: {e}"))?;
    let normalized = parsed.normalized();
    normalized.validate().map_err(|e| e.to_string())?;
    Ok(normalized)
}

pub const fn current_os_tag() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "android") {
        "android"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

/// Parses a semver tag like `v2.9.2` or `2.9.2-rc1` into `(major, minor, patch)`.
pub fn parse_semver(raw: &str) -> (u64, u64, u64) {
    let clean = raw.trim().trim_start_matches(['v', 'V']);
    let mut parts = clean
        .split('.')
        .filter_map(|p| p.split('-').next()?.parse::<u64>().ok());
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

/// Serializes a clean, cross-OS portable backup JSON (stripping transient runtime bindings).
pub fn export_backup_json(store: &ProfileStore) -> Result<String, StorageError> {
    let mut clean = store.clone();
    clean.active_local_profile = None;
    clean.active_local_adapter = None;
    clean.last_system_dns = None;
    let mut val = serde_json::to_value(&clean)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "backup_platform".into(),
            serde_json::Value::String(current_os_tag().into()),
        );
    }
    Ok(serde_json::to_string_pretty(&val)?)
}

/// Parses a NetShift backup JSON exported from any OS (Windows/Linux/macOS/Android, including v1.x),
/// remapping incompatible adapter targets to `Auto` when moving between different operating systems.
pub fn parse_portable_backup(
    raw: &str,
    available_adapters: &[String],
) -> Result<ProfileStore, String> {
    let mut val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("Invalid JSON: {e}"))?;
    let source_os = val
        .get("backup_platform")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    migrate_legacy_json(&mut val);
    let mut store: ProfileStore =
        serde_json::from_value(val).map_err(|e| format!("Invalid NetShift backup format: {e}"))?;

    store.active_local_profile = None;
    store.active_local_adapter = None;
    store.last_system_dns = None;
    store.settings.last_blocklist_auto_update_epoch = 0;

    let cross_os = source_os
        .as_deref()
        .is_some_and(|src| !src.eq_ignore_ascii_case(current_os_tag()));

    for p in &mut store.profiles {
        if let AdapterTarget::Named(name) = &p.target
            && (cross_os
                || (!available_adapters.is_empty()
                    && !available_adapters
                        .iter()
                        .any(|a| a.eq_ignore_ascii_case(name))))
        {
            p.target = AdapterTarget::Auto;
        }
        p.dns_list.iter_mut().for_each(|ep| {
            ep.target = ep.target.trim().to_string();
            ep.secondary = ep.secondary.trim().to_string();
        });
    }
    Ok(store)
}

/// Single shared blocklist downloader, parser, and disk cache writer across Desktop & Android.
pub fn fetch_and_store_blocklist(
    config_path: &Path,
    group_id: &str,
    source_url: &str,
    proxy_url: Option<&str>,
) -> Result<(String, usize, String), String> {
    let effective_url = normalize_blocklist_url(source_url);
    let raw = if effective_url.to_ascii_lowercase().starts_with("http") {
        let agent = build_http_agent(proxy_url, 45)?;
        agent
            .get(effective_url)
            .header("User-Agent", "NetShift/2.6")
            .call()
            .map_err(|e| e.to_string())?
            .body_mut()
            .read_to_string()
            .map_err(|e| e.to_string())?
    } else {
        fs::read_to_string(effective_url).map_err(|e| e.to_string())?
    };
    let domains = parse_blocklist_domains(&raw);
    let count = domains.len();
    save_blocklist_domains(config_path, group_id, &domains).map_err(|e| e.to_string())?;
    Ok((effective_url.to_string(), count, local_hm()))
}

fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Refreshes all (or only enabled) subscribed blocklists/routing lists and updates config.json.
/// Returns `(updated_count, total_attempted)`.
pub fn update_all_blocklists(
    config_path: &Path,
    enabled_only: bool,
) -> Result<(usize, usize), String> {
    let snapshot = load_store(config_path).map_err(|e| e.to_string())?;
    let proxy = (!snapshot.settings.app_proxy.trim().is_empty())
        .then(|| snapshot.settings.app_proxy.clone());
    let mut results = Vec::new();
    let mut attempted = 0usize;

    for g in &snapshot.rule_groups {
        if enabled_only && !g.enabled {
            continue;
        }
        if g.source_url.trim().is_empty() {
            continue;
        }
        attempted += 1;
        let gid = if g.id.is_empty() {
            sanitize_group_id(&g.name)
        } else {
            g.id.clone()
        };
        if let Ok((url, count, stamp)) =
            fetch_and_store_blocklist(config_path, &gid, &g.source_url, proxy.as_deref())
        {
            results.push((gid, g.name.clone(), url, count, stamp));
        }
    }

    let updated = results.len();
    // Re-read fresh config so edits made during downloads are preserved; only bump epoch on success
    if attempted == 0 || updated > 0 {
        let mut latest = load_store(config_path).unwrap_or(snapshot);
        for (gid, gname, url, count, stamp) in results {
            if let Some(g) = latest
                .rule_groups
                .iter_mut()
                .find(|x| x.id == gid || (x.id.is_empty() && x.name == gname))
            {
                g.id = gid;
                g.source_url = url;
                g.rule_count = count;
                g.last_updated = stamp;
                g.rules.clear();
            }
        }
        latest.settings.last_blocklist_auto_update_epoch = now_epoch_secs();
        let _ = save_store(config_path, &latest);
    }
    Ok((updated, attempted))
}

/// Shared scheduled auto-updater used by both Desktop (`engine_host`) and Android (`netshift-android`).
pub fn run_due_blocklist_updates(config_path: &Path) -> bool {
    let Ok(store) = load_store(config_path) else {
        return false;
    };
    let interval_hrs = store.settings.blocklist_auto_update_hours;
    if interval_hrs == 0 || store.rule_groups.is_empty() {
        return false;
    }
    let now = now_epoch_secs();
    if now.saturating_sub(store.settings.last_blocklist_auto_update_epoch) < interval_hrs * 3600 {
        return false;
    }
    update_all_blocklists(config_path, true).is_ok_and(|(updated, _)| updated > 0)
}

fn normalize_proxy_url(raw: &str) -> String {
    let trimmed = raw.trim().replace("://localhost:", "://127.0.0.1:");
    if let Some(rest) = trimmed.strip_prefix("socks5://") {
        format!("socks5h://{rest}")
    } else {
        trimmed
    }
}

pub fn build_http_agent(proxy_url: Option<&str>, timeout_secs: u64) -> Result<ureq::Agent, String> {
    let mut cfg =
        ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(timeout_secs)));
    if let Some(raw) = proxy_url
        && !raw.trim().is_empty()
    {
        let norm = normalize_proxy_url(raw);
        let proxy = ureq::Proxy::new(&norm).map_err(|e| format!("Invalid proxy URL: {e}"))?;
        cfg = cfg.proxy(Some(proxy));
    }
    Ok(cfg.build().into())
}

pub fn blocklists_dir(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .map_or_else(|| PathBuf::from("blocklists"), |p| p.join("blocklists"))
}

pub fn sanitize_group_id(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() {
        "custom_list".into()
    } else {
        clean
    }
}

pub fn blocklist_file_path(config_path: &Path, id: &str) -> PathBuf {
    blocklists_dir(config_path).join(format!("{}.txt", sanitize_group_id(id)))
}

pub fn save_blocklist_domains(
    config_path: &Path,
    id: &str,
    domains: &[String],
) -> Result<(), StorageError> {
    let path = blocklist_file_path(config_path, id);
    atomic_write_bytes(&path, "txt", domains.join("\n").as_bytes())
}

pub fn delete_blocklist_file(config_path: &Path, id: &str) {
    let _ = fs::remove_file(blocklist_file_path(config_path, id));
}

fn load_group_hashes(config_path: &Path, g: &RuleGroup, out: &mut Vec<u128>) {
    if !g.id.is_empty() {
        let p = blocklist_file_path(config_path, &g.id);
        if let Ok(raw) = fs::read_to_string(p) {
            for line in raw.lines() {
                let t = line.trim();
                if !t.is_empty() {
                    out.push(domain_hash128(t));
                }
            }
        }
    }
    for r in &g.rules {
        if r.enabled {
            let d = r
                .pattern
                .trim_start_matches("**.")
                .trim_start_matches("*.")
                .trim();
            if !d.is_empty() {
                out.push(domain_hash128(d));
            }
        }
    }
}

pub fn load_all_enabled_blocked_domains(
    config_path: &Path,
    groups: &[RuleGroup],
) -> CompactBlocklist {
    let est: usize = groups
        .iter()
        .filter(|g| g.enabled && matches!(g.action, GroupAction::Block))
        .map(|g| g.rule_count.max(g.rules.len()))
        .sum();
    let mut hashes = Vec::with_capacity(est);
    for g in groups
        .iter()
        .filter(|g| g.enabled && matches!(g.action, GroupAction::Block))
    {
        load_group_hashes(config_path, g, &mut hashes);
    }
    CompactBlocklist::from_hashes(hashes)
}

pub fn load_enabled_routing_groups(
    config_path: &Path,
    groups: &[RuleGroup],
) -> Vec<(GroupAction, CompactBlocklist)> {
    let mut out = Vec::new();
    for g in groups
        .iter()
        .filter(|g| g.enabled && !matches!(g.action, GroupAction::Block))
    {
        let mut hashes = Vec::with_capacity(g.rule_count.max(g.rules.len()));
        load_group_hashes(config_path, g, &mut hashes);
        let list = CompactBlocklist::from_hashes(hashes);
        if !list.is_empty() {
            out.push((g.action.clone(), list));
        }
    }
    out
}
