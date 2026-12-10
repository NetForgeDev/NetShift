use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::domain::hosts::HostRule;
use crate::domain::profile::{DnsTransport, NetworkProfile};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemePreset {
    #[default]
    Obsidian,
    Midnight,
    Nord,
    Daylight,
}

impl std::fmt::Display for ThemePreset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Obsidian => write!(f, "Obsidian Dark"),
            Self::Midnight => write!(f, "Midnight Blue"),
            Self::Nord => write!(f, "Nord Slate"),
            Self::Daylight => write!(f, "Daylight"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BackgroundMode {
    #[default]
    TrayWhenEngineActive,
    WindowsService,
}

impl std::fmt::Display for BackgroundMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TrayWhenEngineActive => write!(f, "System Tray (when Local DNS active)"),
            Self::WindowsService => write!(f, "Windows Service (headless)"),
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
    if clean.is_empty() { return; }
    list.retain(|x| !x.eq_ignore_ascii_case(&clean));
    list.insert(0, clean);
    list.truncate(12);
}

impl LearnedHistory {
    pub fn learn_from(&mut self, p: &NetworkProfile) {
        if let Some(m) = p.ipv4.subnet_mask { push_unique(&mut self.subnets, m.to_string()); }
        if let Some(g) = p.ipv4.gateway { push_unique(&mut self.gateways, g.to_string()); }
        for d in p.dns4.servers() { push_unique(&mut self.dns4, d.to_string()); }
        for d in p.dns6.servers() { push_unique(&mut self.dns6, d.to_string()); }
        match &p.transport {
            DnsTransport::Plain => {}
            DnsTransport::DoH { url } => push_unique(&mut self.doh_urls, url.clone()),
            DnsTransport::DoT { host, port } | DnsTransport::DoQ { host, port } => push_unique(&mut self.dot_hosts, format!("{host}:{port}")),
            DnsTransport::Proxy { proxy_url, .. } => push_unique(&mut self.proxies, proxy_url.clone()),
        }
    }
}

fn default_scale() -> f32 { 1.08 }
fn default_true() -> bool { true }
fn default_local_ip() -> String { "127.53.53.1".into() }

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub rollback_confirm_secs: u64,
    pub theme: ThemePreset,
    #[serde(default = "default_scale")]
    pub ui_scale: f32,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    pub background_mode: BackgroundMode,
    pub start_gui_with_windows: bool,
    pub start_service_with_windows: bool,
    #[serde(default = "default_local_ip")]
    pub local_dns_ip: String,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            rollback_confirm_secs: 15,
            theme: ThemePreset::Obsidian,
            ui_scale: default_scale(),
            auto_check_updates: true,
            background_mode: BackgroundMode::TrayWhenEngineActive,
            start_gui_with_windows: false,
            start_service_with_windows: false,
            local_dns_ip: default_local_ip(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ProfileStore {
    pub profiles: Vec<NetworkProfile>,
    pub host_rules: Vec<HostRule>,
    pub active_local_profile: Option<String>,
    pub active_local_adapter: Option<String>,
    pub settings: AppSettings,
    pub learned: LearnedHistory,
}

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("I/O error accessing config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid JSON in config file: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn is_portable_mode() -> bool {
    let Ok(exe) = std::env::current_exe() else { return false; };
    let Some(dir) = exe.parent() else { return false; };
    dir.join(".portable").exists() || dir.join("netshift.json").exists()
}

pub fn default_config_path() -> PathBuf {
    if is_portable_mode() && let Ok(exe) = std::env::current_exe() && let Some(dir) = exe.parent() {
        return dir.join("netshift.json");
    }
    if let Some(pd) = std::env::var_os("ProgramData") {
        return PathBuf::from(pd).join("NetShift").join("config.json");
    }
    PathBuf::from("netshift_config.json")
}

pub fn load_store(path: &Path) -> Result<ProfileStore, StorageError> {
    if !path.exists() {
        if !is_portable_mode() && let Some(ad) = std::env::var_os("APPDATA") {
            let legacy = PathBuf::from(ad).join("NetShift").join("config.json");
            if legacy.exists() {
                let raw = fs::read_to_string(legacy)?;
                let store: ProfileStore = serde_json::from_str(&raw)?;
                let _ = save_store(path, &store);
                return Ok(store);
            }
        }
        return Ok(ProfileStore::default());
    }
    let raw = fs::read_to_string(path)?;
    Ok(serde_json::from_str(&raw)?)
}

pub fn save_store(path: &Path, store: &ProfileStore) -> Result<(), StorageError> {
    if let Some(parent) = path.parent() && !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(store)?;
    let tmp_path = path.with_extension("json.tmp");
    fs::write(&tmp_path, json)?;
    fs::rename(&tmp_path, path)?;
    Ok(())
}