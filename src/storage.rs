use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::domain::profile::NetworkProfile;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoSwitchRule {
    pub ssid: String,
    pub profile_name: String,
    pub enabled: bool,
}

impl Default for AutoSwitchRule {
    fn default() -> Self {
        Self {
            ssid: String::new(),
            profile_name: String::new(),
            enabled: true,
        }
    }
}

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

fn default_scale() -> f32 {
    1.08
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub rollback_confirm_secs: u64,
    pub theme: ThemePreset,
    #[serde(default = "default_scale")]
    pub ui_scale: f32,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    pub auto_switch_rules: Vec<AutoSwitchRule>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            rollback_confirm_secs: 15,
            theme: ThemePreset::Obsidian,
            ui_scale: default_scale(),
            auto_check_updates: true,
            auto_switch_rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ProfileStore {
    pub profiles: Vec<NetworkProfile>,
    pub settings: AppSettings,
}

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("I/O error accessing config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid JSON in config file: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn default_config_path() -> PathBuf {
    if let Ok(exe_path) = std::env::current_exe()
        && let Some(dir) = exe_path.parent()
    {
        let portable = dir.join("netshift.json");
        if portable.exists() {
            return portable;
        }
    }

    if let Some(appdata) = std::env::var_os("APPDATA") {
        return PathBuf::from(appdata).join("NetShift").join("config.json");
    }

    PathBuf::from("netshift_config.json")
}

pub fn load_store(path: &Path) -> Result<ProfileStore, StorageError> {
    if !path.exists() {
        return Ok(ProfileStore::default());
    }
    let raw = fs::read_to_string(path)?;
    Ok(serde_json::from_str(&raw)?)
}

pub fn save_store(path: &Path, store: &ProfileStore) -> Result<(), StorageError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let json = serde_json::to_string_pretty(store)?;
    let tmp_path = path.with_extension("json.tmp");
    fs::write(&tmp_path, json)?;
    fs::rename(&tmp_path, path)?;
    Ok(())
}