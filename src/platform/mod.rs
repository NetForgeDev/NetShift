pub mod ipc_proto;

#[cfg(unix)]
pub mod unix_ipc;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod unix_monitor;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "linux")]
pub use linux as os;
#[cfg(target_os = "macos")]
pub use macos as os;
#[cfg(windows)]
pub use windows as os;

#[cfg(target_os = "linux")]
pub use linux::LinuxBackend as CurrentBackend;
#[cfg(target_os = "macos")]
pub use macos::MacOsBackend as CurrentBackend;
#[cfg(windows)]
pub use windows::WindowsBackend as CurrentBackend;

use std::net::{Ipv4Addr, Ipv6Addr};

use thiserror::Error;

use crate::domain::matcher::AdapterState;
use crate::domain::profile::{DnsPair, NetworkProfile};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServiceStatusInfo {
    pub installed: bool,
    pub running: bool,
}

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("Administrator / root privileges are required for this operation")]
    ElevationRequired,
    #[error("Network adapter not found: {0}")]
    AdapterNotFound(String),
    #[error("OS API '{context}' failed with error code {code}")]
    Win32 { context: &'static str, code: u32 },
    #[error("Command '{command}' failed: {details}")]
    CommandFailed { command: String, details: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterSnapshot {
    pub adapter_name: String,
    pub previous_state: AdapterState,
}

/// Shared emergency recovery flow across Windows, Linux, and macOS backends.
pub fn restore_emergency_or_reset_with<F, G>(
    config_path: &std::path::Path,
    recorded_adapter: Option<&str>,
    restore_fn: F,
    reset_dangling_fn: G,
) where
    F: FnOnce(&AdapterSnapshot) -> Result<(), PlatformError>,
    G: FnOnce(Option<&str>),
{
    if let Some(em) = crate::storage::load_emergency_snapshot(config_path) {
        let snap = AdapterSnapshot {
            adapter_name: em.adapter_name,
            previous_state: em.previous_state,
        };
        let _ = restore_fn(&snap);
        crate::storage::clear_emergency_snapshot(config_path);
    }
    reset_dangling_fn(recorded_adapter);
}

pub trait NetworkBackend: Send + Sync {
    fn is_elevated(&self) -> bool;
    fn list_adapters(&self) -> Result<Vec<AdapterState>, PlatformError>;
    fn default_active_adapter(&self) -> Result<Option<String>, PlatformError>;
    fn apply_profile(
        &self,
        profile: &NetworkProfile,
        target_adapter: &str,
        skip_dns: bool,
    ) -> Result<(), PlatformError>;
    fn apply_dns(
        &self,
        target_adapter: &str,
        dns4: DnsPair<Ipv4Addr>,
        dns6: DnsPair<Ipv6Addr>,
    ) -> Result<(), PlatformError>;
    fn reset_adapter(
        &self,
        target_adapter: &str,
        reset_ip: bool,
        reset_dns: bool,
    ) -> Result<(), PlatformError>;
    fn restore_snapshot(&self, snapshot: &AdapterSnapshot) -> Result<(), PlatformError>;
    fn set_default_internet_metric(&self, adapter: Option<&str>) -> Result<(), PlatformError>;
    fn renew_dhcp_lease(&self, target_adapter: &str) -> Result<(), PlatformError>;
    fn flush_dns_cache(&self) -> Result<(), PlatformError>;
}
