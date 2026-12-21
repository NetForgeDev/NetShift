pub mod apply;
pub mod extras;
pub mod inspect;
pub mod monitor;
pub mod service;
pub mod tray;

pub use crate::platform::unix_ipc as ipc;

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::domain::matcher::AdapterState;
use crate::domain::profile::{DnsPair, NetworkProfile};
use crate::platform::{AdapterSnapshot, NetworkBackend, PlatformError};

pub struct MacOsBackend;

impl NetworkBackend for MacOsBackend {
    fn is_elevated(&self) -> bool {
        inspect::is_elevated()
    }

    fn list_adapters(&self) -> Result<Vec<AdapterState>, PlatformError> {
        Ok(inspect::list_adapters_with_luids()?
            .into_iter()
            .map(|a| a.state)
            .collect())
    }

    fn default_active_adapter(&self) -> Result<Option<String>, PlatformError> {
        inspect::default_active_adapter()
    }

    fn apply_profile(
        &self,
        profile: &NetworkProfile,
        target_adapter: &str,
        skip_dns: bool,
    ) -> Result<(), PlatformError> {
        apply::apply_profile(profile, target_adapter, skip_dns)
    }

    fn apply_dns(
        &self,
        target_adapter: &str,
        dns4: DnsPair<Ipv4Addr>,
        dns6: DnsPair<Ipv6Addr>,
    ) -> Result<(), PlatformError> {
        apply::apply_dns(target_adapter, dns4, dns6)
    }

    fn reset_adapter(
        &self,
        target_adapter: &str,
        reset_ip: bool,
        reset_dns: bool,
    ) -> Result<(), PlatformError> {
        apply::reset_adapter(target_adapter, reset_ip, reset_dns)
    }

    fn restore_snapshot(&self, snapshot: &AdapterSnapshot) -> Result<(), PlatformError> {
        apply::restore_snapshot(snapshot)
    }

    fn set_default_internet_metric(&self, adapter: Option<&str>) -> Result<(), PlatformError> {
        apply::set_default_internet_metric(adapter)
    }

    fn renew_dhcp_lease(&self, target_adapter: &str) -> Result<(), PlatformError> {
        apply::renew_dhcp_lease(target_adapter)
    }

    fn flush_dns_cache(&self) -> Result<(), PlatformError> {
        apply::flush_dns_cache()
    }
}
