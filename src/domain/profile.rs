use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum AdapterTarget { #[default] Auto, Named(String) }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProfileMode { #[default] DnsOnly, StaticIpAndDns }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct IpV4Config { pub address: Option<Ipv4Addr>, pub subnet_mask: Option<Ipv4Addr>, pub gateway: Option<Ipv4Addr> }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct IpV6Config { pub address: Option<Ipv6Addr>, pub prefix_length: Option<u8>, pub gateway: Option<Ipv6Addr> }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsPair<T> { pub primary: Option<T>, pub secondary: Option<T> }

impl<T> Default for DnsPair<T> { fn default() -> Self { Self { primary: None, secondary: None } } }

impl<T: Copy + PartialEq> DnsPair<T> {
    pub fn is_empty(&self) -> bool { self.primary.is_none() && self.secondary.is_none() }
    pub fn servers(&self) -> Vec<T> { [self.primary, self.secondary].into_iter().flatten().collect() }
    pub fn contains(&self, addr: &T) -> bool { self.primary.as_ref() == Some(addr) || self.secondary.as_ref() == Some(addr) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DnsEndpointKind { #[default] Plain, DoH, DoT, DoQ, Proxy }

impl DnsEndpointKind {
    pub fn tag(self) -> &'static str {
        match self { Self::Plain => "PLAIN", Self::DoH => "DoH", Self::DoT => "DoT", Self::DoQ => "DoQ", Self::Proxy => "PROXY" }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsEndpoint {
    pub enabled: bool,
    pub kind: DnsEndpointKind,
    pub target: String,
    pub secondary: String,
}

impl Default for DnsEndpoint {
    fn default() -> Self { Self { enabled: true, kind: DnsEndpointKind::Plain, target: String::new(), secondary: String::new() } }
}

impl DnsEndpoint {
    pub fn plain(ip: IpAddr) -> Self { Self { enabled: true, kind: DnsEndpointKind::Plain, target: ip.to_string(), secondary: String::new() } }

    pub fn validate(&self) -> Result<(), String> {
        let t = self.target.trim();
        match self.kind {
            DnsEndpointKind::Plain => {
                let s = self.secondary.trim();
                if t.is_empty() && s.is_empty() { return Err("Enter at least an IPv4 or IPv6 DNS IP".into()); }
                if !t.is_empty() { t.parse::<IpAddr>().map_err(|_| format!("Invalid IPv4/IP DNS: '{t}'"))?; }
                if !s.is_empty() { s.parse::<IpAddr>().map_err(|_| format!("Invalid IPv6/IP DNS: '{s}'"))?; }
            }
            DnsEndpointKind::DoH => {
                if !t.to_ascii_lowercase().starts_with("https://") || t.len() < 12 { return Err("DoH URL must start with https://".into()); }
                if !self.secondary.trim().is_empty() && self.secondary.trim().parse::<IpAddr>().is_err() { return Err("DoH bootstrap must be a valid IP".into()); }
            }
            DnsEndpointKind::DoT | DnsEndpointKind::DoQ => {
                if t.is_empty() { return Err("DoT/DoQ host cannot be empty".into()); }
                if !self.secondary.trim().is_empty() && self.secondary.trim().parse::<IpAddr>().is_err() { return Err("DoT/DoQ bootstrap must be a valid IP".into()); }
            }
            DnsEndpointKind::Proxy => {
                let low = t.to_ascii_lowercase();
                if !(low.starts_with("socks5://") || low.starts_with("http://") || low.starts_with("https://")) || self.secondary.trim().is_empty() {
                    return Err("Proxy needs socks5:// or http:// URL and upstream DNS".into());
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AutoTrigger { #[default] Manual, OnAdapterConnect { adapter: String }, OnWifiSsid { ssid: String } }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct NetworkProfile {
    pub name: String,
    pub target: AdapterTarget,
    pub mode: ProfileMode,
    pub ipv4: IpV4Config,
    pub ipv6: IpV6Config,
    pub dns_list: Vec<DnsEndpoint>,
    pub use_local_engine: bool,
    pub auto_trigger: AutoTrigger,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProfileValidationError {
    #[error("Profile name cannot be empty")]
    EmptyName,
    #[error("Static IP mode requires at least an IPv4 or IPv6 address")]
    MissingStaticAddress,
    #[error("DNS Only mode requires at least one enabled DNS server (or Local Engine enabled)")]
    MissingDnsServers,
    #[error("Invalid IPv4 subnet mask: {0}")]
    InvalidSubnetMask(Ipv4Addr),
    #[error("Invalid IPv6 prefix length {0} (must be 0..=128)")]
    InvalidPrefixLength(u8),
    #[error("Invalid DNS entry: {0}")]
    InvalidEndpoint(String),
}

impl NetworkProfile {
    pub fn enabled_dns(&self) -> impl Iterator<Item = &DnsEndpoint> { self.dns_list.iter().filter(|e| e.enabled) }

    pub fn plain_dns4(&self) -> DnsPair<Ipv4Addr> {
        let mut ips = self.enabled_dns().filter(|e| e.kind == DnsEndpointKind::Plain)
            .flat_map(|e| [e.target.trim(), e.secondary.trim()])
            .filter_map(|s| s.parse::<Ipv4Addr>().ok());
        DnsPair { primary: ips.next(), secondary: ips.next() }
    }

    pub fn plain_dns6(&self) -> DnsPair<Ipv6Addr> {
        let mut ips = self.enabled_dns().filter(|e| e.kind == DnsEndpointKind::Plain)
            .flat_map(|e| [e.target.trim(), e.secondary.trim()])
            .filter_map(|s| s.parse::<Ipv6Addr>().ok());
        DnsPair { primary: ips.next(), secondary: ips.next() }
    }

    pub fn must_use_local_engine(&self, native_doh: bool) -> bool {
        let mut enabled = self.enabled_dns().peekable();
        if enabled.peek().is_none() { return self.use_local_engine; }
        let items: Vec<_> = self.enabled_dns().collect();
        if items.iter().any(|e| matches!(e.kind, DnsEndpointKind::DoT | DnsEndpointKind::DoQ | DnsEndpointKind::Proxy)) { return true; }
        if items.iter().any(|e| e.kind == DnsEndpointKind::DoH) {
            return !native_doh || items.len() > 2 || items.iter().any(|e| e.kind == DnsEndpointKind::Plain);
        }
        items.iter().filter(|e| e.kind == DnsEndpointKind::Plain && e.target.trim().parse::<Ipv4Addr>().is_ok()).count() > 2
            || items.iter().filter(|e| e.kind == DnsEndpointKind::Plain && e.target.trim().parse::<Ipv6Addr>().is_ok()).count() > 2
    }

    pub fn requires_local_engine(&self, native_doh: bool) -> bool {
        self.use_local_engine || self.must_use_local_engine(native_doh)
    }

    pub fn normalized(mut self) -> Self {
        self.name = self.name.trim().to_string();
        if self.ipv4.address.is_some() && self.ipv4.subnet_mask.is_none() { self.ipv4.subnet_mask = Some(Ipv4Addr::new(255, 255, 255, 0)); }
        if self.ipv6.address.is_some() && self.ipv6.prefix_length.is_none() { self.ipv6.prefix_length = Some(64); }
        self
    }

    pub fn validate(&self) -> Result<(), ProfileValidationError> {
        if self.name.trim().is_empty() { return Err(ProfileValidationError::EmptyName); }
        if let Some(m) = self.ipv4.subnet_mask && mask_to_cidr(m).is_none() { return Err(ProfileValidationError::InvalidSubnetMask(m)); }
        if let Some(p) = self.ipv6.prefix_length && p > 128 { return Err(ProfileValidationError::InvalidPrefixLength(p)); }
        for ep in self.enabled_dns() { ep.validate().map_err(ProfileValidationError::InvalidEndpoint)?; }
        match self.mode {
            ProfileMode::StaticIpAndDns if self.ipv4.address.is_none() && self.ipv6.address.is_none() => return Err(ProfileValidationError::MissingStaticAddress),
            ProfileMode::DnsOnly if self.enabled_dns().next().is_none() && !self.use_local_engine => return Err(ProfileValidationError::MissingDnsServers),
            _ => {}
        }
        Ok(())
    }
}

pub fn mask_to_cidr(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    (bits.leading_ones() + bits.trailing_zeros() == 32).then(|| bits.leading_ones() as u8)
}

pub fn cidr_to_mask(cidr: u8) -> Option<Ipv4Addr> {
    (cidr <= 32).then(|| Ipv4Addr::from(if cidr == 0 { 0 } else { u32::MAX << (32 - cidr) }))
}