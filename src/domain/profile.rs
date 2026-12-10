use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum AdapterTarget {
    #[default]
    Auto,
    Named(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProfileMode {
    #[default]
    DnsOnly,
    StaticIpAndDns,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct IpV4Config {
    pub address: Option<Ipv4Addr>,
    pub subnet_mask: Option<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct IpV6Config {
    pub address: Option<Ipv6Addr>,
    pub prefix_length: Option<u8>,
    pub gateway: Option<Ipv6Addr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsPair<T> {
    pub primary: Option<T>,
    pub secondary: Option<T>,
}

impl<T> Default for DnsPair<T> {
    fn default() -> Self {
        Self {
            primary: None,
            secondary: None,
        }
    }
}

impl<T: Copy + PartialEq> DnsPair<T> {
    pub fn is_empty(&self) -> bool {
        self.primary.is_none() && self.secondary.is_none()
    }

    pub fn servers(&self) -> Vec<T> {
        [self.primary, self.secondary].into_iter().flatten().collect()
    }

    pub fn contains(&self, addr: &T) -> bool {
        self.primary.as_ref() == Some(addr) || self.secondary.as_ref() == Some(addr)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct NetworkProfile {
    pub name: String,
    pub target: AdapterTarget,
    pub mode: ProfileMode,
    pub ipv4: IpV4Config,
    pub ipv6: IpV6Config,
    pub dns4: DnsPair<Ipv4Addr>,
    pub dns6: DnsPair<Ipv6Addr>,
    pub transport: DnsTransport,
    pub use_local_engine: bool,
    pub auto_trigger: AutoTrigger,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DnsTransport {
    #[default]
    Plain,
    DoH {
        url: String,
    },
    DoT {
        host: String,
        port: u16,
    },
    DoQ {
        host: String,
        port: u16,
    },
    Proxy {
        proxy_url: String,
        upstream: String,
    },
}

impl DnsTransport {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Plain => "PLAIN",
            Self::DoH { .. } => "DoH",
            Self::DoT { .. } => "DoT",
            Self::DoQ { .. } => "DoQ",
            Self::Proxy { .. } => "PROXY",
        }
    }

    pub fn requires_local_engine(&self, win11_native_doh: bool, use_local_engine: bool) -> bool {
        if use_local_engine {
            return true;
        }
        match self {
            Self::Plain => false,
            Self::DoH { .. } => !win11_native_doh,
            Self::DoT { .. } | Self::DoQ { .. } | Self::Proxy { .. } => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AutoTrigger {
    #[default]
    Manual,
    OnAdapterConnect {
        adapter: String,
    },
    OnWifiSsid {
        ssid: String,
    },
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProfileValidationError {
    #[error("Profile name cannot be empty")]
    EmptyName,
    #[error("Static IP mode requires at least an IPv4 or IPv6 address")]
    MissingStaticAddress,
    #[error("DNS Only mode requires at least one IPv4 or IPv6 DNS server")]
    MissingDnsServers,
    #[error("Invalid IPv4 subnet mask: {0}")]
    InvalidSubnetMask(Ipv4Addr),
    #[error("Invalid IPv6 prefix length {0} (must be 0..=128)")]
    InvalidPrefixLength(u8),
    #[error("Invalid DNS transport configuration: {0}")]
    InvalidTransport(String),
}

impl NetworkProfile {
    pub fn normalized(mut self) -> Self {
        self.name = self.name.trim().to_string();
        if self.ipv4.address.is_some() && self.ipv4.subnet_mask.is_none() {
            self.ipv4.subnet_mask = Some(Ipv4Addr::new(255, 255, 255, 0));
        }
        if self.ipv6.address.is_some() && self.ipv6.prefix_length.is_none() {
            self.ipv6.prefix_length = Some(64);
        }
        self
    }

    pub fn validate(&self) -> Result<(), ProfileValidationError> {
        if self.name.trim().is_empty() {
            return Err(ProfileValidationError::EmptyName);
        }
        if let Some(mask) = self.ipv4.subnet_mask
            && mask_to_cidr(mask).is_none()
        {
            return Err(ProfileValidationError::InvalidSubnetMask(mask));
        }
        if let Some(prefix) = self.ipv6.prefix_length
            && prefix > 128
        {
            return Err(ProfileValidationError::InvalidPrefixLength(prefix));
        }
        match self.mode {
            ProfileMode::StaticIpAndDns => {
                if self.ipv4.address.is_none() && self.ipv6.address.is_none() {
                    return Err(ProfileValidationError::MissingStaticAddress);
                }
            }
            ProfileMode::DnsOnly => {
                if matches!(self.transport, DnsTransport::Plain) && !self.use_local_engine && self.dns4.is_empty() && self.dns6.is_empty() {
                    return Err(ProfileValidationError::MissingDnsServers);
                }
            }
        }
        match &self.transport {
            DnsTransport::Plain => {}
            DnsTransport::DoH { url } => {
                let u = url.trim().to_ascii_lowercase();
                if !u.starts_with("https://") || u.len() < 12 {
                    return Err(ProfileValidationError::InvalidTransport("DoH URL must start with https://".into()));
                }
            }
            DnsTransport::DoT { host, port } | DnsTransport::DoQ { host, port } => {
                if host.trim().is_empty() || *port == 0 {
                    return Err(ProfileValidationError::InvalidTransport("DoT/DoQ requires a valid host and port".into()));
                }
            }
            DnsTransport::Proxy { proxy_url, upstream } => {
                let p = proxy_url.trim().to_ascii_lowercase();
                if !(p.starts_with("socks5://") || p.starts_with("http://") || p.starts_with("https://")) || upstream.trim().is_empty() {
                    return Err(ProfileValidationError::InvalidTransport("Proxy must start with socks5:// or http:// with an upstream DNS".into()));
                }
            }
        }
        Ok(())
    }
}

pub fn mask_to_cidr(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    if bits.leading_ones() + bits.trailing_zeros() == 32 {
        Some(bits.leading_ones() as u8)
    } else {
        None
    }
}

pub fn cidr_to_mask(cidr: u8) -> Option<Ipv4Addr> {
    if cidr > 32 {
        return None;
    }
    let bits = if cidr == 0 {
        0
    } else {
        u32::MAX << (32 - cidr)
    };
    Some(Ipv4Addr::from(bits))
}