use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::domain::profile::{
    AdapterTarget, AutoTrigger, DnsPair, DnsTransport, IpV4Config, IpV6Config, NetworkProfile,
    ProfileMode, cidr_to_mask, mask_to_cidr,
};
use super::messages::AdapterChoice;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    Plain,
    DoH,
    DoT,
    DoQ,
    Proxy,
}

impl fmt::Display for TransportKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain => write!(f, "Standard DNS (Plain)"),
            Self::DoH => write!(f, "DNS over HTTPS (DoH)"),
            Self::DoT => write!(f, "DNS over TLS (DoT)"),
            Self::DoQ => write!(f, "DNS over QUIC (DoQ)"),
            Self::Proxy => write!(f, "SOCKS5 / HTTP Proxy DNS"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerKind {
    Manual,
    AdapterConnect,
    WifiSsid,
}

impl fmt::Display for TriggerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Manual => write!(f, "Manual Only"),
            Self::AdapterConnect => write!(f, "On Adapter Connect"),
            Self::WifiSsid => write!(f, "On Wi-Fi SSID"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditorField {
    Name, Ip4, Mask4, Gw4, Ip6, Prefix6, Gw6,
    Dns4Primary, Dns4Secondary, Dns6Primary, Dns6Secondary,
    DohUrl, DotHost, DotPort, ProxyUrl, ProxyUpstream, TriggerTarget,
}

#[derive(Debug, Clone)]
pub struct ProfileEditorState {
    pub original_name: Option<String>,
    pub name: String,
    pub target: AdapterChoice,
    pub mode: ProfileMode,
    pub ip4: String,
    pub mask4: String,
    pub gw4: String,
    pub ip6: String,
    pub prefix6: String,
    pub gw6: String,
    pub dns4_1: String,
    pub dns4_2: String,
    pub dns6_1: String,
    pub dns6_2: String,
    pub transport: TransportKind,
    pub doh_url: String,
    pub dot_host: String,
    pub dot_port: String,
    pub proxy_url: String,
    pub proxy_upstream: String,
    pub use_local_engine: bool,
    pub trigger_kind: TriggerKind,
    pub trigger_target: String,
    pub focused_field: Option<EditorField>,
}

impl ProfileEditorState {
    pub fn empty(default_active: Option<String>) -> Self {
        Self {
            original_name: None, name: String::new(), target: AdapterChoice::Auto(default_active),
            mode: ProfileMode::DnsOnly, ip4: String::new(), mask4: String::new(), gw4: String::new(),
            ip6: String::new(), prefix6: String::new(), gw6: String::new(), dns4_1: String::new(),
            dns4_2: String::new(), dns6_1: String::new(), dns6_2: String::new(),
            transport: TransportKind::Plain, doh_url: String::new(), dot_host: String::new(),
            dot_port: "853".into(), proxy_url: String::new(), proxy_upstream: "https://cloudflare-dns.com/dns-query".into(),
            use_local_engine: false, trigger_kind: TriggerKind::Manual, trigger_target: String::new(), focused_field: None,
        }
    }

    pub fn from_profile(p: &NetworkProfile, default_active: Option<String>) -> Self {
        let mut s = Self::empty(default_active);
        s.original_name = Some(p.name.clone());
        s.name = p.name.clone();
        s.target = match &p.target { AdapterTarget::Auto => s.target, AdapterTarget::Named(n) => AdapterChoice::Named(n.clone()) };
        s.mode = p.mode;
        s.ip4 = p.ipv4.address.map_or(String::new(), |v| v.to_string());
        s.mask4 = p.ipv4.subnet_mask.map_or(String::new(), |v| v.to_string());
        s.gw4 = p.ipv4.gateway.map_or(String::new(), |v| v.to_string());
        s.ip6 = p.ipv6.address.map_or(String::new(), |v| v.to_string());
        s.prefix6 = p.ipv6.prefix_length.map_or(String::new(), |v| v.to_string());
        s.gw6 = p.ipv6.gateway.map_or(String::new(), |v| v.to_string());
        s.dns4_1 = p.dns4.primary.map_or(String::new(), |v| v.to_string());
        s.dns4_2 = p.dns4.secondary.map_or(String::new(), |v| v.to_string());
        s.dns6_1 = p.dns6.primary.map_or(String::new(), |v| v.to_string());
        s.dns6_2 = p.dns6.secondary.map_or(String::new(), |v| v.to_string());
        s.use_local_engine = p.use_local_engine;
        match &p.transport {
            DnsTransport::Plain => s.transport = TransportKind::Plain,
            DnsTransport::DoH { url } => { s.transport = TransportKind::DoH; s.doh_url = url.clone(); }
            DnsTransport::DoT { host, port } => { s.transport = TransportKind::DoT; s.dot_host = host.clone(); s.dot_port = port.to_string(); }
            DnsTransport::DoQ { host, port } => { s.transport = TransportKind::DoQ; s.dot_host = host.clone(); s.dot_port = port.to_string(); }
            DnsTransport::Proxy { proxy_url, upstream } => { s.transport = TransportKind::Proxy; s.proxy_url = proxy_url.clone(); s.proxy_upstream = upstream.clone(); }
        }
        match &p.auto_trigger {
            AutoTrigger::Manual => s.trigger_kind = TriggerKind::Manual,
            AutoTrigger::OnAdapterConnect { adapter } => { s.trigger_kind = TriggerKind::AdapterConnect; s.trigger_target = adapter.clone(); }
            AutoTrigger::OnWifiSsid { ssid } => { s.trigger_kind = TriggerKind::WifiSsid; s.trigger_target = ssid.clone(); }
        }
        s
    }

    pub fn is_field_valid(&self, field: EditorField) -> bool {
        let v4 = |s: &str| s.trim().is_empty() || s.trim().parse::<Ipv4Addr>().is_ok();
        let v6 = |s: &str| s.trim().is_empty() || s.trim().parse::<Ipv6Addr>().is_ok();
        match field {
            EditorField::Name => !self.name.trim().is_empty(),
            EditorField::Ip4 | EditorField::Gw4 | EditorField::Dns4Primary | EditorField::Dns4Secondary => v4(self.value(field)),
            EditorField::Mask4 => self.mask4.trim().is_empty() || self.mask4.trim().parse::<Ipv4Addr>().ok().and_then(mask_to_cidr).is_some(),
            EditorField::Ip6 | EditorField::Gw6 | EditorField::Dns6Primary | EditorField::Dns6Secondary => v6(self.value(field)),
            EditorField::Prefix6 => self.prefix6.trim().is_empty() || self.prefix6.trim().parse::<u8>().is_ok_and(|n| n <= 128),
            EditorField::DotPort => self.dot_port.trim().parse::<u16>().is_ok_and(|n| n > 0),
            EditorField::DohUrl => self.doh_url.trim().is_empty() || self.doh_url.trim().to_ascii_lowercase().starts_with("https://"),
            _ => true,
        }
    }

    pub fn value(&self, field: EditorField) -> &str {
        match field {
            EditorField::Name => &self.name, EditorField::Ip4 => &self.ip4, EditorField::Mask4 => &self.mask4,
            EditorField::Gw4 => &self.gw4, EditorField::Ip6 => &self.ip6, EditorField::Prefix6 => &self.prefix6,
            EditorField::Gw6 => &self.gw6, EditorField::Dns4Primary => &self.dns4_1, EditorField::Dns4Secondary => &self.dns4_2,
            EditorField::Dns6Primary => &self.dns6_1, EditorField::Dns6Secondary => &self.dns6_2,
            EditorField::DohUrl => &self.doh_url, EditorField::DotHost => &self.dot_host, EditorField::DotPort => &self.dot_port,
            EditorField::ProxyUrl => &self.proxy_url, EditorField::ProxyUpstream => &self.proxy_upstream, EditorField::TriggerTarget => &self.trigger_target,
        }
    }

    pub fn set_value(&mut self, field: EditorField, mut val: String) {
        if field == EditorField::Mask4 && let Some(c) = val.trim().strip_prefix('/').and_then(|s| s.parse::<u8>().ok()) && let Some(m) = cidr_to_mask(c) {
            val = m.to_string();
        }
        let slot = match field {
            EditorField::Name => &mut self.name, EditorField::Ip4 => &mut self.ip4, EditorField::Mask4 => &mut self.mask4,
            EditorField::Gw4 => &mut self.gw4, EditorField::Ip6 => &mut self.ip6, EditorField::Prefix6 => &mut self.prefix6,
            EditorField::Gw6 => &mut self.gw6, EditorField::Dns4Primary => &mut self.dns4_1, EditorField::Dns4Secondary => &mut self.dns4_2,
            EditorField::Dns6Primary => &mut self.dns6_1, EditorField::Dns6Secondary => &mut self.dns6_2,
            EditorField::DohUrl => &mut self.doh_url, EditorField::DotHost => &mut self.dot_host, EditorField::DotPort => &mut self.dot_port,
            EditorField::ProxyUrl => &mut self.proxy_url, EditorField::ProxyUpstream => &mut self.proxy_upstream, EditorField::TriggerTarget => &mut self.trigger_target,
        };
        *slot = val;
    }

    pub fn to_profile(&self) -> Result<NetworkProfile, String> {
        let p4 = |s: &str, l: &str| -> Result<Option<Ipv4Addr>, String> { let t = s.trim(); if t.is_empty() { Ok(None) } else { t.parse().map(Some).map_err(|_| format!("Invalid {l}")) } };
        let p6 = |s: &str, l: &str| -> Result<Option<Ipv6Addr>, String> { let t = s.trim(); if t.is_empty() { Ok(None) } else { t.parse().map(Some).map_err(|_| format!("Invalid {l}")) } };
        let prefix6 = if self.prefix6.trim().is_empty() { None } else { Some(self.prefix6.trim().parse::<u8>().map_err(|_| "Invalid IPv6 prefix".to_string())?) };
        let port = self.dot_port.trim().parse::<u16>().unwrap_or(853);
        let transport = match self.transport {
            TransportKind::Plain => DnsTransport::Plain,
            TransportKind::DoH => DnsTransport::DoH { url: self.doh_url.trim().into() },
            TransportKind::DoT => DnsTransport::DoT { host: self.dot_host.trim().into(), port },
            TransportKind::DoQ => DnsTransport::DoQ { host: self.dot_host.trim().into(), port },
            TransportKind::Proxy => DnsTransport::Proxy { proxy_url: self.proxy_url.trim().into(), upstream: self.proxy_upstream.trim().into() },
        };
        let auto_trigger = match self.trigger_kind {
            TriggerKind::Manual => AutoTrigger::Manual,
            TriggerKind::AdapterConnect => AutoTrigger::OnAdapterConnect { adapter: self.trigger_target.trim().into() },
            TriggerKind::WifiSsid => AutoTrigger::OnWifiSsid { ssid: self.trigger_target.trim().into() },
        };
        let profile = NetworkProfile {
            name: self.name.trim().into(),
            target: match &self.target { AdapterChoice::Auto(_) => AdapterTarget::Auto, AdapterChoice::Named(n) => AdapterTarget::Named(n.clone()) },
            mode: self.mode,
            ipv4: IpV4Config { address: p4(&self.ip4, "IPv4 address")?, subnet_mask: p4(&self.mask4, "subnet mask")?, gateway: p4(&self.gw4, "IPv4 gateway")? },
            ipv6: IpV6Config { address: p6(&self.ip6, "IPv6 address")?, prefix_length: prefix6, gateway: p6(&self.gw6, "IPv6 gateway")? },
            dns4: DnsPair { primary: p4(&self.dns4_1, "Primary IPv4 DNS")?, secondary: p4(&self.dns4_2, "Secondary IPv4 DNS")? },
            dns6: DnsPair { primary: p6(&self.dns6_1, "Primary IPv6 DNS")?, secondary: p6(&self.dns6_2, "Secondary IPv6 DNS")? },
            transport, use_local_engine: self.use_local_engine, auto_trigger,
        }.normalized();
        profile.validate().map_err(|e| e.to_string())?;
        Ok(profile)
    }
}