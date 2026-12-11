use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::domain::profile::{
    AdapterTarget, AutoTrigger, DnsEndpoint, DnsEndpointKind, IpV4Config, IpV6Config,
    NetworkProfile, ProfileMode, cidr_to_mask, mask_to_cidr,
};
use super::messages::AdapterChoice;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsKindOption(pub DnsEndpointKind);

impl fmt::Display for DnsKindOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            DnsEndpointKind::Plain => write!(f, "Plain IP"),
            DnsEndpointKind::DoH => write!(f, "DoH (HTTPS)"),
            DnsEndpointKind::DoT => write!(f, "DoT (TLS)"),
            DnsEndpointKind::DoQ => write!(f, "DoQ (QUIC)"),
            DnsEndpointKind::Proxy => write!(f, "Proxy (SOCKS5/HTTP)"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerKind { Manual, AdapterConnect, WifiSsid }

impl fmt::Display for TriggerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self { Self::Manual => write!(f, "Manual Only"), Self::AdapterConnect => write!(f, "On Adapter Connect"), Self::WifiSsid => write!(f, "On Wi-Fi SSID") }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditorField { Name, Ip4, Mask4, Gw4, Ip6, Prefix6, Gw6, NewDnsTarget, NewDnsSecondary, TriggerTarget }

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
    pub dns_list: Vec<DnsEndpoint>,
    pub new_dns_kind: DnsEndpointKind,
    pub new_dns_target: String,
    pub new_dns_secondary: String,
    pub editing_dns_idx: Option<usize>,
    pub dragging_dns_idx: Option<usize>,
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
            ip6: String::new(), prefix6: String::new(), gw6: String::new(), dns_list: Vec::new(),
            new_dns_kind: DnsEndpointKind::Plain, new_dns_target: String::new(), new_dns_secondary: String::new(), editing_dns_idx: None, dragging_dns_idx: None,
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
        s.dns_list = p.dns_list.clone();
        s.use_local_engine = p.use_local_engine;
        match &p.auto_trigger {
            AutoTrigger::Manual => s.trigger_kind = TriggerKind::Manual,
            AutoTrigger::OnAdapterConnect { adapter } => { s.trigger_kind = TriggerKind::AdapterConnect; s.trigger_target = adapter.clone(); }
            AutoTrigger::OnWifiSsid { ssid } => { s.trigger_kind = TriggerKind::WifiSsid; s.trigger_target = ssid.clone(); }
        }
        s
    }

    pub fn add_dns_entry(&mut self) -> Result<(), String> {
        let enabled = self.editing_dns_idx.and_then(|i| self.dns_list.get(i)).is_none_or(|e| e.enabled);
        let ep = DnsEndpoint { enabled, kind: self.new_dns_kind, target: self.new_dns_target.trim().into(), secondary: self.new_dns_secondary.trim().into() };
        ep.validate()?;
        if let Some(idx) = self.editing_dns_idx.take() && idx < self.dns_list.len() {
            self.dns_list[idx] = ep;
        } else {
            self.dns_list.push(ep);
        }
        self.new_dns_target.clear();
        self.new_dns_secondary.clear();
        Ok(())
    }

    pub fn edit_dns(&mut self, idx: usize) {
        if let Some(ep) = self.dns_list.get(idx) {
            self.new_dns_kind = ep.kind;
            self.new_dns_target = ep.target.clone();
            self.new_dns_secondary = ep.secondary.clone();
            self.editing_dns_idx = Some(idx);
        }
    }

    pub fn cancel_dns_edit(&mut self) {
        self.editing_dns_idx = None;
        self.new_dns_target.clear();
        self.new_dns_secondary.clear();
    }

    pub fn drag_hover(&mut self, idx: usize) {
        if let Some(from) = self.dragging_dns_idx && from != idx && from < self.dns_list.len() && idx < self.dns_list.len() {
            self.dns_list.swap(from, idx);
            self.dragging_dns_idx = Some(idx);
            if self.editing_dns_idx == Some(from) { self.editing_dns_idx = Some(idx); }
        }
    }

    pub fn is_field_valid(&self, field: EditorField) -> bool {
        let v4 = |s: &str| s.trim().is_empty() || s.trim().parse::<Ipv4Addr>().is_ok();
        let v6 = |s: &str| s.trim().is_empty() || s.trim().parse::<Ipv6Addr>().is_ok();
        match field {
            EditorField::Name => !self.name.trim().is_empty(),
            EditorField::Ip4 | EditorField::Gw4 => v4(self.value(field)),
            EditorField::Mask4 => self.mask4.trim().is_empty() || self.mask4.trim().parse::<Ipv4Addr>().ok().and_then(mask_to_cidr).is_some(),
            EditorField::Ip6 | EditorField::Gw6 => v6(self.value(field)),
            EditorField::Prefix6 => self.prefix6.trim().is_empty() || self.prefix6.trim().parse::<u8>().is_ok_and(|n| n <= 128),
            EditorField::NewDnsTarget => self.new_dns_target.trim().is_empty() || self.new_dns_target.trim().parse::<std::net::IpAddr>().is_ok() || self.new_dns_kind != DnsEndpointKind::Plain,
            EditorField::NewDnsSecondary => self.new_dns_kind != DnsEndpointKind::Plain || self.new_dns_secondary.trim().is_empty() || self.new_dns_secondary.trim().parse::<std::net::IpAddr>().is_ok(),
            _ => true,
        }
    }

    pub fn value(&self, field: EditorField) -> &str {
        match field {
            EditorField::Name => &self.name, EditorField::Ip4 => &self.ip4, EditorField::Mask4 => &self.mask4,
            EditorField::Gw4 => &self.gw4, EditorField::Ip6 => &self.ip6, EditorField::Prefix6 => &self.prefix6,
            EditorField::Gw6 => &self.gw6, EditorField::NewDnsTarget => &self.new_dns_target,
            EditorField::NewDnsSecondary => &self.new_dns_secondary, EditorField::TriggerTarget => &self.trigger_target,
        }
    }

    pub fn set_value(&mut self, field: EditorField, mut val: String) {
        if field == EditorField::Mask4 && let Some(c) = val.trim().strip_prefix('/').and_then(|s| s.parse::<u8>().ok()) && let Some(m) = cidr_to_mask(c) { val = m.to_string(); }
        let slot = match field {
            EditorField::Name => &mut self.name, EditorField::Ip4 => &mut self.ip4, EditorField::Mask4 => &mut self.mask4,
            EditorField::Gw4 => &mut self.gw4, EditorField::Ip6 => &mut self.ip6, EditorField::Prefix6 => &mut self.prefix6,
            EditorField::Gw6 => &mut self.gw6, EditorField::NewDnsTarget => &mut self.new_dns_target,
            EditorField::NewDnsSecondary => &mut self.new_dns_secondary, EditorField::TriggerTarget => &mut self.trigger_target,
        };
        *slot = val;
    }

    pub fn to_profile(&self) -> Result<NetworkProfile, String> {
        let p4 = |s: &str, l: &str| -> Result<Option<Ipv4Addr>, String> { let t = s.trim(); if t.is_empty() { Ok(None) } else { t.parse().map(Some).map_err(|_| format!("Invalid {l}")) } };
        let p6 = |s: &str, l: &str| -> Result<Option<Ipv6Addr>, String> { let t = s.trim(); if t.is_empty() { Ok(None) } else { t.parse().map(Some).map_err(|_| format!("Invalid {l}")) } };
        let prefix6 = if self.prefix6.trim().is_empty() { None } else { Some(self.prefix6.trim().parse::<u8>().map_err(|_| "Invalid IPv6 prefix".to_string())?) };
        let mut dns_list = self.dns_list.clone();
        if !self.new_dns_target.trim().is_empty() {
            let pending = DnsEndpoint { enabled: true, kind: self.new_dns_kind, target: self.new_dns_target.trim().into(), secondary: self.new_dns_secondary.trim().into() };
            pending.validate()?;
            if let Some(idx) = self.editing_dns_idx && idx < dns_list.len() {
                dns_list[idx] = pending;
            } else {
                dns_list.push(pending);
            }
        }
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
            dns_list, use_local_engine: self.use_local_engine, auto_trigger,
        }.normalized();
        profile.validate().map_err(|e| e.to_string())?;
        Ok(profile)
    }
}