use std::fmt;
use std::net::IpAddr;

use crate::domain::hosts::{HostAction, HostRule, normalize_domain};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostRuleKind {
    StaticIps,
    ForwardDns,
    ForwardProxy,
    TunnelProxy,
    Bypass,
}

impl fmt::Display for HostRuleKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StaticIps => write!(f, "Static IP(s)"),
            Self::ForwardDns => write!(f, "Custom DNS Server"),
            Self::TunnelProxy => write!(f, "Tunnel Traffic via Proxy (SNI)"),
            Self::Bypass => write!(f, "Bypass (Direct System DNS)"),
            Self::ForwardProxy => write!(f, "SOCKS5 / HTTP Proxy (DNS)"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostDraftField {
    Pattern,
    Ips,
    ForwardDns,
    ProxyUrl,
    ProxyUpstream,
    Note,
    App,
    ImportText,
    TestDomain,
}

#[derive(Debug, Clone)]
pub struct HostRuleDraft {
    pub editing_idx: Option<usize>,
    pub pattern: String,
    pub kind: HostRuleKind,
    pub ips: String,
    pub forward_dns: String,
    pub proxy_url: String,
    pub proxy_upstream: String,
    pub note: String,
    pub app: String,
    pub import_text: String,
    pub show_import: bool,
    pub test_domain: String,
    pub test_result: Option<String>,
}

impl Default for HostRuleDraft {
    fn default() -> Self {
        Self {
            editing_idx: None, pattern: String::new(), kind: HostRuleKind::StaticIps,
            ips: String::new(), forward_dns: String::new(), proxy_url: String::new(),
            proxy_upstream: "https://cloudflare-dns.com/dns-query".into(), note: String::new(), app: String::new(),
            import_text: String::new(), show_import: false, test_domain: String::new(), test_result: None,
        }
    }
}

impl HostRuleDraft {
    pub fn from_rule(idx: usize, r: &HostRule) -> Self {
        let mut d = Self { editing_idx: Some(idx), pattern: r.pattern.clone(), note: r.note.clone(), app: r.app.clone(), ..Default::default() };
        match &r.action {
            HostAction::StaticIps { ipv4, ipv6 } => {
                d.kind = HostRuleKind::StaticIps;
                let mut all: Vec<String> = ipv4.iter().map(ToString::to_string).collect();
                all.extend(ipv6.iter().map(ToString::to_string));
                d.ips = all.join(", ");
            }
            HostAction::ForwardDns { server } => { d.kind = HostRuleKind::ForwardDns; d.forward_dns = server.clone(); }
            HostAction::ForwardProxy { proxy_url, upstream } => { d.kind = HostRuleKind::ForwardProxy; d.proxy_url = proxy_url.clone(); d.proxy_upstream = upstream.clone(); }
            HostAction::TunnelProxy { proxy_url } => { d.kind = HostRuleKind::TunnelProxy; d.proxy_url = proxy_url.clone(); }
            HostAction::Bypass => { d.kind = HostRuleKind::Bypass; }
        }
        d
    }

    pub fn value(&self, f: HostDraftField) -> &str {
        match f {
            HostDraftField::Pattern => &self.pattern, HostDraftField::Ips => &self.ips,
            HostDraftField::ForwardDns => &self.forward_dns, HostDraftField::ProxyUrl => &self.proxy_url,
            HostDraftField::ProxyUpstream => &self.proxy_upstream, HostDraftField::Note => &self.note,
            HostDraftField::App => &self.app,
            HostDraftField::ImportText => &self.import_text, HostDraftField::TestDomain => &self.test_domain,
        }
    }

    pub fn set_value(&mut self, f: HostDraftField, v: String) {
        let slot = match f {
            HostDraftField::Pattern => &mut self.pattern, HostDraftField::Ips => &mut self.ips,
            HostDraftField::ForwardDns => &mut self.forward_dns, HostDraftField::ProxyUrl => &mut self.proxy_url,
            HostDraftField::ProxyUpstream => &mut self.proxy_upstream, HostDraftField::Note => &mut self.note,
            HostDraftField::App => &mut self.app,
            HostDraftField::ImportText => &mut self.import_text, HostDraftField::TestDomain => &mut self.test_domain,
        };
        *slot = v;
    }

    pub fn to_rule(&self) -> Result<HostRule, String> {
        let mut pattern = normalize_domain(&self.pattern);
        if pattern.is_empty() {
            if !self.app.trim().is_empty() { pattern = "*".into(); }
            else { return Err("Enter a domain pattern or an App / Folder path".into()); }
        }
        let action = match self.kind {
            HostRuleKind::StaticIps => {
                let (mut v4, mut v6) = (Vec::new(), Vec::new());
                for tok in self.ips.split([',', ' ', ';']).filter(|s| !s.trim().is_empty()) {
                    match tok.trim().parse::<IpAddr>() {
                        Ok(IpAddr::V4(ip)) => v4.push(ip),
                        Ok(IpAddr::V6(ip)) => v6.push(ip),
                        Err(_) => return Err(format!("Invalid IP address: {tok}")),
                    }
                }
                if v4.is_empty() && v6.is_empty() { return Err("Enter at least one IPv4 or IPv6 address".into()); }
                HostAction::StaticIps { ipv4: v4, ipv6: v6 }
            }
            HostRuleKind::ForwardDns => {
                let s = self.forward_dns.trim().to_string();
                if s.is_empty() { return Err("Enter a target DNS server or https:// URL".into()); }
                HostAction::ForwardDns { server: s }
            }
            HostRuleKind::ForwardProxy => {
                let p = self.proxy_url.trim().to_string();
                let u = self.proxy_upstream.trim().to_string();
                if p.is_empty() || u.is_empty() { return Err("Enter both proxy URL and upstream DNS".into()); }
                HostAction::ForwardProxy { proxy_url: p, upstream: u }
            }
            HostRuleKind::TunnelProxy => {
                let p = self.proxy_url.trim().to_string();
                if p.is_empty() { return Err("Enter a socks5:// or http:// proxy URL".into()); }
                HostAction::TunnelProxy { proxy_url: p }
            }
            HostRuleKind::Bypass => HostAction::Bypass,
        };
        Ok(HostRule { pattern, action, enabled: true, note: self.note.trim().into(), app: self.app.trim().into() })
    }
}