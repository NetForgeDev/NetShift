use std::cmp::Reverse;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HostAction {
    StaticIps {
        #[serde(default)]
        ipv4: Vec<Ipv4Addr>,
        #[serde(default)]
        ipv6: Vec<Ipv6Addr>,
    },
    ForwardDns {
        server: String,
    },
    ForwardProxy {
        proxy_url: String,
        upstream: String,
    },
    TunnelProxy {
        proxy_url: String,
    },
    Bypass,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostRule {
    pub pattern: String,
    pub action: HostAction,
    pub enabled: bool,
    pub note: String,
    #[serde(default)]
    pub app: String,
}

impl Default for HostRule {
    fn default() -> Self {
        Self {
            pattern: String::new(),
            action: HostAction::StaticIps { ipv4: Vec::new(), ipv6: Vec::new() },
            enabled: true,
            note: String::new(),
            app: String::new(),
        }
    }
}

pub fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn match_domain_specificity(pattern: &str, domain: &str) -> Option<u8> {
    let pat = normalize_domain(pattern);
    let dom = normalize_domain(domain);
    if pat.is_empty() || dom.is_empty() {
        return None;
    }
    if pat == dom {
        return Some(3);
    }
    if let Some(base) = pat.strip_prefix("*.") {
        let suffix_match = dom.len() > base.len()
            && dom.ends_with(base)
            && dom.as_bytes()[dom.len() - base.len() - 1] == b'.';
        return suffix_match.then_some(2);
    }
    if let Some(base) = pat.strip_prefix("**.").or_else(|| pat.strip_prefix('.')) {
        if dom == base {
            return Some(1);
        }
        let suffix_match = dom.len() > base.len()
            && dom.ends_with(base)
            && dom.as_bytes()[dom.len() - base.len() - 1] == b'.';
        return suffix_match.then_some(1);
    }
    None
}

pub fn app_matches(rule_app: &str, proc_path: Option<&str>) -> bool {
    let ra = rule_app.trim().replace('\\', "/").to_ascii_lowercase();
    if ra.is_empty() || ra == "*" { return true; }
    proc_path.is_some_and(|raw| {
        let pl = raw.replace('\\', "/").to_ascii_lowercase();
        if ra.contains('/') {
            let dir = if ra.ends_with('/') { ra.clone() } else { format!("{ra}/") };
            pl == ra || pl.starts_with(&dir)
        } else {
            let fname = pl.rsplit('/').next().unwrap_or(&pl);
            fname == ra || fname.trim_end_matches(".exe") == ra.trim_end_matches(".exe")
        }
    })
}

pub fn find_matching_rule_for_app<'a>(rules: &'a [HostRule], qname: &str, proc_name: Option<&str>) -> Option<&'a HostRule> {
    rules
        .iter()
        .enumerate()
        .filter(|(_, r)| r.enabled && app_matches(&r.app, proc_name))
        .filter_map(|(idx, r)| {
            let dom_score = if r.pattern.trim() == "*" { Some(0) } else { match_domain_specificity(&r.pattern, qname) }?;
            let app_bonus = u8::from(!r.app.trim().is_empty() && r.app.trim() != "*");
            Some((dom_score * 2 + app_bonus, Reverse(idx), r))
        })
        .max_by_key(|(score, rev_idx, _)| (*score, *rev_idx))
        .map(|(_, _, rule)| rule)
}

pub fn find_matching_rule<'a>(rules: &'a [HostRule], qname: &str) -> Option<&'a HostRule> {
    find_matching_rule_for_app(rules, qname, None)
}

pub fn parse_hosts_import(raw: &str) -> Vec<HostRule> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        if clean.is_empty() {
            continue;
        }
        let mut parts = clean.split_whitespace();
        let Some(ip_str) = parts.next() else { continue; };
        let Ok(ip) = ip_str.parse::<IpAddr>() else { continue; };
        for host in parts {
            let pat = normalize_domain(host);
            if pat.is_empty() {
                continue;
            }
            let action = match ip {
                IpAddr::V4(v4) => HostAction::StaticIps { ipv4: vec![v4], ipv6: Vec::new() },
                IpAddr::V6(v6) => HostAction::StaticIps { ipv4: Vec::new(), ipv6: vec![v6] },
            };
            out.push(HostRule { pattern: pat, action, enabled: true, note: "Imported".into(), app: String::new() });
        }
    }
    out
}

pub fn export_host_rules(rules: &[HostRule]) -> String {
    let mut lines = Vec::with_capacity(rules.len() + 2);
    lines.push("# NetShift Hosts & Split-DNS Rules (#! = disabled)".to_string());
    for r in rules {
        let prefix = if r.enabled { "" } else { "#! " };
        let target = match &r.action {
            HostAction::StaticIps { ipv4, ipv6 } => {
                let mut all: Vec<String> = ipv4.iter().map(ToString::to_string).collect();
                all.extend(ipv6.iter().map(ToString::to_string));
                all.join(",")
            }
            HostAction::ForwardDns { server } => format!("dns://{server}"),
            HostAction::ForwardProxy { proxy_url, upstream } => format!("proxy://{proxy_url}|{upstream}"),
            HostAction::TunnelProxy { proxy_url } => format!("tunnel://{proxy_url}"),
            HostAction::Bypass => "bypass".to_string(),
        };
        let app_tag = if r.app.trim().is_empty() { String::new() } else { format!(" @{}", r.app.trim()) };
        let note = if r.note.trim().is_empty() { String::new() } else { format!(" # {}", r.note.trim()) };
        lines.push(format!("{prefix}{target} {}{app_tag}{note}", r.pattern));
    }
    lines.join("\n")
}

pub fn parse_host_rules_bulk(raw: &str) -> Result<Vec<HostRule>, String> {
    let mut rules = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() { continue; }
        let (enabled, body) = if let Some(rest) = trimmed.strip_prefix("#!") {
            (false, rest.trim())
        } else if trimmed.starts_with('#') {
            continue;
        } else {
            (true, trimmed)
        };
        let (main, note) = match body.split_once('#') {
            Some((m, n)) => (m.trim(), n.trim().to_string()),
            None => (body, String::new()),
        };
        if main.is_empty() { continue; }
        let mut parts = main.split_whitespace();
        let target = parts.next().ok_or_else(|| format!("Line {line_no}: missing target"))?;
        let mut hosts = Vec::new();
        let mut app = String::new();
        for tok in parts {
            if let Some(a) = tok.strip_prefix('@') { app = a.to_string(); } else { hosts.push(tok); }
        }
        if hosts.is_empty() { return Err(format!("Line {line_no}: missing domain pattern")); }

        let action = if target.eq_ignore_ascii_case("bypass") {
            HostAction::Bypass
        } else if let Some(srv) = target.strip_prefix("dns://") {
            if srv.is_empty() { return Err(format!("Line {line_no}: empty dns:// target")); }
            HostAction::ForwardDns { server: srv.to_string() }
        } else if let Some(p) = target.strip_prefix("tunnel://") {
            if p.is_empty() { return Err(format!("Line {line_no}: empty tunnel:// proxy")); }
            HostAction::TunnelProxy { proxy_url: p.trim().into() }
        } else if let Some(rest) = target.strip_prefix("proxy://") {
            let (p, u) = rest.split_once('|').ok_or_else(|| format!("Line {line_no}: proxy:// must be proxy://<url>|<upstream>"))?;
            HostAction::ForwardProxy { proxy_url: p.trim().into(), upstream: u.trim().into() }
        } else {
            let (mut v4, mut v6) = (Vec::new(), Vec::new());
            for tok in target.split(',').filter(|s| !s.trim().is_empty()) {
                match tok.trim().parse::<IpAddr>() {
                    Ok(IpAddr::V4(ip)) => v4.push(ip),
                    Ok(IpAddr::V6(ip)) => v6.push(ip),
                    Err(_) => return Err(format!("Line {line_no}: invalid IP '{tok}'")),
                }
            }
            if v4.is_empty() && v6.is_empty() { return Err(format!("Line {line_no}: no valid IPs")); }
            HostAction::StaticIps { ipv4: v4, ipv6: v6 }
        };
        for h in hosts {
            let pat = normalize_domain(h);
            if !pat.is_empty() {
                rules.push(HostRule { pattern: pat, action: action.clone(), enabled, note: note.clone(), app: app.clone() });
            }
        }
    }
    Ok(rules)
}