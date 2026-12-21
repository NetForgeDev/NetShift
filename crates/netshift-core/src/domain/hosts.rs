use std::cmp::Reverse;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::profile::IpPriority;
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
    Block,
    ForwardDns {
        server: String,
    },
    ForwardProxy {
        proxy_url: String,
        upstream: String,
    },
    /// Resolves this domain using the IPs returned by looking up `targets` (CDN / mirror fronting).
    ResolveAlias {
        targets: Vec<String>,
    },
    /// Overrides global IPv4/IPv6 preference strictly for matching domain(s).
    PreferIp {
        priority: IpPriority,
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
}

impl Default for HostRule {
    fn default() -> Self {
        Self {
            pattern: String::new(),
            action: HostAction::StaticIps {
                ipv4: Vec::new(),
                ipv6: Vec::new(),
            },
            enabled: true,
            note: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GroupAction {
    #[default]
    Block,
    Bypass,
    ForwardDns {
        server: String,
    },
    ForwardProxy {
        proxy_url: String,
        upstream: String,
    },
    ResolveAlias {
        targets: Vec<String>,
    },
}

impl GroupAction {
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::Block => "BLOCK",
            Self::Bypass => "BYPASS",
            Self::ForwardDns { .. } => "DNS",
            Self::ForwardProxy { .. } => "PROXY",
            Self::ResolveAlias { .. } => "ALIAS",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RuleGroup {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub action: GroupAction,
    pub source_url: String,
    pub rule_count: usize,
    pub last_updated: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<HostRule>,
}

#[derive(Debug, Clone, Copy)]
pub struct BlocklistPreset {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub url: &'static str,
}

pub const GLOBAL_BLOCKLIST_PRESETS: &[BlocklistPreset] = &[
    BlocklistPreset {
        id: "oisd_small",
        name: "OISD Small",
        description: "Balanced ads & trackers (low false positives)",
        url: "https://small.oisd.nl/domainswild2",
    },
    BlocklistPreset {
        id: "stevenblack",
        name: "StevenBlack Unified",
        description: "Adware + Malware hosts consolidation",
        url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    },
    BlocklistPreset {
        id: "adguard_dns",
        name: "AdGuard DNS Filter",
        description: "Official AdGuard simplified domain filter",
        url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
    },
    BlocklistPreset {
        id: "hagezi_light",
        name: "HaGeZi Multi Light",
        description: "Lightweight privacy, telemetry & ad blocklist",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt",
    },
];

pub fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Upgrades legacy/deprecated preset blocklist URLs to their current canonical locations.
pub fn normalize_blocklist_url(raw: &str) -> &str {
    if raw.contains("cdn.jsdelivr.net/gh/hagezi/dns-blocklists")
        && raw.ends_with("domains/light.txt")
    {
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt"
    } else {
        raw
    }
}

fn match_single_pattern(pat: &str, dom: &str) -> Option<u8> {
    if pat.is_empty() || dom.is_empty() {
        return None;
    }
    if let Some(kw) = pat.strip_prefix('~') {
        return (!kw.is_empty() && dom.contains(kw)).then_some(1);
    }
    if pat == dom {
        return Some(4);
    }
    if let Some(base) = pat.strip_prefix("*.") {
        let suffix_match = dom.len() > base.len()
            && dom.ends_with(base)
            && dom.as_bytes()[dom.len() - base.len() - 1] == b'.';
        return suffix_match.then_some(3);
    }
    if let Some(base) = pat.strip_prefix("**.").or_else(|| pat.strip_prefix('.')) {
        if dom == base {
            return Some(2);
        }
        let suffix_match = dom.len() > base.len()
            && dom.ends_with(base)
            && dom.as_bytes()[dom.len() - base.len() - 1] == b'.';
        return suffix_match.then_some(2);
    }
    None
}

/// Supports single patterns AND comma/semicolon/space-separated pattern lists
/// (e.g. `**.discordapp.com,**.discord.gg,**.discord.com`).
pub fn match_domain_specificity(pattern: &str, domain: &str) -> Option<u8> {
    let dom = normalize_domain(domain);
    if dom.is_empty() {
        return None;
    }
    pattern
        .split([',', ';', ' ', '\t', '|'])
        .map(normalize_domain)
        .filter(|p| !p.is_empty())
        .filter_map(|pat| match_single_pattern(&pat, &dom))
        .max()
}

/// Normalizes a single or multi-domain rule pattern into a clean comma-joined list
/// without spaces so it round-trips cleanly through the Bulk Editor.
pub fn normalize_pattern_list(raw: &str) -> String {
    raw.split([',', ';', ' ', '\t', '|'])
        .map(normalize_domain)
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(",")
}

pub fn find_matching_rule<'a>(rules: &'a [HostRule], qname: &str) -> Option<&'a HostRule> {
    rules
        .iter()
        .enumerate()
        .filter(|(_, r)| r.enabled)
        .filter_map(|(idx, r)| {
            match_domain_specificity(&r.pattern, qname).map(|score| (score, Reverse(idx), r))
        })
        .max_by_key(|(score, rev_idx, _)| (*score, *rev_idx))
        .map(|(_, _, rule)| rule)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalDecision<'a> {
    Block,
    StaticIps {
        ipv4: &'a [Ipv4Addr],
        ipv6: &'a [Ipv6Addr],
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteOverride<'a> {
    Bypass,
    ForwardDns(&'a str),
    ForwardProxy {
        proxy_url: &'a str,
        upstream: &'a str,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDomainPolicy<'a> {
    pub terminal: Option<TerminalDecision<'a>>,
    pub alias_targets: Option<&'a [String]>,
    pub route: Option<RouteOverride<'a>>,
    pub ip_priority: IpPriority,
    pub matched_any: bool,
}

/// Composes multiple overlapping Split-DNS rules across independent layers:
/// Terminal (`Block`/`StaticIps`) vs `Alias` + `Route` (`Bypass`/`DNS`/`Proxy`) + `IP Priority`.
pub fn resolve_domain_policy<'a>(
    rules: &'a [HostRule],
    qname: &str,
    global_ip_priority: IpPriority,
) -> ResolvedDomainPolicy<'a> {
    let mut best_terminal: Option<(u8, Reverse<usize>, TerminalDecision<'a>)> = None;
    let mut best_alias: Option<(u8, Reverse<usize>, &'a [String])> = None;
    let mut best_route: Option<(u8, Reverse<usize>, RouteOverride<'a>)> = None;
    let mut best_ip_pref: Option<(u8, Reverse<usize>, IpPriority)> = None;

    fn update_best<T>(
        slot: &mut Option<(u8, Reverse<usize>, T)>,
        score: u8,
        rev: Reverse<usize>,
        val: T,
    ) {
        if slot
            .as_ref()
            .is_none_or(|(s, r, _)| (score, rev) > (*s, *r))
        {
            *slot = Some((score, rev, val));
        }
    }

    for (idx, rule) in rules.iter().enumerate() {
        if !rule.enabled {
            continue;
        }
        let Some(score) = match_domain_specificity(&rule.pattern, qname) else {
            continue;
        };
        let rev = Reverse(idx);
        match &rule.action {
            HostAction::Block => {
                update_best(&mut best_terminal, score, rev, TerminalDecision::Block)
            }
            HostAction::StaticIps { ipv4, ipv6 } => update_best(
                &mut best_terminal,
                score,
                rev,
                TerminalDecision::StaticIps { ipv4, ipv6 },
            ),
            HostAction::ResolveAlias { targets } => {
                update_best(&mut best_alias, score, rev, targets.as_slice())
            }
            HostAction::Bypass => update_best(&mut best_route, score, rev, RouteOverride::Bypass),
            HostAction::ForwardDns { server } => update_best(
                &mut best_route,
                score,
                rev,
                RouteOverride::ForwardDns(server),
            ),
            HostAction::ForwardProxy {
                proxy_url,
                upstream,
            } => update_best(
                &mut best_route,
                score,
                rev,
                RouteOverride::ForwardProxy {
                    proxy_url,
                    upstream,
                },
            ),
            HostAction::PreferIp { priority } => {
                update_best(&mut best_ip_pref, score, rev, *priority)
            }
        }
    }

    // A strictly more specific Alias or Route rule overrides a broader Block / StaticIps rule
    let max_non_terminal_score = best_alias
        .as_ref()
        .map_or(0, |(s, _, _)| *s)
        .max(best_route.as_ref().map_or(0, |(s, _, _)| *s));
    let terminal = best_terminal.and_then(|(s, _, t)| (s >= max_non_terminal_score).then_some(t));

    let matched_any = terminal.is_some()
        || best_alias.is_some()
        || best_route.is_some()
        || best_ip_pref.is_some();

    ResolvedDomainPolicy {
        terminal,
        alias_targets: best_alias.map(|(_, _, t)| t),
        route: best_route.map(|(_, _, r)| r),
        ip_priority: best_ip_pref
            .map(|(_, _, p)| p)
            .unwrap_or(global_ip_priority),
        matched_any,
    }
}

pub fn format_policy_summary(policy: &ResolvedDomainPolicy<'_>) -> String {
    if !policy.matched_any {
        return "No custom rule matched (uses active profile / lists)".into();
    }
    if let Some(term) = &policy.terminal {
        return match term {
            TerminalDecision::Block => "BLOCK".into(),
            TerminalDecision::StaticIps { ipv4, ipv6 } => {
                format!("Static IP ({} v4 / {} v6)", ipv4.len(), ipv6.len())
            }
        };
    }
    let mut parts = Vec::new();
    if let Some(targets) = policy.alias_targets {
        parts.push(format!("Alias({})", targets.join(", ")));
    }
    if let Some(route) = &policy.route {
        parts.push(match route {
            RouteOverride::Bypass => "Bypass".into(),
            RouteOverride::ForwardDns(s) => format!("DNS({s})"),
            RouteOverride::ForwardProxy { proxy_url, .. } => format!("Proxy({proxy_url})"),
        });
    }
    parts.push(policy.ip_priority.label().into());
    parts.join(" + ")
}

/// Checks if `qname` or any of its parent domains is present in an O(1) HashSet blocklist.
pub fn is_domain_blocked(blocked: &HashSet<String>, qname: &str) -> bool {
    if blocked.is_empty() {
        return false;
    }
    let clean = qname.trim().trim_end_matches('.');
    let lower_owned;
    let mut cur = if clean.bytes().any(|b| b.is_ascii_uppercase()) {
        lower_owned = clean.to_ascii_lowercase();
        lower_owned.as_str()
    } else {
        clean
    };
    loop {
        if blocked.contains(cur) {
            return true;
        }
        match cur.find('.') {
            Some(pos) => cur = &cur[pos + 1..],
            None => return false,
        }
    }
}

/// Dual-seeded 128-bit FNV-1a/SplitMix hash for compact, zero-allocation blocklist lookups.
pub fn domain_hash128(domain_lower: &str) -> u128 {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x9e37_79b9_7f4a_7c15;
    for &b in domain_lower.as_bytes() {
        let c = b.to_ascii_lowercase() as u64;
        h1 ^= c;
        h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);
        h2 = (h2 ^ c.wrapping_mul(0xbf58_476d_1ce4_e5b9)).rotate_left(13);
        h2 = h2.wrapping_mul(0x94d0_49bb_1331_11eb);
    }
    ((h1 as u128) << 64) | (h2 as u128)
}

/// Ultra-compact sorted 128-bit domain hash table: 355k domains use only ~5.4 MB RAM
/// with <0.001ms binary-search lookup and zero per-domain heap allocations.
#[derive(Debug, Clone, Default)]
pub struct CompactBlocklist {
    hashes: Box<[u128]>,
}

impl CompactBlocklist {
    pub fn from_hashes(mut hashes: Vec<u128>) -> Self {
        hashes.sort_unstable();
        hashes.dedup();
        hashes.shrink_to_fit();
        Self {
            hashes: hashes.into_boxed_slice(),
        }
    }

    pub fn from_domains<'a>(domains: impl IntoIterator<Item = &'a str>) -> Self {
        let hashes: Vec<u128> = domains
            .into_iter()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| domain_hash128(s.trim_end_matches('.')))
            .collect();
        Self::from_hashes(hashes)
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    pub fn contains_domain(&self, qname: &str) -> bool {
        if self.hashes.is_empty() {
            return false;
        }
        let mut cur = qname.trim().trim_end_matches('.');
        loop {
            if self.hashes.binary_search(&domain_hash128(cur)).is_ok() {
                return true;
            }
            match cur.find('.') {
                Some(pos) => cur = &cur[pos + 1..],
                None => return false,
            }
        }
    }
}

pub fn collect_effective_rules(custom: &[HostRule], groups: &[RuleGroup]) -> Vec<HostRule> {
    let mut out = Vec::with_capacity(
        custom.len()
            + groups
                .iter()
                .filter(|g| g.enabled)
                .map(|g| g.rules.len())
                .sum::<usize>(),
    );
    out.extend(custom.iter().filter(|r| r.enabled).cloned());
    for group in groups.iter().filter(|g| g.enabled) {
        out.extend(group.rules.iter().filter(|r| r.enabled).cloned());
    }
    out
}

fn is_valid_block_domain(d: &str) -> bool {
    !d.is_empty()
        && d.contains('.')
        && !d.contains('/')
        && !d.contains('*')
        && !matches!(
            d,
            "localhost"
                | "localhost.localdomain"
                | "local"
                | "broadcasthost"
                | "ip6-localhost"
                | "ip6-loopback"
                | "0.0.0.0"
        )
        && d.parse::<IpAddr>().is_err()
}

/// Extracts unique, normalized blocked domains from `/etc/hosts`, Adblock/AdGuard (`||domain^`,
/// with `@@||domain^` exceptions), wildcard (`*.domain`), dnsmasq (`address=/domain/...`),
/// RPZ (`domain CNAME .`), or plain one-domain-per-line blocklists.
pub fn parse_blocklist_domains(raw: &str) -> Vec<String> {
    let mut blocked = HashSet::new();
    let mut exceptions = HashSet::new();
    let mut order = Vec::new();

    let mut add_domain = |cand: &str| {
        let norm = normalize_domain(cand.trim_start_matches("*.").trim_start_matches('.'));
        if is_valid_block_domain(&norm) && blocked.insert(norm.clone()) {
            order.push(norm);
        }
    };

    for line in raw.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        if clean.is_empty() || clean.starts_with('!') || clean.starts_with('[') {
            continue;
        }
        // Adblock exception rule: @@||domain.com^
        if let Some(rest) = clean.strip_prefix("@@||") {
            let dom_part = rest.split(['^', '$', '/']).next().unwrap_or("");
            let norm = normalize_domain(dom_part);
            if is_valid_block_domain(&norm) {
                exceptions.insert(norm);
            }
            continue;
        }
        if clean.starts_with("@@") {
            continue;
        }
        // Adblock / AdGuard DNS syntax: ||domain.com^
        if let Some(rest) = clean.strip_prefix("||") {
            let dom_part = rest.split(['^', '$', '/']).next().unwrap_or("");
            if !rest.contains('/') || rest.starts_with(&format!("{dom_part}^")) {
                add_domain(dom_part);
            }
            continue;
        }
        // dnsmasq syntax: address=/domain.com/0.0.0.0 or local=/domain.com/
        if let Some(rest) = clean
            .strip_prefix("address=/")
            .or_else(|| clean.strip_prefix("local=/"))
            .or_else(|| clean.strip_prefix("server=/"))
        {
            if let Some((dom, _)) = rest.split_once('/') {
                add_domain(dom);
            }
            continue;
        }
        let mut parts = clean.split_whitespace();
        let Some(first) = parts.next() else {
            continue;
        };
        if first.parse::<IpAddr>().is_ok() {
            for host in parts {
                add_domain(host);
            }
        } else {
            match parts.next() {
                None => add_domain(first),
                // RPZ syntax: domain.com CNAME .
                Some(second) if second.eq_ignore_ascii_case("cname") => add_domain(first),
                _ => {}
            }
        }
    }

    if !exceptions.is_empty() {
        order.retain(|d| !exceptions.contains(d));
    }
    order
}

pub fn parse_hosts_or_blocklist(raw: &str, default_note: &str) -> Vec<HostRule> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        if clean.is_empty() || clean.starts_with('!') || clean.starts_with('[') {
            continue;
        }
        if let Some(rest) = clean.strip_prefix("||")
            && let Some(dom) = rest.strip_suffix('^')
        {
            let pat = normalize_domain(dom);
            if !pat.is_empty() && !pat.contains('/') {
                out.push(HostRule {
                    pattern: format!("**.{pat}"),
                    action: HostAction::Block,
                    enabled: true,
                    note: default_note.into(),
                });
            }
            continue;
        }
        let mut parts = clean.split_whitespace();
        let Some(first) = parts.next() else {
            continue;
        };
        if let Ok(ip) = first.parse::<IpAddr>() {
            let is_zero = matches!(
                ip,
                IpAddr::V4(v4) if v4.is_unspecified() || v4 == Ipv4Addr::LOCALHOST
            ) || matches!(
                ip,
                IpAddr::V6(v6) if v6.is_unspecified() || v6 == Ipv6Addr::LOCALHOST
            );
            for host in parts {
                let pat = normalize_domain(host);
                if pat.is_empty() || pat == "localhost" {
                    continue;
                }
                let action = if is_zero && default_note.eq_ignore_ascii_case("Blocklist") {
                    HostAction::Block
                } else {
                    match ip {
                        IpAddr::V4(v4) => HostAction::StaticIps {
                            ipv4: vec![v4],
                            ipv6: Vec::new(),
                        },
                        IpAddr::V6(v6) => HostAction::StaticIps {
                            ipv4: Vec::new(),
                            ipv6: vec![v6],
                        },
                    }
                };
                out.push(HostRule {
                    pattern: pat,
                    action,
                    enabled: true,
                    note: default_note.into(),
                });
            }
        } else if parts.next().is_none() && first.contains('.') {
            let pat = normalize_domain(first);
            if !pat.is_empty() {
                out.push(HostRule {
                    pattern: format!("**.{pat}"),
                    action: HostAction::Block,
                    enabled: true,
                    note: default_note.into(),
                });
            }
        }
    }
    out
}

pub fn export_host_rules(rules: &[HostRule]) -> String {
    let mut lines = Vec::with_capacity(rules.len() + 2);
    lines.push("# NetShift Hosts & Split-DNS Rules (#! = disabled)".to_string());
    lines.push(
        "# Syntax: IP1,IP2 dom | block dom | bypass dom | dns://srv dom | proxy://url|up dom | alias://t1,t2 dom | prefer://v4|v6|auto dom"
            .to_string(),
    );
    for r in rules {
        let prefix = if r.enabled { "" } else { "#! " };
        let target = match &r.action {
            HostAction::StaticIps { ipv4, ipv6 } => {
                let mut all: Vec<String> = ipv4.iter().map(ToString::to_string).collect();
                all.extend(ipv6.iter().map(ToString::to_string));
                all.join(",")
            }
            HostAction::Block => "block".to_string(),
            HostAction::ForwardDns { server } => format!("dns://{server}"),
            HostAction::ForwardProxy {
                proxy_url,
                upstream,
            } => format!("proxy://{proxy_url}|{upstream}"),
            HostAction::ResolveAlias { targets } => format!("alias://{}", targets.join(",")),
            HostAction::PreferIp { priority } => match priority {
                IpPriority::PreferV4 => "prefer://v4".to_string(),
                IpPriority::PreferV6 => "prefer://v6".to_string(),
                IpPriority::Auto => "prefer://auto".to_string(),
            },
            HostAction::Bypass => "bypass".to_string(),
        };
        let note = if r.note.trim().is_empty() {
            String::new()
        } else {
            format!(" # {}", r.note.trim())
        };
        lines.push(format!("{prefix}{target} {}{note}", r.pattern));
    }
    lines.join("\n")
}

pub fn parse_host_rules_bulk(raw: &str) -> Result<Vec<HostRule>, String> {
    let mut rules = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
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
        if main.is_empty() {
            continue;
        }
        let mut parts = main.split_whitespace();
        let target = parts
            .next()
            .ok_or_else(|| format!("Line {line_no}: missing target"))?;
        let hosts: Vec<&str> = parts.collect();
        if hosts.is_empty() {
            return Err(format!("Line {line_no}: missing domain pattern"));
        }

        let action = if target.eq_ignore_ascii_case("bypass") {
            HostAction::Bypass
        } else if target.eq_ignore_ascii_case("block") {
            HostAction::Block
        } else if let Some(srv) = target.strip_prefix("dns://") {
            if srv.is_empty() {
                return Err(format!("Line {line_no}: empty dns:// target"));
            }
            HostAction::ForwardDns {
                server: srv.to_string(),
            }
        } else if let Some(rest) = target.strip_prefix("proxy://") {
            let (p, u) = rest.split_once('|').ok_or_else(|| {
                format!("Line {line_no}: proxy:// must be proxy://<url>|<upstream>")
            })?;
            HostAction::ForwardProxy {
                proxy_url: p.trim().into(),
                upstream: u.trim().into(),
            }
        } else if let Some(rest) = target.strip_prefix("alias://") {
            let targets: Vec<String> = rest
                .split([',', '|'])
                .map(normalize_domain)
                .filter(|s| !s.is_empty())
                .collect();
            if targets.is_empty() {
                return Err(format!("Line {line_no}: empty alias:// target domain(s)"));
            }
            HostAction::ResolveAlias { targets }
        } else if let Some(mode_raw) = target.strip_prefix("prefer://") {
            let priority = match mode_raw.trim().to_ascii_lowercase().as_str() {
                "v4" | "ipv4" => IpPriority::PreferV4,
                "v6" | "ipv6" => IpPriority::PreferV6,
                "auto" => IpPriority::Auto,
                other => {
                    return Err(format!(
                        "Line {line_no}: invalid prefer:// mode '{other}' (use v4, v6, or auto)"
                    ));
                }
            };
            HostAction::PreferIp { priority }
        } else {
            let (mut v4, mut v6) = (Vec::new(), Vec::new());
            for tok in target.split(',').filter(|s| !s.trim().is_empty()) {
                match tok.trim().parse::<IpAddr>() {
                    Ok(IpAddr::V4(ip)) => v4.push(ip),
                    Ok(IpAddr::V6(ip)) => v6.push(ip),
                    Err(_) => return Err(format!("Line {line_no}: invalid IP '{tok}'")),
                }
            }
            if v4.is_empty() && v6.is_empty() {
                return Err(format!("Line {line_no}: no valid IPs"));
            }
            HostAction::StaticIps { ipv4: v4, ipv6: v6 }
        };
        for h in hosts {
            let pat = normalize_domain(h);
            if !pat.is_empty() {
                rules.push(HostRule {
                    pattern: pat,
                    action: action.clone(),
                    enabled,
                    note: note.clone(),
                });
            }
        }
    }
    Ok(rules)
}
