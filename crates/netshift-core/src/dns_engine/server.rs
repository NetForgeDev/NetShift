use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, Semaphore};

use super::cache::{CacheLookup, DnsCache, FlightAcquire, Singleflight};
use super::codec::{
    DnsQuestion, build_block_response, build_query, build_servfail, build_static_response,
    extract_answer_ips, extract_answer_strings, extract_min_ttl, format_answer_summary,
    inject_edns_client_subnet, is_poisoned_ip, parse_ecs_v4, parse_question, rcode,
    reorder_a_records_in_place, reorder_aaaa_records_in_place, rewrite_tx_id,
};
use super::log::{DnsLogEntry, RingLog, ServiceFileLogger, qtype_label};
use super::proxy::{forward_via_proxy_async, parse_host_port};
use super::upstream::{
    forward_doh_async, forward_doh_with_bootstrap_async, forward_doq_async, forward_dot_async,
    forward_udp_async, resolve_socket_addr_async,
};
use crate::domain::hosts::{
    CompactBlocklist, GroupAction, HostAction, HostRule, RouteOverride, TerminalDecision,
    find_matching_rule, resolve_domain_policy,
};
use crate::domain::profile::{DnsEndpoint, DnsEndpointKind, IpPriority, UpstreamStrategy};

pub trait ProxyPidGuard: Send + Sync {
    fn is_proxy_sender(&self, peer: SocketAddr, is_tcp: bool, endpoints: &[DnsEndpoint]) -> bool;
}

#[derive(Clone, Default)]
pub struct EngineConfig {
    pub profile_name: String,
    pub endpoints: Vec<DnsEndpoint>,
    pub strategy: UpstreamStrategy,
    pub fallback_dns: Option<IpAddr>,
    pub host_rules: Vec<HostRule>,
    pub blocked_domains: Arc<CompactBlocklist>,
    pub routing_groups: Arc<Vec<(GroupAction, CompactBlocklist)>>,
    pub poison_ips: Vec<String>,
    pub optimize_fastest_ip: bool,
    pub serve_stale_cache: bool,
    pub skip_https_svcb: bool,
    pub ecs_subnet: String,
    pub ip_priority: IpPriority,
    pub has_ipv6: bool,
    pub lan_bind_ips: Vec<Ipv4Addr>,
    pub initial_stats: (u64, u64, u64, u64),
    pub max_log_entries: usize,
    pub pid_guard: Option<Arc<dyn ProxyPidGuard>>,
}

impl std::fmt::Debug for EngineConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineConfig")
            .field("profile_name", &self.profile_name)
            .field("strategy", &self.strategy)
            .finish()
    }
}

#[derive(Default)]
pub struct EngineStats {
    pub total_queries: AtomicU64,
    pub hosts_hits: AtomicU64,
    pub cache_hits: AtomicU64,
    pub blocked_hits: AtomicU64,
}

type HealthMap = Mutex<HashMap<String, (u8, Option<Instant>)>>;
type LatencyMap = Mutex<HashMap<String, f32>>;
type FastestIpCache = Mutex<HashMap<(String, u16), (IpAddr, Instant)>>;

const IPV6_PROBE_TARGETS: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
];
const IPV6_PROBE_HEALTHY_INTERVAL: Duration = Duration::from_secs(90);
const IPV6_PROBE_RETRY_INTERVAL: Duration = Duration::from_secs(20);
const IPV6_PROBE_TIMEOUT: Duration = Duration::from_millis(750);

fn collect_ipv6_probe_targets(cfg: &EngineConfig) -> Vec<(IpAddr, u16, bool)> {
    // Prefer profile/ISP IPv6 DNS targets first so intranet & domestic IPv6 work accurately
    let mut out = Vec::with_capacity(4);
    let mut push = |ip: Ipv6Addr, port: u16, is_udp: bool| {
        if !ip.is_loopback() && !ip.is_unspecified() && out.len() < 4 {
            let entry = (IpAddr::V6(ip), port, is_udp);
            if !out.contains(&entry) {
                out.push(entry);
            }
        }
    };
    for ep in cfg.endpoints.iter().filter(|e| e.enabled) {
        match ep.kind {
            DnsEndpointKind::Plain => {
                for raw in [ep.target.trim(), ep.secondary.trim()] {
                    if let Ok(v6) = raw.parse::<Ipv6Addr>() {
                        push(v6, 53, true);
                    }
                }
            }
            DnsEndpointKind::DoH => {
                if let Ok(v6) = ep.secondary.trim().parse::<Ipv6Addr>() {
                    push(v6, 443, false);
                }
            }
            DnsEndpointKind::DoT | DnsEndpointKind::DoQ => {
                if let Ok(v6) = ep.secondary.trim().parse::<Ipv6Addr>() {
                    push(v6, 853, false);
                }
            }
            DnsEndpointKind::Proxy => {}
        }
    }
    if let Some(IpAddr::V6(fb)) = cfg.fallback_dns {
        push(fb, 53, true);
    }
    for ip in IPV6_PROBE_TARGETS {
        push(ip, 443, false);
    }
    out
}

async fn probe_single_v6(ip: IpAddr, port: u16, is_udp: bool) -> bool {
    let addr = SocketAddr::new(ip, port);
    if is_udp {
        let q = build_query(".", 2, 0x4E57);
        forward_udp_async(addr, &q, 750).await.is_ok()
    } else {
        tokio::time::timeout(IPV6_PROBE_TIMEOUT, TcpStream::connect(addr))
            .await
            .is_ok_and(|r| r.is_ok())
    }
}

async fn probe_ipv6_reachable(targets: Vec<(IpAddr, u16, bool)>) -> bool {
    if targets.is_empty() {
        return false;
    }
    let (tx, mut rx) = tokio::sync::mpsc::channel(targets.len());
    for (ip, port, is_udp) in targets {
        let tx = tx.clone();
        tokio::spawn(async move {
            if probe_single_v6(ip, port, is_udp).await {
                let _ = tx.send(()).await;
            }
        });
    }
    drop(tx);
    if rx.recv().await.is_some() {
        return true;
    }
    // Intranet / international blackout guard: if global IPv4 is ALSO unreachable,
    // keep trusting OS IPv6 route state instead of falsely disabling IPv6.
    let v4_global = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
    let v4_ok = tokio::time::timeout(IPV6_PROBE_TIMEOUT, TcpStream::connect(v4_global))
        .await
        .is_ok_and(|r| r.is_ok());
    !v4_ok
}

const fn companion_qtype(
    pref: IpPriority,
    qtype: u16,
    has_v6: bool,
) -> Option<(u16, &'static str)> {
    if !has_v6 {
        return None;
    }
    match (pref, qtype) {
        (IpPriority::PreferV4, 28) => Some((1, "PREF-V4")),
        (IpPriority::PreferV6, 1) => Some((28, "PREF-V6")),
        _ => None,
    }
}

struct SharedEngine {
    cfg: RwLock<Arc<EngineConfig>>,
    cache: DnsCache,
    flight: Arc<Singleflight>,
    fastest_cache: FastestIpCache,
    bypass_domains: Mutex<HashMap<String, Instant>>,
    health: HealthMap,
    ewma_ms: LatencyMap,
    rr_cursor: AtomicUsize,
    ring_log: RingLog,
    file_logger: Option<ServiceFileLogger>,
    stats: EngineStats,
    ipv6_reachable: AtomicBool,
    ipv6_notify: Arc<Notify>,
    stop: AtomicBool,
    sem: Arc<Semaphore>,
    started_at: Instant,
}

impl SharedEngine {
    fn effective_has_ipv6(&self, cfg: &EngineConfig) -> bool {
        cfg.has_ipv6 && self.ipv6_reachable.load(Ordering::Relaxed)
    }
}

pub struct LocalDnsServer {
    pub bound_ip: Ipv4Addr,
    pub bound_ip6: Option<Ipv6Addr>,
    pub bound_lan_ips: Vec<Ipv4Addr>,
    shared: Arc<SharedEngine>,
    rt: Option<tokio::runtime::Runtime>,
}

#[derive(Debug, Clone)]
pub struct LookupOutcome {
    pub domain: String,
    pub qtype: &'static str,
    pub route: &'static str,
    pub status: &'static str,
    pub elapsed_ms: u32,
    pub answers: Vec<String>,
}

fn check_proxy_sender(cfg: &EngineConfig, peer: Option<SocketAddr>, is_tcp: bool) -> bool {
    let (Some(guard), Some(addr)) = (&cfg.pid_guard, peer) else {
        return false;
    };
    guard.is_proxy_sender(addr, is_tcp, &cfg.endpoints)
}

fn compute_skip_proxy(
    shared: &SharedEngine,
    cfg: &EngineConfig,
    peer: Option<SocketAddr>,
    is_tcp: bool,
    qname: &str,
) -> bool {
    check_proxy_sender(cfg, peer, is_tcp)
        || is_transport_host(cfg, qname)
        || shared
            .bypass_domains
            .lock()
            .ok()
            .and_then(|m| m.get(qname).copied())
            .is_some_and(|e| e > Instant::now())
}

fn prepare_upstream_query<'a>(
    cfg: &EngineConfig,
    query: &'a [u8],
    ecs_buf: &'a mut Vec<u8>,
) -> &'a [u8] {
    if let Some(ecs) = parse_ecs_v4(&cfg.ecs_subnet) {
        *ecs_buf = inject_edns_client_subnet(query, ecs);
        ecs_buf.as_slice()
    } else {
        query
    }
}

fn url_host(raw: &str) -> Option<String> {
    let s = raw.trim().split("://").nth(1).unwrap_or(raw.trim());
    let hp = s.rsplit_once('@').map_or(s, |(_, r)| r).split('/').next()?;
    let h = hp
        .strip_prefix('[')
        .and_then(|r| r.split(']').next())
        .unwrap_or_else(|| hp.split(':').next().unwrap_or(""));
    (!h.is_empty() && h.parse::<IpAddr>().is_err()).then(|| h.to_ascii_lowercase())
}

fn is_transport_host(cfg: &EngineConfig, qname: &str) -> bool {
    let q = qname.to_ascii_lowercase();
    cfg.endpoints
        .iter()
        .filter(|e| e.enabled)
        .any(|ep| match ep.kind {
            DnsEndpointKind::Plain => false,
            DnsEndpointKind::DoH => url_host(&ep.target).is_some_and(|h| h == q),
            DnsEndpointKind::DoT | DnsEndpointKind::DoQ => {
                parse_host_port(&ep.target, 853).is_ok_and(|(h, _)| h.eq_ignore_ascii_case(&q))
            }
            DnsEndpointKind::Proxy => [url_host(&ep.target), url_host(&ep.secondary)]
                .into_iter()
                .flatten()
                .any(|h| h == q),
        })
}

fn ep_key(ep: &DnsEndpoint) -> String {
    format!("{:?}:{}", ep.kind, ep.target.trim())
}

fn is_tripped(sh: &SharedEngine, key: &str) -> bool {
    sh.health
        .lock()
        .ok()
        .and_then(|m| m.get(key).and_then(|(_, until)| *until))
        .is_some_and(|u| u > Instant::now())
}

fn mark_ok(sh: &SharedEngine, key: &str) {
    if let Ok(mut m) = sh.health.lock() {
        m.remove(key);
    }
}

fn record_ewma(sh: &SharedEngine, key: &str, sample_ms: f32) {
    if let Ok(mut m) = sh.ewma_ms.lock() {
        let cur = m.entry(key.to_string()).or_insert(sample_ms);
        *cur = (*cur * 0.7) + (sample_ms * 0.3);
    }
}

fn get_ewma(sh: &SharedEngine, key: &str) -> f32 {
    sh.ewma_ms
        .lock()
        .ok()
        .and_then(|m| m.get(key).copied())
        .unwrap_or(50.0)
}

fn mark_fail(sh: &SharedEngine, key: String) {
    if let Ok(mut m) = sh.health.lock() {
        let e = m.entry(key).or_insert((0, None));
        e.0 = e.0.saturating_add(1);
        if e.0 >= 3 {
            e.1 = Some(Instant::now() + Duration::from_secs(15));
        }
    }
}

async fn forward_custom_dns_async(server: &str, query: &[u8]) -> Result<Vec<u8>, String> {
    let s = server.trim();
    if s.to_ascii_lowercase().starts_with("https://") {
        return forward_doh_async(s, query, None).await;
    }
    let (h, p) = parse_host_port(s, 53)?;
    let addr = resolve_socket_addr_async(h, p, None).await?;
    forward_udp_async(addr, query, 2500).await
}

async fn resolve_direct_bypass_async(cfg: &EngineConfig, query: &[u8]) -> Result<Vec<u8>, String> {
    let mut cands = Vec::new();
    for ep in cfg
        .endpoints
        .iter()
        .filter(|e| e.enabled && e.kind == DnsEndpointKind::Plain)
    {
        for raw in [ep.target.trim(), ep.secondary.trim()] {
            if let Ok(ip) = raw.parse::<IpAddr>()
                && !ip.is_loopback()
                && !cands.contains(&ip)
            {
                cands.push(ip);
            }
        }
    }
    for ip in [
        cfg.fallback_dns,
        Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
    ]
    .into_iter()
    .flatten()
    {
        if !ip.is_loopback() && !cands.contains(&ip) {
            cands.push(ip);
        }
    }
    for ip in cands {
        if let Ok(r) = forward_udp_async(SocketAddr::new(ip, 53), query, 900).await {
            return Ok(r);
        }
    }
    Err("Direct bypass timed out".into())
}

async fn resolve_with_route_override(
    shared: &Arc<SharedEngine>,
    cfg: &EngineConfig,
    route: Option<&RouteOverride<'_>>,
    query: &[u8],
    skip_proxy: bool,
) -> Result<Vec<u8>, String> {
    match route {
        Some(RouteOverride::Bypass) => resolve_direct_bypass_async(cfg, query).await,
        Some(RouteOverride::ForwardDns(server)) => forward_custom_dns_async(server, query).await,
        Some(RouteOverride::ForwardProxy {
            proxy_url,
            upstream,
        }) => forward_via_proxy_async(proxy_url, upstream, query).await,
        None => {
            let candidates: Vec<DnsEndpoint> = cfg
                .endpoints
                .iter()
                .filter(|e| e.enabled && !(skip_proxy && e.kind == DnsEndpointKind::Proxy))
                .cloned()
                .collect();
            if !candidates.is_empty() {
                query_candidates_async(shared, cfg, candidates, query)
                    .await
                    .map(|(_, r)| r)
                    .map_err(|(_, e)| e)
            } else {
                resolve_direct_bypass_async(cfg, query).await
            }
        }
    }
}

async fn resolve_alias_targets_async(
    shared: &Arc<SharedEngine>,
    cfg: &EngineConfig,
    targets: &[String],
    route: Option<&RouteOverride<'_>>,
    orig_query: &[u8],
    q: &DnsQuestion,
    skip_proxy: bool,
) -> Result<Vec<u8>, String> {
    if q.qtype != 1 && q.qtype != 28 {
        return Ok(build_static_response(orig_query, q, &[], &[]));
    }
    if q.qtype == 28 && !shared.effective_has_ipv6(cfg) {
        return Ok(build_static_response(orig_query, q, &[], &[]));
    }

    let mut v4s = Vec::new();
    let mut v6s = Vec::new();
    let mut last_err = None;

    for target_dom in targets {
        let dom = target_dom.trim();
        if dom.is_empty() {
            continue;
        }
        if let Some(rule) = find_matching_rule(&cfg.host_rules, dom)
            && let HostAction::StaticIps { ipv4, ipv6 } = &rule.action
        {
            for ip in ipv4 {
                if !v4s.contains(ip) {
                    v4s.push(*ip);
                }
            }
            for ip in ipv6 {
                if !v6s.contains(ip) {
                    v6s.push(*ip);
                }
            }
            continue;
        }

        let sub_q = build_query(dom, q.qtype, q.tx_id);
        let mut ecs_buf = Vec::new();
        let up_q = prepare_upstream_query(cfg, &sub_q, &mut ecs_buf);
        match resolve_with_route_override(shared, cfg, route, up_q, skip_proxy).await {
            Ok(resp) => {
                for ip in extract_answer_ips(&resp) {
                    match ip {
                        IpAddr::V4(v4) if !v4s.contains(&v4) => v4s.push(v4),
                        IpAddr::V6(v6) if !v6s.contains(&v6) => v6s.push(v6),
                        _ => {}
                    }
                }
                if (q.qtype == 1 && !v4s.is_empty()) || (q.qtype == 28 && !v6s.is_empty()) {
                    break;
                }
            }
            Err(e) => last_err = Some(e),
        }
    }

    if v4s.is_empty() && v6s.is_empty() {
        if let Some(err) = last_err {
            return Err(err);
        }
        return Ok(build_static_response(orig_query, q, &[], &[]));
    }

    if q.qtype == 1 && cfg.optimize_fastest_ip && v4s.len() >= 2 {
        let all: Vec<IpAddr> = v4s.iter().copied().map(IpAddr::V4).collect();
        if let Some(IpAddr::V4(best)) = cached_fastest_ip(shared, &q.qname, 1, &all)
            && let Some(pos) = v4s.iter().position(|x| *x == best)
        {
            v4s.swap(0, pos);
        }
    } else if q.qtype == 28 && cfg.optimize_fastest_ip && v6s.len() >= 2 {
        let all: Vec<IpAddr> = v6s.iter().copied().map(IpAddr::V6).collect();
        if let Some(IpAddr::V6(best)) = cached_fastest_ip(shared, &q.qname, 28, &all)
            && let Some(pos) = v6s.iter().position(|x| *x == best)
        {
            v6s.swap(0, pos);
        }
    }

    Ok(build_static_response(orig_query, q, &v4s, &v6s))
}

fn composed_route_tag(has_alias: bool, route: Option<&RouteOverride<'_>>) -> &'static str {
    match (has_alias, route) {
        (true, Some(RouteOverride::Bypass)) => "ALIAS+BYP",
        (true, Some(RouteOverride::ForwardDns(_))) => "ALIAS+DNS",
        (true, Some(RouteOverride::ForwardProxy { .. })) => "ALIAS+PRX",
        (true, None) => "HOST-ALIAS",
        (false, Some(RouteOverride::Bypass)) => "BYPASS",
        (false, Some(RouteOverride::ForwardDns(_))) => "HOST-DNS",
        (false, Some(RouteOverride::ForwardProxy { .. })) => "HOST-PROXY",
        (false, None) => "ENGINE",
    }
}

async fn check_companion_family_async(
    shared: &Arc<SharedEngine>,
    cfg: &EngineConfig,
    q: &DnsQuestion,
    alt_qt: u16,
    alias_targets: Option<&[String]>,
    route: Option<&RouteOverride<'_>>,
    skip_proxy: bool,
) -> Option<String> {
    let check_q = build_query(&q.qname, alt_qt, q.tx_id);
    let res = if let Some(targets) = alias_targets {
        let cq = DnsQuestion {
            tx_id: q.tx_id,
            qname: q.qname.clone(),
            qtype: alt_qt,
            qclass: q.qclass,
            end_offset: check_q.len(),
        };
        resolve_alias_targets_async(shared, cfg, targets, route, &check_q, &cq, skip_proxy).await
    } else {
        let mut ecs_buf = Vec::new();
        let up_check = prepare_upstream_query(cfg, &check_q, &mut ecs_buf);
        resolve_with_route_override(shared, cfg, route, up_check, skip_proxy).await
    };
    let resp = res.ok()?;
    let has_family = extract_answer_ips(&resp)
        .iter()
        .any(|ip| (alt_qt == 1 && ip.is_ipv4()) || (alt_qt == 28 && ip.is_ipv6()));
    has_family.then(|| format_answer_summary(&resp))
}

pub async fn query_endpoint_async(ep: &DnsEndpoint, query: &[u8]) -> Result<Vec<u8>, String> {
    let boot = ep.secondary.trim().parse::<IpAddr>().ok();
    match ep.kind {
        DnsEndpointKind::Plain => {
            let mut last = Err("Empty DNS entry".into());
            for raw in [ep.target.trim(), ep.secondary.trim()] {
                if let Ok(ip) = raw.parse::<IpAddr>() {
                    match forward_udp_async(SocketAddr::new(ip, 53), query, 1500).await {
                        Ok(r) => return Ok(r),
                        Err(e) => last = Err(e),
                    }
                }
            }
            last
        }
        DnsEndpointKind::DoH => {
            forward_doh_with_bootstrap_async(ep.target.trim(), boot, query, None).await
        }
        DnsEndpointKind::DoT => {
            let (h, p) = parse_host_port(&ep.target, 853)?;
            forward_dot_async(h, p, boot, query).await
        }
        DnsEndpointKind::DoQ => {
            let (h, p) = parse_host_port(&ep.target, 853)?;
            forward_doq_async(h, p, boot, query).await
        }
        DnsEndpointKind::Proxy => {
            forward_via_proxy_async(ep.target.trim(), ep.secondary.trim(), query).await
        }
    }
}

fn cached_fastest_ip(
    shared: &SharedEngine,
    qname: &str,
    qtype: u16,
    ips: &[IpAddr],
) -> Option<IpAddr> {
    let g = shared.fastest_cache.lock().ok()?;
    let (ip, ts) = g.get(&(qname.to_string(), qtype))?;
    (ts.elapsed() < Duration::from_secs(300) && ips.contains(ip)).then_some(*ip)
}

fn reorder_by_winner(pkt: &mut [u8], winner: IpAddr) {
    match winner {
        IpAddr::V4(v4) => reorder_a_records_in_place(pkt, v4),
        IpAddr::V6(v6) => reorder_aaaa_records_in_place(pkt, v6),
    }
}

/// Zero-latency background prober supporting both IPv4 (distinct `/24`) and IPv6 (distinct `/64`).
fn spawn_background_fastest_probe(
    shared: Arc<SharedEngine>,
    qname: String,
    cache_key: (String, u16, u16),
    mut cached_pkt: Vec<u8>,
    ips: Vec<IpAddr>,
) {
    let mut selected = Vec::with_capacity(4);
    let mut seen_prefix: Vec<[u8; 8]> = Vec::with_capacity(4);
    for &ip in &ips {
        let key: [u8; 8] = match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                [4, o[0], o[1], o[2], 0, 0, 0, 0]
            }
            IpAddr::V6(v6) => {
                let o = v6.octets();
                [o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]]
            }
        };
        if !seen_prefix.contains(&key) {
            seen_prefix.push(key);
            selected.push(ip);
            if selected.len() >= 4 {
                break;
            }
        }
    }
    if selected.len() < 2 {
        selected = ips.into_iter().take(4).collect();
    }
    if selected.len() < 2 {
        return;
    }

    let qtype = cache_key.1;
    tokio::spawn(async move {
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        for ip in selected {
            let tx = tx.clone();
            tokio::spawn(async move {
                if tokio::time::timeout(
                    Duration::from_millis(350),
                    TcpStream::connect(SocketAddr::new(ip, 443)),
                )
                .await
                .is_ok_and(|r| r.is_ok())
                {
                    let _ = tx.send(ip).await;
                }
            });
        }
        drop(tx);
        if let Some(winner) = rx.recv().await {
            if let Ok(mut g) = shared.fastest_cache.lock() {
                if g.len() >= 512 {
                    g.retain(|_, (_, ts)| ts.elapsed() < Duration::from_secs(300));
                }
                g.insert((qname, qtype), (winner, Instant::now()));
            }
            reorder_by_winner(&mut cached_pkt, winner);
            shared.cache.update_packet_in_place(&cache_key, cached_pkt);
        }
    });
}

/// Checks if the companion IP family (`A` for `AAAA`, or `AAAA` for `A`) has records and
/// returns its formatted IP summary (e.g. `2606:4700::1111 (+1)`) for Inspector logs.
async fn domain_preferred_ip_summary(
    shared: &Arc<SharedEngine>,
    cfg: &EngineConfig,
    qname: &str,
    want_qtype: u16,
    qclass: u16,
    skip_proxy: bool,
) -> Option<String> {
    let matches_family = |pkt: &[u8]| {
        extract_answer_ips(pkt).iter().any(|ip| match want_qtype {
            1 => ip.is_ipv4(),
            28 => ip.is_ipv6(),
            _ => false,
        })
    };

    let key = (qname.to_string(), want_qtype, qclass);
    if let CacheLookup::Fresh(pkt) | CacheLookup::ServeAndRefresh(pkt) =
        shared.cache.get_with_stale(&key, cfg.serve_stale_cache)
    {
        return matches_family(&pkt).then(|| format_answer_summary(&pkt));
    }

    let sub_q = build_query(qname, want_qtype, 0x4E56);
    let mut ecs_buf = Vec::new();
    let up_q = prepare_upstream_query(cfg, &sub_q, &mut ecs_buf);
    let candidates: Vec<DnsEndpoint> = cfg
        .endpoints
        .iter()
        .filter(|e| e.enabled && !(skip_proxy && e.kind == DnsEndpointKind::Proxy))
        .cloned()
        .collect();
    let mut outcome = query_candidates_async(shared, cfg, candidates, up_q).await;
    if outcome.is_err()
        && (skip_proxy || cfg.endpoints.iter().all(|e| !e.enabled))
        && let Ok(r) = resolve_direct_bypass_async(cfg, &sub_q).await
    {
        outcome = Ok(("BYPASS", r));
    }
    let Ok((_, mut resp)) = outcome else {
        return None;
    };
    let ips = extract_answer_ips(&resp);
    let has_it = ips.iter().any(|ip| match want_qtype {
        1 => ip.is_ipv4(),
        28 => ip.is_ipv6(),
        _ => false,
    });
    if cfg.optimize_fastest_ip
        && rcode(&resp) == 0
        && ips.len() >= 2
        && let Some(best) = cached_fastest_ip(shared, qname, want_qtype, &ips)
    {
        reorder_by_winner(&mut resp, best);
    }
    let summary = has_it.then(|| format_answer_summary(&resp));
    let ttl = extract_min_ttl(&resp);
    shared.cache.insert(key, u64::from(ttl), resp);
    summary
}

fn validate_upstream_response(
    resp: Vec<u8>,
    poison_ips: &[String],
    tag: &'static str,
) -> Result<Vec<u8>, (&'static str, String)> {
    let rc = rcode(&resp);
    if !matches!(rc, 0 | 3) {
        return Err((tag, format!("rcode {rc}")));
    }
    if !poison_ips.is_empty()
        && rc == 0
        && extract_answer_ips(&resp)
            .iter()
            .any(|ip| is_poisoned_ip(*ip, poison_ips))
    {
        return Err((tag, "Poisoned/Filter IP".into()));
    }
    Ok(resp)
}

async fn query_candidates_async(
    shared: &Arc<SharedEngine>,
    cfg: &EngineConfig,
    candidates: Vec<DnsEndpoint>,
    query: &[u8],
) -> Result<(&'static str, Vec<u8>), (&'static str, String)> {
    if candidates.is_empty() {
        return Err(("ENGINE", "No enabled DNS endpoints".into()));
    }
    let any_healthy = candidates.iter().any(|e| !is_tripped(shared, &ep_key(e)));
    let mut healthy: Vec<DnsEndpoint> = candidates
        .into_iter()
        .filter(|e| !any_healthy || !is_tripped(shared, &ep_key(e)))
        .collect();

    if cfg.strategy == UpstreamStrategy::LoadBalance && healthy.len() > 1 {
        let rot = shared.rr_cursor.fetch_add(1, Ordering::Relaxed) % healthy.len();
        healthy.rotate_left(rot);
    } else if cfg.strategy == UpstreamStrategy::Adaptive && healthy.len() > 1 {
        healthy.sort_by(|a, b| {
            get_ewma(shared, &ep_key(a))
                .partial_cmp(&get_ewma(shared, &ep_key(b)))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
    }

    if cfg.strategy == UpstreamStrategy::Parallel && healthy.len() >= 2 {
        let mut join_set = tokio::task::JoinSet::new();
        for ep in healthy[..2].iter().cloned() {
            let q = query.to_vec();
            let poison = cfg.poison_ips.clone();
            let sh = shared.clone();
            join_set.spawn(async move {
                let ek = ep_key(&ep);
                let tag = ep.kind.tag();
                let t0 = Instant::now();
                match query_endpoint_async(&ep, &q).await {
                    Ok(resp) => match validate_upstream_response(resp, &poison, tag) {
                        Ok(ok) => {
                            mark_ok(&sh, &ek);
                            record_ewma(&sh, &ek, t0.elapsed().as_millis().max(1) as f32);
                            Ok((tag, ok))
                        }
                        Err(err) => Err(err),
                    },
                    Err(e) => {
                        mark_fail(&sh, ek);
                        Err((tag, e))
                    }
                }
            });
        }
        let mut last_err = None;
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(Ok(hit)) => {
                    join_set.abort_all();
                    return Ok(hit);
                }
                Ok(Err(e)) => last_err = Some(e),
                Err(_) => {}
            }
        }
        for ep in healthy.into_iter().skip(2) {
            let ek = ep_key(&ep);
            let tag = ep.kind.tag();
            match query_endpoint_async(&ep, query).await {
                Ok(resp) => match validate_upstream_response(resp, &cfg.poison_ips, tag) {
                    Ok(ok) => {
                        mark_ok(shared, &ek);
                        return Ok((tag, ok));
                    }
                    Err(err) => last_err = Some(err),
                },
                Err(e) => {
                    mark_fail(shared, ek);
                    last_err = Some((tag, e));
                }
            }
        }
        return Err(last_err.unwrap_or(("ENGINE", "All parallel upstreams failed".into())));
    }

    let mut last_err = None;
    for ep in healthy {
        let ek = ep_key(&ep);
        let tag = ep.kind.tag();
        let t0 = Instant::now();
        match query_endpoint_async(&ep, query).await {
            Ok(resp) => match validate_upstream_response(resp, &cfg.poison_ips, tag) {
                Ok(ok) => {
                    mark_ok(shared, &ek);
                    record_ewma(shared, &ek, t0.elapsed().as_millis().max(1) as f32);
                    return Ok((tag, ok));
                }
                Err(err) => last_err = Some(err),
            },
            Err(e) => {
                mark_fail(shared, ek);
                last_err = Some((tag, e));
            }
        }
    }
    Err(last_err.unwrap_or(("ENGINE", "No upstream available".into())))
}

async fn refresh_cache_background(
    shared: Arc<SharedEngine>,
    query: Vec<u8>,
    skip_proxy_flag: bool,
) {
    let Some(q) = parse_question(&query) else {
        return;
    };
    let cfg = shared
        .cfg
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|e| e.into_inner().clone());
    let skip_proxy = skip_proxy_flag || compute_skip_proxy(&shared, &cfg, None, false, &q.qname);
    let FlightAcquire::Leader(leader) =
        shared
            .flight
            .acquire((q.qname.clone(), q.qtype, skip_proxy))
    else {
        return;
    };
    let candidates: Vec<DnsEndpoint> = cfg
        .endpoints
        .iter()
        .filter(|e| e.enabled && !(skip_proxy && e.kind == DnsEndpointKind::Proxy))
        .cloned()
        .collect();
    let mut ecs_buf = Vec::new();
    let upstream_query = prepare_upstream_query(&cfg, &query, &mut ecs_buf);
    let mut outcome = query_candidates_async(&shared, &cfg, candidates, upstream_query).await;
    if outcome.is_err()
        && (skip_proxy || cfg.endpoints.iter().all(|e| !e.enabled))
        && let Ok(r) = resolve_direct_bypass_async(&cfg, &query).await
    {
        outcome = Ok(("BYPASS", r));
    }
    if let Ok((_, mut resp)) = outcome {
        if cfg.optimize_fastest_ip && rcode(&resp) == 0 && matches!(q.qtype, 1 | 28) {
            let ips = extract_answer_ips(&resp);
            if let Some(best) = cached_fastest_ip(&shared, &q.qname, q.qtype, &ips) {
                reorder_by_winner(&mut resp, best);
            }
        }
        let ttl = extract_min_ttl(&resp);
        shared
            .cache
            .insert((q.qname, q.qtype, q.qclass), u64::from(ttl), resp.clone());
        leader.complete(resp);
    }
}

async fn resolve_query_core(
    shared: Arc<SharedEngine>,
    query: &[u8],
    peer: Option<SocketAddr>,
    is_tcp: bool,
    bypass_cache: bool,
) -> (Vec<u8>, &'static str, &'static str, u32) {
    let started = Instant::now();
    shared.stats.total_queries.fetch_add(1, Ordering::Relaxed);
    let ms = || started.elapsed().as_millis().max(1) as u32;

    let Some(q) = parse_question(query) else {
        return (build_servfail(query), "PARSE", "ERR", ms());
    };
    let cfg = shared
        .cfg
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|e| e.into_inner().clone());

    // 1. Composable Split-DNS Policy Pipeline (Terminal vs Alias + Route + IP Priority)
    let policy = resolve_domain_policy(&cfg.host_rules, &q.qname, cfg.ip_priority);
    let has_v6 = shared.effective_has_ipv6(&cfg);
    let effective_ip_pref = policy.ip_priority;
    let skip_proxy_req = compute_skip_proxy(&shared, &cfg, peer, is_tcp, &q.qname);

    if let Some(term) = &policy.terminal {
        shared.stats.hosts_hits.fetch_add(1, Ordering::Relaxed);
        return match term {
            TerminalDecision::StaticIps { ipv4, ipv6 } => {
                let pkt = build_static_response(query, &q, ipv4, ipv6);
                let elapsed = ms();
                shared.ring_log.push(
                    q.qname,
                    q.qtype,
                    "HOSTS",
                    "OK",
                    elapsed,
                    format_answer_summary(&pkt),
                );
                (pkt, "HOSTS", "OK", elapsed)
            }
            TerminalDecision::Block => {
                shared.stats.blocked_hits.fetch_add(1, Ordering::Relaxed);
                let pkt = build_block_response(query, &q);
                let elapsed = ms();
                shared
                    .ring_log
                    .push(q.qname, q.qtype, "BLOCK", "BLK", elapsed, "Blocked".into());
                (pkt, "BLOCK", "BLK", elapsed)
            }
        };
    }

    if policy.alias_targets.is_some() || policy.route.is_some() {
        shared.stats.hosts_hits.fetch_add(1, Ordering::Relaxed);
        if let Some((alt_qt, pref_tag)) = companion_qtype(effective_ip_pref, q.qtype, has_v6)
            && let Some(ip_summary) = check_companion_family_async(
                &shared,
                &cfg,
                &q,
                alt_qt,
                policy.alias_targets,
                policy.route.as_ref(),
                skip_proxy_req,
            )
            .await
        {
            let pkt = build_static_response(query, &q, &[], &[]);
            let elapsed = ms();
            shared
                .ring_log
                .push(q.qname, q.qtype, pref_tag, "OK", elapsed, ip_summary);
            return (pkt, pref_tag, "OK", elapsed);
        }

        let route_tag = composed_route_tag(policy.alias_targets.is_some(), policy.route.as_ref());
        let res = if let Some(targets) = policy.alias_targets {
            resolve_alias_targets_async(
                &shared,
                &cfg,
                targets,
                policy.route.as_ref(),
                query,
                &q,
                skip_proxy_req,
            )
            .await
        } else {
            let mut ecs_buf = Vec::new();
            let up_q = prepare_upstream_query(&cfg, query, &mut ecs_buf);
            resolve_with_route_override(&shared, &cfg, policy.route.as_ref(), up_q, skip_proxy_req)
                .await
        };
        let elapsed = ms();
        return match res {
            Ok(mut r) => {
                rewrite_tx_id(&mut r, q.tx_id);
                shared.ring_log.push(
                    q.qname,
                    q.qtype,
                    route_tag,
                    "OK",
                    elapsed,
                    format_answer_summary(&r),
                );
                (r, route_tag, "OK", elapsed)
            }
            Err(e) => {
                if let Some(fl) = &shared.file_logger {
                    fl.log_error(route_tag, &format!("{}: {e}", q.qname));
                }
                shared
                    .ring_log
                    .push(q.qname, q.qtype, route_tag, "ERR", elapsed, e);
                (build_servfail(query), route_tag, "ERR", elapsed)
            }
        };
    }

    // 1b. High-Speed Compact Adblock (Custom Bypass/Host rules above act as Whitelist)
    if cfg.blocked_domains.contains_domain(&q.qname) {
        shared.stats.blocked_hits.fetch_add(1, Ordering::Relaxed);
        let pkt = build_block_response(query, &q);
        let elapsed = ms();
        shared.ring_log.push(
            q.qname,
            q.qtype,
            "ADBLOCK",
            "BLK",
            elapsed,
            "Blocklist".into(),
        );
        return (pkt, "ADBLOCK", "BLK", elapsed);
    }

    // 1c. Compact O(1) Split-DNS Routing Lists
    if let Some((action, _)) = cfg
        .routing_groups
        .iter()
        .find(|(_, list)| list.contains_domain(&q.qname))
    {
        shared.stats.hosts_hits.fetch_add(1, Ordering::Relaxed);
        let grp_route = match action {
            GroupAction::Bypass => Some(RouteOverride::Bypass),
            GroupAction::ForwardDns { server } => Some(RouteOverride::ForwardDns(server.as_str())),
            GroupAction::ForwardProxy {
                proxy_url,
                upstream,
            } => Some(RouteOverride::ForwardProxy {
                proxy_url: proxy_url.as_str(),
                upstream: upstream.as_str(),
            }),
            GroupAction::ResolveAlias { .. } | GroupAction::Block => None,
        };
        let grp_alias = match action {
            GroupAction::ResolveAlias { targets } => Some(targets.as_slice()),
            _ => None,
        };
        if !matches!(action, GroupAction::Block)
            && let Some((alt_qt, pref_tag)) = companion_qtype(effective_ip_pref, q.qtype, has_v6)
            && let Some(ip_summary) = check_companion_family_async(
                &shared,
                &cfg,
                &q,
                alt_qt,
                grp_alias,
                grp_route.as_ref(),
                skip_proxy_req,
            )
            .await
        {
            let pkt = build_static_response(query, &q, &[], &[]);
            let elapsed = ms();
            shared
                .ring_log
                .push(q.qname, q.qtype, pref_tag, "OK", elapsed, ip_summary);
            return (pkt, pref_tag, "OK", elapsed);
        }
        let (route, res) = match action {
            GroupAction::Block => ("ADBLOCK", Ok(build_block_response(query, &q))),
            GroupAction::ResolveAlias { targets } => (
                "LIST-ALIAS",
                resolve_alias_targets_async(
                    &shared,
                    &cfg,
                    targets,
                    None,
                    query,
                    &q,
                    skip_proxy_req,
                )
                .await,
            ),
            other => {
                let tag = match other {
                    GroupAction::Bypass => "LIST-BYP",
                    GroupAction::ForwardDns { .. } => "LIST-DNS",
                    GroupAction::ForwardProxy { .. } => "LIST-PRX",
                    _ => "ENGINE",
                };
                let mut ecs_buf = Vec::new();
                let up_q = prepare_upstream_query(&cfg, query, &mut ecs_buf);
                (
                    tag,
                    resolve_with_route_override(
                        &shared,
                        &cfg,
                        grp_route.as_ref(),
                        up_q,
                        skip_proxy_req,
                    )
                    .await,
                )
            }
        };
        let elapsed = ms();
        return match res {
            Ok(mut r) => {
                rewrite_tx_id(&mut r, q.tx_id);
                shared.ring_log.push(
                    q.qname,
                    q.qtype,
                    route,
                    "OK",
                    elapsed,
                    format_answer_summary(&r),
                );
                (r, route, "OK", elapsed)
            }
            Err(e) => {
                shared
                    .ring_log
                    .push(q.qname, q.qtype, route, "ERR", elapsed, e);
                (build_servfail(query), route, "ERR", elapsed)
            }
        };
    }

    // 2a. Optional Fast-Skip HTTPS/SVCB (QTYPE 65)
    if q.qtype == 65 && cfg.skip_https_svcb {
        let pkt = build_static_response(query, &q, &[], &[]);
        let elapsed = ms();
        shared.ring_log.push(
            q.qname,
            q.qtype,
            "NO-HTTPS",
            "OK",
            elapsed,
            "HTTPS skipped".into(),
        );
        return (pkt, "NO-HTTPS", "OK", elapsed);
    }

    // 2b. IPv6 Auto-Guard when OS lacks IPv6 or modem WAN IPv6 is unreachable
    if q.qtype == 28 && !has_v6 {
        let pkt = build_static_response(query, &q, &[], &[]);
        let elapsed = ms();
        shared.ring_log.push(
            q.qname,
            q.qtype,
            "NO-V6",
            "OK",
            elapsed,
            "IPv6 skipped".into(),
        );
        return (pkt, "NO-V6", "OK", elapsed);
    }

    // 2c. Smart IPv4/IPv6 Priority (logs actual preferred IP; falls back cleanly if WAN v6 drops)
    if let Some((alt_qt, pref_tag)) = companion_qtype(effective_ip_pref, q.qtype, has_v6)
        && let Some(ip_summary) =
            domain_preferred_ip_summary(&shared, &cfg, &q.qname, alt_qt, q.qclass, skip_proxy_req)
                .await
    {
        let pkt = build_static_response(query, &q, &[], &[]);
        let elapsed = ms();
        shared
            .ring_log
            .push(q.qname, q.qtype, pref_tag, "OK", elapsed, ip_summary);
        return (pkt, pref_tag, "OK", elapsed);
    }

    // 3. TTL Cache Lookup with Serve-Stale + Background Prefetch (RFC 8767)
    let cache_key = (q.qname.clone(), q.qtype, q.qclass);
    if !bypass_cache {
        match shared
            .cache
            .get_with_stale(&cache_key, cfg.serve_stale_cache)
        {
            CacheLookup::Fresh(mut cached) => {
                shared.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
                rewrite_tx_id(&mut cached, q.tx_id);
                let elapsed = ms();
                shared.ring_log.push(
                    q.qname,
                    q.qtype,
                    "CACHE",
                    "OK",
                    elapsed,
                    format_answer_summary(&cached),
                );
                return (cached, "CACHE", "OK", elapsed);
            }
            CacheLookup::ServeAndRefresh(mut cached) => {
                shared.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
                rewrite_tx_id(&mut cached, q.tx_id);
                let elapsed = ms();
                shared.ring_log.push(
                    q.qname,
                    q.qtype,
                    "PREFETCH",
                    "OK",
                    elapsed,
                    format_answer_summary(&cached),
                );
                let bg_sh = shared.clone();
                let bg_query = query.to_vec();
                let skip_bg = check_proxy_sender(&cfg, peer, is_tcp);
                tokio::spawn(refresh_cache_background(bg_sh, bg_query, skip_bg));
                return (cached, "PREFETCH", "OK", elapsed);
            }
            CacheLookup::Miss => {}
        }
    }

    // 4. Proxy Loop Protection + Singleflight Request Coalescing
    let skip_proxy = compute_skip_proxy(&shared, &cfg, peer, is_tcp, &q.qname);

    let leader = if !bypass_cache {
        match shared
            .flight
            .acquire((q.qname.clone(), q.qtype, skip_proxy))
        {
            FlightAcquire::Leader(l) => Some(l),
            FlightAcquire::Follower(mut rx) => {
                let waited = tokio::time::timeout(Duration::from_secs(5), async {
                    while rx.borrow().is_none() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                    rx.borrow().clone()
                })
                .await;
                if let Ok(Some(mut resp)) = waited
                    && !resp.is_empty()
                {
                    rewrite_tx_id(&mut resp, q.tx_id);
                    let elapsed = ms();
                    shared.ring_log.push(
                        q.qname,
                        q.qtype,
                        "COALESCED",
                        "OK",
                        elapsed,
                        format_answer_summary(&resp),
                    );
                    return (resp, "COALESCED", "OK", elapsed);
                }
                None
            }
        }
    } else {
        None
    };

    let candidates: Vec<DnsEndpoint> = cfg
        .endpoints
        .iter()
        .filter(|e| e.enabled && !(skip_proxy && e.kind == DnsEndpointKind::Proxy))
        .cloned()
        .collect();

    let mut ecs_buf = Vec::new();
    let upstream_query = prepare_upstream_query(&cfg, query, &mut ecs_buf);
    let mut outcome = query_candidates_async(&shared, &cfg, candidates, upstream_query).await;
    if outcome.is_err() && (skip_proxy || cfg.endpoints.iter().all(|e| !e.enabled)) {
        match resolve_direct_bypass_async(&cfg, query).await {
            Ok(r) => outcome = Ok(("BYPASS", r)),
            Err(e) if outcome.is_err() => outcome = Err(("BYPASS", e)),
            _ => {}
        }
    }

    match outcome {
        Ok((route, mut resp)) => {
            let rc = rcode(&resp);
            let mut need_bg_probe: Option<Vec<IpAddr>> = None;
            if cfg.optimize_fastest_ip && rc == 0 && matches!(q.qtype, 1 | 28) {
                let ips = extract_answer_ips(&resp);
                if ips.len() >= 2 {
                    if let Some(best) = cached_fastest_ip(&shared, &q.qname, q.qtype, &ips) {
                        reorder_by_winner(&mut resp, best);
                    } else {
                        need_bg_probe = Some(ips);
                    }
                }
            }
            let ttl = extract_min_ttl(&resp);
            shared
                .cache
                .insert(cache_key.clone(), u64::from(ttl), resp.clone());
            if let Some(ips) = need_bg_probe {
                spawn_background_fastest_probe(
                    shared.clone(),
                    q.qname.clone(),
                    cache_key,
                    resp.clone(),
                    ips,
                );
            }
            if let Some(l) = leader {
                l.complete(resp.clone());
            }
            let status = if rc == 3 { "NXD" } else { "OK" };
            let elapsed = ms();
            shared.ring_log.push(
                q.qname,
                q.qtype,
                route,
                status,
                elapsed,
                format_answer_summary(&resp),
            );
            rewrite_tx_id(&mut resp, q.tx_id);
            (resp, route, status, elapsed)
        }
        Err((route, msg)) => {
            if let Some(l) = leader {
                drop(l);
            }
            if let Some(fl) = &shared.file_logger {
                fl.log_error(route, &format!("{}: {msg}", q.qname));
            }
            let elapsed = ms();
            shared
                .ring_log
                .push(q.qname, q.qtype, route, "FAIL", elapsed, msg);
            (build_servfail(query), route, "FAIL", elapsed)
        }
    }
}

async fn resolve_with_limit(
    shared: Arc<SharedEngine>,
    pkt: Vec<u8>,
    peer: Option<SocketAddr>,
    is_tcp: bool,
) -> Vec<u8> {
    let Ok(_permit) = shared.sem.clone().try_acquire_owned() else {
        return build_servfail(&pkt);
    };
    match tokio::time::timeout(
        Duration::from_secs(8),
        resolve_query_core(shared, &pkt, peer, is_tcp, false),
    )
    .await
    {
        Ok((resp, _, _, _)) => resp,
        Err(_) => build_servfail(&pkt),
    }
}

fn spawn_async_udp(
    rt: &tokio::runtime::Runtime,
    std_udp: UdpSocket,
    sh: Arc<SharedEngine>,
) -> Result<(), String> {
    let _g = rt.enter();
    let sock = Arc::new(tokio::net::UdpSocket::from_std(std_udp).map_err(|e| e.to_string())?);
    rt.spawn(async move {
        let mut buf = [0u8; 4096];
        while !sh.stop.load(Ordering::Relaxed) {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                continue;
            };
            let pkt = buf[..n].to_vec();
            let (s_clone, sh_clone) = (sock.clone(), sh.clone());
            tokio::spawn(async move {
                let r = resolve_with_limit(sh_clone, pkt, Some(peer), false).await;
                if !r.is_empty() {
                    let _ = s_clone.send_to(&r, peer).await;
                }
            });
        }
    });
    Ok(())
}

fn spawn_async_tcp(
    rt: &tokio::runtime::Runtime,
    std_tcp: TcpListener,
    sh: Arc<SharedEngine>,
) -> Result<(), String> {
    let _g = rt.enter();
    let listener = tokio::net::TcpListener::from_std(std_tcp).map_err(|e| e.to_string())?;
    rt.spawn(async move {
        while !sh.stop.load(Ordering::Relaxed) {
            let Ok((mut stream, peer)) = listener.accept().await else {
                continue;
            };
            let sh_clone = sh.clone();
            tokio::spawn(async move {
                let mut lb = [0u8; 2];
                if tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut lb))
                    .await
                    .is_err()
                {
                    return;
                }
                let qlen = u16::from_be_bytes(lb) as usize;
                if !(12..=4096).contains(&qlen) {
                    return;
                }
                let mut pkt = vec![0u8; qlen];
                if tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut pkt))
                    .await
                    .is_err()
                {
                    return;
                }
                let resp = resolve_with_limit(sh_clone, pkt, Some(peer), true).await;
                if let Ok(len) = u16::try_from(resp.len())
                    && !resp.is_empty()
                {
                    let _ = tokio::time::timeout(Duration::from_secs(3), async {
                        stream.write_all(&len.to_be_bytes()).await?;
                        stream.write_all(&resp).await
                    })
                    .await;
                }
            });
        }
    });
    Ok(())
}

fn bind_free_loopback(
    preferred: Ipv4Addr,
    port: u16,
) -> Result<(Ipv4Addr, UdpSocket, TcpListener), String> {
    let mut cands = vec![preferred];
    for last in 1..=20u8 {
        let ip = Ipv4Addr::new(127, 53, 53, last);
        if ip != preferred {
            cands.push(ip);
        }
    }
    for ip in cands {
        let addr = SocketAddr::new(IpAddr::V4(ip), port);
        if let Ok(u) = UdpSocket::bind(addr)
            && let Ok(t) = TcpListener::bind(addr)
        {
            let _ = u.set_nonblocking(true);
            let _ = t.set_nonblocking(true);
            return Ok((ip, u, t));
        }
    }
    Err(format!(
        "Could not bind port {port} on loopback (privileged ports require Admin/Root)"
    ))
}

impl LocalDnsServer {
    pub fn start(preferred_ip: Ipv4Addr, cfg: EngineConfig) -> Result<Self, String> {
        Self::start_with_logger(preferred_ip, cfg, None)
    }

    pub fn start_with_logger(
        preferred_ip: Ipv4Addr,
        cfg: EngineConfig,
        file_logger: Option<ServiceFileLogger>,
    ) -> Result<Self, String> {
        Self::start_on_port(preferred_ip, 53, cfg, file_logger)
    }

    /// Starts the local DNS server on a custom port (used on non-root Android, e.g. `127.0.0.1:1053`).
    pub fn start_on_port(
        preferred_ip: Ipv4Addr,
        port: u16,
        cfg: EngineConfig,
        file_logger: Option<ServiceFileLogger>,
    ) -> Result<Self, String> {
        let (bound_ip, udp, tcp) = bind_free_loopback(preferred_ip, port)?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let (init_q, init_h, init_c, init_b) = cfg.initial_stats;
        let lan_targets = cfg.lan_bind_ips.clone();
        let max_logs = cfg.max_log_entries;
        let init_v6 = cfg.has_ipv6;
        let ring_log = RingLog::default();
        ring_log.set_max_entries(max_logs);
        let shared = Arc::new(SharedEngine {
            cfg: RwLock::new(Arc::new(cfg)),
            cache: DnsCache::default(),
            flight: Arc::new(Singleflight::default()),
            fastest_cache: Mutex::new(HashMap::new()),
            bypass_domains: Mutex::new(HashMap::new()),
            health: Mutex::new(HashMap::new()),
            ewma_ms: Mutex::new(HashMap::new()),
            rr_cursor: AtomicUsize::new(0),
            ring_log,
            file_logger,
            stats: EngineStats {
                total_queries: AtomicU64::new(init_q),
                hosts_hits: AtomicU64::new(init_h),
                cache_hits: AtomicU64::new(init_c),
                blocked_hits: AtomicU64::new(init_b),
            },
            ipv6_reachable: AtomicBool::new(init_v6),
            ipv6_notify: Arc::new(Notify::new()),
            stop: AtomicBool::new(false),
            sem: Arc::new(Semaphore::new(128)),
            started_at: Instant::now(),
        });
        // Adaptive WAN IPv6 reachability watcher (intranet & blackout safe)
        let v6_sh = shared.clone();
        rt.spawn(async move {
            while !v6_sh.stop.load(Ordering::Relaxed) {
                let (os_v6, targets) = v6_sh
                    .cfg
                    .read()
                    .map(|g| (g.has_ipv6, collect_ipv6_probe_targets(&g)))
                    .unwrap_or((false, Vec::new()));
                let live_v6 = if os_v6 {
                    probe_ipv6_reachable(targets).await
                } else {
                    false
                };
                v6_sh.ipv6_reachable.store(live_v6, Ordering::Relaxed);
                let interval = if live_v6 {
                    IPV6_PROBE_HEALTHY_INTERVAL
                } else {
                    IPV6_PROBE_RETRY_INTERVAL
                };
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = v6_sh.ipv6_notify.notified() => {}
                }
            }
        });
        spawn_async_udp(&rt, udp, shared.clone())?;
        spawn_async_tcp(&rt, tcp, shared.clone())?;

        let mut bound_ip6 = None;
        let addr6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port);
        if let Ok(u6) = UdpSocket::bind(addr6)
            && let Ok(t6) = TcpListener::bind(addr6)
        {
            let _ = u6.set_nonblocking(true);
            let _ = t6.set_nonblocking(true);
            if spawn_async_udp(&rt, u6, shared.clone()).is_ok()
                && spawn_async_tcp(&rt, t6, shared.clone()).is_ok()
            {
                bound_ip6 = Some(Ipv6Addr::LOCALHOST);
            }
        }

        let mut bound_lan_ips = Vec::new();
        for lan_ip in lan_targets {
            if lan_ip.is_loopback() || lan_ip.is_unspecified() {
                continue;
            }
            let addr = SocketAddr::new(IpAddr::V4(lan_ip), port);
            if let Ok(ul) = UdpSocket::bind(addr)
                && let Ok(tl) = TcpListener::bind(addr)
            {
                let _ = ul.set_nonblocking(true);
                let _ = tl.set_nonblocking(true);
                if spawn_async_udp(&rt, ul, shared.clone()).is_ok()
                    && spawn_async_tcp(&rt, tl, shared.clone()).is_ok()
                {
                    bound_lan_ips.push(lan_ip);
                }
            }
        }

        Ok(Self {
            bound_ip,
            bound_ip6,
            bound_lan_ips,
            shared,
            rt: Some(rt),
        })
    }

    pub fn update_config(&self, cfg: EngineConfig) {
        self.shared.ring_log.set_max_entries(cfg.max_log_entries);
        if !cfg.has_ipv6 {
            self.shared.ipv6_reachable.store(false, Ordering::Relaxed);
        }
        if let Ok(mut w) = self.shared.cfg.write() {
            *w = Arc::new(cfg);
        }
        self.shared.ipv6_notify.notify_one();
        self.shared.cache.clear();
        self.shared.flight.clear();
        if let Ok(mut f) = self.shared.fastest_cache.lock() {
            f.clear();
        }
        if let Ok(mut bp) = self.shared.bypass_domains.lock() {
            bp.clear();
        }
        if let Ok(mut h) = self.shared.health.lock() {
            h.clear();
        }
        if let Ok(mut e) = self.shared.ewma_ms.lock() {
            e.clear();
        }
    }

    pub fn on_network_change(&self, cfg: EngineConfig) {
        super::upstream::clear_upstream_pools();
        self.update_config(cfg);
    }

    pub fn clear_caches(&self) {
        super::upstream::clear_upstream_pools();
        self.shared.cache.clear();
        self.shared.flight.clear();
        if let Ok(mut f) = self.shared.fastest_cache.lock() {
            f.clear();
        }
        if let Ok(mut bp) = self.shared.bypass_domains.lock() {
            bp.clear();
        }
        if let Ok(mut h) = self.shared.health.lock() {
            h.clear();
        }
    }

    pub fn stats(&self) -> (u64, u64, u64, u64) {
        (
            self.shared.stats.total_queries.load(Ordering::Relaxed),
            self.shared.stats.hosts_hits.load(Ordering::Relaxed),
            self.shared.stats.cache_hits.load(Ordering::Relaxed),
            self.shared.stats.blocked_hits.load(Ordering::Relaxed),
        )
    }

    pub fn reset_stats(&self) {
        self.shared.stats.total_queries.store(0, Ordering::Relaxed);
        self.shared.stats.hosts_hits.store(0, Ordering::Relaxed);
        self.shared.stats.cache_hits.store(0, Ordering::Relaxed);
        self.shared.stats.blocked_hits.store(0, Ordering::Relaxed);
    }

    pub fn uptime_secs(&self) -> u64 {
        self.shared.started_at.elapsed().as_secs()
    }

    pub fn recent_logs(&self) -> Vec<DnsLogEntry> {
        self.shared.ring_log.snapshot()
    }

    pub fn clear_logs(&self) {
        self.shared.ring_log.clear();
    }

    pub fn set_log_enabled(&self, on: bool) {
        self.shared.ring_log.set_enabled(on);
    }

    pub fn is_log_enabled(&self) -> bool {
        self.shared.ring_log.is_enabled()
    }

    pub fn ipv6_reachable(&self) -> bool {
        self.shared.cfg.read().is_ok_and(|g| g.has_ipv6)
            && self.shared.ipv6_reachable.load(Ordering::Relaxed)
    }

    /// Resolves a raw DNS packet directly in-process (used by Android VpnService TUN packet loop).
    pub async fn resolve_packet_async(&self, query: Vec<u8>) -> Vec<u8> {
        resolve_with_limit(self.shared.clone(), query, None, false).await
    }

    pub fn spawn_on_runtime<F>(&self, fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        if let Some(rt) = &self.rt {
            rt.spawn(fut);
        }
    }

    pub async fn lookup_domain_async(&self, domain: &str, qtype: u16) -> LookupOutcome {
        let query = build_query(domain, qtype, 0x4E53);
        let (resp, route, status, elapsed_ms) =
            resolve_query_core(self.shared.clone(), &query, None, false, true).await;
        LookupOutcome {
            domain: domain.trim().to_ascii_lowercase(),
            qtype: qtype_label(qtype),
            route,
            status,
            elapsed_ms,
            answers: extract_answer_strings(&resp),
        }
    }

    pub fn lookup_domain_blocking(&self, domain: &str, qtype: u16) -> LookupOutcome {
        if let Some(rt) = &self.rt {
            return rt.block_on(self.lookup_domain_async(domain, qtype));
        }
        LookupOutcome {
            domain: domain.trim().to_ascii_lowercase(),
            qtype: qtype_label(qtype),
            route: "ENGINE",
            status: "ERR",
            elapsed_ms: 0,
            answers: vec!["Engine stopped".into()],
        }
    }
}

impl Drop for LocalDnsServer {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        self.shared.ipv6_notify.notify_waiters();
        if let Some(rt) = self.rt.take() {
            if tokio::runtime::Handle::try_current().is_ok() {
                std::thread::spawn(move || {
                    rt.shutdown_timeout(Duration::from_millis(300));
                });
            } else {
                rt.shutdown_timeout(Duration::from_millis(300));
            }
        }
    }
}
