use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

use crate::domain::hosts::{HostAction, HostRule, find_matching_rule_for_app};
use crate::domain::profile::{DnsEndpoint, DnsEndpointKind};
use super::codec::{build_servfail, build_static_response, extract_answer_ips, extract_min_ttl, format_answer_summary, is_poisoned_ip, parse_question, rewrite_a_records_in_place, rewrite_tx_id};
use super::log::{DnsLogEntry, RingLog, ServiceFileLogger};
use super::proxy::forward_via_proxy;
use super::upstream::{forward_doh, forward_doq, forward_dot, forward_udp, forward_udp_timeout};

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub profile_name: String,
    pub endpoints: Vec<DnsEndpoint>,
    pub fallback_dns: Option<IpAddr>,
    pub host_rules: Vec<HostRule>,
    pub poison_ips: Vec<String>,
    pub optimize_fastest_ip: bool,
    pub has_ipv6: bool,
}

#[derive(Default)]
pub struct EngineStats { pub total_queries: AtomicU64, pub hosts_hits: AtomicU64, pub cache_hits: AtomicU64 }
type DnsCache = Mutex<HashMap<(String, u16), (Instant, Vec<u8>)>>;
type HealthMap = Mutex<HashMap<String, (u8, Option<Instant>)>>;

struct SharedEngine {
    cfg: RwLock<EngineConfig>, cache: DnsCache, in_flight: Mutex<HashMap<(String, u16), usize>>,
    bound_ip: Ipv4Addr, sni_rules: Arc<RwLock<Vec<HostRule>>>,
    bypass_domains: Mutex<HashMap<String, Instant>>, health: HealthMap,
    proxy_pids_cache: Mutex<(Instant, Vec<u32>)>, ring_log: Arc<RingLog>, file_logger: Option<ServiceFileLogger>,
    sni_stop: Arc<AtomicBool>, stats: EngineStats, stop: AtomicBool, sem: Arc<Semaphore>,
}

struct QueryGuard<'a> { shared: &'a SharedEngine, key: (String, u16) }
impl Drop for QueryGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.shared.in_flight.lock() && let Some(c) = map.get_mut(&self.key) {
            if *c <= 1 { map.remove(&self.key); } else { *c -= 1; }
        }
    }
}

pub struct LocalDnsServer { pub bound_ip: Ipv4Addr, pub bound_ip6: Option<Ipv6Addr>, shared: Arc<SharedEngine>, rt: Option<tokio::runtime::Runtime> }

#[cfg(windows)]
fn probe_sender(peer: SocketAddr, is_tcp: bool) -> Option<u32> { crate::platform::windows::pid_probe::sender_pid_for_peer(peer, is_tcp) }
#[cfg(not(windows))]
fn probe_sender(_peer: SocketAddr, _is_tcp: bool) -> Option<u32> { None }

#[cfg(windows)]
fn probe_proc_path(pid: Option<u32>) -> Option<String> { pid.and_then(crate::platform::windows::pid_probe::process_path_for_pid) }
#[cfg(not(windows))]
fn probe_proc_path(_pid: Option<u32>) -> Option<String> { None }

fn probe_fastest_v4(ips: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    if ips.len() < 2 { return None; }
    std::thread::scope(|s| {
        let handles: Vec<_> = ips.iter().take(6).copied().map(|ip| {
            s.spawn(move || {
                let t0 = Instant::now();
                if std::net::TcpStream::connect_timeout(&SocketAddr::new(IpAddr::V4(ip), 443), Duration::from_millis(240)).is_ok()
                    || crate::diagnostics::dns_bench::ping_icmp_v4(ip).is_some()
                { Some((t0.elapsed(), ip)) } else { None }
            })
        }).collect();
        handles.into_iter().filter_map(|h| h.join().ok().flatten()).min_by_key(|(d, _)| *d).map(|(_, ip)| ip)
    })
}

#[cfg(windows)]
fn is_proxy_sender(shared: &SharedEngine, pid: Option<u32>, endpoints: &[DnsEndpoint]) -> bool {
    let Some(p) = pid else { return false; };
    let cached_ports = if let Ok(mut g) = shared.proxy_pids_cache.lock() {
        if g.0.elapsed() > Duration::from_secs(3) {
            let mut pids = Vec::new();
            for ep in endpoints.iter().filter(|e| e.enabled && e.kind == DnsEndpointKind::Proxy) {
                if let Some(port) = ep.target.trim().rsplit(':').next().and_then(|s| s.trim_end_matches('/').parse::<u16>().ok()) {
                    pids.extend(crate::platform::windows::pid_probe::find_tcp_listener_pids(port));
                }
            }
            *g = (Instant::now(), pids);
        }
        g.1.clone()
    } else { Vec::new() };
    crate::platform::windows::pid_probe::is_vpn_or_proxy_pid(p, &cached_ports)
}
#[cfg(not(windows))]
fn is_proxy_sender(_shared: &SharedEngine, _pid: Option<u32>, _endpoints: &[DnsEndpoint]) -> bool { false }

fn url_host(raw: &str) -> Option<String> {
    let s = raw.trim().split("://").nth(1).unwrap_or(raw.trim());
    let hp = s.rsplit_once('@').map_or(s, |(_, r)| r).split('/').next()?;
    let h = hp.strip_prefix('[').and_then(|r| r.split(']').next()).unwrap_or_else(|| hp.split(':').next().unwrap_or(""));
    (!h.is_empty() && h.parse::<IpAddr>().is_err()).then(|| h.to_ascii_lowercase())
}

fn split_host_port(raw: &str, def_port: u16) -> (&str, u16) {
    if let Some((h, p)) = raw.trim().rsplit_once(':') && let Ok(port) = p.parse::<u16>() { return (h, port); }
    (raw.trim(), def_port)
}

fn is_transport_host(cfg: &EngineConfig, qname: &str) -> bool {
    let q = qname.to_ascii_lowercase();
    cfg.endpoints.iter().filter(|e| e.enabled).any(|ep| match ep.kind {
        DnsEndpointKind::Plain => false,
        DnsEndpointKind::DoH => url_host(&ep.target).is_some_and(|h| h == q),
        DnsEndpointKind::DoT | DnsEndpointKind::DoQ => split_host_port(&ep.target, 853).0.eq_ignore_ascii_case(&q),
        DnsEndpointKind::Proxy => [url_host(&ep.target), url_host(&ep.secondary)].into_iter().flatten().any(|h| h == q),
    })
}

fn ep_key(ep: &DnsEndpoint) -> String { format!("{:?}:{}", ep.kind, ep.target.trim()) }
fn is_tripped(sh: &SharedEngine, key: &str) -> bool { sh.health.lock().ok().and_then(|m| m.get(key).and_then(|(_, until)| *until)).is_some_and(|u| u > Instant::now()) }
fn mark_ok(sh: &SharedEngine, key: &str) { if let Ok(mut m) = sh.health.lock() { m.remove(key); } }
fn mark_fail(sh: &SharedEngine, key: String) {
    if let Ok(mut m) = sh.health.lock() {
        let e = m.entry(key).or_insert((0, None));
        e.0 = e.0.saturating_add(1);
        if e.0 >= 3 { e.1 = Some(Instant::now() + Duration::from_secs(15)); }
    }
}

fn forward_custom_dns(server: &str, query: &[u8]) -> Result<Vec<u8>, String> {
    let s = server.trim();
    if s.to_ascii_lowercase().starts_with("https://") { return forward_doh(s, query, None); }
    let addr = if let Ok(ip) = s.parse::<IpAddr>() { SocketAddr::new(ip, 53) } else { s.to_socket_addrs().map_err(|e| e.to_string())?.next().ok_or("Invalid DNS server")? };
    forward_udp(addr, query)
}

fn resolve_direct_bypass(cfg: &EngineConfig, query: &[u8]) -> Result<Vec<u8>, String> {
    let mut cands = Vec::new();
    for ep in cfg.endpoints.iter().filter(|e| e.enabled && e.kind == DnsEndpointKind::Plain) {
        for raw in [ep.target.trim(), ep.secondary.trim()] { if let Ok(ip) = raw.parse::<IpAddr>() && !ip.is_loopback() && !cands.contains(&ip) { cands.push(ip); } }
    }
    for ip in [cfg.fallback_dns, Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))].into_iter().flatten() { if !ip.is_loopback() && !cands.contains(&ip) { cands.push(ip); } }
    for ip in cands { if let Ok(r) = forward_udp_timeout(SocketAddr::new(ip, 53), query, 900) { return Ok(r); } }
    Err("Direct bypass timed out".into())
}

fn query_endpoint(ep: &DnsEndpoint, query: &[u8]) -> Result<Vec<u8>, String> {
    let boot = ep.secondary.trim().parse::<IpAddr>().ok();
    match ep.kind {
        DnsEndpointKind::Plain => {
            let mut last = Err("Empty DNS entry".into());
            for raw in [ep.target.trim(), ep.secondary.trim()] {
                if let Ok(ip) = raw.parse::<IpAddr>() { match forward_udp_timeout(SocketAddr::new(ip, 53), query, 1500) { Ok(r) => return Ok(r), Err(e) => last = Err(e) } }
            }
            last
        }
        DnsEndpointKind::DoH => forward_doh(ep.target.trim(), query, None),
        DnsEndpointKind::DoT => { let (h, p) = split_host_port(&ep.target, 853); forward_dot(h, p, boot, query) }
        DnsEndpointKind::DoQ => { let (h, p) = split_host_port(&ep.target, 853); forward_doq(h, p, boot, query) }
        DnsEndpointKind::Proxy => forward_via_proxy(ep.target.trim(), ep.secondary.trim(), query),
    }
}

fn resolve_query_sync(shared: &SharedEngine, query: &[u8], sender_pid: Option<u32>) -> Vec<u8> {
    let started = Instant::now();
    shared.stats.total_queries.fetch_add(1, Ordering::Relaxed);
    let Some(q) = parse_question(query) else { return build_servfail(query); };
    let cfg = shared.cfg.read().expect("engine rwlock").clone();
    let ms = || started.elapsed().as_millis().max(1) as u32;

    let proc_path = probe_proc_path(sender_pid);
    let app_name = proc_path.as_deref().and_then(|p| p.rsplit(['\\', '/']).next()).unwrap_or("").to_string();
    if let Some(rule) = find_matching_rule_for_app(&cfg.host_rules, &q.qname, proc_path.as_deref()) {
        shared.stats.hosts_hits.fetch_add(1, Ordering::Relaxed);
        let (route, res) = match &rule.action {
            HostAction::StaticIps { ipv4, ipv6 } => {
                let pkt = build_static_response(query, &q, ipv4, ipv6);
                shared.ring_log.push(q.qname, q.qtype, "HOSTS", "OK", ms(), format_answer_summary(&pkt), app_name);
                return pkt;
            }
            HostAction::TunnelProxy { .. } => {
                let pkt = build_static_response(query, &q, &[shared.bound_ip], &[]);
                shared.ring_log.push(q.qname, q.qtype, "SNI-DNS", "OK", ms(), format_answer_summary(&pkt), app_name);
                return pkt;
            }
            HostAction::Bypass => ("BYPASS", resolve_direct_bypass(&cfg, query)),
            HostAction::ForwardDns { server } => ("HOST-DNS", forward_custom_dns(server, query)),
            HostAction::ForwardProxy { proxy_url, upstream } => ("HOST-PROXY", forward_via_proxy(proxy_url, upstream, query)),
        };
        return match res {
            Ok(mut r) => { rewrite_tx_id(&mut r, q.tx_id); shared.ring_log.push(q.qname, q.qtype, route, "OK", ms(), format_answer_summary(&r), app_name); r }
            Err(e) => { if let Some(fl) = &shared.file_logger { fl.log_error(route, &format!("{}: {e}", q.qname)); } shared.ring_log.push(q.qname, q.qtype, route, "ERR", ms(), e, app_name); build_servfail(query) }
        };
    }

    if q.qtype == 28 && !cfg.has_ipv6 {
        let pkt = build_static_response(query, &q, &[], &[]);
        shared.ring_log.push(q.qname, q.qtype, "NO-V6", "OK", ms(), "IPv6 disabled (no IPv6 route)".into(), app_name);
        return pkt;
    }

    let key = (q.qname.clone(), q.qtype);
    if let Ok(cache) = shared.cache.lock() && let Some((exp, bytes)) = cache.get(&key) && *exp > Instant::now() {
        shared.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
        let mut resp = bytes.clone();
        rewrite_tx_id(&mut resp, q.tx_id);
        shared.ring_log.push(q.qname, q.qtype, "CACHE", "OK", ms(), format_answer_summary(&resp), app_name);
        return resp;
    }

    let skip_proxy = is_proxy_sender(shared, sender_pid, &cfg.endpoints) || is_transport_host(&cfg, &q.qname)
        || shared.bypass_domains.lock().ok().and_then(|m| m.get(&q.qname).copied()).is_some_and(|e| e > Instant::now());
    let depth = shared.in_flight.lock().ok().map_or(0, |mut m| { let c = m.entry(key.clone()).or_insert(0); let d = *c; *c += 1; d });
    let _guard = QueryGuard { shared, key: key.clone() };
    if depth >= 2 && let Ok(mut bp) = shared.bypass_domains.lock() { bp.insert(q.qname.clone(), Instant::now() + Duration::from_secs(600)); }

    let mut last_err = None;
    let mut final_hit: Option<(&'static str, Vec<u8>)> = None;
    if depth < 3 {
        let candidates: Vec<&DnsEndpoint> = cfg.endpoints.iter().filter(|e| e.enabled && !(skip_proxy && e.kind == DnsEndpointKind::Proxy)).collect();
        let any_healthy = candidates.iter().any(|e| !is_tripped(shared, &ep_key(e)));
        for ep in candidates {
            let ek = ep_key(ep);
            if any_healthy && is_tripped(shared, &ek) { continue; }
            match query_endpoint(ep, query) {
                Ok(resp) if matches!(resp.get(3).copied().unwrap_or(0) & 0x0F, 0 | 3) => {
                    if !cfg.poison_ips.is_empty() && (resp.get(3).copied().unwrap_or(0) & 0x0F) == 0 && extract_answer_ips(&resp).iter().any(|ip| is_poisoned_ip(*ip, &cfg.poison_ips)) {
                        last_err = Some((ep.kind.tag(), "Poisoned/Filter IP".into()));
                        continue;
                    }
                    mark_ok(shared, &ek);
                    final_hit = Some((ep.kind.tag(), resp));
                    break;
                }
                Ok(resp) => { mark_fail(shared, ek); last_err = Some((ep.kind.tag(), format!("rcode {}", resp.get(3).copied().unwrap_or(0) & 0x0F))); }
                Err(e) => { mark_fail(shared, ek); last_err = Some((ep.kind.tag(), e)); }
            }
        }
    }
    if final_hit.is_none() && (skip_proxy || depth >= 3 || cfg.endpoints.iter().all(|e| !e.enabled)) {
        match resolve_direct_bypass(&cfg, query) { Ok(r) => final_hit = Some(("BYPASS", r)), Err(e) => if last_err.is_none() { last_err = Some(("BYPASS", e)); } }
    }

    match final_hit {
        Some((route, mut resp)) => {
            let rcode = resp.get(3).copied().unwrap_or(0) & 0x0F;
            if cfg.optimize_fastest_ip && rcode == 0 && q.qtype == 1 {
                let v4s: Vec<Ipv4Addr> = extract_answer_ips(&resp).into_iter().filter_map(|ip| if let IpAddr::V4(v4) = ip { Some(v4) } else { None }).collect();
                if let Some(best) = probe_fastest_v4(&v4s) {
                    rewrite_a_records_in_place(&mut resp, best);
                }
            }
            let ttl = extract_min_ttl(&resp);
            if let Ok(mut cache) = shared.cache.lock() { if cache.len() >= 1024 { cache.clear(); } cache.insert(key, (Instant::now() + Duration::from_secs(u64::from(ttl)), resp.clone())); }
            shared.ring_log.push(q.qname, q.qtype, route, if rcode == 3 { "NXD" } else { "OK" }, ms(), format_answer_summary(&resp), app_name);
            rewrite_tx_id(&mut resp, q.tx_id);
            resp
        }
        None => {
            let (route, msg) = last_err.unwrap_or(("ENGINE", "No upstream available".into()));
            if let Some(fl) = &shared.file_logger { fl.log_error(route, &format!("{}: {msg}", q.qname)); }
            shared.ring_log.push(q.qname, q.qtype, route, "FAIL", ms(), msg, app_name);
            build_servfail(query)
        }
    }
}

async fn resolve_async(shared: Arc<SharedEngine>, pkt: Vec<u8>, pid: Option<u32>) -> Vec<u8> {
    let Ok(_permit) = shared.sem.clone().try_acquire_owned() else { return build_servfail(&pkt); };
    let fallback = build_servfail(&pkt);
    let fut = tokio::task::spawn_blocking(move || resolve_query_sync(&shared, &pkt, pid));
    match tokio::time::timeout(Duration::from_secs(8), fut).await { Ok(Ok(r)) => r, _ => fallback }
}

fn spawn_async_udp(rt: &tokio::runtime::Runtime, std_udp: UdpSocket, sh: Arc<SharedEngine>) -> Result<(), String> {
    let _g = rt.enter();
    let sock = Arc::new(tokio::net::UdpSocket::from_std(std_udp).map_err(|e| e.to_string())?);
    rt.spawn(async move {
        let mut buf = [0u8; 2048];
        while !sh.stop.load(Ordering::Relaxed) {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else { continue; };
            let pkt = buf[..n].to_vec();
            let has_proxy = sh.cfg.read().ok().is_some_and(|c| c.endpoints.iter().any(|e| e.enabled && e.kind == DnsEndpointKind::Proxy) || c.host_rules.iter().any(|r| r.enabled && !r.app.trim().is_empty() && r.app.trim() != "*"));
            let pid = if has_proxy { probe_sender(peer, false) } else { None };
            let (s_clone, sh_clone) = (sock.clone(), sh.clone());
            tokio::spawn(async move { let r = resolve_async(sh_clone, pkt, pid).await; if !r.is_empty() { let _ = s_clone.send_to(&r, peer).await; } });
        }
    });
    Ok(())
}

fn spawn_async_tcp(rt: &tokio::runtime::Runtime, std_tcp: TcpListener, sh: Arc<SharedEngine>) -> Result<(), String> {
    let _g = rt.enter();
    let listener = tokio::net::TcpListener::from_std(std_tcp).map_err(|e| e.to_string())?;
    rt.spawn(async move {
        while !sh.stop.load(Ordering::Relaxed) {
            let Ok((mut stream, peer)) = listener.accept().await else { continue; };
            let has_proxy = sh.cfg.read().ok().is_some_and(|c| c.endpoints.iter().any(|e| e.enabled && e.kind == DnsEndpointKind::Proxy) || c.host_rules.iter().any(|r| r.enabled && !r.app.trim().is_empty() && r.app.trim() != "*"));
            let pid = if has_proxy { probe_sender(peer, true) } else { None };
            let sh_clone = sh.clone();
            tokio::spawn(async move {
                let mut lb = [0u8; 2];
                if tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut lb)).await.is_err() { return; }
                let mut pkt = vec![0u8; u16::from_be_bytes(lb) as usize];
                if tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut pkt)).await.is_err() { return; }
                let resp = resolve_async(sh_clone, pkt, pid).await;
                if let Ok(len) = u16::try_from(resp.len()) && !resp.is_empty() {
                    let _ = tokio::time::timeout(Duration::from_secs(3), async { stream.write_all(&len.to_be_bytes()).await?; stream.write_all(&resp).await }).await;
                }
            });
        }
    });
    Ok(())
}

fn bind_free_loopback(preferred: Ipv4Addr) -> Result<(Ipv4Addr, UdpSocket, TcpListener), String> {
    let mut cands = vec![preferred];
    for last in 1..=20u8 { let ip = Ipv4Addr::new(127, 53, 53, last); if ip != preferred { cands.push(ip); } }
    for ip in cands {
        let addr = SocketAddr::new(IpAddr::V4(ip), 53);
        if let Ok(u) = UdpSocket::bind(addr) && let Ok(t) = TcpListener::bind(addr) {
            let _ = u.set_nonblocking(true); let _ = t.set_nonblocking(true);
            return Ok((ip, u, t));
        }
    }
    Err("Could not bind port 53 on 127.53.53.x (admin privileges required)".into())
}

impl LocalDnsServer {
    pub fn start(preferred_ip: Ipv4Addr, cfg: EngineConfig) -> Result<Self, String> { Self::start_with_logger(preferred_ip, cfg, None) }
    pub fn start_with_logger(preferred_ip: Ipv4Addr, cfg: EngineConfig, file_logger: Option<ServiceFileLogger>) -> Result<Self, String> {
        let (bound_ip, udp, tcp) = bind_free_loopback(preferred_ip)?;
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).max_blocking_threads(64).enable_all().build().map_err(|e| e.to_string())?;
        let sni_rules = Arc::new(RwLock::new(cfg.host_rules.clone()));
        let sni_stop = Arc::new(AtomicBool::new(false));
        let ring_log = Arc::new(RingLog::default());
        super::sni_proxy::spawn_sni_listeners(bound_ip, sni_stop.clone(), sni_rules.clone(), ring_log.clone(), file_logger.clone());
        let shared = Arc::new(SharedEngine { bound_ip, sni_rules, cfg: RwLock::new(cfg), cache: Mutex::new(HashMap::new()), in_flight: Mutex::new(HashMap::new()), bypass_domains: Mutex::new(HashMap::new()), health: Mutex::new(HashMap::new()), proxy_pids_cache: Mutex::new((Instant::now() - Duration::from_secs(10), Vec::new())), ring_log, file_logger, sni_stop, stats: EngineStats::default(), stop: AtomicBool::new(false), sem: Arc::new(Semaphore::new(96)) });
        spawn_async_udp(&rt, udp, shared.clone())?;
        spawn_async_tcp(&rt, tcp, shared.clone())?;
        let mut bound_ip6 = None;
        let addr6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53);
        if let Ok(u6) = UdpSocket::bind(addr6) && let Ok(t6) = TcpListener::bind(addr6) {
            let _ = u6.set_nonblocking(true); let _ = t6.set_nonblocking(true);
            if spawn_async_udp(&rt, u6, shared.clone()).is_ok() && spawn_async_tcp(&rt, t6, shared.clone()).is_ok() { bound_ip6 = Some(Ipv6Addr::LOCALHOST); }
        }
        Ok(Self { bound_ip, bound_ip6, shared, rt: Some(rt) })
    }
    pub fn update_config(&self, cfg: EngineConfig) {
        if let Ok(mut sr) = self.shared.sni_rules.write() { *sr = cfg.host_rules.clone(); }
        if let Ok(mut w) = self.shared.cfg.write() { *w = cfg; }
        if let Ok(mut c) = self.shared.cache.lock() { c.clear(); }
        if let Ok(mut bp) = self.shared.bypass_domains.lock() { bp.clear(); }
        if let Ok(mut h) = self.shared.health.lock() { h.clear(); }
    }
    pub fn stats(&self) -> (u64, u64, u64) { (self.shared.stats.total_queries.load(Ordering::Relaxed), self.shared.stats.hosts_hits.load(Ordering::Relaxed), self.shared.stats.cache_hits.load(Ordering::Relaxed)) }
    pub fn recent_logs(&self) -> Vec<DnsLogEntry> { self.shared.ring_log.snapshot() }
    pub fn clear_logs(&self) { self.shared.ring_log.clear(); }
    pub fn set_log_enabled(&self, on: bool) { self.shared.ring_log.set_enabled(on); }
    pub fn is_log_enabled(&self) -> bool { self.shared.ring_log.is_enabled() }
}

impl Drop for LocalDnsServer {
    fn drop(&mut self) { self.shared.stop.store(true, Ordering::Relaxed); self.shared.sni_stop.store(true, Ordering::Relaxed); if let Some(rt) = self.rt.take() { rt.shutdown_timeout(Duration::from_millis(300)); } }
}