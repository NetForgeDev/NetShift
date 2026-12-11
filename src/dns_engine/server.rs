use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::domain::hosts::{HostAction, HostRule, find_matching_rule};
use crate::domain::profile::{DnsEndpoint, DnsEndpointKind};
use super::codec::{build_servfail, build_static_response, extract_min_ttl, parse_question, rewrite_tx_id};
use super::log::{DnsLogEntry, RingLog, ServiceFileLogger};
use super::proxy::forward_via_proxy;
use super::upstream::{forward_doh, forward_doq, forward_dot, forward_udp, forward_udp_timeout, read_tcp_dns, write_tcp_dns};

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub profile_name: String,
    pub endpoints: Vec<DnsEndpoint>,
    pub fallback_dns: Option<IpAddr>,
    pub host_rules: Vec<HostRule>,
}

#[derive(Default)]
pub struct EngineStats { pub total_queries: AtomicU64, pub hosts_hits: AtomicU64, pub cache_hits: AtomicU64 }
type DnsCache = Mutex<HashMap<(String, u16), (Instant, Vec<u8>)>>;
enum DnsJob { Udp(Vec<u8>, SocketAddr, Arc<UdpSocket>, Option<u32>), Tcp(Vec<u8>, TcpStream, Option<u32>) }

struct SharedEngine {
    cfg: RwLock<EngineConfig>, cache: DnsCache, in_flight: Mutex<HashMap<(String, u16), usize>>,
    bypass_domains: Mutex<HashMap<String, Instant>>, ring_log: RingLog, file_logger: Option<ServiceFileLogger>,
    stats: EngineStats, stop: AtomicBool,
}

struct QueryGuard<'a> { shared: &'a SharedEngine, key: (String, u16) }
impl Drop for QueryGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.shared.in_flight.lock() && let Some(c) = map.get_mut(&self.key) {
            if *c <= 1 { map.remove(&self.key); } else { *c -= 1; }
        }
    }
}

pub struct LocalDnsServer { pub bound_ip: Ipv4Addr, pub bound_ip6: Option<Ipv6Addr>, shared: Arc<SharedEngine>, job_tx: Option<SyncSender<DnsJob>>, threads: Vec<JoinHandle<()>> }

#[cfg(windows)]
fn probe_sender(peer: SocketAddr) -> Option<u32> { crate::platform::windows::pid_probe::sender_pid_for_peer(peer) }
#[cfg(not(windows))]
fn probe_sender(_peer: SocketAddr) -> Option<u32> { None }

#[cfg(windows)]
fn is_proxy_sender(pid: Option<u32>, endpoints: &[DnsEndpoint]) -> bool {
    let Some(p) = pid else { return false; };
    let mut ports = Vec::new();
    for ep in endpoints.iter().filter(|e| e.enabled && e.kind == DnsEndpointKind::Proxy) {
        if let Some(port) = ep.target.trim().rsplit(':').next().and_then(|s| s.trim_end_matches('/').parse::<u16>().ok()) {
            ports.extend(crate::platform::windows::pid_probe::find_tcp_listener_pids(port));
        }
    }
    crate::platform::windows::pid_probe::is_vpn_or_proxy_pid(p, &ports)
}
#[cfg(not(windows))]
fn is_proxy_sender(_pid: Option<u32>, _endpoints: &[DnsEndpoint]) -> bool { false }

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

fn forward_custom_dns(server: &str, query: &[u8]) -> Result<Vec<u8>, String> {
    let s = server.trim();
    if s.to_ascii_lowercase().starts_with("https://") { return forward_doh(s, query, None); }
    let addr = if let Ok(ip) = s.parse::<IpAddr>() { SocketAddr::new(ip, 53) } else { s.to_socket_addrs().map_err(|e| e.to_string())?.next().ok_or("Invalid DNS server")? };
    forward_udp(addr, query)
}

fn resolve_direct_bypass(cfg: &EngineConfig, query: &[u8]) -> Result<Vec<u8>, String> {
    let mut cands = Vec::new();
    for ep in cfg.endpoints.iter().filter(|e| e.enabled && e.kind == DnsEndpointKind::Plain) {
        for raw in [ep.target.trim(), ep.secondary.trim()] {
            if let Ok(ip) = raw.parse::<IpAddr>() && !ip.is_loopback() && !cands.contains(&ip) { cands.push(ip); }
        }
    }
    for ip in [cfg.fallback_dns, Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))].into_iter().flatten() {
        if !ip.is_loopback() && !cands.contains(&ip) { cands.push(ip); }
    }
    for ip in cands { if let Ok(r) = forward_udp_timeout(SocketAddr::new(ip, 53), query, 900) { return Ok(r); } }
    Err("All direct bypass DNS timed out".into())
}

fn query_endpoint(ep: &DnsEndpoint, query: &[u8]) -> Result<Vec<u8>, String> {
    let boot = ep.secondary.trim().parse::<IpAddr>().ok();
    match ep.kind {
        DnsEndpointKind::Plain => {
            let mut last = Err("Empty DNS entry".into());
            for raw in [ep.target.trim(), ep.secondary.trim()] {
                if let Ok(ip) = raw.parse::<IpAddr>() {
                    match forward_udp_timeout(SocketAddr::new(ip, 53), query, 1500) {
                        Ok(r) => return Ok(r),
                        Err(e) => last = Err(e),
                    }
                }
            }
            last
        }
        DnsEndpointKind::DoH => forward_doh(ep.target.trim(), query, None),
        DnsEndpointKind::DoT => { let (h, p) = split_host_port(&ep.target, 853); forward_dot(h, p, boot, query) }
        DnsEndpointKind::DoQ => { let (h, p) = split_host_port(&ep.target, 853); forward_doq(h, p, boot, query) }
        DnsEndpointKind::Proxy => forward_via_proxy(ep.target.trim(), ep.secondary.trim(), query),
    }
}

fn resolve_query(shared: &SharedEngine, query: &[u8], sender_pid: Option<u32>) -> Vec<u8> {
    let started = Instant::now();
    shared.stats.total_queries.fetch_add(1, Ordering::Relaxed);
    let Some(q) = parse_question(query) else { return build_servfail(query); };
    let cfg = shared.cfg.read().expect("engine rwlock").clone();
    let ms = || started.elapsed().as_millis().max(1) as u32;

    if let Some(rule) = find_matching_rule(&cfg.host_rules, &q.qname) {
        shared.stats.hosts_hits.fetch_add(1, Ordering::Relaxed);
        let (route, res) = match &rule.action {
            HostAction::StaticIps { ipv4, ipv6 } => { shared.ring_log.push(q.qname.clone(), q.qtype, "HOSTS", "OK", ms()); return build_static_response(query, &q, ipv4, ipv6); }
            HostAction::ForwardDns { server } => ("HOST-DNS", forward_custom_dns(server, query)),
            HostAction::ForwardProxy { proxy_url, upstream } => ("HOST-PROXY", forward_via_proxy(proxy_url, upstream, query)),
        };
        return match res {
            Ok(mut r) => { rewrite_tx_id(&mut r, q.tx_id); shared.ring_log.push(q.qname, q.qtype, route, "OK", ms()); r }
            Err(e) => { if let Some(fl) = &shared.file_logger { fl.log_error(route, &format!("{}: {e}", q.qname)); } shared.ring_log.push(q.qname, q.qtype, route, "ERR", ms()); build_servfail(query) }
        };
    }

    let key = (q.qname.clone(), q.qtype);
    if let Ok(cache) = shared.cache.lock() && let Some((exp, bytes)) = cache.get(&key) && *exp > Instant::now() {
        shared.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
        let mut resp = bytes.clone();
        rewrite_tx_id(&mut resp, q.tx_id);
        shared.ring_log.push(q.qname, q.qtype, "CACHE", "OK", ms());
        return resp;
    }

    let skip_proxy = is_proxy_sender(sender_pid, &cfg.endpoints) || is_transport_host(&cfg, &q.qname)
        || shared.bypass_domains.lock().ok().and_then(|m| m.get(&q.qname).copied()).is_some_and(|e| e > Instant::now());
    let depth = shared.in_flight.lock().ok().map_or(0, |mut m| { let c = m.entry(key.clone()).or_insert(0); let d = *c; *c += 1; d });
    let _guard = QueryGuard { shared, key: key.clone() };
    if depth >= 2 && let Ok(mut bp) = shared.bypass_domains.lock() { bp.insert(q.qname.clone(), Instant::now() + Duration::from_secs(600)); }

    let mut last_err = None;
    let mut final_hit: Option<(&'static str, Vec<u8>)> = None;
    if depth == 0 {
        for ep in cfg.endpoints.iter().filter(|e| e.enabled) {
            if skip_proxy && ep.kind == DnsEndpointKind::Proxy { continue; }
            match query_endpoint(ep, query) {
                Ok(resp) if matches!(resp.get(3).copied().unwrap_or(0) & 0x0F, 0 | 3) => { final_hit = Some((ep.kind.tag(), resp)); break; }
                Ok(resp) => last_err = Some((ep.kind.tag(), format!("rcode {}", resp.get(3).copied().unwrap_or(0) & 0x0F))),
                Err(e) => last_err = Some((ep.kind.tag(), e)),
            }
        }
    }
    if final_hit.is_none() && (skip_proxy || depth >= 1 || cfg.endpoints.iter().all(|e| !e.enabled)) {
        match resolve_direct_bypass(&cfg, query) {
            Ok(r) => final_hit = Some(("BYPASS", r)),
            Err(e) => if last_err.is_none() { last_err = Some(("BYPASS", e)); }
        }
    }

    match final_hit {
        Some((route, mut resp)) => {
            let rcode = resp.get(3).copied().unwrap_or(0) & 0x0F;
            let ttl = extract_min_ttl(&resp);
            if let Ok(mut cache) = shared.cache.lock() { if cache.len() >= 1024 { cache.clear(); } cache.insert(key, (Instant::now() + Duration::from_secs(u64::from(ttl)), resp.clone())); }
            shared.ring_log.push(q.qname, q.qtype, route, if rcode == 3 { "NXD" } else { "OK" }, ms());
            rewrite_tx_id(&mut resp, q.tx_id);
            resp
        }
        None => {
            let (route, msg) = last_err.unwrap_or(("ENGINE", "No upstream available".into()));
            if let Some(fl) = &shared.file_logger { fl.log_error(route, &format!("{}: {msg}", q.qname)); }
            shared.ring_log.push(q.qname, q.qtype, route, "FAIL", ms());
            build_servfail(query)
        }
    }
}

fn bind_free_loopback(preferred: Ipv4Addr) -> Result<(Ipv4Addr, UdpSocket, TcpListener), String> {
    let mut candidates = vec![preferred];
    for last in 1..=20u8 { let ip = Ipv4Addr::new(127, 53, 53, last); if ip != preferred { candidates.push(ip); } }
    for ip in candidates {
        let addr = SocketAddr::new(IpAddr::V4(ip), 53);
        if let Ok(udp) = UdpSocket::bind(addr) && let Ok(tcp) = TcpListener::bind(addr) {
            let _ = udp.set_read_timeout(Some(Duration::from_millis(300)));
            let _ = tcp.set_nonblocking(true);
            return Ok((ip, udp, tcp));
        }
    }
    Err("Could not bind port 53 on 127.53.53.x (admin privileges required)".into())
}

fn spawn_workers(rx: Receiver<DnsJob>, shared: &Arc<SharedEngine>, threads: &mut Vec<JoinHandle<()>>) {
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..20 {
        let (rx_c, sh) = (rx.clone(), shared.clone());
        threads.push(std::thread::spawn(move || loop {
            let job = { let Ok(g) = rx_c.lock() else { break; }; g.recv().ok() };
            let Some(job) = job else { break; };
            match job {
                DnsJob::Udp(pkt, peer, sock, pid) => { let r = resolve_query(&sh, &pkt, pid); if !r.is_empty() { let _ = sock.send_to(&r, peer); } }
                DnsJob::Tcp(pkt, mut stream, pid) => { let r = resolve_query(&sh, &pkt, pid); if !r.is_empty() { let _ = write_tcp_dns(&mut stream, &r); } }
            }
        }));
    }
}

fn enqueue_udp(udp: UdpSocket, tx: SyncSender<DnsJob>, sh: Arc<SharedEngine>) -> Result<JoinHandle<()>, String> {
    let sock = Arc::new(udp.try_clone().map_err(|e| e.to_string())?);
    Ok(std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while !sh.stop.load(Ordering::Relaxed) {
            let Ok((n, peer)) = udp.recv_from(&mut buf) else { continue; };
            let pid = probe_sender(peer);
            if let Err(TrySendError::Full(DnsJob::Udp(p, _, s, _))) = tx.try_send(DnsJob::Udp(buf[..n].to_vec(), peer, sock.clone(), pid)) {
                let _ = s.send_to(&build_servfail(&p), peer);
            }
        }
    }))
}

fn enqueue_tcp(tcp: TcpListener, tx: SyncSender<DnsJob>, sh: Arc<SharedEngine>) -> JoinHandle<()> {
    std::thread::spawn(move || while !sh.stop.load(Ordering::Relaxed) {
        match tcp.accept() {
            Ok((mut stream, peer)) => {
                let pid = probe_sender(peer);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                if let Ok(pkt) = read_tcp_dns(&mut stream) && let Err(TrySendError::Full(DnsJob::Tcp(p, mut s, _))) = tx.try_send(DnsJob::Tcp(pkt, stream, pid)) {
                    let _ = write_tcp_dns(&mut s, &build_servfail(&p));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(120)),
            Err(_) => break,
        }
    })
}

impl LocalDnsServer {
    pub fn start(preferred_ip: Ipv4Addr, cfg: EngineConfig) -> Result<Self, String> { Self::start_with_logger(preferred_ip, cfg, None) }
    pub fn start_with_logger(preferred_ip: Ipv4Addr, cfg: EngineConfig, file_logger: Option<ServiceFileLogger>) -> Result<Self, String> {
        let (bound_ip, udp, tcp) = bind_free_loopback(preferred_ip)?;
        let shared = Arc::new(SharedEngine { cfg: RwLock::new(cfg), cache: Mutex::new(HashMap::new()), in_flight: Mutex::new(HashMap::new()), bypass_domains: Mutex::new(HashMap::new()), ring_log: RingLog::default(), file_logger, stats: EngineStats::default(), stop: AtomicBool::new(false) });
        let (job_tx, job_rx) = mpsc::sync_channel(64);
        let mut threads = Vec::with_capacity(24);
        spawn_workers(job_rx, &shared, &mut threads);
        threads.push(enqueue_udp(udp, job_tx.clone(), shared.clone())?);
        threads.push(enqueue_tcp(tcp, job_tx.clone(), shared.clone()));
        let mut bound_ip6 = None;
        let addr6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53);
        if let Ok(udp6) = UdpSocket::bind(addr6) && let Ok(tcp6) = TcpListener::bind(addr6) {
            let _ = udp6.set_read_timeout(Some(Duration::from_millis(300)));
            let _ = tcp6.set_nonblocking(true);
            if let Ok(t6) = enqueue_udp(udp6, job_tx.clone(), shared.clone()) { threads.push(t6); threads.push(enqueue_tcp(tcp6, job_tx.clone(), shared.clone())); bound_ip6 = Some(Ipv6Addr::LOCALHOST); }
        }
        Ok(Self { bound_ip, bound_ip6, shared, job_tx: Some(job_tx), threads })
    }
    pub fn update_config(&self, cfg: EngineConfig) {
        if let Ok(mut w) = self.shared.cfg.write() { *w = cfg; }
        if let Ok(mut c) = self.shared.cache.lock() { c.clear(); }
        if let Ok(mut bp) = self.shared.bypass_domains.lock() { bp.clear(); }
    }
    pub fn stats(&self) -> (u64, u64, u64) { (self.shared.stats.total_queries.load(Ordering::Relaxed), self.shared.stats.hosts_hits.load(Ordering::Relaxed), self.shared.stats.cache_hits.load(Ordering::Relaxed)) }
    pub fn recent_logs(&self) -> Vec<DnsLogEntry> { self.shared.ring_log.snapshot() }
    pub fn clear_logs(&self) { self.shared.ring_log.clear(); }
}

impl Drop for LocalDnsServer {
    fn drop(&mut self) { self.shared.stop.store(true, Ordering::Relaxed); self.job_tx.take(); for t in self.threads.drain(..) { let _ = t.join(); } }
}