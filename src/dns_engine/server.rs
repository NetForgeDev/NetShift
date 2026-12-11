use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::domain::hosts::{HostAction, HostRule, find_matching_rule};
use crate::domain::profile::DnsTransport;
use super::codec::{build_servfail, build_static_response, extract_min_ttl, parse_question, rewrite_tx_id};
use super::proxy::forward_via_proxy;
use super::upstream::{forward_doh, forward_doq, forward_dot, forward_udp, read_tcp_dns, write_tcp_dns};

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub profile_name: String,
    pub transport: DnsTransport,
    pub bootstrap: Option<IpAddr>,
    pub fallback_dns: Option<IpAddr>,
    pub host_rules: Vec<HostRule>,
}

#[derive(Default)]
pub struct EngineStats {
    pub total_queries: AtomicU64,
    pub hosts_hits: AtomicU64,
    pub cache_hits: AtomicU64,
}

type DnsCache = Mutex<HashMap<(String, u16), (Instant, Vec<u8>)>>;

const MAX_WORKERS: usize = 48;

struct SharedEngine {
    cfg: RwLock<EngineConfig>,
    cache: DnsCache,
    in_flight: Mutex<HashMap<(String, u16), usize>>,
    loop_hits: Mutex<HashMap<String, (u8, Instant)>>,
    bypass_domains: Mutex<HashMap<String, Instant>>,
    active_workers: AtomicUsize,
    stats: EngineStats,
    stop: AtomicBool,
}

struct QueryGuard<'a> {
    shared: &'a SharedEngine,
    key: (String, u16),
}

impl Drop for QueryGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.shared.in_flight.lock() && let Some(c) = map.get_mut(&self.key) {
            if *c <= 1 { map.remove(&self.key); } else { *c -= 1; }
        }
    }
}

pub struct LocalDnsServer {
    pub bound_ip: Ipv4Addr,
    pub bound_ip6: Option<Ipv6Addr>,
    shared: Arc<SharedEngine>,
    threads: Vec<JoinHandle<()>>,
}

fn forward_custom_dns(server: &str, query: &[u8]) -> Result<Vec<u8>, String> {
    let s = server.trim();
    if s.to_ascii_lowercase().starts_with("https://") {
        return forward_doh(s, query, None);
    }
    let addr = if let Ok(ip) = s.parse::<IpAddr>() {
        SocketAddr::new(ip, 53)
    } else {
        s.to_socket_addrs().map_err(|e| e.to_string())?.next().ok_or("Invalid DNS server")?
    };
    forward_udp(addr, query)
}

fn url_host(raw: &str) -> Option<String> {
    let s = raw.trim().split("://").nth(1).unwrap_or(raw.trim());
    let hp = s.rsplit_once('@').map_or(s, |(_, r)| r).split('/').next()?;
    let h = hp.strip_prefix('[').and_then(|r| r.split(']').next()).unwrap_or_else(|| hp.split(':').next().unwrap_or(""));
    (!h.is_empty() && h.parse::<IpAddr>().is_err()).then(|| h.to_ascii_lowercase())
}

fn is_transport_host(cfg: &EngineConfig, qname: &str) -> bool {
    let q = qname.to_ascii_lowercase();
    let hosts: Vec<String> = match &cfg.transport {
        DnsTransport::Plain => Vec::new(),
        DnsTransport::DoH { url } => url_host(url).into_iter().collect(),
        DnsTransport::DoT { host, .. } | DnsTransport::DoQ { host, .. } => vec![host.to_ascii_lowercase()],
        DnsTransport::Proxy { proxy_url, upstream } => [url_host(proxy_url), url_host(upstream)].into_iter().flatten().collect(),
    };
    hosts.into_iter().any(|h| q == h)
}

fn resolve_direct_bypass(cfg: &EngineConfig, query: &[u8]) -> Result<Vec<u8>, String> {
    let mut cands = Vec::new();
    for ip in [cfg.fallback_dns, cfg.bootstrap].into_iter().flatten() {
        if !ip.is_loopback() && !cands.contains(&ip) { cands.push(ip); }
    }
    for def in [IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))] {
        if !cands.contains(&def) { cands.push(def); }
    }
    for ip in cands {
        if let Ok(resp) = forward_udp(SocketAddr::new(ip, 53), query) { return Ok(resp); }
    }
    Err("All direct bypass DNS servers failed".into())
}

fn resolve_query(shared: &SharedEngine, query: &[u8]) -> Vec<u8> {
    shared.stats.total_queries.fetch_add(1, Ordering::Relaxed);
    let Some(q) = parse_question(query) else { return build_servfail(query); };
    let cfg = shared.cfg.read().expect("engine rwlock").clone();

    if let Some(rule) = find_matching_rule(&cfg.host_rules, &q.qname) {
        shared.stats.hosts_hits.fetch_add(1, Ordering::Relaxed);
        match &rule.action {
            HostAction::StaticIps { ipv4, ipv6 } => return build_static_response(query, &q, ipv4, ipv6),
            HostAction::ForwardDns { server } => return forward_custom_dns(server, query).unwrap_or_else(|_| build_servfail(query)),
            HostAction::ForwardProxy { proxy_url, upstream } => return forward_via_proxy(proxy_url, upstream, query).unwrap_or_else(|_| build_servfail(query)),
        }
    }

    let key = (q.qname.clone(), q.qtype);
    if let Ok(cache) = shared.cache.lock() && let Some((exp, bytes)) = cache.get(&key) && *exp > Instant::now() {
        shared.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
        let mut resp = bytes.clone();
        rewrite_tx_id(&mut resp, q.tx_id);
        return resp;
    }

    let is_bypassed = is_transport_host(&cfg, &q.qname)
        || shared.bypass_domains.lock().ok().and_then(|m| m.get(&q.qname).copied()).is_some_and(|exp| exp > Instant::now());
    let reentrant = shared.in_flight.lock().ok().is_some_and(|mut m| {
        let count = m.entry(key.clone()).or_insert(0);
        let already = *count > 0;
        *count += 1;
        already
    });
    let _guard = QueryGuard { shared, key: key.clone() };

    if reentrant && let Ok(mut hits) = shared.loop_hits.lock() {
        let entry = hits.entry(q.qname.clone()).or_insert((0, Instant::now()));
        if entry.1.elapsed() > Duration::from_secs(10) { *entry = (1, Instant::now()); } else { entry.0 += 1; }
        if entry.0 >= 2 && let Ok(mut bp) = shared.bypass_domains.lock() {
            bp.insert(q.qname.clone(), Instant::now() + Duration::from_secs(600));
        }
    }

    let res = if is_bypassed || reentrant {
        resolve_direct_bypass(&cfg, query)
    } else {
        match &cfg.transport {
            DnsTransport::Plain => {
                let upstream = cfg.fallback_dns.or(cfg.bootstrap).unwrap_or(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
                forward_udp(SocketAddr::new(upstream, 53), query)
                    .or_else(|e| if upstream.is_ipv6() { forward_udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53), query) } else { Err(e) })
            }
            DnsTransport::DoH { url } => forward_doh(url, query, None),
            DnsTransport::DoT { host, port } => forward_dot(host, *port, cfg.bootstrap, query),
            DnsTransport::DoQ { host, port } => forward_doq(host, *port, cfg.bootstrap, query),
            DnsTransport::Proxy { proxy_url, upstream } => forward_via_proxy(proxy_url, upstream, query),
        }
    };

    match res {
        Ok(mut resp) => {
            let ttl = extract_min_ttl(&resp);
            if let Ok(mut cache) = shared.cache.lock() {
                if cache.len() >= 1024 { cache.clear(); }
                cache.insert(key, (Instant::now() + Duration::from_secs(u64::from(ttl)), resp.clone()));
            }
            rewrite_tx_id(&mut resp, q.tx_id);
            resp
        }
        Err(_) => build_servfail(query),
    }
}

fn bind_free_loopback(preferred: Ipv4Addr) -> Result<(Ipv4Addr, UdpSocket, TcpListener), String> {
    let mut candidates = vec![preferred];
    for last in 1..=20u8 {
        let ip = Ipv4Addr::new(127, 53, 53, last);
        if ip != preferred { candidates.push(ip); }
    }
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

fn spawn_udp_loop(udp: UdpSocket, shared: Arc<SharedEngine>) -> Result<JoinHandle<()>, String> {
    let udp_send = udp.try_clone().map_err(|e| e.to_string())?;
    Ok(std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while !shared.stop.load(Ordering::Relaxed) {
            let Ok((n, peer)) = udp.recv_from(&mut buf) else { continue; };
            let pkt = buf[..n].to_vec();
            let sh = shared.clone();
            let sock = udp_send.try_clone().ok();
            if sh.active_workers.load(Ordering::Relaxed) >= MAX_WORKERS { continue; }
            sh.active_workers.fetch_add(1, Ordering::Relaxed);
            std::thread::spawn(move || {
                let resp = resolve_query(&sh, &pkt);
                sh.active_workers.fetch_sub(1, Ordering::Relaxed);
                if let Some(s) = sock && !resp.is_empty() { let _ = s.send_to(&resp, peer); }
            });
        }
    }))
}

fn spawn_tcp_loop(tcp: TcpListener, shared: Arc<SharedEngine>) -> JoinHandle<()> {
    std::thread::spawn(move || {
        while !shared.stop.load(Ordering::Relaxed) {
            match tcp.accept() {
                Ok((mut stream, _)) => {
                    if shared.active_workers.load(Ordering::Relaxed) >= MAX_WORKERS { continue; }
                    let sh = shared.clone();
                    sh.active_workers.fetch_add(1, Ordering::Relaxed);
                    std::thread::spawn(move || {
                        handle_tcp_client(&sh, &mut stream);
                        sh.active_workers.fetch_sub(1, Ordering::Relaxed);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(120)),
                Err(_) => break,
            }
        }
    })
}

impl LocalDnsServer {
    pub fn start(preferred_ip: Ipv4Addr, cfg: EngineConfig) -> Result<Self, String> {
        let (bound_ip, udp, tcp) = bind_free_loopback(preferred_ip)?;
        let shared = Arc::new(SharedEngine {
            cfg: RwLock::new(cfg),
            cache: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(HashMap::new()),
            loop_hits: Mutex::new(HashMap::new()),
            bypass_domains: Mutex::new(HashMap::new()),
            active_workers: AtomicUsize::new(0),
            stats: EngineStats::default(),
            stop: AtomicBool::new(false),
        });
        let mut threads = vec![spawn_udp_loop(udp, shared.clone())?, spawn_tcp_loop(tcp, shared.clone())];

        let mut bound_ip6 = None;
        let addr6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53);
        if let Ok(udp6) = UdpSocket::bind(addr6) && let Ok(tcp6) = TcpListener::bind(addr6) {
            let _ = udp6.set_read_timeout(Some(Duration::from_millis(300)));
            let _ = tcp6.set_nonblocking(true);
            if let Ok(t6) = spawn_udp_loop(udp6, shared.clone()) {
                threads.push(t6);
                threads.push(spawn_tcp_loop(tcp6, shared.clone()));
                bound_ip6 = Some(Ipv6Addr::LOCALHOST);
            }
        }
        Ok(Self { bound_ip, bound_ip6, shared, threads })
    }

    pub fn update_config(&self, cfg: EngineConfig) {
        if let Ok(mut w) = self.shared.cfg.write() { *w = cfg; }
        if let Ok(mut c) = self.shared.cache.lock() { c.clear(); }
        if let Ok(mut bp) = self.shared.bypass_domains.lock() { bp.clear(); }
    }

    pub fn stats(&self) -> (u64, u64, u64) {
        (
            self.shared.stats.total_queries.load(Ordering::Relaxed),
            self.shared.stats.hosts_hits.load(Ordering::Relaxed),
            self.shared.stats.cache_hits.load(Ordering::Relaxed),
        )
    }
}

fn handle_tcp_client(shared: &SharedEngine, stream: &mut TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    if let Ok(query) = read_tcp_dns(stream) {
        let resp = resolve_query(shared, &query);
        if !resp.is_empty() { let _ = write_tcp_dns(stream, &resp); }
    }
}

impl Drop for LocalDnsServer {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        for t in self.threads.drain(..) { let _ = t.join(); }
    }
}