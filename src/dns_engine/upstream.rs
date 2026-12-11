use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

static DIRECT_AGENT: OnceLock<ureq::Agent> = OnceLock::new();
static PROXY_AGENTS: OnceLock<Mutex<HashMap<String, ureq::Agent>>> = OnceLock::new();
static TLS_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
static QUIC_RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

pub fn tls_config() -> &'static Arc<ClientConfig> {
    TLS_CONFIG.get_or_init(|| {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)] let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(cfg)
    })
}

pub fn resolve_socket_addr(host: &str, port: u16, bootstrap: Option<IpAddr>) -> Result<SocketAddr, String> {
    if let Some(ip) = bootstrap {
        return Ok(SocketAddr::new(ip, port));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    (host, port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| format!("Failed to resolve {host}:{port}"))
}

pub fn forward_udp_timeout(server: SocketAddr, query: &[u8], timeout_ms: u64) -> Result<Vec<u8>, String> {
    let bind: SocketAddr = if server.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let sock = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    let dur = Some(Duration::from_millis(timeout_ms));
    let _ = sock.set_read_timeout(dur);
    let _ = sock.set_write_timeout(dur);
    sock.connect(server).map_err(|e| e.to_string())?;
    sock.send(query).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 4096];
    let n = sock.recv(&mut buf).map_err(|e| e.to_string())?;
    buf.truncate(n);
    Ok(buf)
}

pub fn forward_udp(server: SocketAddr, query: &[u8]) -> Result<Vec<u8>, String> {
    forward_udp_timeout(server, query, 3000)
}

pub fn write_tcp_dns(stream: &mut impl Write, query: &[u8]) -> Result<(), String> {
    let len = u16::try_from(query.len()).map_err(|_| "DNS query too large")?;
    stream.write_all(&len.to_be_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(query).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())
}

pub fn read_tcp_dns(stream: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).map_err(|e| e.to_string())?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut out = vec![0u8; len];
    stream.read_exact(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

fn normalize_proxy_for_ureq(raw: &str) -> String {
    let trimmed = raw.trim().replace("://localhost:", "://127.0.0.1:");
    if let Some(rest) = trimmed.strip_prefix("socks5://") {
        format!("socks5h://{rest}")
    } else {
        trimmed
    }
}

fn get_proxy_agent(proxy_url: &str) -> Result<ureq::Agent, String> {
    let norm = normalize_proxy_for_ureq(proxy_url);
    let map = PROXY_AGENTS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = map.lock() && let Some(cached) = guard.get(&norm) {
        return Ok(cached.clone());
    }
    let proxy = ureq::Proxy::new(&norm).map_err(|e| e.to_string())?;
    let agent: ureq::Agent = ureq::Agent::config_builder().proxy(Some(proxy)).timeout_global(Some(Duration::from_secs(3))).build().into();
    if let Ok(mut guard) = map.lock() {
        if guard.len() >= 16 { guard.clear(); }
        guard.insert(norm, agent.clone());
    }
    Ok(agent)
}

pub fn forward_doh(url: &str, query: &[u8], proxy_url: Option<&str>) -> Result<Vec<u8>, String> {
    let agent = if let Some(p) = proxy_url {
        get_proxy_agent(p)?
    } else {
        DIRECT_AGENT.get_or_init(|| ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(3))).build().into()).clone()
    };
    let mut res = agent
        .post(url)
        .header("Content-Type", "application/dns-message")
        .header("Accept", "application/dns-message")
        .send(query)
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    res.body_mut().as_reader().take(65_536).read_to_end(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

pub fn forward_dot(host: &str, port: u16, bootstrap: Option<IpAddr>, query: &[u8]) -> Result<Vec<u8>, String> {
    let addr = resolve_socket_addr(host, port, bootstrap)?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).map_err(|e| e.to_string())?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).map_err(|e| e.to_string())?;
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));
    let sni = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let conn = ClientConnection::new(tls_config().clone(), sni).map_err(|e| e.to_string())?;
    let mut tls = StreamOwned::new(conn, tcp);
    write_tcp_dns(&mut tls, query)?;
    read_tcp_dns(&mut tls)
}

pub fn forward_doq(host: &str, port: u16, bootstrap: Option<IpAddr>, query: &[u8]) -> Result<Vec<u8>, String> {
    let addr = resolve_socket_addr(host, port, bootstrap)?;
    let rt = QUIC_RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio current_thread runtime")
    });
    let host_owned = host.to_string();
    let query_owned = query.to_vec();
    rt.block_on(async move {
        let mut cfg = (*tls_config().clone()).clone();
        cfg.alpn_protocols = vec![b"doq".to_vec()];
        let qcfg = quinn::crypto::rustls::QuicClientConfig::try_from(cfg).map_err(|e| e.to_string())?;
        let mut ep = quinn::Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).map_err(|e| e.to_string())?;
        ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(qcfg)));
        let connecting = ep.connect(addr, &host_owned).map_err(|e| e.to_string())?;
        let conn = tokio::time::timeout(Duration::from_secs(4), connecting).await.map_err(|_| "DoQ connect timeout")?.map_err(|e| e.to_string())?;
        let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
        let len = u16::try_from(query_owned.len()).map_err(|_| "Query too large")?;
        send.write_all(&len.to_be_bytes()).await.map_err(|e| e.to_string())?;
        send.write_all(&query_owned).await.map_err(|e| e.to_string())?;
        let _ = send.finish();
        let raw = tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(65_536))
            .await
            .map_err(|_| "DoQ read timeout")?
            .map_err(|e| e.to_string())?;
        if raw.len() < 2 { return Err("Truncated DoQ response".into()); }
        Ok(raw[2..].to_vec())
    })
}