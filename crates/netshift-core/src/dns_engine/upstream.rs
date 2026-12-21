use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::codec::is_truncated;
use super::proxy::open_proxy_tunnel_async;

static TLS_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
type TlsPoolMap = HashMap<String, Vec<(TlsStream<TcpStream>, Instant)>>;
static DOT_POOL: OnceLock<Mutex<TlsPoolMap>> = OnceLock::new();
static DOH_POOL: OnceLock<Mutex<TlsPoolMap>> = OnceLock::new();
type DoqPoolMap = HashMap<String, (quinn::Endpoint, quinn::Connection, Instant)>;
static DOQ_POOL: OnceLock<Mutex<DoqPoolMap>> = OnceLock::new();

pub fn clear_upstream_pools() {
    if let Some(p) = DOT_POOL.get()
        && let Ok(mut g) = p.lock()
    {
        g.clear();
    }
    if let Some(p) = DOH_POOL.get()
        && let Ok(mut g) = p.lock()
    {
        g.clear();
    }
    if let Some(p) = DOQ_POOL.get()
        && let Ok(mut g) = p.lock()
    {
        g.clear();
    }
    super::proxy::clear_proxy_pool();
}

pub fn tls_config() -> &'static Arc<ClientConfig> {
    TLS_CONFIG.get_or_init(|| {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(cfg)
    })
}

pub async fn resolve_socket_addr_async(
    host: &str,
    port: u16,
    bootstrap: Option<IpAddr>,
) -> Result<SocketAddr, String> {
    if let Some(ip) = bootstrap {
        return Ok(SocketAddr::new(ip, port));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| format!("Failed to resolve {host}:{port}"))
}

pub async fn write_tcp_dns_async(
    stream: &mut (impl AsyncWrite + Unpin),
    query: &[u8],
) -> Result<(), String> {
    let len = u16::try_from(query.len()).map_err(|_| "DNS query too large")?;
    stream
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream.write_all(query).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())
}

pub async fn read_tcp_dns_async(stream: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 2];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| e.to_string())?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut out = vec![0u8; len];
    stream
        .read_exact(&mut out)
        .await
        .map_err(|e| e.to_string())?;
    Ok(out)
}

pub async fn forward_tcp_async(
    server: SocketAddr,
    query: &[u8],
    timeout_ms: u64,
) -> Result<Vec<u8>, String> {
    tokio::time::timeout(Duration::from_millis(timeout_ms), async {
        let mut tcp = TcpStream::connect(server)
            .await
            .map_err(|e| e.to_string())?;
        let _ = tcp.set_nodelay(true);
        write_tcp_dns_async(&mut tcp, query).await?;
        read_tcp_dns_async(&mut tcp).await
    })
    .await
    .map_err(|_| "TCP DNS timeout")?
}

pub async fn forward_udp_async(
    server: SocketAddr,
    query: &[u8],
    timeout_ms: u64,
) -> Result<Vec<u8>, String> {
    let bind: SocketAddr = if server.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let resp = tokio::time::timeout(Duration::from_millis(timeout_ms), async {
        let sock = UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
        sock.connect(server).await.map_err(|e| e.to_string())?;
        sock.send(query).await.map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 4096];
        let n = sock.recv(&mut buf).await.map_err(|e| e.to_string())?;
        buf.truncate(n);
        Ok::<Vec<u8>, String>(buf)
    })
    .await
    .map_err(|_| "UDP DNS timeout")??;

    // Automatic RFC-compliant TCP fallback when UDP response is truncated (TC bit set)
    if is_truncated(&resp) {
        return forward_tcp_async(server, query, timeout_ms.max(2000)).await;
    }
    Ok(resp)
}

fn take_tls(pool: &OnceLock<Mutex<TlsPoolMap>>, key: &str) -> Option<TlsStream<TcpStream>> {
    let map = pool.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().ok()?;
    let list = guard.get_mut(key)?;
    while let Some((stream, ts)) = list.pop() {
        if ts.elapsed() < Duration::from_secs(25) {
            return Some(stream);
        }
    }
    None
}

fn put_tls(pool: &OnceLock<Mutex<TlsPoolMap>>, key: String, stream: TlsStream<TcpStream>) {
    let map = pool.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut guard) = map.lock() {
        let list = guard.entry(key).or_default();
        list.retain(|(_, ts)| ts.elapsed() < Duration::from_secs(25));
        if list.len() < 4 {
            list.push((stream, Instant::now()));
        }
    }
}

async fn connect_tls(
    host: &str,
    port: u16,
    bootstrap: Option<IpAddr>,
    proxy_url: Option<&str>,
) -> Result<TlsStream<TcpStream>, String> {
    let tcp = if let Some(p) = proxy_url {
        open_proxy_tunnel_async(p, host, port).await?
    } else {
        let addr = resolve_socket_addr_async(host, port, bootstrap).await?;
        let s = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr))
            .await
            .map_err(|_| "TLS TCP connect timeout")?
            .map_err(|e| e.to_string())?;
        let _ = s.set_nodelay(true);
        s
    };
    let sni = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let connector = TlsConnector::from(tls_config().clone());
    tokio::time::timeout(Duration::from_secs(3), connector.connect(sni, tcp))
        .await
        .map_err(|_| "TLS handshake timeout")?
        .map_err(|e| e.to_string())
}

pub async fn forward_dot_async(
    host: &str,
    port: u16,
    bootstrap: Option<IpAddr>,
    query: &[u8],
) -> Result<Vec<u8>, String> {
    let key = format!("{host}:{port}:{bootstrap:?}");
    if let Some(mut pooled) = take_tls(&DOT_POOL, &key)
        && let Ok(Ok(resp)) = tokio::time::timeout(Duration::from_secs(3), async {
            write_tcp_dns_async(&mut pooled, query).await?;
            read_tcp_dns_async(&mut pooled).await
        })
        .await
    {
        put_tls(&DOT_POOL, key, pooled);
        return Ok(resp);
    }

    let mut tls = connect_tls(host, port, bootstrap, None).await?;
    let resp = tokio::time::timeout(Duration::from_secs(3), async {
        write_tcp_dns_async(&mut tls, query).await?;
        read_tcp_dns_async(&mut tls).await
    })
    .await
    .map_err(|_| "DoT query timeout")??;
    put_tls(&DOT_POOL, key, tls);
    Ok(resp)
}

struct ParsedDohUrl<'a> {
    host: &'a str,
    port: u16,
    host_header: String,
    path: &'a str,
}

fn parse_doh_url(url: &str) -> Result<ParsedDohUrl<'_>, String> {
    let rest = url
        .trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("HTTPS://"))
        .ok_or("DoH URL must start with https://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/dns-query"),
    };
    let (host, port) = if let Some(inner) = authority.strip_prefix('[')
        && let Some((h, tail)) = inner.split_once(']')
    {
        let p = tail
            .strip_prefix(':')
            .and_then(|s| s.parse().ok())
            .unwrap_or(443);
        (h, p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':')
        && !h.contains(':')
        && let Ok(p) = p_str.parse::<u16>()
    {
        (h, p)
    } else {
        (authority, 443)
    };
    if host.is_empty() {
        return Err("Empty DoH host".into());
    }
    let host_header = if port == 443 {
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_string()
        }
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok(ParsedDohUrl {
        host,
        port,
        host_header,
        path,
    })
}

async fn read_http1_response(stream: &mut TlsStream<TcpStream>) -> Result<(Vec<u8>, bool), String> {
    let mut header_buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let header_end;
    loop {
        let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("DoH server closed connection".into());
        }
        header_buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if header_buf.len() > 16_384 {
            return Err("DoH response headers too large".into());
        }
    }

    let header_text = String::from_utf8_lossy(&header_buf[..header_end]);
    let mut lines = header_text.lines();
    let status_line = lines.next().unwrap_or("");
    if !status_line.contains(" 200") {
        return Err(format!("DoH HTTP status: {}", status_line.trim()));
    }

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut keep_alive = true;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_ascii_lowercase();
            match key.as_str() {
                "content-length" => content_length = val.parse().ok(),
                "transfer-encoding" if val.contains("chunked") => is_chunked = true,
                "connection" if val.contains("close") => keep_alive = false,
                _ => {}
            }
        }
    }

    let mut body = header_buf[header_end..].to_vec();
    if is_chunked {
        let mut decoded = Vec::new();
        let mut cursor = 0usize;
        loop {
            while body[cursor..]
                .windows(2)
                .position(|w| w == b"\r\n")
                .is_none()
            {
                let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("Truncated chunked DoH response".into());
                }
                body.extend_from_slice(&chunk[..n]);
            }
            let rel_end = body[cursor..]
                .windows(2)
                .position(|w| w == b"\r\n")
                .ok_or("Malformed chunk header")?;
            let size_line = String::from_utf8_lossy(&body[cursor..cursor + rel_end]);
            let size_hex = size_line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_hex, 16)
                .map_err(|_| "Invalid hex chunk size in DoH response")?;
            cursor += rel_end + 2;
            if size == 0 {
                // Drain trailing CRLF / optional trailers so HTTP/1.1 Keep-Alive stays aligned
                let mut trailer_ok = false;
                loop {
                    if body[cursor..].starts_with(b"\r\n")
                        || body[cursor..].windows(4).any(|w| w == b"\r\n\r\n")
                    {
                        trailer_ok = true;
                        break;
                    }
                    if body.len() > cursor + 4096 {
                        break;
                    }
                    let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&chunk[..n]);
                }
                return Ok((decoded, keep_alive && trailer_ok));
            }
            while body.len() < cursor + size + 2 {
                let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("Unexpected EOF in chunked DoH body".into());
                }
                body.extend_from_slice(&chunk[..n]);
            }
            decoded.extend_from_slice(&body[cursor..cursor + size]);
            cursor += size + 2;
            if decoded.len() > 65_536 {
                return Err("DoH body exceeded 64 KiB".into());
            }
        }
    }

    if let Some(len) = content_length {
        if len > 65_536 {
            return Err("DoH Content-Length exceeded 64 KiB".into());
        }
        while body.len() < len {
            let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("Truncated DoH body".into());
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(len);
        return Ok((body, keep_alive));
    }

    // Fallback: read until EOF
    loop {
        let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
        if body.len() > 65_536 {
            return Err("DoH body exceeded 64 KiB".into());
        }
    }
    Ok((body, false))
}

async fn send_doh_http1(
    stream: &mut TlsStream<TcpStream>,
    parsed: &ParsedDohUrl<'_>,
    query: &[u8],
) -> Result<(Vec<u8>, bool), String> {
    let req_head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        parsed.path,
        parsed.host_header,
        query.len()
    );
    stream
        .write_all(req_head.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream.write_all(query).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;
    read_http1_response(stream).await
}

pub async fn forward_doh_with_bootstrap_async(
    url: &str,
    bootstrap: Option<IpAddr>,
    query: &[u8],
    proxy_url: Option<&str>,
) -> Result<Vec<u8>, String> {
    let parsed = parse_doh_url(url)?;
    let pool_key = format!(
        "{}:{}:{}:{:?}",
        proxy_url.unwrap_or("direct"),
        parsed.host,
        parsed.port,
        bootstrap
    );

    if let Some(mut pooled) = take_tls(&DOH_POOL, &pool_key)
        && let Ok(Ok((body, keep_alive))) = tokio::time::timeout(
            Duration::from_secs(3),
            send_doh_http1(&mut pooled, &parsed, query),
        )
        .await
    {
        if keep_alive {
            put_tls(&DOH_POOL, pool_key, pooled);
        }
        return Ok(body);
    }

    let mut tls = connect_tls(parsed.host, parsed.port, bootstrap, proxy_url).await?;
    let (body, keep_alive) = tokio::time::timeout(
        Duration::from_secs(3),
        send_doh_http1(&mut tls, &parsed, query),
    )
    .await
    .map_err(|_| "DoH request timeout")??;
    if keep_alive {
        put_tls(&DOH_POOL, pool_key, tls);
    }
    Ok(body)
}

pub async fn forward_doh_async(
    url: &str,
    query: &[u8],
    proxy_url: Option<&str>,
) -> Result<Vec<u8>, String> {
    forward_doh_with_bootstrap_async(url, None, query, proxy_url).await
}

async fn query_doq_on_conn(conn: &quinn::Connection, query: &[u8]) -> Result<Vec<u8>, String> {
    let (mut send, mut recv) = tokio::time::timeout(Duration::from_secs(2), conn.open_bi())
        .await
        .map_err(|_| "DoQ open_bi timeout")?
        .map_err(|e| e.to_string())?;
    let len = u16::try_from(query.len()).map_err(|_| "Query too large")?;
    send.write_all(&len.to_be_bytes())
        .await
        .map_err(|e| e.to_string())?;
    send.write_all(query).await.map_err(|e| e.to_string())?;
    let _ = send.finish();
    let raw = tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(65_536))
        .await
        .map_err(|_| "DoQ read timeout")?
        .map_err(|e| e.to_string())?;
    if raw.len() < 2 {
        return Err("Truncated DoQ response".into());
    }
    Ok(raw[2..].to_vec())
}

pub async fn forward_doq_async(
    host: &str,
    port: u16,
    bootstrap: Option<IpAddr>,
    query: &[u8],
) -> Result<Vec<u8>, String> {
    let addr = resolve_socket_addr_async(host, port, bootstrap).await?;
    let key = format!("{host}:{addr}");
    let pool = DOQ_POOL.get_or_init(|| Mutex::new(HashMap::new()));

    let cached_conn = pool.lock().ok().and_then(|mut map| {
        if let Some((_, conn, ts)) = map.get(&key)
            && ts.elapsed() < Duration::from_secs(25)
            && conn.close_reason().is_none()
        {
            return Some(conn.clone());
        }
        map.remove(&key);
        None
    });

    if let Some(conn) = cached_conn {
        if let Ok(resp) = query_doq_on_conn(&conn, query).await {
            return Ok(resp);
        }
        if let Ok(mut map) = pool.lock() {
            map.remove(&key);
        }
    }

    let mut cfg = (**tls_config()).clone();
    cfg.alpn_protocols = vec![b"doq".to_vec()];
    let qcfg = quinn::crypto::rustls::QuicClientConfig::try_from(cfg).map_err(|e| e.to_string())?;
    let bind_addr = if addr.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let mut ep = quinn::Endpoint::client(bind_addr).map_err(|e| e.to_string())?;
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(qcfg)));

    let connecting = ep.connect(addr, host).map_err(|e| e.to_string())?;
    let conn = tokio::time::timeout(Duration::from_secs(4), connecting)
        .await
        .map_err(|_| "DoQ connect timeout")?
        .map_err(|e| e.to_string())?;
    let resp = query_doq_on_conn(&conn, query).await?;

    if let Ok(mut map) = pool.lock() {
        if map.len() >= 16 {
            map.retain(|_, (_, c, ts)| {
                ts.elapsed() < Duration::from_secs(25) && c.close_reason().is_none()
            });
        }
        map.insert(key, (ep, conn, Instant::now()));
    }
    Ok(resp)
}
