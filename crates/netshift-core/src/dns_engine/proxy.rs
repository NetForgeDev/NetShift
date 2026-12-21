use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::upstream::{forward_doh_async, read_tcp_dns_async, write_tcp_dns_async};

type AsyncTcpPool = HashMap<(String, String), Vec<(TcpStream, Instant)>>;
static TCP_POOL: OnceLock<Mutex<AsyncTcpPool>> = OnceLock::new();

struct ProxyEndpoint<'a> {
    is_socks5: bool,
    host: &'a str,
    port: u16,
    user: Option<&'a str>,
    pass: Option<&'a str>,
}

pub fn parse_host_port(raw: &str, default_port: u16) -> Result<(&str, u16), String> {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('[')
        && let Some((host, tail)) = rest.split_once(']')
    {
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default_port);
        return Ok((host, port));
    }
    if let Some((host, p_str)) = s.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = p_str.parse::<u16>()
    {
        return Ok((host, port));
    }
    Ok((s, default_port))
}

fn parse_proxy(raw: &str) -> Result<ProxyEndpoint<'_>, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let (is_socks5, rest) = if let Some(r) = trimmed
        .strip_prefix("socks5://")
        .or_else(|| trimmed.strip_prefix("socks5h://"))
    {
        (true, r)
    } else if let Some(r) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    {
        (false, r)
    } else {
        return Err("Proxy URL must start with socks5:// or http://".into());
    };
    let (auth, host_port) = match rest.rsplit_once('@') {
        Some((a, hp)) => (Some(a), hp),
        None => (None, rest),
    };
    let (host, port) = parse_host_port(host_port, if is_socks5 { 1080 } else { 8080 })?;
    let (user, pass) = match auth.and_then(|a| a.split_once(':')) {
        Some((u, p)) => (Some(u), Some(p)),
        None => (None, None),
    };
    Ok(ProxyEndpoint {
        is_socks5,
        host,
        port,
        user,
        pass,
    })
}

fn b64_encode(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for c in input.chunks(3) {
        let b0 = c[0] as usize;
        let b1 = *c.get(1).unwrap_or(&0) as usize;
        let b2 = *c.get(2).unwrap_or(&0) as usize;
        out.push(TBL[b0 >> 2] as char);
        out.push(TBL[((b0 & 3) << 4) | (b1 >> 4)] as char);
        out.push(if c.len() > 1 {
            TBL[((b1 & 15) << 2) | (b2 >> 6)] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            TBL[b2 & 63] as char
        } else {
            '='
        });
    }
    out
}

async fn resolve_proxy_addr(host: &str, port: u16) -> Result<SocketAddr, String> {
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| format!("Failed to resolve proxy host '{host}'"))
}

async fn connect_socks5_async(
    ep: &ProxyEndpoint<'_>,
    dst_host: &str,
    dst_port: u16,
) -> Result<TcpStream, String> {
    let addr = resolve_proxy_addr(ep.host, ep.port).await?;
    let mut s = tokio::time::timeout(Duration::from_millis(2500), TcpStream::connect(addr))
        .await
        .map_err(|_| "SOCKS5 connect timeout")?
        .map_err(|e| e.to_string())?;
    let _ = s.set_nodelay(true);

    let has_auth = ep.user.is_some() && ep.pass.is_some();
    s.write_all(if has_auth { &[5, 2, 0, 2] } else { &[5, 1, 0] })
        .await
        .map_err(|e| e.to_string())?;
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet).await.map_err(|e| e.to_string())?;
    if greet[0] != 5 || greet[1] == 0xFF {
        return Err("SOCKS5 handshake rejected".into());
    }
    if greet[1] == 2 {
        let (u, p) = (
            ep.user.unwrap_or("").as_bytes(),
            ep.pass.unwrap_or("").as_bytes(),
        );
        let mut pkt = Vec::with_capacity(3 + u.len() + p.len());
        pkt.extend_from_slice(&[1, u.len() as u8]);
        pkt.extend_from_slice(u);
        pkt.push(p.len() as u8);
        pkt.extend_from_slice(p);
        s.write_all(&pkt).await.map_err(|e| e.to_string())?;
        let mut ar = [0u8; 2];
        s.read_exact(&mut ar).await.map_err(|e| e.to_string())?;
        if ar[1] != 0 {
            return Err("SOCKS5 authentication failed".into());
        }
    }

    let mut req = vec![5, 1, 0];
    match dst_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            req.push(1);
            req.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            req.push(4);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            let hb = dst_host.as_bytes();
            req.push(3);
            req.push(u8::try_from(hb.len()).map_err(|_| "Host too long")?);
            req.extend_from_slice(hb);
        }
    }
    req.extend_from_slice(&dst_port.to_be_bytes());
    s.write_all(&req).await.map_err(|e| e.to_string())?;
    let mut rep = [0u8; 4];
    s.read_exact(&mut rep).await.map_err(|e| e.to_string())?;
    if rep[1] != 0 {
        return Err(format!("SOCKS5 connect error code {}", rep[1]));
    }
    let skip = match rep[3] {
        1 => 6,
        4 => 18,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await.map_err(|e| e.to_string())?;
            l[0] as usize + 2
        }
        _ => return Err("Invalid SOCKS5 ATYP".into()),
    };
    let mut trash = vec![0u8; skip];
    s.read_exact(&mut trash).await.map_err(|e| e.to_string())?;
    Ok(s)
}

async fn connect_http_async(
    ep: &ProxyEndpoint<'_>,
    dst_host: &str,
    dst_port: u16,
) -> Result<TcpStream, String> {
    let addr = resolve_proxy_addr(ep.host, ep.port).await?;
    let mut s = tokio::time::timeout(Duration::from_millis(2500), TcpStream::connect(addr))
        .await
        .map_err(|_| "HTTP proxy connect timeout")?
        .map_err(|e| e.to_string())?;
    let _ = s.set_nodelay(true);

    let mut req =
        format!("CONNECT {dst_host}:{dst_port} HTTP/1.1\r\nHost: {dst_host}:{dst_port}\r\n");
    if let (Some(u), Some(p)) = (ep.user, ep.pass) {
        let tok = b64_encode(format!("{u}:{p}").as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {tok}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;

    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while buf.len() < 4096 {
        s.read_exact(&mut byte).await.map_err(|e| e.to_string())?;
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let header = String::from_utf8_lossy(&buf);
    let first_line = header.lines().next().unwrap_or("");
    if !first_line.contains(" 200") {
        return Err(format!(
            "HTTP proxy rejected CONNECT: {}",
            first_line.trim()
        ));
    }
    Ok(s)
}

pub async fn open_proxy_tunnel_async(
    proxy_url: &str,
    dst_host: &str,
    dst_port: u16,
) -> Result<TcpStream, String> {
    let ep = parse_proxy(proxy_url)?;
    tokio::time::timeout(Duration::from_millis(3000), async {
        if ep.is_socks5 {
            connect_socks5_async(&ep, dst_host, dst_port).await
        } else {
            connect_http_async(&ep, dst_host, dst_port).await
        }
    })
    .await
    .map_err(|_| "Proxy handshake timeout")?
}

fn take_pooled_tcp(key: &(String, String)) -> Option<TcpStream> {
    let pool = TCP_POOL.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = pool.lock().ok()?;
    let list = map.get_mut(key)?;
    while let Some((stream, ts)) = list.pop() {
        if ts.elapsed() < Duration::from_secs(15) {
            return Some(stream);
        }
    }
    None
}

fn return_pooled_tcp(key: (String, String), stream: TcpStream) {
    let pool = TCP_POOL.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut map) = pool.lock() {
        let list = map.entry(key).or_default();
        list.retain(|(_, ts)| ts.elapsed() < Duration::from_secs(15));
        if list.len() < 4 {
            list.push((stream, Instant::now()));
        }
    }
}

pub fn clear_proxy_pool() {
    if let Some(pool) = TCP_POOL.get()
        && let Ok(mut map) = pool.lock()
    {
        map.clear();
    }
}

pub async fn forward_via_proxy_async(
    proxy_url: &str,
    upstream: &str,
    query: &[u8],
) -> Result<Vec<u8>, String> {
    let up = upstream.trim();
    if up.to_ascii_lowercase().starts_with("https://") {
        return forward_doh_async(up, query, Some(proxy_url)).await;
    }
    let (dst_host, dst_port) = parse_host_port(up, 53)?;
    let key = (
        proxy_url.trim().to_string(),
        format!("{dst_host}:{dst_port}"),
    );

    if let Some(mut pooled) = take_pooled_tcp(&key)
        && let Ok(Ok(resp)) = tokio::time::timeout(Duration::from_millis(2500), async {
            write_tcp_dns_async(&mut pooled, query).await?;
            read_tcp_dns_async(&mut pooled).await
        })
        .await
    {
        return_pooled_tcp(key, pooled);
        return Ok(resp);
    }

    let mut stream = open_proxy_tunnel_async(proxy_url, dst_host, dst_port).await?;
    let resp = tokio::time::timeout(Duration::from_millis(3000), async {
        write_tcp_dns_async(&mut stream, query).await?;
        read_tcp_dns_async(&mut stream).await
    })
    .await
    .map_err(|_| "Proxied TCP DNS timeout")??;
    return_pooled_tcp(key, stream);
    Ok(resp)
}
