use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::upstream::{forward_doh, read_tcp_dns, write_tcp_dns};

type TcpPoolMap = HashMap<(String, String), Vec<(TcpStream, Instant)>>;
static TCP_POOL: OnceLock<Mutex<TcpPoolMap>> = OnceLock::new();

struct ProxyEndpoint<'a> {
    is_socks5: bool,
    host: &'a str,
    port: u16,
    user: Option<&'a str>,
    pass: Option<&'a str>,
}

fn parse_host_port(raw: &str, default_port: u16) -> Result<(&str, u16), String> {
    if let Some(rest) = raw.strip_prefix('[')
        && let Some((host, tail)) = rest.split_once(']')
    {
        let port = tail.strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(default_port);
        return Ok((host, port));
    }
    if let Some((host, p_str)) = raw.rsplit_once(':')
        && let Ok(port) = p_str.parse::<u16>()
    {
        return Ok((host, port));
    }
    Ok((raw, default_port))
}

fn parse_proxy(raw: &str) -> Result<ProxyEndpoint<'_>, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let (is_socks5, rest) = if let Some(r) = trimmed.strip_prefix("socks5://").or_else(|| trimmed.strip_prefix("socks5h://")) {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://").or_else(|| trimmed.strip_prefix("https://")) {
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
    Ok(ProxyEndpoint { is_socks5, host, port, user, pass })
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
        out.push(if c.len() > 1 { TBL[((b1 & 15) << 2) | (b2 >> 6)] as char } else { '=' });
        out.push(if c.len() > 2 { TBL[b2 & 63] as char } else { '=' });
    }
    out
}

fn resolve_proxy_addr(host: &str, port: u16) -> Result<std::net::SocketAddr, String> {
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(std::net::SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(std::net::SocketAddr::new(ip, port));
    }
    (host, port).to_socket_addrs().map_err(|e| e.to_string())?.next().ok_or_else(|| "Proxy resolve failed".into())
}

fn connect_socks5(ep: &ProxyEndpoint<'_>, dst_host: &str, dst_port: u16) -> Result<TcpStream, String> {
    let addr = resolve_proxy_addr(ep.host, ep.port)?;
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(2500)).map_err(|e| e.to_string())?;
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(Duration::from_millis(2500)));
    let _ = s.set_write_timeout(Some(Duration::from_millis(2500)));

    let has_auth = ep.user.is_some() && ep.pass.is_some();
    s.write_all(if has_auth { &[5, 2, 0, 2] } else { &[5, 1, 0] }).map_err(|e| e.to_string())?;
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet).map_err(|e| e.to_string())?;
    if greet[0] != 5 || greet[1] == 0xFF { return Err("SOCKS5 handshake rejected".into()); }
    if greet[1] == 2 {
        let (u, p) = (ep.user.unwrap_or("").as_bytes(), ep.pass.unwrap_or("").as_bytes());
        let mut pkt = Vec::with_capacity(3 + u.len() + p.len());
        pkt.extend_from_slice(&[1, u.len() as u8]);
        pkt.extend_from_slice(u);
        pkt.push(p.len() as u8);
        pkt.extend_from_slice(p);
        s.write_all(&pkt).map_err(|e| e.to_string())?;
        let mut ar = [0u8; 2];
        s.read_exact(&mut ar).map_err(|e| e.to_string())?;
        if ar[1] != 0 { return Err("SOCKS5 authentication failed".into()); }
    }

    let mut req = vec![5, 1, 0];
    match dst_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => { req.push(1); req.extend_from_slice(&v4.octets()); }
        Ok(IpAddr::V6(v6)) => { req.push(4); req.extend_from_slice(&v6.octets()); }
        Err(_) => {
            let hb = dst_host.as_bytes();
            req.push(3);
            req.push(u8::try_from(hb.len()).map_err(|_| "Host too long")?);
            req.extend_from_slice(hb);
        }
    }
    req.extend_from_slice(&dst_port.to_be_bytes());
    s.write_all(&req).map_err(|e| e.to_string())?;
    let mut rep = [0u8; 4];
    s.read_exact(&mut rep).map_err(|e| e.to_string())?;
    if rep[1] != 0 { return Err(format!("SOCKS5 connect error code {}", rep[1])); }
    let skip = match rep[3] { 1 => 6, 4 => 18, 3 => { let mut l = [0u8; 1]; s.read_exact(&mut l).map_err(|e| e.to_string())?; l[0] as usize + 2 } _ => return Err("Bad SOCKS5 ATYP".into()) };
    let mut trash = vec![0u8; skip];
    s.read_exact(&mut trash).map_err(|e| e.to_string())?;
    Ok(s)
}

fn connect_http(ep: &ProxyEndpoint<'_>, dst_host: &str, dst_port: u16) -> Result<TcpStream, String> {
    let addr = resolve_proxy_addr(ep.host, ep.port)?;
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(2500)).map_err(|e| e.to_string())?;
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(Duration::from_millis(2500)));
    let _ = s.set_write_timeout(Some(Duration::from_millis(2500)));
    let mut req = format!("CONNECT {dst_host}:{dst_port} HTTP/1.1\r\nHost: {dst_host}:{dst_port}\r\n");
    if let (Some(u), Some(p)) = (ep.user, ep.pass) {
        let tok = b64_encode(format!("{u}:{p}").as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {tok}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).map_err(|e| e.to_string())?;
    if !line.contains(" 200 ") { return Err(format!("HTTP proxy rejected CONNECT: {}", line.trim())); }
    while { line.clear(); r.read_line(&mut line).is_ok() && !line.trim().is_empty() } {}
    Ok(r.into_inner())
}

pub fn open_proxy_tunnel(proxy_url: &str, dst_host: &str, dst_port: u16) -> Result<TcpStream, String> {
    let ep = parse_proxy(proxy_url)?;
    if ep.is_socks5 {
        connect_socks5(&ep, dst_host, dst_port)
    } else {
        connect_http(&ep, dst_host, dst_port)
    }
}

fn take_pooled_stream(key: &(String, String)) -> Option<TcpStream> {
    let pool = TCP_POOL.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = pool.lock().ok()?;
    let list = map.get_mut(key)?;
    while let Some((stream, ts)) = list.pop() {
        if ts.elapsed() < Duration::from_secs(8) {
            return Some(stream);
        }
    }
    None
}

fn return_pooled_stream(key: (String, String), stream: TcpStream) {
    let pool = TCP_POOL.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut map) = pool.lock() {
        let list = map.entry(key).or_default();
        list.retain(|(_, ts)| ts.elapsed() < Duration::from_secs(8));
        if list.len() < 4 {
            list.push((stream, Instant::now()));
        }
    }
}

pub fn forward_via_proxy(proxy_url: &str, upstream: &str, query: &[u8]) -> Result<Vec<u8>, String> {
    let up = upstream.trim();
    if up.to_ascii_lowercase().starts_with("https://") {
        return forward_doh(up, query, Some(proxy_url));
    }
    let (dst_host, dst_port) = parse_host_port(up, 53)?;
    let key = (proxy_url.trim().to_string(), format!("{dst_host}:{dst_port}"));

    if let Some(mut pooled) = take_pooled_stream(&key)
        && write_tcp_dns(&mut pooled, query).is_ok()
        && let Ok(resp) = read_tcp_dns(&mut pooled)
    {
        return_pooled_stream(key, pooled);
        return Ok(resp);
    }

    let mut stream = open_proxy_tunnel(proxy_url, dst_host, dst_port)?;
    write_tcp_dns(&mut stream, query)?;
    let resp = read_tcp_dns(&mut stream)?;
    return_pooled_stream(key, stream);
    Ok(resp)
}