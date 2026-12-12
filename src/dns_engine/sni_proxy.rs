use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::domain::hosts::{HostAction, HostRule, find_matching_rule_for_app};
use super::log::{RingLog, ServiceFileLogger};
use super::proxy::open_proxy_tunnel;

#[cfg(windows)]
fn peer_proc_path(peer: SocketAddr) -> Option<String> {
    let pid = crate::platform::windows::pid_probe::sender_pid_for_peer(peer, true)?;
    crate::platform::windows::pid_probe::process_path_for_pid(pid)
}
#[cfg(not(windows))]
fn peer_proc_path(_peer: SocketAddr) -> Option<String> { None }

fn read_tls_client_hello(client: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    client.read_exact(&mut hdr).ok()?;
    if hdr[0] != 0x16 { return None; }
    let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if !(38..=16_384).contains(&rec_len) { return None; }
    let mut buf = vec![0u8; 5 + rec_len];
    buf[..5].copy_from_slice(&hdr);
    client.read_exact(&mut buf[5..]).ok()?;
    let host = extract_tls_sni(&buf)?;
    Some((host, buf))
}

fn extract_tls_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 43 || buf[0] != 0x16 || buf[5] != 0x01 { return None; }
    let mut pos = 43;
    let sid_len = *buf.get(pos)? as usize;
    pos += 1 + sid_len;
    let cs_len = u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]) as usize;
    pos += 2 + cs_len;
    let cm_len = *buf.get(pos)? as usize;
    pos += 1 + cm_len;
    let ext_total = u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]) as usize;
    pos += 2;
    let end = (pos + ext_total).min(buf.len());
    while pos + 4 <= end {
        let etype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let elen = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if etype == 0 && pos + 5 <= end {
            let ntype = buf[pos + 2];
            let nlen = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
            if ntype == 0 && pos + 5 + nlen <= end {
                return Some(String::from_utf8_lossy(&buf[pos + 5..pos + 5 + nlen]).to_ascii_lowercase());
            }
        }
        pos += elen;
    }
    None
}

fn read_http_host(client: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buf = vec![0u8; 4096];
    let n = client.read(&mut buf).ok()?;
    if n == 0 { return None; }
    buf.truncate(n);
    let text = std::str::from_utf8(&buf).ok()?;
    for line in text.lines().take(16) {
        if let Some(rest) = line.strip_prefix("Host:").or_else(|| line.strip_prefix("host:")) {
            return Some((rest.trim().split(':').next()?.to_ascii_lowercase(), buf));
        }
    }
    None
}

fn handle_sni_client(
    mut client: TcpStream, peer: SocketAddr, port: u16,
    rules: &Arc<RwLock<Vec<HostRule>>>, ring_log: &Arc<RingLog>, file_logger: &Option<ServiceFileLogger>,
) {
    let t0 = Instant::now();
    let _ = client.set_nodelay(true);
    let _ = client.set_read_timeout(Some(Duration::from_secs(4)));
    let proc_path = peer_proc_path(peer);
    let app_short = proc_path.as_deref().and_then(|p| p.rsplit(['\\', '/']).next()).unwrap_or("").to_string();

    let Some((domain, init)) = (if port == 443 { read_tls_client_hello(&mut client) } else { read_http_host(&mut client) }) else {
        ring_log.push(format!("port:{port}"), 0, "SNI-PROXY", "NO-SNI", t0.elapsed().as_millis() as u32, "ClientHello/Host parse failed".into(), app_short);
        return;
    };

    let proxy_url = {
        let Ok(guard) = rules.read() else { return; };
        let Some(rule) = find_matching_rule_for_app(&guard, &domain, proc_path.as_deref()) else {
            ring_log.push(domain, 0, "SNI-PROXY", "NO-RULE", t0.elapsed().as_millis() as u32, "No matching tunnel rule".into(), app_short);
            return;
        };
        match &rule.action {
            HostAction::TunnelProxy { proxy_url } | HostAction::ForwardProxy { proxy_url, .. } => proxy_url.clone(),
            _ => return,
        }
    };

    let mut remote = match open_proxy_tunnel(&proxy_url, &domain, port) {
        Ok(s) => s,
        Err(e) => {
            if let Some(fl) = file_logger { fl.log_error("SNI-PROXY", &format!("{domain}:{port} -> {e}")); }
            ring_log.push(domain, 0, "SNI-PROXY", "FAIL", t0.elapsed().as_millis() as u32, e, app_short);
            return;
        }
    };

    ring_log.push(domain, 0, "SNI-PROXY", "TUNNEL", t0.elapsed().as_millis().max(1) as u32, format!("via {proxy_url} :{port}"), app_short);
    let _ = client.set_read_timeout(None);
    let _ = remote.set_read_timeout(None);
    let _ = remote.set_write_timeout(None);
    if remote.write_all(&init).is_err() { return; }

    let (Ok(mut c_read), Ok(mut r_write)) = (client.try_clone(), remote.try_clone()) else { return; };
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut c_read, &mut r_write);
        let _ = r_write.shutdown(std::net::Shutdown::Both);
    });
    let _ = std::io::copy(&mut remote, &mut client);
    let _ = client.shutdown(std::net::Shutdown::Both);
}

pub fn spawn_sni_listeners(
    bound_ip: Ipv4Addr, stop: Arc<AtomicBool>, rules: Arc<RwLock<Vec<HostRule>>>,
    ring_log: Arc<RingLog>, file_logger: Option<ServiceFileLogger>,
) {
    for port in [443u16, 80] {
        let listener = match TcpListener::bind(SocketAddr::new(IpAddr::V4(bound_ip), port)) {
            Ok(l) => l,
            Err(e) => {
                if let Some(fl) = &file_logger { fl.log_error("SNI-PROXY", &format!("Bind {bound_ip}:{port} failed: {e}")); }
                continue;
            }
        };
        let _ = listener.set_nonblocking(true);
        let (st, rl, lg, fl) = (stop.clone(), rules.clone(), ring_log.clone(), file_logger.clone());
        std::thread::spawn(move || while !st.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, peer)) => {
                    let (rl_c, lg_c, fl_c) = (rl.clone(), lg.clone(), fl.clone());
                    std::thread::spawn(move || handle_sni_client(stream, peer, port, &rl_c, &lg_c, &fl_c));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(120)),
                Err(_) => break,
            }
        });
    }
}