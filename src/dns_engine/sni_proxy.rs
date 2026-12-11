use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::domain::hosts::{HostAction, HostRule, find_matching_rule};
use super::proxy::open_proxy_tunnel;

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

fn extract_http_host(buf: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(buf).ok()?;
    for line in text.lines().take(12) {
        if let Some(rest) = line.strip_prefix("Host:").or_else(|| line.strip_prefix("host:")) {
            return Some(rest.trim().split(':').next()?.to_ascii_lowercase());
        }
    }
    None
}

fn handle_sni_client(mut client: TcpStream, port: u16, rules: &Arc<RwLock<Vec<HostRule>>>) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(4)));
    let mut init = [0u8; 2048];
    let Ok(n) = client.read(&mut init) else { return; };
    if n == 0 { return; }
    let host = if port == 443 { extract_tls_sni(&init[..n]) } else { extract_http_host(&init[..n]) };
    let Some(domain) = host else { return; };

    let proxy_url = {
        let Ok(guard) = rules.read() else { return; };
        let Some(rule) = find_matching_rule(&guard, &domain) else { return; };
        match &rule.action {
            HostAction::TunnelProxy { proxy_url } => proxy_url.clone(),
            HostAction::ForwardProxy { proxy_url, .. } => proxy_url.clone(),
            _ => return,
        }
    };

    let Ok(mut remote) = open_proxy_tunnel(&proxy_url, &domain, port) else { return; };
    let _ = client.set_read_timeout(None);
    let _ = remote.set_read_timeout(None);
    let _ = remote.set_write_timeout(None);
    if remote.write_all(&init[..n]).is_err() { return; }

    let (Ok(mut c_read), Ok(mut r_write)) = (client.try_clone(), remote.try_clone()) else { return; };
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut c_read, &mut r_write);
        let _ = r_write.shutdown(std::net::Shutdown::Both);
    });
    let _ = std::io::copy(&mut remote, &mut client);
    let _ = client.shutdown(std::net::Shutdown::Both);
}

pub fn spawn_sni_listeners(bound_ip: Ipv4Addr, stop: Arc<AtomicBool>, rules: Arc<RwLock<Vec<HostRule>>>) {
    for port in [443u16, 80] {
        let Ok(listener) = TcpListener::bind(SocketAddr::new(IpAddr::V4(bound_ip), port)) else { continue; };
        let _ = listener.set_nonblocking(true);
        let (st, rl) = (stop.clone(), rules.clone());
        std::thread::spawn(move || while !st.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let rl_c = rl.clone();
                    std::thread::spawn(move || handle_sni_client(stream, port, &rl_c));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(120)),
                Err(_) => break,
            }
        });
    }
}