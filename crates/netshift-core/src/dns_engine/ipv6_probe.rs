use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::TcpStream;

use super::codec::build_query;
use super::server::EngineConfig;
use super::upstream::forward_udp_async;
use crate::domain::profile::DnsEndpointKind;

const IPV6_PROBE_TARGETS: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
];
pub(super) const IPV6_PROBE_HEALTHY_INTERVAL: Duration = Duration::from_secs(90);
pub(super) const IPV6_PROBE_RETRY_INTERVAL: Duration = Duration::from_secs(20);
const IPV6_PROBE_TIMEOUT: Duration = Duration::from_millis(750);

pub(super) fn collect_ipv6_probe_targets(cfg: &EngineConfig) -> Vec<(IpAddr, u16, bool)> {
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

pub(super) async fn probe_ipv6_reachable(targets: Vec<(IpAddr, u16, bool)>) -> bool {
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
