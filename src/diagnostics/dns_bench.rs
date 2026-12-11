use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use crate::domain::profile::{DnsEndpointKind, NetworkProfile};

#[derive(Debug, Clone, Copy)]
pub enum BenchKind {
    Dns(IpAddr),
    Host(IpAddr),
}

#[derive(Debug, Clone)]
pub struct ProfileBenchTarget {
    pub profile_name: String,
    pub kind: BenchKind,
}

pub fn target_for_profile(p: &NetworkProfile) -> Option<ProfileBenchTarget> {
    let from_ep = p.enabled_dns().find_map(|ep| match ep.kind {
        DnsEndpointKind::Plain => ep.target.trim().parse::<IpAddr>().ok().map(BenchKind::Dns),
        DnsEndpointKind::DoH | DnsEndpointKind::DoT | DnsEndpointKind::DoQ => ep.secondary.trim().parse::<IpAddr>().ok().map(BenchKind::Dns),
        DnsEndpointKind::Proxy => None,
    });
    let kind = from_ep
        .or_else(|| p.ipv4.gateway.map(|ip| BenchKind::Host(IpAddr::V4(ip))))
        .or_else(|| p.ipv6.gateway.map(|ip| BenchKind::Host(IpAddr::V6(ip))))
        .or_else(|| p.ipv4.address.map(|ip| BenchKind::Host(IpAddr::V4(ip))))
        .or_else(|| p.ipv6.address.map(|ip| BenchKind::Host(IpAddr::V6(ip))))?;
    Some(ProfileBenchTarget { profile_name: p.name.clone(), kind })
}

fn build_dns_query(tx_id: u16) -> Vec<u8> {
    let mut pkt = vec![(tx_id >> 8) as u8, tx_id as u8, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    for label in ["example", "com"] {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
    pkt
}

pub fn ping_dns_server(server: IpAddr) -> Option<u32> {
    let bind_addr: SocketAddr = match server {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let sock = UdpSocket::bind(bind_addr).ok()?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(900)));
    sock.connect(SocketAddr::new(server, 53)).ok()?;
    let tx_id = 0x4e53u16;
    let mut buf = [0u8; 512];
    let start = Instant::now();
    sock.send(&build_dns_query(tx_id)).ok()?;
    let n = sock.recv(&mut buf).ok()?;
    (n >= 12 && buf[0] == (tx_id >> 8) as u8 && buf[1] == tx_id as u8)
        .then(|| start.elapsed().as_millis().max(1) as u32)
}

#[cfg(windows)]
pub fn ping_icmp_v4(ip: Ipv4Addr) -> Option<u32> {
    use windows::Win32::NetworkManagement::IpHelper::{ICMP_ECHO_REPLY, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho};
    let handle = unsafe { IcmpCreateFile() }.ok()?;
    let payload = b"NetShift";
    let mut reply = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 16];
    let dest = u32::from_ne_bytes(ip.octets());
    let count = unsafe { IcmpSendEcho(handle, dest, payload.as_ptr().cast(), payload.len() as u16, None, reply.as_mut_ptr().cast(), reply.len() as u32, 900) };
    let _ = unsafe { IcmpCloseHandle(handle) };
    if count == 0 {
        return None;
    }
    let echo = unsafe { &*reply.as_ptr().cast::<ICMP_ECHO_REPLY>() };
    (echo.Status == 0).then(|| echo.RoundTripTime.max(1))
}

#[cfg(not(windows))]
pub fn ping_icmp_v4(_ip: Ipv4Addr) -> Option<u32> { None }

fn probe_host(ip: IpAddr) -> Option<u32> {
    if let IpAddr::V4(v4) = ip && let Some(ms) = ping_icmp_v4(v4) {
        return Some(ms);
    }
    for port in [443u16, 80, 53] {
        let start = Instant::now();
        if TcpStream::connect_timeout(&SocketAddr::new(ip, port), Duration::from_millis(600)).is_ok() {
            return Some(start.elapsed().as_millis().max(1) as u32);
        }
    }
    None
}

pub fn benchmark_profiles_sync(targets: Vec<ProfileBenchTarget>) -> Vec<(String, Option<u32>)> {
    std::thread::scope(|scope| {
        let handles: Vec<_> = targets.into_iter().map(|t| {
            scope.spawn(move || {
                let ms = match t.kind {
                    BenchKind::Dns(ip) => ping_dns_server(ip),
                    BenchKind::Host(ip) => probe_host(ip),
                };
                (t.profile_name, ms)
            })
        }).collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    })
}