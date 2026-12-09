use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::domain::profile::NetworkProfile;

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
    let kind = p.dns4.primary.map(|ip| BenchKind::Dns(IpAddr::V4(ip)))
        .or_else(|| p.dns6.primary.map(|ip| BenchKind::Dns(IpAddr::V6(ip))))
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

pub async fn ping_dns_server(server: IpAddr) -> Option<u32> {
    let bind_addr: SocketAddr = match server {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let sock = UdpSocket::bind(bind_addr).await.ok()?;
    sock.connect(SocketAddr::new(server, 53)).await.ok()?;
    let tx_id = 0x4e53u16;
    let mut buf = [0u8; 512];
    let start = Instant::now();
    sock.send(&build_dns_query(tx_id)).await.ok()?;
    let n = timeout(Duration::from_millis(900), sock.recv(&mut buf)).await.ok()?.ok()?;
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

async fn probe_host(ip: IpAddr) -> Option<u32> {
    if let IpAddr::V4(v4) = ip
        && let Ok(Some(ms)) = tokio::task::spawn_blocking(move || ping_icmp_v4(v4)).await
    {
        return Some(ms);
    }
    for port in [443u16, 80, 53] {
        let start = Instant::now();
        if let Ok(Ok(_)) = timeout(Duration::from_millis(600), TcpStream::connect(SocketAddr::new(ip, port))).await {
            return Some(start.elapsed().as_millis().max(1) as u32);
        }
    }
    None
}

pub async fn benchmark_profiles(targets: Vec<ProfileBenchTarget>) -> Vec<(String, Option<u32>)> {
    let mut set = JoinSet::new();
    for t in targets {
        set.spawn(async move {
            let ms = match t.kind {
                BenchKind::Dns(ip) => ping_dns_server(ip).await,
                BenchKind::Host(ip) => probe_host(ip).await,
            };
            (t.profile_name, ms)
        });
    }
    let mut results = Vec::new();
    while let Some(Ok(item)) = set.join_next().await {
        results.push(item);
    }
    results
}
