use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;

use crate::dns_engine::codec::{build_query, extract_answer_strings, rcode};
use crate::dns_engine::server::query_endpoint_async;
use crate::domain::profile::{DnsEndpoint, NetworkProfile};

#[derive(Debug, Clone)]
pub enum BenchTargetKind {
    Endpoint(DnsEndpoint),
    Host(IpAddr),
}

#[derive(Debug, Clone)]
pub struct ProfileBenchTarget {
    pub profile_name: String,
    pub kind: BenchTargetKind,
}

pub fn target_for_profile(p: &NetworkProfile) -> Option<ProfileBenchTarget> {
    let kind = p
        .enabled_dns()
        .next()
        .cloned()
        .map(BenchTargetKind::Endpoint)
        .or_else(|| p.ipv4.gateway.map(|ip| BenchTargetKind::Host(IpAddr::V4(ip))))
        .or_else(|| p.ipv6.gateway.map(|ip| BenchTargetKind::Host(IpAddr::V6(ip))))
        .or_else(|| p.ipv4.address.map(|ip| BenchTargetKind::Host(IpAddr::V4(ip))))
        .or_else(|| p.ipv6.address.map(|ip| BenchTargetKind::Host(IpAddr::V6(ip))))?;
    Some(ProfileBenchTarget {
        profile_name: p.name.clone(),
        kind,
    })
}

#[cfg(windows)]
pub fn ping_icmp_v4(ip: Ipv4Addr) -> Option<u32> {
    use windows::Win32::NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
    };
    let handle = unsafe { IcmpCreateFile() }.ok()?;
    let payload = b"NetShift";
    let mut reply = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 16];
    let dest = u32::from_ne_bytes(ip.octets());
    let count = unsafe {
        IcmpSendEcho(
            handle,
            dest,
            payload.as_ptr().cast(),
            payload.len() as u16,
            None,
            reply.as_mut_ptr().cast(),
            reply.len() as u32,
            900,
        )
    };
    let _ = unsafe { IcmpCloseHandle(handle) };
    if count == 0 {
        return None;
    }
    let echo = unsafe { &*reply.as_ptr().cast::<ICMP_ECHO_REPLY>() };
    (echo.Status == 0).then(|| echo.RoundTripTime.max(1))
}

#[cfg(not(windows))]
pub fn ping_icmp_v4(_ip: Ipv4Addr) -> Option<u32> {
    None
}

async fn probe_host_async(ip: IpAddr) -> Option<u32> {
    if let IpAddr::V4(v4) = ip
        && let Some(ms) = ping_icmp_v4(v4)
    {
        return Some(ms);
    }
    for port in [443u16, 80, 53] {
        let start = Instant::now();
        if tokio::time::timeout(
            Duration::from_millis(700),
            TcpStream::connect(SocketAddr::new(ip, port)),
        )
        .await
        .is_ok_and(|r| r.is_ok())
        {
            return Some(start.elapsed().as_millis().max(1) as u32);
        }
    }
    None
}

async fn bench_endpoint_async(ep: &DnsEndpoint) -> Option<u32> {
    let query = build_query("example.com", 1, 0x4E53);
    let start = Instant::now();
    let resp = tokio::time::timeout(
        Duration::from_millis(3200),
        query_endpoint_async(ep, &query),
    )
    .await
    .ok()?
    .ok()?;
    (resp.len() >= 12 && matches!(rcode(&resp), 0 | 3))
        .then(|| start.elapsed().as_millis().max(1) as u32)
}

pub fn benchmark_profiles_sync(targets: Vec<ProfileBenchTarget>) -> Vec<(String, Option<u32>)> {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return Vec::new();
    };
    rt.block_on(async move {
        let mut handles = Vec::with_capacity(targets.len());
        for t in targets {
            handles.push(tokio::spawn(async move {
                let ms = match t.kind {
                    BenchTargetKind::Endpoint(ep) => bench_endpoint_async(&ep).await,
                    BenchTargetKind::Host(ip) => probe_host_async(ip).await,
                };
                (t.profile_name, ms)
            }));
        }
        let mut out = Vec::with_capacity(handles.len());
        for h in handles {
            if let Ok(item) = h.await {
                out.push(item);
            }
        }
        out
    })
}

pub fn direct_lookup_sync(
    ep: &DnsEndpoint,
    domain: &str,
    qtype: u16,
) -> Result<(u32, Vec<String>), String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async move {
        let query = build_query(domain, qtype, 0x4E53);
        let start = Instant::now();
        let resp = query_endpoint_async(ep, &query).await?;
        let ms = start.elapsed().as_millis().max(1) as u32;
        Ok((ms, extract_answer_strings(&resp)))
    })
}