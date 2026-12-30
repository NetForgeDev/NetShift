use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;

use crate::dns_engine::codec::{
    build_query, extract_answer_ips, extract_answer_strings, extract_txt_strings, rcode,
};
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
        .or_else(|| {
            p.ipv4
                .gateway
                .map(|ip| BenchTargetKind::Host(IpAddr::V4(ip)))
        })
        .or_else(|| {
            p.ipv6
                .gateway
                .map(|ip| BenchTargetKind::Host(IpAddr::V6(ip)))
        })
        .or_else(|| {
            p.ipv4
                .address
                .map(|ip| BenchTargetKind::Host(IpAddr::V4(ip)))
        })
        .or_else(|| {
            p.ipv6
                .address
                .map(|ip| BenchTargetKind::Host(IpAddr::V6(ip)))
        })?;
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
    let byte_len = std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 16;
    let mut reply = vec![0u64; byte_len.div_ceil(8)];
    let dest = u32::from_ne_bytes(ip.octets());
    let count = unsafe {
        IcmpSendEcho(
            handle,
            dest,
            payload.as_ptr().cast(),
            payload.len() as u16,
            None,
            reply.as_mut_ptr().cast(),
            (reply.len() * 8) as u32,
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

#[cfg(windows)]
fn ping_icmp_df(ip: Ipv4Addr, payload_size: usize) -> bool {
    use windows::Win32::NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
    };
    let Ok(handle) = (unsafe { IcmpCreateFile() }) else {
        return false;
    };
    let payload = vec![0x4Eu8; payload_size];
    let byte_len = std::mem::size_of::<ICMP_ECHO_REPLY>() + payload_size + 32;
    let mut reply = vec![0u64; byte_len.div_ceil(8)];
    let opt = IP_OPTION_INFORMATION {
        Ttl: 64,
        Flags: 0x02, // IP_FLAG_DF (Don't Fragment)
        ..Default::default()
    };
    let dest = u32::from_ne_bytes(ip.octets());
    let count = unsafe {
        IcmpSendEcho(
            handle,
            dest,
            payload.as_ptr().cast(),
            payload.len() as u16,
            Some(&opt),
            reply.as_mut_ptr().cast(),
            (reply.len() * 8) as u32,
            900,
        )
    };
    let _ = unsafe { IcmpCloseHandle(handle) };
    if count == 0 {
        return false;
    }
    let echo = unsafe { &*reply.as_ptr().cast::<ICMP_ECHO_REPLY>() };
    echo.Status == 0
}

#[cfg(not(windows))]
fn ping_icmp_df(_ip: Ipv4Addr, _payload_size: usize) -> bool {
    false
}

#[derive(Debug, Clone)]
pub struct NetworkQualityReport {
    pub gateway_summary: String,
    pub internet_summary: String,
    pub optimal_mtu: Option<u16>,
    pub resolver_seen: String,
}

fn measure_ping_series(ip: Ipv4Addr, count: usize) -> (Option<u32>, Option<u32>, u32) {
    let mut samples = Vec::with_capacity(count);
    for _ in 0..count {
        if let Some(ms) = ping_icmp_v4(ip) {
            samples.push(ms);
        }
        std::thread::sleep(Duration::from_millis(60));
    }
    let loss_pct = (((count - samples.len()) * 100) / count.max(1)) as u32;
    if samples.is_empty() {
        return (None, None, loss_pct);
    }
    let avg = (samples.iter().sum::<u32>()) / samples.len() as u32;
    let jitter = if samples.len() >= 2 {
        let diffs: u32 = samples.windows(2).map(|w| w[0].abs_diff(w[1])).sum();
        diffs / (samples.len() as u32 - 1)
    } else {
        0
    };
    (Some(avg), Some(jitter), loss_pct)
}

fn discover_path_mtu(target: Ipv4Addr) -> Option<u16> {
    if !ping_icmp_df(target, 1252) {
        return None;
    }
    if ping_icmp_df(target, 1472) {
        return Some(1500);
    }
    let (mut lo, mut hi) = (1252usize, 1472usize);
    while lo + 4 < hi {
        let mid = (lo + hi) / 2;
        if ping_icmp_df(target, mid) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    Some((lo + 28) as u16)
}

/// Runs a fast (~1.5s) diagnostic checking Router vs Internet Jitter/Loss, Path MTU, and visible DNS resolver.
pub fn run_network_quality_test(
    gateway: Option<Ipv4Addr>,
    active_dns: Option<Ipv4Addr>,
) -> NetworkQualityReport {
    let gw_str = if let Some(gw) = gateway {
        let (avg, jit, loss) = measure_ping_series(gw, 5);
        match (avg, jit) {
            (Some(a), Some(j)) => format!("{a}ms avg · {j}ms jitter · {loss}% loss"),
            _ => format!("Unreachable ({loss}% loss)"),
        }
    } else {
        "No IPv4 gateway".into()
    };

    let target = Ipv4Addr::new(1, 1, 1, 1);
    let (i_avg, i_jit, i_loss) = measure_ping_series(target, 5);
    let inet_str = match (i_avg, i_jit) {
        (Some(a), Some(j)) => format!("{a}ms avg · {j}ms jitter · {i_loss}% loss"),
        _ => format!("Timeout ({i_loss}% loss)"),
    };

    let optimal_mtu = discover_path_mtu(target);

    // Pure-DNS resolver IP check via Google's public o-o.myaddr.l.google.com TXT diagnostic record
    let dns_ip = active_dns.unwrap_or(Ipv4Addr::new(8, 8, 8, 8));
    let resolver_seen = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()
        .and_then(|rt| {
            rt.block_on(async {
                let q = build_query("o-o.myaddr.l.google.com", 16, 0x4E54);
                let ep = DnsEndpoint::plain(IpAddr::V4(dns_ip));
                let resp =
                    tokio::time::timeout(Duration::from_secs(2), query_endpoint_async(&ep, &q))
                        .await
                        .ok()?
                        .ok()?;
                let txts = extract_txt_strings(&resp);
                txts.into_iter().next()
            })
        })
        .unwrap_or_else(|| "Unavailable".into());

    NetworkQualityReport {
        gateway_summary: gw_str,
        internet_summary: inet_str,
        optimal_mtu,
        resolver_seen,
    }
}

fn is_public_routable_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_unspecified()
        && !(a == 100 && (64..=127).contains(&b))
        && !(a == 198 && (18..=19).contains(&b))
}

fn try_trace_v4(agent: &ureq::Agent, url: &str) -> Option<Ipv4Addr> {
    let mut res = agent.get(url).call().ok()?;
    let body = res.body_mut().read_to_string().ok()?;
    for line in body.lines() {
        if let Some(ip_str) = line.strip_prefix("ip=")
            && let Ok(v4) = ip_str.trim().parse::<Ipv4Addr>()
            && is_public_routable_v4(v4)
        {
            return Some(v4);
        }
    }
    None
}

fn try_plain_text_v4(agent: &ureq::Agent, url: &str) -> Option<Ipv4Addr> {
    let mut res = agent.get(url).call().ok()?;
    let body = res.body_mut().read_to_string().ok()?;
    body.trim()
        .parse::<Ipv4Addr>()
        .ok()
        .filter(|ip| is_public_routable_v4(*ip))
}

/// Multi-path direct public IPv4 detector for ECS /24 subnet detection:
/// 1) Direct Cloudflare IPs (no DNS required)
/// 2) Global HTTPS IP echo endpoints (ipify, AWS checkip)
/// 3) Direct OpenDNS authoritative `myip.opendns.com` A lookup (UDP 53)
/// 4) Local adapter IPv4 if directly publicly routable
pub fn detect_public_ecs_subnet(adapter_ip: Option<Ipv4Addr>) -> Result<String, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(3)))
        .build()
        .into();

    let detected_v4 = try_trace_v4(&agent, "https://1.1.1.1/cdn-cgi/trace")
        .or_else(|| try_trace_v4(&agent, "https://104.16.132.229/cdn-cgi/trace"))
        .or_else(|| try_plain_text_v4(&agent, "https://api.ipify.org"))
        .or_else(|| try_plain_text_v4(&agent, "https://checkip.amazonaws.com"))
        .or_else(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()?;
            rt.block_on(async {
                let q = build_query("myip.opendns.com", 1, 0x4E55);
                let ep = DnsEndpoint::plain(IpAddr::V4(Ipv4Addr::new(208, 67, 222, 222)));
                let resp =
                    tokio::time::timeout(Duration::from_secs(3), query_endpoint_async(&ep, &q))
                        .await
                        .ok()?
                        .ok()?;
                extract_answer_ips(&resp)
                    .into_iter()
                    .find_map(|ip| match ip {
                        IpAddr::V4(v4) if is_public_routable_v4(v4) => Some(v4),
                        _ => None,
                    })
            })
        })
        .or_else(|| adapter_ip.filter(|ip| is_public_routable_v4(*ip)));

    let v4 = detected_v4.ok_or_else(|| {
        "International internet unreachable (or National Internet active) — enter your ISP /24 manually."
            .to_string()
    })?;
    let [a, b, c, _] = v4.octets();
    Ok(format!("{a}.{b}.{c}.0/24"))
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
