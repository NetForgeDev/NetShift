use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::codec::{reorder_a_records_in_place, reorder_aaaa_records_in_place};

pub(super) type FastestIpCache = Mutex<HashMap<(String, u16), (IpAddr, Instant)>>;
pub(super) const FASTEST_IP_TTL: Duration = Duration::from_secs(300);

pub(super) fn lookup_cached(
    cache: &FastestIpCache,
    qname: &str,
    qtype: u16,
    ips: &[IpAddr],
) -> Option<IpAddr> {
    let g = cache.lock().ok()?;
    let (ip, ts) = g.get(&(qname.to_string(), qtype))?;
    (ts.elapsed() < FASTEST_IP_TTL && ips.contains(ip)).then_some(*ip)
}

pub(super) fn reorder_by_winner(pkt: &mut [u8], winner: IpAddr) {
    match winner {
        IpAddr::V4(v4) => reorder_a_records_in_place(pkt, v4),
        IpAddr::V6(v6) => reorder_aaaa_records_in_place(pkt, v6),
    }
}

/// Picks up to 4 candidate IPs from distinct IPv4 `/24` or IPv6 `/64` prefixes.
pub(super) fn select_diverse_ips(ips: &[IpAddr]) -> Vec<IpAddr> {
    let mut selected = Vec::with_capacity(4);
    let mut seen_prefix: Vec<[u8; 8]> = Vec::with_capacity(4);
    for &ip in ips {
        let key: [u8; 8] = match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                [4, o[0], o[1], o[2], 0, 0, 0, 0]
            }
            IpAddr::V6(v6) => {
                let o = v6.octets();
                [o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]]
            }
        };
        if !seen_prefix.contains(&key) {
            seen_prefix.push(key);
            selected.push(ip);
            if selected.len() >= 4 {
                break;
            }
        }
    }
    if selected.len() < 2 {
        selected = ips.iter().copied().take(4).collect();
    }
    selected
}
