use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub struct DnsQuestion {
    pub tx_id: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub end_offset: usize,
}

pub fn build_query(domain: &str, qtype: u16, tx_id: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    // Standard query, Recursion Desired (RD=1), QDCOUNT=1
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.trim().trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            continue;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    pkt
}

fn read_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut end_pos = start;
    for _ in 0..64 {
        let len = *pkt.get(pos)?;
        if len == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            return Some((labels.join("."), end_pos));
        }
        if (len & 0xC0) == 0xC0 {
            let b2 = *pkt.get(pos + 1)?;
            if !jumped {
                end_pos = pos + 2;
            }
            pos = (((len & 0x3F) as usize) << 8) | (b2 as usize);
            jumped = true;
            continue;
        }
        let l = len as usize;
        let slice = pkt.get(pos + 1..pos + 1 + l)?;
        labels.push(String::from_utf8_lossy(slice).to_ascii_lowercase());
        pos += 1 + l;
    }
    None
}

pub fn parse_question(pkt: &[u8]) -> Option<DnsQuestion> {
    if pkt.len() < 17 {
        return None;
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let (qname, qend) = read_name(pkt, 12)?;
    let qtype = u16::from_be_bytes([*pkt.get(qend)?, *pkt.get(qend + 1)?]);
    let qclass = u16::from_be_bytes([*pkt.get(qend + 2)?, *pkt.get(qend + 3)?]);
    Some(DnsQuestion {
        tx_id,
        qname,
        qtype,
        qclass,
        end_offset: qend + 4,
    })
}

pub fn is_truncated(pkt: &[u8]) -> bool {
    pkt.len() >= 3 && (pkt[2] & 0x02) != 0
}

pub fn rcode(pkt: &[u8]) -> u8 {
    pkt.get(3).copied().unwrap_or(2) & 0x0F
}

pub fn build_static_response(
    pkt: &[u8],
    q: &DnsQuestion,
    ipv4: &[Ipv4Addr],
    ipv6: &[Ipv6Addr],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(q.end_offset + 64);
    let rd = pkt.get(2).copied().unwrap_or(0) & 0x01;
    out.extend_from_slice(&q.tx_id.to_be_bytes());
    out.extend_from_slice(&[0x84 | rd, 0x80]);
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&pkt[12..q.end_offset]);

    let mut ancount = 0u16;
    if q.qtype == 1 && q.qclass == 1 {
        for ip in ipv4 {
            ancount += 1;
            out.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            out.extend_from_slice(&ip.octets());
        }
    } else if q.qtype == 28 && q.qclass == 1 {
        for ip in ipv6 {
            ancount += 1;
            out.extend_from_slice(&[0xC0, 0x0C, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
            out.extend_from_slice(&ip.octets());
        }
    }
    out[6..8].copy_from_slice(&ancount.to_be_bytes());
    out
}

pub fn build_block_response(pkt: &[u8], q: &DnsQuestion) -> Vec<u8> {
    if q.qtype == 1 {
        return build_static_response(pkt, q, &[Ipv4Addr::UNSPECIFIED], &[]);
    }
    if q.qtype == 28 {
        return build_static_response(pkt, q, &[], &[Ipv6Addr::UNSPECIFIED]);
    }
    let mut out = Vec::with_capacity(q.end_offset);
    let rd = pkt.get(2).copied().unwrap_or(0) & 0x01;
    out.extend_from_slice(&q.tx_id.to_be_bytes());
    // NXDOMAIN (rcode = 3)
    out.extend_from_slice(&[0x84 | rd, 0x83]);
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&pkt[12..q.end_offset]);
    out
}

pub fn build_servfail(pkt: &[u8]) -> Vec<u8> {
    if pkt.len() < 12 {
        return Vec::new();
    }
    let mut out = pkt[..12].to_vec();
    out[2] = 0x81;
    out[3] = 0x82;
    out[6..12].fill(0);
    out
}

pub fn rewrite_tx_id(pkt: &mut [u8], tx_id: u16) {
    if pkt.len() >= 2 {
        pkt[0..2].copy_from_slice(&tx_id.to_be_bytes());
    }
}

pub fn extract_min_ttl(pkt: &[u8]) -> u32 {
    let Some(q) = parse_question(pkt) else {
        return 60;
    };
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    if ancount == 0 {
        return 30;
    }
    let mut pos = q.end_offset;
    let mut min_ttl = 300u32;
    for _ in 0..ancount {
        let Some((_, next_pos)) = read_name(pkt, pos) else {
            break;
        };
        if next_pos + 10 > pkt.len() {
            break;
        }
        let ttl = u32::from_be_bytes([
            pkt[next_pos + 4],
            pkt[next_pos + 5],
            pkt[next_pos + 6],
            pkt[next_pos + 7],
        ]);
        let rdlen = u16::from_be_bytes([pkt[next_pos + 8], pkt[next_pos + 9]]) as usize;
        min_ttl = min_ttl.min(ttl);
        pos = next_pos + 10 + rdlen;
    }
    min_ttl.clamp(15, 3600)
}

pub fn extract_answer_ips(pkt: &[u8]) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    let Some(q) = parse_question(pkt) else {
        return ips;
    };
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut pos = q.end_offset;
    for _ in 0..ancount {
        let Some((_, next_pos)) = read_name(pkt, pos) else {
            break;
        };
        if next_pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next_pos], pkt[next_pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next_pos + 8], pkt[next_pos + 9]]) as usize;
        let rdata_start = next_pos + 10;
        if rdata_start + rdlen > pkt.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            let b: [u8; 4] = pkt[rdata_start..rdata_start + 4]
                .try_into()
                .unwrap_or([0; 4]);
            ips.push(IpAddr::V4(Ipv4Addr::from(b)));
        } else if rtype == 28 && rdlen == 16 {
            let b: [u8; 16] = pkt[rdata_start..rdata_start + 16]
                .try_into()
                .unwrap_or([0; 16]);
            ips.push(IpAddr::V6(Ipv6Addr::from(b)));
        }
        pos = rdata_start + rdlen;
    }
    ips
}

pub fn extract_answer_strings(pkt: &[u8]) -> Vec<String> {
    let ips = extract_answer_ips(pkt);
    if !ips.is_empty() {
        return ips.into_iter().map(|ip| ip.to_string()).collect();
    }
    match rcode(pkt) {
        3 => vec!["NXDOMAIN".into()],
        0 => vec!["NO-RECORD".into()],
        r => vec![format!("RCODE:{r}")],
    }
}

/// Extracts UTF-8 TXT answer strings (used by DNS resolver / leak diagnostics).
pub fn extract_txt_strings(pkt: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let Some(q) = parse_question(pkt) else {
        return out;
    };
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut pos = q.end_offset;
    for _ in 0..ancount {
        let Some((_, next_pos)) = read_name(pkt, pos) else {
            break;
        };
        if next_pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next_pos], pkt[next_pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next_pos + 8], pkt[next_pos + 9]]) as usize;
        let rdata_start = next_pos + 10;
        if rdata_start + rdlen > pkt.len() {
            break;
        }
        if rtype == 16 && rdlen >= 2 {
            let mut cur = rdata_start;
            let end = rdata_start + rdlen;
            let mut combined = String::new();
            while cur < end {
                let slen = pkt[cur] as usize;
                cur += 1;
                if cur + slen > end {
                    break;
                }
                combined.push_str(&String::from_utf8_lossy(&pkt[cur..cur + slen]));
                cur += slen;
            }
            if !combined.is_empty() {
                out.push(combined);
            }
        }
        pos = rdata_start + rdlen;
    }
    out
}

/// Parses an IPv4 address or CIDR (e.g. "185.10.20.0/24" or "185.10.20.1") for RFC 7871 ECS.
pub fn parse_ecs_v4(raw: &str) -> Option<(Ipv4Addr, u8)> {
    let clean = raw.trim();
    if clean.is_empty() {
        return None;
    }
    let (ip_str, pfx) = match clean.split_once('/') {
        Some((i, p)) => (i.trim(), p.trim().parse::<u8>().ok()?.min(24)),
        None => (clean, 24),
    };
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let mask = if pfx == 0 { 0 } else { u32::MAX << (32 - pfx) };
    Some((Ipv4Addr::from(u32::from(ip) & mask), pfx))
}

/// Appends an RFC 7871 EDNS0 Client Subnet (ECS) OPT pseudo-RR to a standard DNS query
/// (only when ARCOUNT == 0 so existing OPT records are never duplicated).
pub fn inject_edns_client_subnet(query: &[u8], ecs: (Ipv4Addr, u8)) -> Vec<u8> {
    if query.len() < 12 {
        return query.to_vec();
    }
    let arcount = u16::from_be_bytes([query[10], query[11]]);
    if arcount != 0 {
        return query.to_vec();
    }
    let (ip, pfx) = ecs;
    let addr_bytes = (pfx as usize).div_ceil(8);
    let opt_data_len = (4 + addr_bytes) as u16;
    let rdlen = 4 + opt_data_len;

    let mut out = Vec::with_capacity(query.len() + 11 + rdlen as usize);
    out.extend_from_slice(query);
    out[10..12].copy_from_slice(&1u16.to_be_bytes());
    // Root name (0), Type OPT (41), UDP payload size (1232), ExtRCODE/Flags (0), RDLENGTH
    out.push(0x00);
    out.extend_from_slice(&41u16.to_be_bytes());
    out.extend_from_slice(&1232u16.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&rdlen.to_be_bytes());
    // Option code 8 (ECS), Option length, Family 1 (IPv4), Source Prefix, Scope Prefix (0), Address
    out.extend_from_slice(&8u16.to_be_bytes());
    out.extend_from_slice(&opt_data_len.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.push(pfx);
    out.push(0);
    out.extend_from_slice(&ip.octets()[..addr_bytes]);
    out
}

pub fn format_answer_summary(pkt: &[u8]) -> String {
    let ips = extract_answer_ips(pkt);
    if let Some(first) = ips.first() {
        return if ips.len() > 1 {
            format!("{first} (+{})", ips.len() - 1)
        } else {
            first.to_string()
        };
    }
    match rcode(pkt) {
        3 => "NXDOMAIN".into(),
        0 => "NO-IP".into(),
        r => format!("RCODE:{r}"),
    }
}

fn reorder_ip_records_in_place(pkt: &mut [u8], want_type: u16, target_bytes: &[u8]) {
    let Some(q) = parse_question(pkt) else {
        return;
    };
    let len = target_bytes.len();
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut pos = q.end_offset;
    let mut first_offset: Option<usize> = None;
    let mut best_offset: Option<usize> = None;

    for _ in 0..ancount {
        let Some((_, next_pos)) = read_name(pkt, pos) else {
            break;
        };
        if next_pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next_pos], pkt[next_pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next_pos + 8], pkt[next_pos + 9]]) as usize;
        let rdata_start = next_pos + 10;
        if rdata_start + rdlen > pkt.len() {
            break;
        }
        if rtype == want_type && rdlen == len {
            if first_offset.is_none() {
                first_offset = Some(rdata_start);
            }
            if &pkt[rdata_start..rdata_start + len] == target_bytes {
                best_offset = Some(rdata_start);
                break;
            }
        }
        pos = rdata_start + rdlen;
    }

    if let (Some(first), Some(best)) = (first_offset, best_offset)
        && first != best
    {
        let first_bytes = pkt[first..first + len].to_vec();
        pkt[first..first + len].copy_from_slice(target_bytes);
        pkt[best..best + len].copy_from_slice(&first_bytes);
    }
}

/// Swaps `best_ip` into the first A-record slot while keeping all fallback IPv4 addresses.
pub fn reorder_a_records_in_place(pkt: &mut [u8], best_ip: Ipv4Addr) {
    reorder_ip_records_in_place(pkt, 1, &best_ip.octets());
}

/// Swaps `best_ip` into the first AAAA-record slot while keeping all fallback IPv6 addresses.
pub fn reorder_aaaa_records_in_place(pkt: &mut [u8], best_ip: Ipv6Addr) {
    reorder_ip_records_in_place(pkt, 28, &best_ip.octets());
}

pub fn is_poisoned_ip(ip: IpAddr, patterns: &[String]) -> bool {
    for pat in patterns {
        let p = pat.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((net_str, pfx_str)) = p.split_once('/') {
            match (
                net_str.trim().parse::<IpAddr>(),
                ip,
                pfx_str.trim().parse::<u32>(),
            ) {
                (Ok(IpAddr::V4(net)), IpAddr::V4(v4), Ok(pfx)) if pfx <= 32 => {
                    let mask = if pfx == 0 { 0 } else { u32::MAX << (32 - pfx) };
                    if (u32::from(v4) & mask) == (u32::from(net) & mask) {
                        return true;
                    }
                }
                (Ok(IpAddr::V6(net)), IpAddr::V6(v6), Ok(pfx)) if pfx <= 128 => {
                    let mask = if pfx == 0 {
                        0
                    } else {
                        u128::MAX << (128 - pfx)
                    };
                    if (u128::from(v6) & mask) == (u128::from(net) & mask) {
                        return true;
                    }
                }
                _ => {}
            }
        } else if let Ok(exact) = p.parse::<IpAddr>()
            && exact == ip
        {
            return true;
        }
    }
    false
}
