use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub struct DnsQuestion {
    pub tx_id: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub end_offset: usize,
}

fn read_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut end_pos = start;
    for _ in 0..64 {
        let len = *pkt.get(pos)?;
        if len == 0 {
            if !jumped { end_pos = pos + 1; }
            return Some((labels.join("."), end_pos));
        }
        if (len & 0xC0) == 0xC0 {
            let b2 = *pkt.get(pos + 1)?;
            if !jumped { end_pos = pos + 2; }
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
    if pkt.len() < 17 { return None; }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 { return None; }
    let (qname, qend) = read_name(pkt, 12)?;
    let qtype = u16::from_be_bytes([*pkt.get(qend)?, *pkt.get(qend + 1)?]);
    let qclass = u16::from_be_bytes([*pkt.get(qend + 2)?, *pkt.get(qend + 3)?]);
    Some(DnsQuestion { tx_id, qname, qtype, qclass, end_offset: qend + 4 })
}

pub fn build_static_response(pkt: &[u8], q: &DnsQuestion, ipv4: &[Ipv4Addr], ipv6: &[Ipv6Addr]) -> Vec<u8> {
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

pub fn build_servfail(pkt: &[u8]) -> Vec<u8> {
    if pkt.len() < 12 { return Vec::new(); }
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
    let Some(q) = parse_question(pkt) else { return 60; };
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    if ancount == 0 { return 30; }
    let mut pos = q.end_offset;
    let mut min_ttl = 300u32;
    for _ in 0..ancount {
        let Some((_, next_pos)) = read_name(pkt, pos) else { break; };
        if next_pos + 10 > pkt.len() { break; }
        let ttl = u32::from_be_bytes([pkt[next_pos + 4], pkt[next_pos + 5], pkt[next_pos + 6], pkt[next_pos + 7]]);
        let rdlen = u16::from_be_bytes([pkt[next_pos + 8], pkt[next_pos + 9]]) as usize;
        min_ttl = min_ttl.min(ttl);
        pos = next_pos + 10 + rdlen;
    }
    min_ttl.clamp(15, 3600)
}

pub fn extract_answer_ips(pkt: &[u8]) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    let Some(q) = parse_question(pkt) else { return ips; };
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut pos = q.end_offset;
    for _ in 0..ancount {
        let Some((_, next_pos)) = read_name(pkt, pos) else { break; };
        if next_pos + 10 > pkt.len() { break; }
        let rtype = u16::from_be_bytes([pkt[next_pos], pkt[next_pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next_pos + 8], pkt[next_pos + 9]]) as usize;
        let rdata_start = next_pos + 10;
        if rdata_start + rdlen > pkt.len() { break; }
        if rtype == 1 && rdlen == 4 {
            let b: [u8; 4] = pkt[rdata_start..rdata_start + 4].try_into().unwrap_or([0; 4]);
            ips.push(IpAddr::V4(Ipv4Addr::from(b)));
        } else if rtype == 28 && rdlen == 16 {
            let b: [u8; 16] = pkt[rdata_start..rdata_start + 16].try_into().unwrap_or([0; 16]);
            ips.push(IpAddr::V6(Ipv6Addr::from(b)));
        }
        pos = rdata_start + rdlen;
    }
    ips
}

pub fn format_answer_summary(pkt: &[u8]) -> String {
    let ips = extract_answer_ips(pkt);
    if let Some(first) = ips.first() {
        return if ips.len() > 1 { format!("{first} (+{})", ips.len() - 1) } else { first.to_string() };
    }
    let rcode = pkt.get(3).copied().unwrap_or(0) & 0x0F;
    if rcode == 3 { "NXDOMAIN".into() } else if rcode != 0 { format!("RCODE:{rcode}") } else { "NO-IP".into() }
}

pub fn rewrite_a_records_in_place(pkt: &mut [u8], best_ip: Ipv4Addr) {
    let Some(q) = parse_question(pkt) else { return; };
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut pos = q.end_offset;
    for _ in 0..ancount {
        let Some((_, next_pos)) = read_name(pkt, pos) else { break; };
        if next_pos + 10 > pkt.len() { break; }
        let rtype = u16::from_be_bytes([pkt[next_pos], pkt[next_pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next_pos + 8], pkt[next_pos + 9]]) as usize;
        let rdata_start = next_pos + 10;
        if rdata_start + rdlen > pkt.len() { break; }
        if rtype == 1 && rdlen == 4 {
            pkt[rdata_start..rdata_start + 4].copy_from_slice(&best_ip.octets());
        }
        pos = rdata_start + rdlen;
    }
}

pub fn is_poisoned_ip(ip: IpAddr, patterns: &[String]) -> bool {
    for pat in patterns {
        let p = pat.trim();
        if p.is_empty() { continue; }
        if let Some((net_str, pfx_str)) = p.split_once('/')
            && let Ok(IpAddr::V4(net)) = net_str.trim().parse::<IpAddr>()
            && let IpAddr::V4(v4) = ip
            && let Ok(pfx) = pfx_str.trim().parse::<u32>()
            && pfx <= 32
        {
            let mask = if pfx == 0 { 0 } else { u32::MAX << (32 - pfx) };
            if (u32::from(v4) & mask) == (u32::from(net) & mask) { return true; }
        } else if let Ok(exact) = p.parse::<IpAddr>() && exact == ip {
            return true;
        }
    }
    false
}