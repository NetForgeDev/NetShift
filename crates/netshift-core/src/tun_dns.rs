use std::net::{Ipv4Addr, Ipv6Addr};

/// Extracts a DNS-over-UDP payload from a raw IPv4 or IPv6 packet read from an Android TUN FD
/// when the destination port is `target_port` (typically 53).
pub fn extract_udp_dns_packet(ip_pkt: &[u8], target_port: u16) -> Option<&[u8]> {
    if ip_pkt.is_empty() {
        return None;
    }
    let version = ip_pkt[0] >> 4;
    match version {
        4 => {
            if ip_pkt.len() < 28 {
                return None;
            }
            let ihl = ((ip_pkt[0] & 0x0F) as usize) * 4;
            if ihl < 20 || ip_pkt.len() < ihl + 8 {
                return None;
            }
            // Protocol 17 = UDP
            if ip_pkt[9] != 17 {
                return None;
            }
            let dst_port = u16::from_be_bytes([ip_pkt[ihl + 2], ip_pkt[ihl + 3]]);
            if dst_port != target_port {
                return None;
            }
            let udp_len = u16::from_be_bytes([ip_pkt[ihl + 4], ip_pkt[ihl + 5]]) as usize;
            if udp_len < 8 || ip_pkt.len() < ihl + udp_len {
                return None;
            }
            Some(&ip_pkt[ihl + 8..ihl + udp_len])
        }
        6 => {
            if ip_pkt.len() < 48 {
                return None;
            }
            // Next Header 17 = UDP (standard unfragmented DNS query)
            if ip_pkt[6] != 17 {
                return None;
            }
            let dst_port = u16::from_be_bytes([ip_pkt[42], ip_pkt[43]]);
            if dst_port != target_port {
                return None;
            }
            let udp_len = u16::from_be_bytes([ip_pkt[44], ip_pkt[45]]) as usize;
            if udp_len < 8 || ip_pkt.len() < 40 + udp_len {
                return None;
            }
            Some(&ip_pkt[48..40 + udp_len])
        }
        _ => None,
    }
}

fn add_be16_words(sum: &mut u32, data: &[u8]) {
    let (chunks, rem) = data.as_chunks::<2>();
    for &[b0, b1] in chunks {
        *sum += u32::from(u16::from_be_bytes([b0, b1]));
    }
    if let Some(&odd) = rem.first() {
        *sum += u32::from(odd) << 8;
    }
}

fn finish_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    add_be16_words(&mut sum, data);
    finish_checksum(sum)
}

fn udp_checksum_v4(src: Ipv4Addr, dst: Ipv4Addr, udp_seg: &[u8]) -> u16 {
    let mut sum = 17u32 + udp_seg.len() as u32;
    add_be16_words(&mut sum, &src.octets());
    add_be16_words(&mut sum, &dst.octets());
    add_be16_words(&mut sum, udp_seg);
    let res = finish_checksum(sum);
    if res == 0 { 0xFFFF } else { res }
}

fn udp_checksum_v6(src: Ipv6Addr, dst: Ipv6Addr, udp_seg: &[u8]) -> u16 {
    let mut sum = 17u32 + udp_seg.len() as u32;
    add_be16_words(&mut sum, &src.octets());
    add_be16_words(&mut sum, &dst.octets());
    add_be16_words(&mut sum, udp_seg);
    let res = finish_checksum(sum);
    if res == 0 { 0xFFFF } else { res }
}

/// Builds a valid IPv4 or IPv6 UDP response packet swapping source/destination addresses and ports
/// from `orig_ip_pkt`, ready to write back into the Android TUN file descriptor.
pub fn build_udp_dns_reply(orig_ip_pkt: &[u8], dns_resp: &[u8]) -> Option<Vec<u8>> {
    if orig_ip_pkt.is_empty() || dns_resp.is_empty() {
        return None;
    }
    let version = orig_ip_pkt[0] >> 4;
    let udp_len = u16::try_from(8 + dns_resp.len()).ok()?;
    match version {
        4 => {
            if orig_ip_pkt.len() < 28 {
                return None;
            }
            let ihl = ((orig_ip_pkt[0] & 0x0F) as usize) * 4;
            if ihl < 20 || orig_ip_pkt.len() < ihl + 8 {
                return None;
            }
            let total_len = u16::try_from(20 + udp_len as usize).ok()?;
            let mut pkt = vec![0u8; total_len as usize];
            let src_ip = Ipv4Addr::new(
                orig_ip_pkt[16],
                orig_ip_pkt[17],
                orig_ip_pkt[18],
                orig_ip_pkt[19],
            );
            let dst_ip = Ipv4Addr::new(
                orig_ip_pkt[12],
                orig_ip_pkt[13],
                orig_ip_pkt[14],
                orig_ip_pkt[15],
            );

            // IPv4 Header (20 bytes)
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
            pkt[4..6].copy_from_slice(&orig_ip_pkt[4..6]);
            pkt[6] = 0x40; // DF
            pkt[8] = 64; // TTL
            pkt[9] = 17; // UDP
            pkt[12..16].copy_from_slice(&src_ip.octets());
            pkt[16..20].copy_from_slice(&dst_ip.octets());
            let ip_csum = internet_checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            // UDP Header + Payload (swapping src/dst ports)
            pkt[20..22].copy_from_slice(&orig_ip_pkt[ihl + 2..ihl + 4]);
            pkt[22..24].copy_from_slice(&orig_ip_pkt[ihl..ihl + 2]);
            pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
            pkt[28..].copy_from_slice(dns_resp);
            let u_csum = udp_checksum_v4(src_ip, dst_ip, &pkt[20..]);
            pkt[26..28].copy_from_slice(&u_csum.to_be_bytes());
            Some(pkt)
        }
        6 => {
            if orig_ip_pkt.len() < 48 {
                return None;
            }
            let total_len = 40 + udp_len as usize;
            let mut pkt = vec![0u8; total_len];
            let mut src_bytes = [0u8; 16];
            let mut dst_bytes = [0u8; 16];
            src_bytes.copy_from_slice(&orig_ip_pkt[24..40]);
            dst_bytes.copy_from_slice(&orig_ip_pkt[8..24]);
            let src_ip = Ipv6Addr::from(src_bytes);
            let dst_ip = Ipv6Addr::from(dst_bytes);

            // IPv6 Header (40 bytes)
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
            pkt[6] = 17; // UDP
            pkt[7] = 64; // Hop limit
            pkt[8..24].copy_from_slice(&src_bytes);
            pkt[24..40].copy_from_slice(&dst_bytes);

            // UDP Header + Payload
            pkt[40..42].copy_from_slice(&orig_ip_pkt[42..44]);
            pkt[42..44].copy_from_slice(&orig_ip_pkt[40..42]);
            pkt[44..46].copy_from_slice(&udp_len.to_be_bytes());
            pkt[48..].copy_from_slice(dns_resp);
            let u_csum = udp_checksum_v6(src_ip, dst_ip, &pkt[40..]);
            pkt[46..48].copy_from_slice(&u_csum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}
