use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use netshift::dns_engine::server::{EngineConfig, LocalDnsServer};
use netshift::domain::hosts::{CompactBlocklist, HostAction, HostRule};
use netshift::domain::profile::IpPriority;

use netshift::dns_engine::cache::{CacheLookup, DnsCache, FlightAcquire, Singleflight};
use netshift::dns_engine::codec::{
    build_block_response, build_query, build_static_response, extract_answer_ips, extract_min_ttl,
    extract_txt_strings, is_poisoned_ip, parse_question, rcode, reorder_a_records_in_place,
    reorder_aaaa_records_in_place,
};
use netshift::domain::profile::{DnsEndpointKind, UpstreamStrategy};
use netshift::storage::{LearnedHistory, parse_semver};
use netshift_core::tun_dns::{build_udp_dns_reply, extract_udp_dns_packet};

#[test]
fn codec_roundtrip_and_block_responses() {
    let q_pkt = build_query("Example.COM.", 1, 0x1A2B);
    let q = parse_question(&q_pkt).expect("valid question");
    assert_eq!(q.tx_id, 0x1A2B);
    assert_eq!(q.qname, "example.com");
    assert_eq!(q.qtype, 1);

    let blk4 = build_block_response(&q_pkt, &q);
    assert_eq!(rcode(&blk4), 0);
    assert_eq!(
        extract_answer_ips(&blk4),
        vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]
    );

    let q6_pkt = build_query("example.com", 28, 0x2B3C);
    let q6 = parse_question(&q6_pkt).expect("valid AAAA question");
    let blk6 = build_block_response(&q6_pkt, &q6);
    assert_eq!(
        extract_answer_ips(&blk6),
        vec![IpAddr::V6(Ipv6Addr::UNSPECIFIED)]
    );

    let txt_q_pkt = build_query("example.com", 16, 0x3C4D);
    let txt_q = parse_question(&txt_q_pkt).expect("valid TXT question");
    let blk_txt = build_block_response(&txt_q_pkt, &txt_q);
    assert_eq!(rcode(&blk_txt), 3); // NXDOMAIN for non-A/AAAA
}

#[test]
fn codec_reorder_ips_without_duplication() {
    let q_pkt = build_query("cdn.example", 1, 0x0102);
    let q = parse_question(&q_pkt).expect("valid question");
    let ip1 = Ipv4Addr::new(1, 1, 1, 1);
    let ip2 = Ipv4Addr::new(2, 2, 2, 2);
    let ip3 = Ipv4Addr::new(3, 3, 3, 3);
    let mut resp = build_static_response(&q_pkt, &q, &[ip1, ip2, ip3], &[]);
    assert_eq!(extract_min_ttl(&resp), 60);

    reorder_a_records_in_place(&mut resp, ip3);
    assert_eq!(
        extract_answer_ips(&resp),
        vec![IpAddr::V4(ip3), IpAddr::V4(ip2), IpAddr::V4(ip1)]
    );

    let q6_pkt = build_query("cdn.example", 28, 0x0304);
    let q6 = parse_question(&q6_pkt).expect("valid AAAA question");
    let v6_1 = Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1);
    let v6_2 = Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 2);
    let mut resp6 = build_static_response(&q6_pkt, &q6, &[], &[v6_1, v6_2]);
    reorder_aaaa_records_in_place(&mut resp6, v6_2);
    assert_eq!(
        extract_answer_ips(&resp6),
        vec![IpAddr::V6(v6_2), IpAddr::V6(v6_1)]
    );
}

#[test]
fn codec_poison_ip_exact_and_cidr_matching() {
    let patterns = vec![
        "10.10.34.35".to_string(),
        "10.10.34.0/24".to_string(),
        "2001:db8::/32".to_string(),
    ];
    assert!(is_poisoned_ip(
        IpAddr::V4(Ipv4Addr::new(10, 10, 34, 99)),
        &patterns
    ));
    assert!(!is_poisoned_ip(
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        &patterns
    ));
    assert!(is_poisoned_ip(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 1, 2, 3, 4, 5, 6)),
        &patterns
    ));
    assert!(!is_poisoned_ip(
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
        &patterns
    ));
}

#[test]
fn codec_txt_extraction_handles_multi_string_rdata() {
    let q_pkt = build_query("o-o.myaddr.l.google.com", 16, 0x4E54);
    let q = parse_question(&q_pkt).expect("valid TXT question");
    let mut resp = Vec::new();
    resp.extend_from_slice(&q.tx_id.to_be_bytes());
    resp.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    resp.extend_from_slice(&q_pkt[12..q.end_offset]);
    let s1 = b"203.0.";
    let s2 = b"113.5";
    let rdlen = (1 + s1.len() + 1 + s2.len()) as u16;
    resp.extend_from_slice(&[0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0, 30]);
    resp.extend_from_slice(&rdlen.to_be_bytes());
    resp.push(s1.len() as u8);
    resp.extend_from_slice(s1);
    resp.push(s2.len() as u8);
    resp.extend_from_slice(s2);

    assert_eq!(extract_txt_strings(&resp), vec!["203.0.113.5".to_string()]);
}

#[test]
fn codec_compression_pointer_loop_terminates() {
    let mut pkt = vec![0u8; 20];
    pkt[5] = 1; // QDCOUNT = 1
    pkt[12] = 0xC0;
    pkt[13] = 0x0C; // points to itself
    assert!(parse_question(&pkt).is_none());
}

#[test]
fn cache_fresh_hit_update_and_clear() {
    let cache = DnsCache::default();
    let key = ("example.com".to_string(), 1u16, 1u16);
    cache.insert(key.clone(), 60, vec![1, 2, 3]);
    assert!(matches!(
        cache.get_with_stale(&key, true),
        CacheLookup::Fresh(ref v) if v == &vec![1, 2, 3]
    ));

    cache.update_packet_in_place(&key, vec![4, 5, 6]);
    assert!(matches!(
        cache.get_with_stale(&key, false),
        CacheLookup::Fresh(ref v) if v == &vec![4, 5, 6]
    ));

    cache.clear();
    assert!(matches!(
        cache.get_with_stale(&key, true),
        CacheLookup::Miss
    ));
}

#[test]
fn singleflight_coalesces_and_releases_on_drop() {
    let flight = Arc::new(Singleflight::default());
    let key = ("example.com".to_string(), 1u16, false);

    let leader = match flight.acquire(key.clone()) {
        FlightAcquire::Leader(l) => l,
        FlightAcquire::Follower(_) => panic!("first acquirer must be leader"),
    };
    let rx = match flight.acquire(key.clone()) {
        FlightAcquire::Follower(r) => r,
        FlightAcquire::Leader(_) => panic!("second acquirer must be follower"),
    };
    leader.complete(vec![9, 8, 7]);
    assert_eq!(rx.borrow().as_deref(), Some(&[9, 8, 7][..]));

    // Dropping an unfinished leader should unblock followers with empty vec and free the key
    let dropped_leader = match flight.acquire(key.clone()) {
        FlightAcquire::Leader(l) => l,
        FlightAcquire::Follower(_) => panic!("key should be free after complete"),
    };
    let rx2 = match flight.acquire(key) {
        FlightAcquire::Follower(r) => r,
        FlightAcquire::Leader(_) => panic!("expected follower"),
    };
    drop(dropped_leader);
    assert_eq!(rx2.borrow().as_deref(), Some(&[][..]));
}

fn build_ipv4_udp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    body: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + body.len()) as u16;
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(body);
    pkt
}

fn build_ipv6_udp_packet(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
    body: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + body.len()) as u16;
    let mut pkt = vec![0u8; 40 + udp_len as usize];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
    pkt[6] = 17;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40..42].copy_from_slice(&sport.to_be_bytes());
    pkt[42..44].copy_from_slice(&dport.to_be_bytes());
    pkt[44..46].copy_from_slice(&udp_len.to_be_bytes());
    pkt[48..].copy_from_slice(body);
    pkt
}

#[test]
fn tun_dns_extracts_and_swaps_ipv4_and_ipv6_packets() {
    let query = build_query("example.com", 1, 0x55AA);
    let q = parse_question(&query).expect("valid query");
    let resp = build_static_response(&query, &q, &[Ipv4Addr::new(93, 184, 216, 34)], &[]);

    let v4_pkt = build_ipv4_udp_packet(
        Ipv4Addr::new(10, 53, 53, 2),
        Ipv4Addr::new(10, 53, 53, 1),
        54321,
        53,
        &query,
    );
    assert_eq!(extract_udp_dns_packet(&v4_pkt, 53), Some(query.as_slice()));
    assert!(extract_udp_dns_packet(&v4_pkt, 5353).is_none());

    let reply4 = build_udp_dns_reply(&v4_pkt, &resp).expect("valid v4 reply");
    assert_eq!(&reply4[12..16], &[10, 53, 53, 1]);
    assert_eq!(&reply4[16..20], &[10, 53, 53, 2]);
    assert_eq!(u16::from_be_bytes([reply4[20], reply4[21]]), 53);
    assert_eq!(u16::from_be_bytes([reply4[22], reply4[23]]), 54321);
    assert_eq!(&reply4[28..], resp.as_slice());

    let v6_src = Ipv6Addr::new(0xfd53, 0x53, 0, 0, 0, 0, 0, 2);
    let v6_dst = Ipv6Addr::new(0xfd53, 0x53, 0, 0, 0, 0, 0, 1);
    let v6_pkt = build_ipv6_udp_packet(v6_src, v6_dst, 40000, 53, &query);
    assert_eq!(extract_udp_dns_packet(&v6_pkt, 53), Some(query.as_slice()));

    let reply6 = build_udp_dns_reply(&v6_pkt, &resp).expect("valid v6 reply");
    assert_eq!(&reply6[8..24], &v6_dst.octets());
    assert_eq!(&reply6[24..40], &v6_src.octets());
    assert_eq!(u16::from_be_bytes([reply6[40], reply6[41]]), 53);
    assert_eq!(u16::from_be_bytes([reply6[42], reply6[43]]), 40000);
    assert_eq!(&reply6[48..], resp.as_slice());
}

#[test]
fn shared_semver_enum_indices_and_suggestions_work() {
    assert_eq!(parse_semver("v2.9.2"), (2, 9, 2));
    assert_eq!(parse_semver("2.10.0-beta.1"), (2, 10, 0));
    assert!(parse_semver("v2.10.0") > parse_semver("2.9.9"));

    for kind in [
        DnsEndpointKind::Plain,
        DnsEndpointKind::DoH,
        DnsEndpointKind::DoT,
        DnsEndpointKind::DoQ,
        DnsEndpointKind::Proxy,
    ] {
        assert_eq!(DnsEndpointKind::from_index(kind.to_index()), kind);
    }
    for strat in [
        UpstreamStrategy::Failover,
        UpstreamStrategy::Parallel,
        UpstreamStrategy::LoadBalance,
        UpstreamStrategy::Adaptive,
    ] {
        assert_eq!(UpstreamStrategy::from_index(strat.to_index()), strat);
    }

    let learned = LearnedHistory::default();
    let proxy_sugs = learned.endpoint_suggestions(DnsEndpointKind::Proxy, false, "");
    assert!(!proxy_sugs.is_empty());
    assert!(proxy_sugs.iter().any(|s| s.starts_with("socks5://")));
}

fn start_test_dns_server(cfg: EngineConfig) -> (LocalDnsServer, u16) {
    for port in 25353..25450 {
        if let Ok(srv) = LocalDnsServer::start_on_port(Ipv4Addr::LOCALHOST, port, cfg.clone(), None)
        {
            return (srv, port);
        }
    }
    panic!("no free test port found for LocalDnsServer");
}

fn send_udp_dns(addr: SocketAddr, query: &[u8]) -> Vec<u8> {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind udp client");
    sock.set_read_timeout(Some(Duration::from_secs(2)))
        .expect("set timeout");
    sock.send_to(query, addr).expect("send udp");
    let mut buf = [0u8; 2048];
    let n = sock.recv(&mut buf).expect("recv udp");
    buf[..n].to_vec()
}

fn send_tcp_dns(addr: SocketAddr, query: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).expect("connect tcp");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("set timeout");
    let qlen = (query.len() as u16).to_be_bytes();
    stream.write_all(&qlen).expect("write len");
    stream.write_all(query).expect("write query");
    let mut rlen_buf = [0u8; 2];
    stream.read_exact(&mut rlen_buf).expect("read rlen");
    let rlen = u16::from_be_bytes(rlen_buf) as usize;
    let mut out = vec![0u8; rlen];
    stream.read_exact(&mut out).expect("read body");
    out
}

#[test]
fn local_dns_server_e2e_udp_tcp_rules_forward_and_hot_reload() {
    // Tiny offline UDP mock upstream server for ForwardDns testing
    let mock_sock = UdpSocket::bind("127.0.0.1:0").expect("bind mock dns");
    mock_sock
        .set_read_timeout(Some(Duration::from_millis(200)))
        .expect("mock timeout");
    let mock_port = mock_sock.local_addr().expect("mock addr").port();
    let mock_stop = Arc::new(AtomicBool::new(false));
    let mock_stop_bg = mock_stop.clone();
    let mock_handle = std::thread::spawn(move || {
        let mut buf = [0u8; 1024];
        while !mock_stop_bg.load(Ordering::Relaxed) {
            if let Ok((n, peer)) = mock_sock.recv_from(&mut buf)
                && let Some(q) = parse_question(&buf[..n])
            {
                let resp =
                    build_static_response(&buf[..n], &q, &[Ipv4Addr::new(203, 0, 113, 77)], &[]);
                let _ = mock_sock.send_to(&resp, peer);
            }
        }
    });

    let cfg = EngineConfig {
        profile_name: "E2E Test".into(),
        host_rules: vec![
            HostRule {
                pattern: "static.test".into(),
                action: HostAction::StaticIps {
                    ipv4: vec![Ipv4Addr::new(10, 20, 30, 40)],
                    ipv6: vec![],
                },
                enabled: true,
                note: String::new(),
            },
            HostRule {
                pattern: "alias.test".into(),
                action: HostAction::ResolveAlias {
                    targets: vec!["static.test".into()],
                },
                enabled: true,
                note: String::new(),
            },
            HostRule {
                pattern: "blocked.test".into(),
                action: HostAction::Block,
                enabled: true,
                note: String::new(),
            },
            HostRule {
                pattern: "custom.test".into(),
                action: HostAction::ForwardDns {
                    server: format!("127.0.0.1:{mock_port}"),
                },
                enabled: true,
                note: String::new(),
            },
            HostRule {
                pattern: "allowed.ad.test".into(),
                action: HostAction::ForwardDns {
                    server: format!("127.0.0.1:{mock_port}"),
                },
                enabled: true,
                note: String::new(),
            },
        ],
        blocked_domains: Arc::new(CompactBlocklist::from_domains(["ad.test"])),
        ip_priority: IpPriority::Auto,
        ..Default::default()
    };

    let (srv, port) = start_test_dns_server(cfg.clone());
    srv.set_log_enabled(true);
    let addr = SocketAddr::new(IpAddr::V4(srv.bound_ip), port);

    // 1. Static IP via real UDP
    let resp_static = send_udp_dns(addr, &build_query("static.test", 1, 0x1001));
    assert_eq!(
        extract_answer_ips(&resp_static),
        vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))]
    );

    // 2. ResolveAlias via real TCP
    let resp_alias = send_tcp_dns(addr, &build_query("alias.test", 1, 0x1002));
    assert_eq!(
        extract_answer_ips(&resp_alias),
        vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))]
    );

    // 3. Blocklist blocking vs custom HostRule override
    let resp_ad = send_udp_dns(addr, &build_query("tracker.ad.test", 1, 0x1003));
    assert_eq!(
        extract_answer_ips(&resp_ad),
        vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]
    );
    let resp_allowed = send_udp_dns(addr, &build_query("allowed.ad.test", 1, 0x1004));
    assert_eq!(
        extract_answer_ips(&resp_allowed),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))]
    );

    // 4. ForwardDns to mock UDP server & lookup_domain_blocking
    let out = srv.lookup_domain_blocking("custom.test", 1);
    assert_eq!(out.route, "HOST-DNS");
    assert_eq!(out.answers, vec!["203.0.113.77".to_string()]);

    // 5. Ring log & stats
    assert!(!srv.recent_logs().is_empty());
    let (total, hosts, _, blocked) = srv.stats();
    assert!(total >= 5 && hosts >= 4 && blocked >= 1);

    // 6. Hot-reload via update_config
    let mut updated_cfg = cfg;
    updated_cfg.host_rules[0].action = HostAction::StaticIps {
        ipv4: vec![Ipv4Addr::new(10, 20, 30, 99)],
        ipv6: vec![],
    };
    srv.update_config(updated_cfg);
    let resp_updated = send_udp_dns(addr, &build_query("static.test", 1, 0x1005));
    assert_eq!(
        extract_answer_ips(&resp_updated),
        vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 99))]
    );

    srv.reset_stats();
    assert_eq!(srv.stats(), (0, 0, 0, 0));

    mock_stop.store(true, Ordering::Relaxed);
    let _ = mock_handle.join();
}
