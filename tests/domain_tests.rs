use std::net::{Ipv4Addr, Ipv6Addr};

use netshift::domain::matcher::{
    AdapterKind, AdapterState, ResetAction, classify_adapter, matches_profile, plan_profile_reset,
    should_preserve_active_dns,
};
use netshift::domain::profile::{
    AdapterTarget, DnsEndpoint, DnsEndpointKind, IpV4Config, IpV6Config, NetworkProfile, ProfileMode,
    ProfileValidationError, cidr_to_mask, mask_to_cidr,
};

fn sample_dns_profile(name: &str, dns1: Ipv4Addr) -> NetworkProfile {
    NetworkProfile {
        name: name.to_string(),
        target: AdapterTarget::Auto,
        mode: ProfileMode::DnsOnly,
        dns_list: vec![DnsEndpoint::plain(std::net::IpAddr::V4(dns1))],
        ..Default::default()
    }
}

#[test]
fn cidr_and_subnet_mask_roundtrip() {
    let mask = Ipv4Addr::new(255, 255, 255, 0);
    assert_eq!(mask_to_cidr(mask), Some(24));
    assert_eq!(cidr_to_mask(24), Some(mask));
    assert_eq!(mask_to_cidr(Ipv4Addr::new(255, 0, 255, 0)), None);
    assert_eq!(cidr_to_mask(33), None);
}

#[test]
fn profile_validation_and_normalization() {
    let invalid = NetworkProfile { name: "  ".into(), ..Default::default() };
    assert_eq!(invalid.validate(), Err(ProfileValidationError::EmptyName));

    let static_p = NetworkProfile {
        name: " Office ".into(),
        mode: ProfileMode::StaticIpAndDns,
        ipv4: IpV4Config { address: Some(Ipv4Addr::new(192, 168, 1, 50)), ..Default::default() },
        ipv6: IpV6Config { address: Some(Ipv6Addr::LOCALHOST), ..Default::default() },
        ..Default::default()
    }
    .normalized();

    assert_eq!(static_p.name, "Office");
    assert_eq!(static_p.ipv4.subnet_mask, Some(Ipv4Addr::new(255, 255, 255, 0)));
    assert_eq!(static_p.ipv6.prefix_length, Some(64));
    assert!(static_p.validate().is_ok());
}

#[test]
fn adapter_classification_avoids_virtual_false_positives() {
    assert_eq!(classify_adapter("vEthernet (Default Switch)"), AdapterKind::Virtual);
    assert_eq!(classify_adapter("sing-box tun"), AdapterKind::Vpn);
    assert_eq!(classify_adapter("Wi-Fi"), AdapterKind::Wifi);
    assert_eq!(classify_adapter("Ethernet 2"), AdapterKind::Ethernet);
}

#[test]
fn dns_coexistence_and_fallback_planning() {
    let cf = sample_dns_profile("Cloudflare", Ipv4Addr::new(1, 1, 1, 1));
    let office = NetworkProfile {
        name: "Office".into(),
        target: AdapterTarget::Auto,
        mode: ProfileMode::StaticIpAndDns,
        ipv4: IpV4Config { address: Some(Ipv4Addr::new(10, 0, 0, 10)), ..Default::default() },
        dns_list: vec![DnsEndpoint::plain(std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))],
        ..Default::default()
    };

    let active = [&cf, &office];
    assert!(should_preserve_active_dns(&office, "Wi-Fi", &active, Some("Wi-Fi")));

    assert_eq!(
        plan_profile_reset(&cf, "Wi-Fi", &active, Some("Wi-Fi")),
        ResetAction::RevertDnsToProfile {
            dns4: office.plain_dns4(),
            dns6: office.plain_dns6(),
            source_name: "Office".into(),
        }
    );

    let state = AdapterState {
        name: "Wi-Fi".into(),
        ipv4: Some(Ipv4Addr::new(10, 0, 0, 10)),
        dns4: vec![Ipv4Addr::new(1, 1, 1, 1)],
        dns4_static: true,
        ..Default::default()
    };
    assert!(matches_profile(&cf, &state));
    assert!(matches_profile(&office, &state));

    let other_cf = NetworkProfile {
        dns_list: vec![
            DnsEndpoint::plain(std::net::IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            DnsEndpoint::plain(std::net::IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
        ],
        ..cf
    };
    assert!(!matches_profile(&other_cf, &state));
}

#[test]
fn host_rules_specificity_and_import() {
    use netshift::domain::hosts::{HostAction, HostRule, find_matching_rule, match_domain_specificity, parse_hosts_import};

    assert_eq!(match_domain_specificity("api.example.com", "api.example.com"), Some(3));
    assert_eq!(match_domain_specificity("*.example.com", "example.com"), None);
    assert_eq!(match_domain_specificity("*.example.com", "sub.example.com"), Some(2));
    assert_eq!(match_domain_specificity("**.example.com", "example.com"), Some(1));
    assert_eq!(match_domain_specificity("**.example.com", "a.b.example.com"), Some(1));

    let rules = vec![
        HostRule { pattern: "**.example.com".into(), action: HostAction::StaticIps { ipv4: vec![Ipv4Addr::new(1, 1, 1, 1)], ipv6: vec![] }, enabled: true, note: String::new(), app: String::new() },
        HostRule { pattern: "api.example.com".into(), action: HostAction::StaticIps { ipv4: vec![Ipv4Addr::new(10, 0, 0, 9)], ipv6: vec![] }, enabled: true, note: String::new(), app: String::new() },
    ];
    let matched = find_matching_rule(&rules, "api.example.com").unwrap();
    assert_eq!(matched.pattern, "api.example.com");

    let imported = parse_hosts_import("127.0.0.1 ads.test track.test # block\n::1 v6.test");
    assert_eq!(imported.len(), 3);
}

#[test]
fn bulk_hosts_roundtrip_and_errors() {
    use netshift::domain::hosts::{HostAction, HostRule, export_host_rules, parse_host_rules_bulk};
    let rules = vec![
        HostRule { pattern: "ads.test".into(), action: HostAction::StaticIps { ipv4: vec![Ipv4Addr::new(0, 0, 0, 0)], ipv6: vec![] }, enabled: false, note: "ads".into(), app: String::new() },
        HostRule { pattern: "*.corp.local".into(), action: HostAction::ForwardDns { server: "10.0.0.2:53".into() }, enabled: true, note: String::new(), app: String::new() },
        HostRule { pattern: "**.blocked.org".into(), action: HostAction::ForwardProxy { proxy_url: "socks5://127.0.0.1:10808".into(), upstream: "1.1.1.1:53".into() }, enabled: true, note: "proxy".into(), app: String::new() },
    ];
    let text = export_host_rules(&rules);
    let parsed = parse_host_rules_bulk(&text).unwrap();
    assert_eq!(parsed, rules);
    assert!(parse_host_rules_bulk("not_an_ip example.com").is_err());
}

#[test]
fn encrypted_dns_chain_validation() {
    let mut p = sample_dns_profile("CF DoH", Ipv4Addr::new(1, 1, 1, 1));
    p.dns_list = vec![DnsEndpoint { enabled: true, kind: DnsEndpointKind::DoH, target: "http://bad".into(), secondary: String::new() }];
    assert!(p.validate().is_err());
    p.dns_list[0].target = "https://cloudflare-dns.com/dns-query".into();
    assert!(p.validate().is_ok());
    assert!(!p.requires_local_engine(true));
    assert!(p.requires_local_engine(false));
    p.dns_list.push(DnsEndpoint { enabled: true, kind: DnsEndpointKind::DoQ, target: "dns.adguard-dns.com:853".into(), secondary: String::new() });
    assert!(p.must_use_local_engine(true));
}

#[test]
fn legacy_config_migrates_without_duplicate_field_error() {
    let tmp = std::env::temp_dir().join("netshift_legacy_migration_test.json");
    let raw = r#"{
        "profiles": [{"name":"Legacy","mode":"dns_only","dns4":{"primary":"1.1.1.1"}}],
        "settings": {"start_gui_with_windows": false, "start_service_with_windows": true}
    }"#;
    std::fs::write(&tmp, raw).unwrap();
    let loaded = netshift::storage::load_store(&tmp).unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert!(loaded.settings.start_with_windows);
    assert_eq!(loaded.profiles.len(), 1);
    assert_eq!(loaded.profiles[0].dns_list.len(), 1);
}