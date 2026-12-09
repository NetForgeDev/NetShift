use std::net::{Ipv4Addr, Ipv6Addr};

use netshift::domain::matcher::{
    AdapterKind, AdapterState, ResetAction, classify_adapter, matches_profile, plan_profile_reset,
    should_preserve_active_dns,
};
use netshift::domain::profile::{
    AdapterTarget, DnsPair, IpV4Config, IpV6Config, NetworkProfile, ProfileMode,
    ProfileValidationError, cidr_to_mask, mask_to_cidr,
};

fn sample_dns_profile(name: &str, dns1: Ipv4Addr) -> NetworkProfile {
    NetworkProfile {
        name: name.to_string(),
        target: AdapterTarget::Auto,
        mode: ProfileMode::DnsOnly,
        dns4: DnsPair { primary: Some(dns1), secondary: None },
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
        dns4: DnsPair { primary: Some(Ipv4Addr::new(10, 0, 0, 1)), secondary: None },
        ..Default::default()
    };

    let active = [&cf, &office];
    assert!(should_preserve_active_dns(&office, "Wi-Fi", &active, Some("Wi-Fi")));

    assert_eq!(
        plan_profile_reset(&cf, "Wi-Fi", &active, Some("Wi-Fi")),
        ResetAction::RevertDnsToProfile {
            dns4: office.dns4,
            dns6: office.dns6,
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
        dns4: DnsPair { primary: Some(Ipv4Addr::new(1, 1, 1, 1)), secondary: Some(Ipv4Addr::new(8, 8, 8, 8)) },
        ..cf
    };
    assert!(!matches_profile(&other_cf, &state));
}