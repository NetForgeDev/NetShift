use std::net::{Ipv4Addr, Ipv6Addr};

use netshift::domain::hosts::{
    CompactBlocklist, HostAction, HostRule, RuleGroup, collect_effective_rules, export_host_rules,
    find_matching_rule, is_domain_blocked, match_domain_specificity, parse_blocklist_domains,
    parse_host_rules_bulk, parse_hosts_or_blocklist,
};
use netshift::domain::matcher::{
    AdapterKind, AdapterState, ResetAction, classify_adapter, find_auto_triggered_profile,
    matches_profile, plan_profile_reset,
};
use netshift::domain::profile::{
    AdapterTarget, AutoTrigger, DnsEndpoint, DnsEndpointKind, IpV4Config, NetworkProfile,
    ProfileMode, UpstreamStrategy, cidr_to_mask, mask_to_cidr, normalize_mac,
};
use netshift::storage::{BackgroundMode, ProfileStore, ThemePreset, migrate_legacy_json};
use std::collections::HashSet;

#[test]
fn ecs_injection_and_adaptive_strategy_work() {
    use netshift::dns_engine::codec::{build_query, inject_edns_client_subnet, parse_ecs_v4};

    let ecs = parse_ecs_v4("185.10.20.55/24").unwrap();
    assert_eq!(ecs, (Ipv4Addr::new(185, 10, 20, 0), 24));
    let q = build_query("example.com", 1, 0x1234);
    let with_ecs = inject_edns_client_subnet(&q, ecs);
    assert!(with_ecs.len() > q.len());
    assert_eq!(u16::from_be_bytes([with_ecs[10], with_ecs[11]]), 1);
    assert_eq!(UpstreamStrategy::Adaptive.label(), "Adaptive (Live EWMA)");
}

#[test]
fn prefer_ip_bulk_rule_roundtrip() {
    use netshift::domain::profile::IpPriority;

    let rules = vec![
        HostRule {
            pattern: "ipv6-first.example".into(),
            action: HostAction::PreferIp {
                priority: IpPriority::PreferV6,
            },
            enabled: true,
            note: "Prefer v6".into(),
        },
        HostRule {
            pattern: "ipv4-first.example".into(),
            action: HostAction::PreferIp {
                priority: IpPriority::PreferV4,
            },
            enabled: true,
            note: String::new(),
        },
    ];
    let exported = export_host_rules(&rules);
    let reparsed = parse_host_rules_bulk(&exported).unwrap();
    assert_eq!(reparsed, rules);
}

#[test]
fn multi_pattern_comma_list_matches_alias_rules() {
    let pat = "**.discordapp.com, **.discord.gg, **.discord.com";
    assert_eq!(match_domain_specificity(pat, "gateway.discord.gg"), Some(2));
    assert_eq!(match_domain_specificity(pat, "discord.com"), Some(2));
    assert_eq!(match_domain_specificity(pat, "cdn.discordapp.com"), Some(2));
    assert_eq!(match_domain_specificity(pat, "example.com"), None);

    let normalized = netshift::domain::hosts::normalize_pattern_list(pat);
    assert_eq!(normalized, "**.discordapp.com,**.discord.gg,**.discord.com");
}

#[test]
fn composable_domain_policy_stacks_alias_route_and_ip_priority() {
    use netshift::domain::hosts::{RouteOverride, resolve_domain_policy};
    use netshift::domain::profile::IpPriority;

    let rules = vec![
        HostRule {
            pattern: "**.example.com".into(),
            action: HostAction::Block,
            enabled: true,
            note: "Broader block".into(),
        },
        HostRule {
            pattern: "api.example.com".into(),
            action: HostAction::ResolveAlias {
                targets: vec!["clean-cdn.net".into()],
            },
            enabled: true,
            note: "Alias layer".into(),
        },
        HostRule {
            pattern: "api.example.com".into(),
            action: HostAction::ForwardDns {
                server: "https://dns.google/dns-query".into(),
            },
            enabled: true,
            note: "Route layer".into(),
        },
        HostRule {
            pattern: "api.example.com".into(),
            action: HostAction::PreferIp {
                priority: IpPriority::PreferV6,
            },
            enabled: true,
            note: "IP priority layer".into(),
        },
    ];

    let pol = resolve_domain_policy(&rules, "api.example.com", IpPriority::Auto);
    assert!(pol.terminal.is_none()); // More specific Alias/Route overrides broader Block
    assert_eq!(pol.alias_targets, Some(&["clean-cdn.net".to_string()][..]));
    assert_eq!(
        pol.route,
        Some(RouteOverride::ForwardDns("https://dns.google/dns-query"))
    );
    assert_eq!(pol.ip_priority, IpPriority::PreferV6);
}

#[test]
fn cidr_and_mac_helpers_work() {
    assert_eq!(mask_to_cidr(Ipv4Addr::new(255, 255, 255, 0)), Some(24));
    assert_eq!(mask_to_cidr(Ipv4Addr::new(255, 0, 255, 0)), None);
    assert_eq!(cidr_to_mask(24), Some(Ipv4Addr::new(255, 255, 255, 0)));
    assert_eq!(cidr_to_mask(33), None);
    assert_eq!(normalize_mac("aa-bb-cc-dd-ee-ff"), "AA:BB:CC:DD:EE:FF");
}

#[test]
fn host_rule_specificity_and_blocklist_parsing() {
    assert_eq!(
        match_domain_specificity("example.com", "example.com"),
        Some(4)
    );
    assert_eq!(
        match_domain_specificity("*.example.com", "api.example.com"),
        Some(3)
    );
    assert_eq!(
        match_domain_specificity("*.example.com", "example.com"),
        None
    );
    assert_eq!(
        match_domain_specificity("**.example.com", "example.com"),
        Some(2)
    );
    assert_eq!(
        match_domain_specificity("**.example.com", "a.b.example.com"),
        Some(2)
    );
    assert_eq!(
        match_domain_specificity("~tracker", "my-tracker-cdn.net"),
        Some(1)
    );

    let rules = vec![
        HostRule {
            pattern: "**.example.com".into(),
            action: HostAction::Bypass,
            enabled: true,
            note: String::new(),
        },
        HostRule {
            pattern: "ads.example.com".into(),
            action: HostAction::Block,
            enabled: true,
            note: String::new(),
        },
    ];
    let hit = find_matching_rule(&rules, "ads.example.com").unwrap();
    assert_eq!(hit.action, HostAction::Block);

    let parsed =
        parse_hosts_or_blocklist("||doubleclick.net^\n0.0.0.0 telemetry.test\n", "Blocklist");
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].action, HostAction::Block);
    assert_eq!(parsed[1].action, HostAction::Block);
}

#[test]
fn bulk_rules_roundtrip_with_block() {
    let rules = vec![
        HostRule {
            pattern: "ads.test".into(),
            action: HostAction::Block,
            enabled: true,
            note: "No ads".into(),
        },
        HostRule {
            pattern: "corp.local".into(),
            action: HostAction::ForwardDns {
                server: "10.0.0.53".into(),
            },
            enabled: false,
            note: String::new(),
        },
        HostRule {
            pattern: "filtered-cdn.example".into(),
            action: HostAction::ResolveAlias {
                targets: vec!["clean1.cdn.net".into(), "clean2.cdn.net".into()],
            },
            enabled: true,
            note: "CDN fronting".into(),
        },
    ];
    let exported = export_host_rules(&rules);
    let reparsed = parse_host_rules_bulk(&exported).unwrap();
    assert_eq!(reparsed, rules);
}

#[test]
fn effective_rules_merge_enabled_groups() {
    let custom = vec![HostRule {
        pattern: "a.test".into(),
        action: HostAction::Bypass,
        enabled: true,
        note: String::new(),
    }];
    let groups = vec![
        RuleGroup {
            name: "Enabled".into(),
            enabled: true,
            rules: vec![HostRule {
                pattern: "b.test".into(),
                action: HostAction::Block,
                enabled: true,
                note: String::new(),
            }],
            ..Default::default()
        },
        RuleGroup {
            name: "Disabled".into(),
            enabled: false,
            rules: vec![HostRule {
                pattern: "c.test".into(),
                action: HostAction::Block,
                enabled: true,
                note: String::new(),
            }],
            ..Default::default()
        },
    ];
    let merged = collect_effective_rules(&custom, &groups);
    assert_eq!(merged.len(), 2);

    let doms = parse_blocklist_domains(
        "||ads.example.com^\n@@||ok.example.com^\n0.0.0.0 tracker.net ok.example.com\naddress=/dnsmasq.bad/0.0.0.0\n*.telemetry.io\n",
    );
    let set: HashSet<String> = doms.iter().cloned().collect();
    assert!(is_domain_blocked(&set, "sub.ads.example.com"));
    assert!(is_domain_blocked(&set, "tracker.net"));
    assert!(is_domain_blocked(&set, "a.b.telemetry.io"));
    assert!(!is_domain_blocked(&set, "ok.example.com"));
    assert!(!is_domain_blocked(&set, "safe.example.com"));

    let compact = CompactBlocklist::from_domains(doms.iter().map(String::as_str));
    assert!(compact.contains_domain("sub.ads.example.com"));
    assert!(compact.contains_domain("sub.dnsmasq.bad"));
    assert!(!compact.contains_domain("ok.example.com"));
    assert!(!compact.contains_domain("safe.example.com"));
}

#[test]
fn profile_requires_local_engine_with_parallel_strategy() {
    let p = NetworkProfile {
        name: "Dual".into(),
        mode: ProfileMode::DnsOnly,
        strategy: UpstreamStrategy::Parallel,
        dns_list: vec![
            DnsEndpoint::plain(Ipv4Addr::new(1, 1, 1, 1).into()),
            DnsEndpoint::plain(Ipv4Addr::new(8, 8, 8, 8).into()),
        ],
        ..Default::default()
    };
    assert!(p.must_use_local_engine(true));
}

#[test]
fn matcher_and_gateway_mac_auto_trigger() {
    assert_eq!(classify_adapter("Wi-Fi"), AdapterKind::Wifi);
    assert_eq!(classify_adapter("WireGuard Tunnel"), AdapterKind::Vpn);

    let p = NetworkProfile {
        name: "Office LAN".into(),
        target: AdapterTarget::Auto,
        mode: ProfileMode::StaticIpAndDns,
        ipv4: IpV4Config {
            address: Some(Ipv4Addr::new(10, 0, 0, 50)),
            subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            gateway: Some(Ipv4Addr::new(10, 0, 0, 1)),
        },
        auto_trigger: AutoTrigger::OnGatewayMac {
            mac: "aa-bb-cc-11-22-33".into(),
        },
        ..Default::default()
    }
    .normalized();

    let state = AdapterState {
        name: "Ethernet".into(),
        is_up: true,
        ipv4: Some(Ipv4Addr::new(10, 0, 0, 50)),
        gateway: Some(Ipv4Addr::new(10, 0, 0, 1)),
        dns6: vec![Ipv6Addr::LOCALHOST],
        ..Default::default()
    };
    assert!(matches_profile(&p, &state));

    let profiles = [p.clone()];
    let triggered = find_auto_triggered_profile(
        &profiles,
        None,
        false,
        &[],
        &["AA:BB:CC:11:22:33".into()],
        true,
    );
    assert_eq!(triggered.map(|x| x.name.as_str()), Some("Office LAN"));

    assert_eq!(
        plan_profile_reset(&p, "Ethernet", &[&p], Some("Ethernet")),
        ResetAction::ResetAllToDhcp
    );
}

#[test]
fn legacy_v1_json_migrates_cleanly() {
    let mut legacy = serde_json::json!({
        "settings": {
            "theme": "obsidian",
            "background_mode": "tray_when_engine_active",
            "start_gui_with_windows": true
        },
        "profiles": [{
            "name": "Old DoH",
            "dns4": { "primary": "1.1.1.1" },
            "transport": { "kind": "do_h", "url": "https://cloudflare-dns.com/dns-query" }
        }]
    });
    migrate_legacy_json(&mut legacy);
    let store: ProfileStore = serde_json::from_value(legacy).unwrap();
    assert_eq!(store.settings.theme, ThemePreset::FluentDark);
    assert_eq!(store.settings.background_mode, BackgroundMode::TrayWorker);
    assert!(store.settings.start_with_windows);
    assert_eq!(store.profiles[0].dns_list[0].kind, DnsEndpointKind::DoH);
}
