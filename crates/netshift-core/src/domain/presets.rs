use std::net::{Ipv4Addr, Ipv6Addr};

use super::profile::DnsPair;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresetCategory {
    Performance,
    Privacy,
    Security,
    AdBlock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsPreset {
    pub id: &'static str,
    pub name: &'static str,
    pub category: PresetCategory,
    pub dns4: DnsPair<Ipv4Addr>,
    pub dns6: DnsPair<Ipv6Addr>,
    pub doh_url: &'static str,
    pub dot_host: &'static str,
}

pub const GLOBAL_DNS_PRESETS: &[DnsPreset] = &[
    DnsPreset {
        id: "cloudflare",
        name: "Cloudflare",
        category: PresetCategory::Performance,
        dns4: DnsPair {
            primary: Some(Ipv4Addr::new(1, 1, 1, 1)),
            secondary: Some(Ipv4Addr::new(1, 0, 0, 1)),
        },
        dns6: DnsPair {
            primary: Some(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
            secondary: Some(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001)),
        },
        doh_url: "https://cloudflare-dns.com/dns-query",
        dot_host: "one.one.one.one",
    },
    DnsPreset {
        id: "google",
        name: "Google Public DNS",
        category: PresetCategory::Performance,
        dns4: DnsPair {
            primary: Some(Ipv4Addr::new(8, 8, 8, 8)),
            secondary: Some(Ipv4Addr::new(8, 8, 4, 4)),
        },
        dns6: DnsPair {
            primary: Some(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
            secondary: Some(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844)),
        },
        doh_url: "https://dns.google/dns-query",
        dot_host: "dns.google",
    },
    DnsPreset {
        id: "quad9",
        name: "Quad9 Security",
        category: PresetCategory::Security,
        dns4: DnsPair {
            primary: Some(Ipv4Addr::new(9, 9, 9, 9)),
            secondary: Some(Ipv4Addr::new(149, 112, 112, 112)),
        },
        dns6: DnsPair {
            primary: Some(Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0xfe)),
            secondary: Some(Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0x9)),
        },
        doh_url: "https://dns.quad9.net/dns-query",
        dot_host: "dns.quad9.net",
    },
    DnsPreset {
        id: "adguard",
        name: "AdGuard DNS",
        category: PresetCategory::AdBlock,
        dns4: DnsPair {
            primary: Some(Ipv4Addr::new(94, 140, 14, 14)),
            secondary: Some(Ipv4Addr::new(94, 140, 15, 15)),
        },
        dns6: DnsPair {
            primary: Some(Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0xad1, 0xff)),
            secondary: Some(Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0xad2, 0xff)),
        },
        doh_url: "https://dns.adguard-dns.com/dns-query",
        dot_host: "dns.adguard-dns.com",
    },
    DnsPreset {
        id: "mullvad",
        name: "Mullvad DNS",
        category: PresetCategory::Privacy,
        dns4: DnsPair {
            primary: Some(Ipv4Addr::new(194, 242, 2, 2)),
            secondary: None,
        },
        dns6: DnsPair {
            primary: Some(Ipv6Addr::new(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x2)),
            secondary: None,
        },
        doh_url: "https://dns.mullvad.net/dns-query",
        dot_host: "dns.mullvad.net",
    },
    DnsPreset {
        id: "dns0",
        name: "Control D Unfiltered",
        category: PresetCategory::Privacy,
        dns4: DnsPair {
            primary: Some(Ipv4Addr::new(76, 76, 2, 0)),
            secondary: Some(Ipv4Addr::new(76, 76, 10, 0)),
        },
        dns6: DnsPair {
            primary: Some(Ipv6Addr::new(0x2606, 0x1a40, 0, 0, 0, 0, 0, 0)),
            secondary: Some(Ipv6Addr::new(0x2606, 0x1a40, 1, 0, 0, 0, 0, 0)),
        },
        doh_url: "https://freedns.controld.com/p0",
        dot_host: "p0.freedns.controld.com",
    },
];
