use std::net::{Ipv4Addr, Ipv6Addr};

use super::profile::{AdapterTarget, DnsPair, DnsTransport, NetworkProfile, ProfileMode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterKind {
    Wifi,
    Ethernet,
    Vpn,
    Usb,
    Virtual,
    Bluetooth,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AdapterState {
    pub name: String,
    pub is_up: bool,
    pub dhcp_enabled: bool,
    pub ipv4: Option<Ipv4Addr>,
    pub subnet_mask: Option<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
    pub dns4: Vec<Ipv4Addr>,
    pub dns4_static: bool,
    pub ipv6: Option<Ipv6Addr>,
    pub prefix6: Option<u8>,
    pub gateway6: Option<Ipv6Addr>,
    pub dns6: Vec<Ipv6Addr>,
    pub dns6_static: bool,
    pub link_speed_mbps: Option<u64>,
    pub metric: Option<u32>,
    pub automatic_metric: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResetAction {
    RevertDnsToProfile {
        dns4: DnsPair<Ipv4Addr>,
        dns6: DnsPair<Ipv6Addr>,
        source_name: String,
    },
    ResetDnsOnlyToDhcp,
    ResetIpOnlyKeepDns,
    ResetAllToDhcp,
}

pub fn classify_adapter(name: &str) -> AdapterKind {
    let lower = name.to_ascii_lowercase();
    let has = |keys: &[&str]| keys.iter().any(|k| lower.contains(k));

    if has(&["vpn", "wireguard", "tap", "tun", "wintun", "sing-box", "clash", "v2ray", "xray", "tailscale", "zerotier", "throne", "warp", "mullvad", "nordlynx", "nekoray", "nekobox", "hiddify", "outline", "amnezia", "proton"]) {
        AdapterKind::Vpn
    } else if has(&["local area connection*", "vethernet", "vmware", "virtual", "vbox", "hyper-v", "wsl"]) {
        AdapterKind::Virtual
    } else if has(&["wi-fi", "wifi", "wireless", "wlan"]) {
        AdapterKind::Wifi
    } else if has(&["usb", "rndis", "tether"]) {
        AdapterKind::Usb
    } else if has(&["bluetooth", "bth"]) {
        AdapterKind::Bluetooth
    } else if has(&["ethernet", "local area", "lan", "eth"]) {
        AdapterKind::Ethernet
    } else {
        AdapterKind::Other
    }
}

pub fn is_virtual_or_tun_ip(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    (a == 169 && b == 254) || (a == 172 && b == 19) || (a == 198 && b == 18)
}

pub fn resolve_target_adapter<'a>(
    target: &'a AdapterTarget,
    default_active: Option<&'a str>,
) -> Option<&'a str> {
    match target {
        AdapterTarget::Auto => default_active,
        AdapterTarget::Named(name) => Some(name.as_str()),
    }
}

pub fn matches_profile(profile: &NetworkProfile, state: &AdapterState) -> bool {
    if !matches!(profile.transport, DnsTransport::Plain) || profile.use_local_engine {
        let local_loopback = state.dns4.first().is_some_and(|ip| ip.octets()[0] == 127 && ip.octets()[1] == 53);
        if local_loopback {
            return false;
        }
    }
    match profile.mode {
        ProfileMode::DnsOnly => {
            let v4_match = state.dns4_static
                && profile.dns4.primary.is_some_and(|d1| {
                    state.dns4.first() == Some(&d1)
                        && profile.dns4.secondary.is_none_or(|d2| state.dns4.get(1) == Some(&d2))
                });
            let v6_match = state.dns6_static
                && profile.dns6.primary.is_some_and(|d1| {
                    state.dns6.first() == Some(&d1)
                        && profile.dns6.secondary.is_none_or(|d2| state.dns6.get(1) == Some(&d2))
                });
            v4_match || v6_match
        }
        ProfileMode::StaticIpAndDns => {
            let v4_match = profile.ipv4.address.is_some_and(|ip| {
                state.ipv4 == Some(ip)
                    && profile.ipv4.gateway.is_none_or(|gw| state.gateway == Some(gw))
            });
            let v6_match = profile.ipv6.address.is_some_and(|ip| {
                state.ipv6 == Some(ip)
                    && profile.ipv6.gateway.is_none_or(|gw| state.gateway6 == Some(gw))
            });
            v4_match || v6_match
        }
    }
}

pub fn should_preserve_active_dns(
    applying: &NetworkProfile,
    target_adapter: &str,
    active_profiles: &[&NetworkProfile],
    default_active: Option<&str>,
) -> bool {
    if applying.mode != ProfileMode::StaticIpAndDns {
        return false;
    }
    active_profiles.iter().any(|p| {
        p.mode == ProfileMode::DnsOnly
            && resolve_target_adapter(&p.target, default_active) == Some(target_adapter)
    })
}

pub fn plan_profile_reset(
    resetting: &NetworkProfile,
    target_adapter: &str,
    active_profiles: &[&NetworkProfile],
    default_active: Option<&str>,
) -> ResetAction {
    let same_adapter_others = || {
        active_profiles.iter().copied().filter(|p| {
            p.name != resetting.name
                && resolve_target_adapter(&p.target, default_active) == Some(target_adapter)
        })
    };

    if resetting.mode == ProfileMode::DnsOnly {
        if let Some(static_p) = same_adapter_others().find(|p| {
            p.mode == ProfileMode::StaticIpAndDns && (!p.dns4.is_empty() || !p.dns6.is_empty())
        }) {
            return ResetAction::RevertDnsToProfile {
                dns4: static_p.dns4,
                dns6: static_p.dns6,
                source_name: static_p.name.clone(),
            };
        }
        return ResetAction::ResetDnsOnlyToDhcp;
    }

    let other_dns_active = same_adapter_others().any(|p| p.mode == ProfileMode::DnsOnly);
    if other_dns_active {
        ResetAction::ResetIpOnlyKeepDns
    } else {
        ResetAction::ResetAllToDhcp
    }
}