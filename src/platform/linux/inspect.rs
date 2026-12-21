use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;

use serde::Deserialize;

use crate::domain::matcher::{AdapterKind, AdapterState, classify_adapter, is_virtual_or_tun_ip};
use crate::domain::profile::{cidr_to_mask, normalize_mac};
use crate::platform::PlatformError;

pub struct LinuxAdapterInfo {
    pub state: AdapterState,
}

unsafe extern "C" {
    fn geteuid() -> u32;
}

pub fn is_elevated() -> bool {
    unsafe { geteuid() == 0 }
}

#[derive(Deserialize)]
struct IpAddrIface {
    ifname: String,
    #[serde(default)]
    operstate: String,
    #[serde(default)]
    address: String,
    #[serde(default)]
    addr_info: Vec<IpAddrItem>,
}

#[derive(Deserialize)]
struct IpAddrItem {
    family: String,
    local: String,
    prefixlen: u8,
    #[serde(default)]
    dynamic: bool,
}

#[derive(Deserialize)]
struct IpRouteEntry {
    #[serde(default)]
    dst: String,
    #[serde(default)]
    gateway: String,
    #[serde(default)]
    dev: String,
    #[serde(default)]
    metric: Option<u32>,
}

#[derive(Deserialize)]
struct IpNeighEntry {
    #[serde(default)]
    dst: String,
    #[serde(default)]
    dev: String,
    #[serde(default)]
    lladdr: String,
}

fn read_resolv_conf_dns() -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    if let Ok(raw) = fs::read_to_string("/etc/resolv.conf") {
        for line in raw.lines() {
            let clean = line.split('#').next().unwrap_or("").trim();
            if let Some(rest) = clean.strip_prefix("nameserver")
                && let Ok(ip) = rest.trim().parse::<IpAddr>()
            {
                match ip {
                    IpAddr::V4(a) if !v4.contains(&a) => v4.push(a),
                    IpAddr::V6(a) if !v6.contains(&a) => v6.push(a),
                    _ => {}
                }
            }
        }
    }
    (v4, v6)
}

fn read_nmcli_dns(dev: &str) -> (bool, Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
    let Ok(out) = Command::new("nmcli")
        .args(["-t", "-f", "IP4.DNS,IP6.DNS", "device", "show", dev])
        .output()
    else {
        return (false, Vec::new(), Vec::new());
    };
    if !out.status.success() {
        return (false, Vec::new(), Vec::new());
    }
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let txt = String::from_utf8_lossy(&out.stdout);
    for line in txt.lines() {
        if let Some((_, val)) = line.split_once(':')
            && let Ok(ip) = val.trim().parse::<IpAddr>()
        {
            match ip {
                IpAddr::V4(a) if !v4.contains(&a) => v4.push(a),
                IpAddr::V6(a) if !v6.contains(&a) => v6.push(a),
                _ => {}
            }
        }
    }
    (!v4.is_empty() || !v6.is_empty(), v4, v6)
}

pub fn list_adapters_with_luids() -> Result<Vec<LinuxAdapterInfo>, PlatformError> {
    let addr_out = Command::new("ip").args(["-j", "addr", "show"]).output()?;
    let ifaces: Vec<IpAddrIface> = serde_json::from_slice(&addr_out.stdout).unwrap_or_default();

    let r4_out = Command::new("ip")
        .args(["-j", "-4", "route", "show", "default"])
        .output()
        .ok();
    let routes4: Vec<IpRouteEntry> = r4_out
        .and_then(|o| serde_json::from_slice(&o.stdout).ok())
        .unwrap_or_default();

    let r6_out = Command::new("ip")
        .args(["-j", "-6", "route", "show", "default"])
        .output()
        .ok();
    let routes6: Vec<IpRouteEntry> = r6_out
        .and_then(|o| serde_json::from_slice(&o.stdout).ok())
        .unwrap_or_default();

    let neigh_out = Command::new("ip")
        .args(["-j", "neigh", "show"])
        .output()
        .ok();
    let neighs: Vec<IpNeighEntry> = neigh_out
        .and_then(|o| serde_json::from_slice(&o.stdout).ok())
        .unwrap_or_default();
    let mut arp_map: HashMap<(String, String), String> = HashMap::new();
    for n in neighs {
        if !n.lladdr.is_empty() {
            arp_map.insert((n.dev, n.dst), normalize_mac(&n.lladdr));
        }
    }

    let (fallback_dns4, fallback_dns6) = read_resolv_conf_dns();
    let mut out = Vec::new();
    for iface in ifaces {
        if iface.ifname == "lo" {
            continue;
        }
        let is_up = iface.operstate.eq_ignore_ascii_case("up");
        let speed = fs::read_to_string(format!("/sys/class/net/{}/speed", iface.ifname))
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .filter(|&v| v > 0)
            .map(|v| v as u64);

        let mut ipv4 = None;
        let mut subnet_mask = None;
        let mut ipv6 = None;
        let mut prefix6 = None;
        let mut dhcp_enabled = true;

        for a in &iface.addr_info {
            if a.family == "inet"
                && ipv4.is_none()
                && let Ok(v4) = a.local.parse::<Ipv4Addr>()
                && !is_virtual_or_tun_ip(v4)
            {
                ipv4 = Some(v4);
                subnet_mask = cidr_to_mask(a.prefixlen);
                dhcp_enabled = a.dynamic;
            } else if a.family == "inet6"
                && ipv6.is_none()
                && let Ok(v6) = a.local.parse::<Ipv6Addr>()
                && (v6.segments()[0] & 0xffc0) != 0xfe80
            {
                ipv6 = Some(v6);
                prefix6 = Some(a.prefixlen);
            }
        }

        let r4 = routes4
            .iter()
            .find(|r| r.dev == iface.ifname && (r.dst == "default" || r.dst.is_empty()));
        let gateway = r4.and_then(|r| r.gateway.parse::<Ipv4Addr>().ok());
        let metric = r4.and_then(|r| r.metric);
        let gateway_mac = gateway.and_then(|gw| {
            arp_map
                .get(&(iface.ifname.clone(), gw.to_string()))
                .cloned()
        });

        let gateway6 = routes6
            .iter()
            .find(|r| r.dev == iface.ifname)
            .and_then(|r| r.gateway.parse::<Ipv6Addr>().ok());

        let (has_nm_dns, mut dns4, mut dns6) = read_nmcli_dns(&iface.ifname);
        if !has_nm_dns && r4.is_some() {
            dns4 = fallback_dns4.clone();
            dns6 = fallback_dns6.clone();
        }

        let mac_address = (!iface.address.is_empty() && iface.address != "00:00:00:00:00:00")
            .then(|| normalize_mac(&iface.address));

        out.push(LinuxAdapterInfo {
            state: AdapterState {
                name: iface.ifname.clone(),
                description: format!("Linux Interface ({})", iface.ifname),
                is_up,
                dhcp_enabled,
                mac_address,
                ipv4,
                subnet_mask,
                gateway,
                gateway_mac,
                dns4_static: !dns4.is_empty(),
                dns4,
                ipv6,
                prefix6,
                gateway6,
                dns6_static: !dns6.is_empty(),
                dns6,
                link_speed_mbps: speed,
                metric,
                automatic_metric: metric.is_none_or(|m| m != 10),
            },
        });
    }
    Ok(out)
}

pub fn default_active_from(adapters: &[LinuxAdapterInfo]) -> Option<String> {
    let phys = adapters.iter().find(|a| {
        a.state.is_up
            && a.state.gateway.is_some()
            && !matches!(
                classify_adapter(&a.state.name),
                AdapterKind::Vpn | AdapterKind::Virtual
            )
    });
    phys.or_else(|| adapters.iter().find(|a| a.state.is_up))
        .or_else(|| adapters.first())
        .map(|a| a.state.name.clone())
}

pub fn default_active_adapter() -> Result<Option<String>, PlatformError> {
    let adapters = list_adapters_with_luids()?;
    Ok(default_active_from(&adapters))
}
