use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;

use crate::domain::matcher::{AdapterKind, AdapterState, classify_adapter, is_virtual_or_tun_ip};
use crate::domain::profile::normalize_mac;
use crate::platform::PlatformError;

pub struct MacAdapterInfo {
    pub device: String,
    pub state: AdapterState,
}

unsafe extern "C" {
    fn geteuid() -> u32;
}

pub fn is_elevated() -> bool {
    unsafe { geteuid() == 0 }
}

fn run_str(prog: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(prog).args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).to_string())
}

fn list_hardware_services() -> Vec<(String, String)> {
    let Some(raw) = run_str("networksetup", &["-listallhardwareports"]) else {
        return Vec::new();
    };
    let mut services = Vec::new();
    let mut cur_port: Option<String> = None;
    for line in raw.lines() {
        let t = line.trim();
        if let Some(port) = t.strip_prefix("Hardware Port:") {
            cur_port = Some(port.trim().to_string());
        } else if let Some(dev) = t.strip_prefix("Device:")
            && let Some(p) = cur_port.take()
        {
            let d = dev.trim().to_string();
            if !p.is_empty() && !d.is_empty() {
                services.push((p, d));
            }
        }
    }
    services
}

fn default_route_device() -> Option<String> {
    let raw = run_str("route", &["-n", "get", "default"])?;
    for line in raw.lines() {
        if let Some(dev) = line.trim().strip_prefix("interface:") {
            return Some(dev.trim().to_string());
        }
    }
    None
}

fn arp_mac_for_ip(ip: Ipv4Addr) -> Option<String> {
    let raw = run_str("arp", &["-n", &ip.to_string()])?;
    for tok in raw.split_whitespace() {
        let colons = tok.chars().filter(|&c| c == ':').count();
        if colons == 5 {
            // Zero-pad macOS single-digit hex octets like 0:1a:2b:...
            let padded: String = tok
                .split(':')
                .map(|part| {
                    if part.len() == 1 {
                        format!("0{part}")
                    } else {
                        part.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join(":");
            return Some(normalize_mac(&padded));
        }
    }
    None
}

fn parse_ifconfig(
    dev: &str,
) -> (
    bool,
    Option<String>,
    Option<Ipv6Addr>,
    Option<u8>,
    Option<u64>,
) {
    let Some(raw) = run_str("ifconfig", &[dev]) else {
        return (false, None, None, None, None);
    };
    let mut is_up = false;
    let mut mac = None;
    let mut ipv6 = None;
    let mut prefix6 = None;
    let mut speed = None;

    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with("status:") {
            is_up = t.contains("active");
        } else if let Some(m) = t.strip_prefix("ether ") {
            mac = Some(normalize_mac(m.trim()));
        } else if let Some(rest) = t.strip_prefix("inet6 ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if let Some(addr_raw) = parts.first() {
                let clean = addr_raw.split('%').next().unwrap_or("");
                if ipv6.is_none()
                    && let Ok(v6) = clean.parse::<Ipv6Addr>()
                    && (v6.segments()[0] & 0xffc0) != 0xfe80
                {
                    ipv6 = Some(v6);
                    if let Some(idx) = parts.iter().position(|&x| x == "prefixlen")
                        && let Some(plen) = parts.get(idx + 1).and_then(|s| s.parse::<u8>().ok())
                    {
                        prefix6 = Some(plen);
                    }
                }
            }
        } else if t.starts_with("media:") {
            if t.contains("1000baseT") || t.contains("1000Base") {
                speed = Some(1000);
            } else if t.contains("2500Base") {
                speed = Some(2500);
            } else if t.contains("10Gbase") {
                speed = Some(10_000);
            } else if t.contains("100baseTX") {
                speed = Some(100);
            }
        }
    }
    (is_up, mac, ipv6, prefix6, speed)
}

pub fn device_for_service(service_name: &str) -> Option<String> {
    list_hardware_services()
        .into_iter()
        .find(|(srv, _)| srv.eq_ignore_ascii_case(service_name))
        .map(|(_, dev)| dev)
}

pub fn list_adapters_with_luids() -> Result<Vec<MacAdapterInfo>, PlatformError> {
    let services = list_hardware_services();
    let def_dev = default_route_device();
    let mut result = Vec::new();

    for (idx, (service, dev)) in services.into_iter().enumerate() {
        let (is_up, mac_address, ipv6, prefix6, link_speed_mbps) = parse_ifconfig(&dev);
        let mut dhcp_enabled = true;
        let mut ipv4 = None;
        let mut subnet_mask = None;
        let mut gateway = None;

        if let Some(info) = run_str("networksetup", &["-getinfo", &service]) {
            for line in info.lines() {
                let t = line.trim();
                if t.starts_with("Manual Configuration") {
                    dhcp_enabled = false;
                } else if let Some(val) = t.strip_prefix("IP address:")
                    && let Ok(v4) = val.trim().parse::<Ipv4Addr>()
                    && !is_virtual_or_tun_ip(v4)
                {
                    ipv4 = Some(v4);
                } else if let Some(val) = t.strip_prefix("Subnet mask:")
                    && let Ok(m) = val.trim().parse::<Ipv4Addr>()
                {
                    subnet_mask = Some(m);
                } else if let Some(val) = t.strip_prefix("Router:")
                    && let Ok(gw) = val.trim().parse::<Ipv4Addr>()
                {
                    gateway = Some(gw);
                }
            }
        }

        let mut dns4 = Vec::new();
        let mut dns6 = Vec::new();
        let mut dns_static = false;
        if let Some(dns_raw) = run_str("networksetup", &["-getdnsservers", &service])
            && !dns_raw.contains("aren't any DNS")
        {
            for line in dns_raw.lines() {
                if let Ok(ip) = line.trim().parse::<IpAddr>() {
                    dns_static = true;
                    match ip {
                        IpAddr::V4(v4) => dns4.push(v4),
                        IpAddr::V6(v6) => dns6.push(v6),
                    }
                }
            }
        }

        let gateway_mac = gateway.and_then(arp_mac_for_ip);
        let is_primary = def_dev.as_deref() == Some(dev.as_str()) && idx == 0;

        result.push(MacAdapterInfo {
            device: dev.clone(),
            state: AdapterState {
                name: service,
                description: format!("macOS Network Service ({dev})"),
                is_up,
                dhcp_enabled,
                mac_address,
                ipv4,
                subnet_mask,
                gateway,
                gateway_mac,
                dns4_static: dns_static && !dns4.is_empty(),
                dns4,
                ipv6,
                prefix6,
                gateway6: None,
                dns6_static: dns_static && !dns6.is_empty(),
                dns6,
                link_speed_mbps,
                metric: Some((idx + 1) as u32),
                automatic_metric: !is_primary,
            },
        });
    }
    Ok(result)
}

pub fn default_active_from(adapters: &[MacAdapterInfo]) -> Option<String> {
    if let Some(def_dev) = default_route_device()
        && let Some(found) = adapters.iter().find(|a| a.device == def_dev)
    {
        return Some(found.state.name.clone());
    }
    let phys = adapters.iter().find(|a| {
        a.state.is_up
            && a.state.ipv4.is_some()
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
