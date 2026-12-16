use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::Command;

use crate::domain::matcher::is_local_engine_dns;
use crate::domain::profile::{DnsPair, NetworkProfile, ProfileMode};
use crate::platform::{AdapterSnapshot, PlatformError};
use crate::storage::{clear_emergency_snapshot, load_emergency_snapshot};
use super::inspect::{device_for_service, list_adapters_with_luids};

fn run_cmd(prog: &str, args: &[&str]) -> Result<String, PlatformError> {
    let out = Command::new(prog).args(args).output()?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if stderr.to_ascii_lowercase().contains("privilege")
        || stderr.to_ascii_lowercase().contains("permission")
    {
        return Err(PlatformError::ElevationRequired);
    }
    Err(PlatformError::CommandFailed {
        command: format!("{prog} {}", args.join(" ")),
        details: if !stderr.is_empty() { stderr } else { stdout },
    })
}

/// macOS only enables 127.0.0.1 on `lo0` by default; bind an alias for 127.53.53.x before starting LocalDnsServer.
pub fn ensure_loopback_alias(ip: Ipv4Addr) {
    if ip != Ipv4Addr::LOCALHOST {
        let _ = run_cmd("ifconfig", &["lo0", "alias", &ip.to_string(), "up"]);
    }
}

pub fn apply_dns(
    adapter_name: &str,
    dns4: DnsPair<Ipv4Addr>,
    dns6: DnsPair<Ipv6Addr>,
) -> Result<(), PlatformError> {
    let mut servers: Vec<String> = dns4.servers().into_iter().map(|i| i.to_string()).collect();
    servers.extend(dns6.servers().into_iter().map(|i| i.to_string()));

    let mut args: Vec<&str> = vec!["-setdnsservers", adapter_name];
    if servers.is_empty() {
        args.push("Empty");
    } else {
        for s in &servers {
            args.push(s.as_str());
        }
    }
    run_cmd("networksetup", &args)?;
    let _ = flush_dns_cache();
    Ok(())
}

pub fn apply_profile(
    profile: &NetworkProfile,
    target_adapter: &str,
    skip_dns: bool,
) -> Result<(), PlatformError> {
    if profile.mode == ProfileMode::StaticIpAndDns {
        if let Some(ip4) = profile.ipv4.address {
            let mask = profile
                .ipv4
                .subnet_mask
                .unwrap_or(Ipv4Addr::new(255, 255, 255, 0))
                .to_string();
            let gw = profile
                .ipv4
                .gateway
                .map_or_else(String::new, |g| g.to_string());
            run_cmd(
                "networksetup",
                &["-setmanual", target_adapter, &ip4.to_string(), &mask, &gw],
            )?;
        }
        if let Some(ip6) = profile.ipv6.address {
            let pfx = profile.ipv6.prefix_length.unwrap_or(64).to_string();
            let gw = profile
                .ipv6
                .gateway
                .map_or_else(|| "none".into(), |g| g.to_string());
            let _ = run_cmd(
                "networksetup",
                &[
                    "-setv6manual",
                    target_adapter,
                    &ip6.to_string(),
                    &pfx,
                    &gw,
                ],
            );
        }
    }
    if !skip_dns {
        apply_dns(target_adapter, profile.plain_dns4(), profile.plain_dns6())?;
    }
    Ok(())
}

pub fn apply_local_dns_redirect(
    target_adapter: &str,
    local_v4: Ipv4Addr,
    local_v6: Option<Ipv6Addr>,
) -> Result<(), PlatformError> {
    ensure_loopback_alias(local_v4);
    apply_dns(
        target_adapter,
        DnsPair {
            primary: Some(local_v4),
            secondary: None,
        },
        DnsPair {
            primary: local_v6,
            secondary: None,
        },
    )
}

pub fn reset_adapter(
    target_adapter: &str,
    reset_ip: bool,
    reset_dns: bool,
) -> Result<(), PlatformError> {
    if reset_dns {
        run_cmd("networksetup", &["-setdnsservers", target_adapter, "Empty"])?;
    }
    if reset_ip {
        run_cmd("networksetup", &["-setdhcp", target_adapter])?;
        let _ = run_cmd("networksetup", &["-setv6automatic", target_adapter]);
    }
    let _ = flush_dns_cache();
    Ok(())
}

pub fn reset_dangling_local_dns(recorded_adapter: Option<&str>) {
    if let Ok(adapters) = list_adapters_with_luids() {
        for adp in adapters {
            let has_local = adp.state.dns4.iter().copied().any(is_local_engine_dns);
            let is_rec = recorded_adapter.is_some_and(|n| n.eq_ignore_ascii_case(&adp.state.name));
            if has_local || is_rec {
                let _ = reset_adapter(&adp.state.name, false, true);
            }
        }
    }
}

pub fn restore_emergency_or_reset(config_path: &Path, recorded_adapter: Option<&str>) {
    if let Some(em) = load_emergency_snapshot(config_path) {
        let snap = AdapterSnapshot {
            adapter_name: em.adapter_name,
            previous_state: em.previous_state,
        };
        let _ = restore_snapshot(&snap);
        clear_emergency_snapshot(config_path);
    }
    reset_dangling_local_dns(recorded_adapter);
}

pub fn restore_snapshot(snapshot: &AdapterSnapshot) -> Result<(), PlatformError> {
    let s = &snapshot.previous_state;
    let keep_v4 = s.dns4_static && !s.dns4.iter().copied().any(is_local_engine_dns);
    let keep_v6 = s.dns6_static && !s.dns6.iter().any(|ip| ip.is_loopback());
    reset_adapter(&snapshot.adapter_name, s.dhcp_enabled, !keep_v4 && !keep_v6)?;
    if !s.dhcp_enabled {
        let p = NetworkProfile {
            name: "__snapshot".into(),
            mode: ProfileMode::StaticIpAndDns,
            ipv4: crate::domain::profile::IpV4Config {
                address: s.ipv4,
                subnet_mask: s.subnet_mask,
                gateway: s.gateway,
            },
            ipv6: crate::domain::profile::IpV6Config {
                address: s.ipv6,
                prefix_length: s.prefix6,
                gateway: s.gateway6,
            },
            ..Default::default()
        };
        apply_profile(&p, &snapshot.adapter_name, true)?;
    }
    if keep_v4 || keep_v6 {
        let d4 = if keep_v4 {
            DnsPair {
                primary: s.dns4.first().copied(),
                secondary: s.dns4.get(1).copied(),
            }
        } else {
            DnsPair::default()
        };
        let d6 = if keep_v6 {
            DnsPair {
                primary: s.dns6.first().copied(),
                secondary: s.dns6.get(1).copied(),
            }
        } else {
            DnsPair::default()
        };
        apply_dns(&snapshot.adapter_name, d4, d6)?;
    }
    Ok(())
}

pub fn set_default_internet_metric(adapter: Option<&str>) -> Result<(), PlatformError> {
    let Some(target) = adapter else {
        return Ok(());
    };
    let all = list_adapters_with_luids()?;
    let mut order: Vec<String> = vec![target.to_string()];
    for a in all {
        if !a.state.name.eq_ignore_ascii_case(target) {
            order.push(a.state.name);
        }
    }
    let mut args = vec!["-ordernetworkservices"];
    for name in &order {
        args.push(name.as_str());
    }
    run_cmd("networksetup", &args)?;
    Ok(())
}

pub fn renew_dhcp_lease(target_adapter: &str) -> Result<(), PlatformError> {
    if let Some(dev) = device_for_service(target_adapter) {
        let _ = run_cmd("ipconfig", &["set", &dev, "DHCP"]);
        return Ok(());
    }
    run_cmd("networksetup", &["-setdhcp", target_adapter])?;
    Ok(())
}

pub fn flush_dns_cache() -> Result<(), PlatformError> {
    let _ = run_cmd("dscacheutil", &["-flushcache"]);
    let _ = run_cmd("killall", &["-HUP", "mDNSResponder"]);
    Ok(())
}

pub fn set_lan_dns_firewall(_allow: bool) {}