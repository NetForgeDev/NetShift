use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::Command;

use super::inspect::list_adapters_with_luids;
use crate::domain::matcher::is_local_engine_dns;
use crate::domain::profile::{DnsPair, NetworkProfile, ProfileMode, mask_to_cidr};
use crate::platform::{AdapterSnapshot, PlatformError};
use crate::storage::{clear_emergency_snapshot, load_emergency_snapshot};

fn run_cmd(prog: &str, args: &[&str]) -> Result<String, PlatformError> {
    let out = Command::new(prog).args(args).output()?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if stderr.to_ascii_lowercase().contains("permission")
        || stderr.to_ascii_lowercase().contains("not authorized")
    {
        return Err(PlatformError::ElevationRequired);
    }
    Err(PlatformError::CommandFailed {
        command: format!("{prog} {}", args.join(" ")),
        details: if !stderr.is_empty() { stderr } else { stdout },
    })
}

fn nm_connection_for_device(dev: &str) -> Option<String> {
    let out = Command::new("nmcli")
        .args(["-t", "-f", "NAME,DEVICE", "con", "show", "--active"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some((name, d)) = line.rsplit_once(':')
            && d.trim() == dev
        {
            return Some(name.to_string());
        }
    }
    None
}

pub fn apply_dns(
    adapter_name: &str,
    dns4: DnsPair<Ipv4Addr>,
    dns6: DnsPair<Ipv6Addr>,
) -> Result<(), PlatformError> {
    if let Some(conn) = nm_connection_for_device(adapter_name) {
        if !dns4.is_empty() {
            let list = dns4
                .servers()
                .into_iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(" ");
            run_cmd(
                "nmcli",
                &[
                    "con",
                    "mod",
                    &conn,
                    "ipv4.dns",
                    &list,
                    "ipv4.ignore-auto-dns",
                    "yes",
                ],
            )?;
        }
        if !dns6.is_empty() {
            let list = dns6
                .servers()
                .into_iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(" ");
            let _ = run_cmd(
                "nmcli",
                &[
                    "con",
                    "mod",
                    &conn,
                    "ipv6.dns",
                    &list,
                    "ipv6.ignore-auto-dns",
                    "yes",
                ],
            );
        }
        run_cmd("nmcli", &["con", "up", &conn])?;
        return Ok(());
    }

    // Fallback for systemd-resolved without NetworkManager
    let mut args = vec!["dns", adapter_name];
    let mut owned: Vec<String> = dns4.servers().into_iter().map(|i| i.to_string()).collect();
    owned.extend(dns6.servers().into_iter().map(|i| i.to_string()));
    for s in &owned {
        args.push(s.as_str());
    }
    run_cmd("resolvectl", &args)?;
    Ok(())
}

pub fn apply_profile(
    profile: &NetworkProfile,
    target_adapter: &str,
    skip_dns: bool,
) -> Result<(), PlatformError> {
    if profile.mode == ProfileMode::StaticIpAndDns {
        let conn = nm_connection_for_device(target_adapter)
            .ok_or_else(|| PlatformError::AdapterNotFound(target_adapter.into()))?;
        if let Some(ip4) = profile.ipv4.address {
            let cidr = profile
                .ipv4
                .subnet_mask
                .and_then(mask_to_cidr)
                .unwrap_or(24);
            let addr = format!("{ip4}/{cidr}");
            let gw = profile
                .ipv4
                .gateway
                .map_or_else(String::new, |g| g.to_string());
            run_cmd(
                "nmcli",
                &[
                    "con",
                    "mod",
                    &conn,
                    "ipv4.method",
                    "manual",
                    "ipv4.addresses",
                    &addr,
                    "ipv4.gateway",
                    &gw,
                ],
            )?;
        }
        if let Some(ip6) = profile.ipv6.address {
            let pfx = profile.ipv6.prefix_length.unwrap_or(64);
            let addr = format!("{ip6}/{pfx}");
            let gw = profile
                .ipv6
                .gateway
                .map_or_else(String::new, |g| g.to_string());
            let _ = run_cmd(
                "nmcli",
                &[
                    "con",
                    "mod",
                    &conn,
                    "ipv6.method",
                    "manual",
                    "ipv6.addresses",
                    &addr,
                    "ipv6.gateway",
                    &gw,
                ],
            );
        }
        run_cmd("nmcli", &["con", "up", &conn])?;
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
    if let Some(conn) = nm_connection_for_device(target_adapter) {
        if reset_dns {
            run_cmd(
                "nmcli",
                &[
                    "con",
                    "mod",
                    &conn,
                    "ipv4.dns",
                    "",
                    "ipv4.ignore-auto-dns",
                    "no",
                    "ipv6.dns",
                    "",
                    "ipv6.ignore-auto-dns",
                    "no",
                ],
            )?;
        }
        if reset_ip {
            run_cmd(
                "nmcli",
                &[
                    "con",
                    "mod",
                    &conn,
                    "ipv4.method",
                    "auto",
                    "ipv4.addresses",
                    "",
                    "ipv4.gateway",
                    "",
                    "ipv6.method",
                    "auto",
                ],
            )?;
        }
        run_cmd("nmcli", &["con", "up", &conn])?;
        return Ok(());
    }
    if reset_dns {
        let _ = run_cmd("resolvectl", &["revert", target_adapter]);
    }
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
    for info in list_adapters_with_luids()? {
        if let Some(conn) = nm_connection_for_device(&info.state.name) {
            let is_target = adapter.is_some_and(|n| n.eq_ignore_ascii_case(&info.state.name));
            let val = if is_target { "10" } else { "-1" };
            let _ = run_cmd("nmcli", &["con", "mod", &conn, "ipv4.route-metric", val]);
            let _ = run_cmd("nmcli", &["con", "up", &conn]);
        }
    }
    Ok(())
}

pub fn renew_dhcp_lease(target_adapter: &str) -> Result<(), PlatformError> {
    if let Some(conn) = nm_connection_for_device(target_adapter) {
        let _ = run_cmd("nmcli", &["con", "down", &conn]);
        run_cmd("nmcli", &["con", "up", &conn])?;
        return Ok(());
    }
    run_cmd("dhclient", &["-r", target_adapter])?;
    run_cmd("dhclient", &[target_adapter])?;
    Ok(())
}

pub fn flush_dns_cache() -> Result<(), PlatformError> {
    if run_cmd("resolvectl", &["flush-caches"]).is_ok() {
        return Ok(());
    }
    let _ = run_cmd("systemd-resolve", &["--flush-caches"]);
    Ok(())
}

pub fn set_lan_dns_firewall(allow: bool) {
    if allow {
        let _ = run_cmd("ufw", &["allow", "53/udp", "comment", "NetShift LAN DNS"]);
        let _ = run_cmd("ufw", &["allow", "53/tcp", "comment", "NetShift LAN DNS"]);
        let _ = run_cmd("firewall-cmd", &["--add-port=53/udp"]);
        let _ = run_cmd("firewall-cmd", &["--add-port=53/tcp"]);
    } else {
        let _ = run_cmd("ufw", &["delete", "allow", "53/udp"]);
        let _ = run_cmd("ufw", &["delete", "allow", "53/tcp"]);
        let _ = run_cmd("firewall-cmd", &["--remove-port=53/udp"]);
        let _ = run_cmd("firewall-cmd", &["--remove-port=53/tcp"]);
    }
}
