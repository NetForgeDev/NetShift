use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;

use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, FreeLibrary, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6,
    DNS_SETTING_NAMESERVER, GetInterfaceInfo, GetIpInterfaceEntry, IP_INTERFACE_INFO,
    InitializeIpInterfaceEntry, IpReleaseAddress, IpRenewAddress, MIB_IPINTERFACE_ROW,
    SetInterfaceDnsSettings, SetIpInterfaceEntry,
};
use windows::Win32::Networking::WinSock::AF_INET;
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::core::{GUID, PCSTR, PCWSTR, PWSTR};

use super::inspect::{WinAdapterInfo, list_adapters_with_luids};
use crate::domain::matcher::{AdapterKind, classify_adapter, is_local_engine_dns};
use crate::domain::profile::{DnsEndpointKind, DnsPair, NetworkProfile, ProfileMode};
use crate::platform::{AdapterSnapshot, PlatformError};
use crate::storage::{clear_emergency_snapshot, load_emergency_snapshot};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn parse_guid(raw: &str) -> Option<GUID> {
    let hex: String = raw.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 32 {
        return None;
    }
    let d1 = u32::from_str_radix(&hex[0..8], 16).ok()?;
    let d2 = u16::from_str_radix(&hex[8..12], 16).ok()?;
    let d3 = u16::from_str_radix(&hex[12..16], 16).ok()?;
    let mut d4 = [0u8; 8];
    for (i, slot) in d4.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[16 + i * 2..18 + i * 2], 16).ok()?;
    }
    Some(GUID {
        data1: d1,
        data2: d2,
        data3: d3,
        data4: d4,
    })
}

fn find_adapter(name: &str) -> Result<WinAdapterInfo, PlatformError> {
    list_adapters_with_luids()?
        .into_iter()
        .find(|a| a.state.name.eq_ignore_ascii_case(name))
        .ok_or_else(|| PlatformError::AdapterNotFound(name.to_string()))
}

fn run_netsh(args: &[&str]) -> Result<(), PlatformError> {
    let out = Command::new("netsh")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Err(PlatformError::CommandFailed {
        command: format!("netsh {}", args.join(" ")),
        details: if !stderr.is_empty() { stderr } else { stdout },
    })
}

fn apply_dns_family(guid: GUID, servers: &[String], is_v6: bool) -> Result<(), PlatformError> {
    let joined = servers.join(",");
    let mut wide: Vec<u16> = joined.encode_utf16().chain(Some(0)).collect();
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(DNS_SETTING_NAMESERVER)
            | if is_v6 {
                u64::from(DNS_SETTING_IPV6)
            } else {
                0
            },
        NameServer: PWSTR(wide.as_mut_ptr()),
        ..Default::default()
    };
    let res = unsafe { SetInterfaceDnsSettings(guid, &settings) };
    if res != ERROR_SUCCESS {
        if res.0 == 5 {
            return Err(PlatformError::ElevationRequired);
        }
        return Err(PlatformError::Win32 {
            context: "SetInterfaceDnsSettings",
            code: res.0,
        });
    }
    Ok(())
}

pub fn apply_dns(
    adapter_name: &str,
    dns4: DnsPair<Ipv4Addr>,
    dns6: DnsPair<Ipv6Addr>,
) -> Result<(), PlatformError> {
    let info = find_adapter(adapter_name)?;
    let guid = parse_guid(&info.guid)
        .ok_or_else(|| PlatformError::AdapterNotFound(adapter_name.into()))?;
    if !dns4.is_empty() {
        let list: Vec<String> = dns4
            .servers()
            .into_iter()
            .map(|ip| ip.to_string())
            .collect();
        apply_dns_family(guid, &list, false)?;
    }
    if !dns6.is_empty() {
        let list: Vec<String> = dns6
            .servers()
            .into_iter()
            .map(|ip| ip.to_string())
            .collect();
        apply_dns_family(guid, &list, true)?;
    }
    Ok(())
}

pub fn apply_profile(
    profile: &NetworkProfile,
    target_adapter: &str,
    skip_dns: bool,
) -> Result<(), PlatformError> {
    if profile.mode == ProfileMode::StaticIpAndDns {
        let name_arg = format!("name={target_adapter}");
        if let Some(ip4) = profile.ipv4.address {
            let mask = profile
                .ipv4
                .subnet_mask
                .unwrap_or(Ipv4Addr::new(255, 255, 255, 0));
            let addr_arg = format!("address={ip4}");
            let mask_arg = format!("mask={mask}");
            let gw_arg = profile
                .ipv4
                .gateway
                .map_or_else(|| "gateway=none".into(), |g| format!("gateway={g}"));
            let mut args = vec![
                "interface",
                "ipv4",
                "set",
                "address",
                &name_arg,
                "source=static",
                &addr_arg,
                &mask_arg,
                &gw_arg,
            ];
            if profile.ipv4.gateway.is_some() {
                args.push("gwmetric=1");
            }
            run_netsh(&args)?;
        }
        if let Some(ip6) = profile.ipv6.address {
            let pfx = profile.ipv6.prefix_length.unwrap_or(64);
            let iface_arg = format!("interface={target_adapter}");
            let addr_arg = format!("address={ip6}/{pfx}");
            if run_netsh(&["interface", "ipv6", "set", "address", &iface_arg, &addr_arg]).is_err() {
                run_netsh(&["interface", "ipv6", "add", "address", &iface_arg, &addr_arg])?;
            }
            if let Some(gw6) = profile.ipv6.gateway {
                let hop_arg = format!("nexthop={gw6}");
                let _ = run_netsh(&[
                    "interface",
                    "ipv6",
                    "add",
                    "route",
                    "prefix=::/0",
                    &iface_arg,
                    &hop_arg,
                ]);
            }
        }
    }

    if !skip_dns {
        let doh_eps: Vec<_> = profile
            .enabled_dns()
            .filter(|e| e.kind == DnsEndpointKind::DoH)
            .collect();
        if !doh_eps.is_empty()
            && super::extras::supports_native_doh()
            && !profile.requires_local_engine(true)
        {
            let mut v4_list = Vec::new();
            let mut v6_list = Vec::new();
            let mut pairs = Vec::new();
            for ep in doh_eps {
                let url = ep.target.trim();
                let resolved_ip = ep.secondary.trim().parse::<IpAddr>().ok().or_else(|| {
                    let host = url.strip_prefix("https://")?.split(['/', ':']).next()?;
                    (host, 443).to_socket_addrs().ok()?.next().map(|a| a.ip())
                });
                if let Some(ip) = resolved_ip {
                    match ip {
                        IpAddr::V4(v4) if v4_list.len() < 2 => v4_list.push(v4),
                        IpAddr::V6(v6) if v6_list.len() < 2 => v6_list.push(v6),
                        _ => {}
                    }
                    pairs.push((ip, url.to_string()));
                }
            }
            let dns4 = DnsPair {
                primary: v4_list.first().copied(),
                secondary: v4_list.get(1).copied(),
            };
            let dns6 = DnsPair {
                primary: v6_list.first().copied(),
                secondary: v6_list.get(1).copied(),
            };
            apply_dns(target_adapter, dns4, dns6)?;
            let mut registered = false;
            for (ip, url) in pairs {
                let srv = format!("server={ip}");
                let tpl = format!("dohtemplate={url}");
                if run_netsh(&[
                    "dns",
                    "add",
                    "encryption",
                    &srv,
                    &tpl,
                    "autoupgrade=yes",
                    "udpfallback=no",
                ])
                .is_ok()
                {
                    registered = true;
                }
            }
            if !registered {
                return Err(PlatformError::CommandFailed {
                    command: "netsh dns add encryption".into(),
                    details: "Native DoH registration failed".into(),
                });
            }
            return Ok(());
        }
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

pub fn reset_adapter(
    target_adapter: &str,
    reset_ip: bool,
    reset_dns: bool,
) -> Result<(), PlatformError> {
    let info = find_adapter(target_adapter)?;
    let guid = parse_guid(&info.guid)
        .ok_or_else(|| PlatformError::AdapterNotFound(target_adapter.into()))?;
    if reset_dns {
        apply_dns_family(guid, &[], false)?;
        apply_dns_family(guid, &[], true)?;
    }
    if reset_ip {
        let name_arg = format!("name={target_adapter}");
        let iface_arg = format!("interface={target_adapter}");
        // Only invoke netsh ipv4 source=dhcp when adapter is currently static (netsh returns exit code 1 if already DHCP)
        if !info.state.dhcp_enabled {
            run_netsh(&[
                "interface",
                "ipv4",
                "set",
                "address",
                &name_arg,
                "source=dhcp",
            ])?;
        }
        let _ = run_netsh(&[
            "interface",
            "ipv6",
            "set",
            "address",
            &iface_arg,
            "source=dhcp",
        ]);
        let _ = run_netsh(&[
            "interface",
            "ipv6",
            "set",
            "interface",
            &iface_arg,
            "routerdiscovery=enabled",
        ]);
        let _ = run_netsh(&[
            "interface",
            "ipv6",
            "delete",
            "route",
            "prefix=::/0",
            &iface_arg,
        ]);
    }
    Ok(())
}

/// Manages Windows Defender Firewall rules allowing inbound LAN DNS (UDP/TCP 53, localsubnet only).
pub fn set_lan_dns_firewall(allow: bool) {
    let _ = run_netsh(&[
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        "name=NetShift LAN DNS (UDP 53)",
    ]);
    let _ = run_netsh(&[
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        "name=NetShift LAN DNS (TCP 53)",
    ]);
    if allow {
        let _ = run_netsh(&[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            "name=NetShift LAN DNS (UDP 53)",
            "dir=in",
            "action=allow",
            "protocol=UDP",
            "localport=53",
            "remoteip=localsubnet",
            "profile=private,domain",
        ]);
        let _ = run_netsh(&[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            "name=NetShift LAN DNS (TCP 53)",
            "dir=in",
            "action=allow",
            "protocol=TCP",
            "localport=53",
            "remoteip=localsubnet",
            "profile=private,domain",
        ]);
    }
}

pub fn restore_snapshot(snapshot: &AdapterSnapshot) -> Result<(), PlatformError> {
    let s = &snapshot.previous_state;
    let keep_v4_dns = s.dns4_static && !s.dns4.iter().copied().any(is_local_engine_dns);
    let keep_v6_dns = s.dns6_static && !s.dns6.iter().any(|ip| ip.is_loopback());
    reset_adapter(
        &snapshot.adapter_name,
        s.dhcp_enabled,
        !keep_v4_dns && !keep_v6_dns,
    )?;
    if !s.dhcp_enabled {
        let profile = NetworkProfile {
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
        apply_profile(&profile, &snapshot.adapter_name, true)?;
    }
    let info = find_adapter(&snapshot.adapter_name)?;
    let guid = parse_guid(&info.guid)
        .ok_or_else(|| PlatformError::AdapterNotFound(snapshot.adapter_name.clone()))?;
    if keep_v4_dns {
        let list: Vec<String> = s.dns4.iter().take(2).map(ToString::to_string).collect();
        apply_dns_family(guid, &list, false)?;
    } else {
        apply_dns_family(guid, &[], false)?;
    }
    if keep_v6_dns {
        let list: Vec<String> = s.dns6.iter().take(2).map(ToString::to_string).collect();
        apply_dns_family(guid, &list, true)?;
    } else {
        apply_dns_family(guid, &[], true)?;
    }
    Ok(())
}

pub fn set_default_internet_metric(adapter: Option<&str>) -> Result<(), PlatformError> {
    for info in list_adapters_with_luids()? {
        if matches!(
            classify_adapter(&info.state.name),
            AdapterKind::Vpn | AdapterKind::Virtual
        ) {
            continue;
        }
        let mut row = MIB_IPINTERFACE_ROW::default();
        unsafe { InitializeIpInterfaceEntry(&mut row) };
        row.Family = AF_INET;
        row.InterfaceLuid = info.luid;
        if unsafe { GetIpInterfaceEntry(&mut row) } != ERROR_SUCCESS {
            continue;
        }
        let is_target = adapter.is_some_and(|n| n.eq_ignore_ascii_case(&info.state.name));
        row.UseAutomaticMetric = !is_target;
        if is_target {
            row.Metric = 1;
        }
        let res = unsafe { SetIpInterfaceEntry(&mut row) };
        if is_target && res != ERROR_SUCCESS {
            if res.0 == 5 {
                return Err(PlatformError::ElevationRequired);
            }
            return Err(PlatformError::Win32 {
                context: "SetIpInterfaceEntry",
                code: res.0,
            });
        }
    }
    Ok(())
}

pub fn renew_dhcp_lease(target_adapter: &str) -> Result<(), PlatformError> {
    let info = find_adapter(target_adapter)?;
    let mut size = 4096u32;
    let mut buf = vec![0u32; (size as usize).div_ceil(4)];
    let mut ret = unsafe { GetInterfaceInfo(Some(buf.as_mut_ptr().cast()), &mut size) };
    if ret == ERROR_INSUFFICIENT_BUFFER.0 {
        buf.resize((size as usize).div_ceil(4), 0);
        ret = unsafe { GetInterfaceInfo(Some(buf.as_mut_ptr().cast()), &mut size) };
    }
    if ret != NO_ERROR.0 || (size as usize) < std::mem::size_of::<IP_INTERFACE_INFO>() {
        return Err(PlatformError::Win32 {
            context: "GetInterfaceInfo",
            code: ret,
        });
    }
    let table = unsafe { &*buf.as_ptr().cast::<IP_INTERFACE_INFO>() };
    let hdr_offset = (table.Adapter.as_ptr() as usize).saturating_sub(buf.as_ptr() as usize);
    let max_rows = (size as usize)
        .min(std::mem::size_of_val(&buf[..]))
        .saturating_sub(hdr_offset)
        / std::mem::size_of::<windows::Win32::NetworkManagement::IpHelper::IP_ADAPTER_INDEX_MAP>();
    let count = (table.NumAdapters.max(0) as usize).min(max_rows);
    let rows = unsafe { std::slice::from_raw_parts(table.Adapter.as_ptr(), count) };
    let row = rows
        .iter()
        .find(|r| r.Index == info.if_index)
        .ok_or_else(|| PlatformError::AdapterNotFound(target_adapter.into()))?;
    let _ = unsafe { IpReleaseAddress(row) };
    let renew_res = unsafe { IpRenewAddress(row) };
    if renew_res != NO_ERROR.0 {
        return Err(PlatformError::Win32 {
            context: "IpRenewAddress",
            code: renew_res,
        });
    }
    Ok(())
}

pub fn flush_dns_cache() -> Result<(), PlatformError> {
    let dll: Vec<u16> = "dnsapi.dll".encode_utf16().chain(Some(0)).collect();
    let hmod = unsafe { LoadLibraryW(PCWSTR(dll.as_ptr())) }.map_err(|e| PlatformError::Win32 {
        context: "LoadLibraryW(dnsapi.dll)",
        code: e.code().0 as u32,
    })?;
    let proc = unsafe { GetProcAddress(hmod, PCSTR(c"DnsFlushResolverCache".as_ptr().cast())) };
    let ok = proc.is_some_and(|f| {
        let func: unsafe extern "system" fn() -> i32 = unsafe { std::mem::transmute(f) };
        unsafe { func() != 0 }
    });
    let _ = unsafe { FreeLibrary(hmod) };
    if ok {
        Ok(())
    } else {
        Err(PlatformError::Win32 {
            context: "DnsFlushResolverCache",
            code: 0,
        })
    }
}
