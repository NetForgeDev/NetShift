use std::collections::HashMap;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use windows::Win32::Foundation::{
    CloseHandle, ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE, NO_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GetAdaptersAddresses, GetBestInterfaceEx, GetIpInterfaceEntry,
    GetIpNetTable, IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_DHCP_ENABLED, InitializeIpInterfaceEntry,
    MIB_IPINTERFACE_ROW, MIB_IPNETTABLE,
};
use windows::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::PCWSTR;

use crate::domain::matcher::{AdapterKind, AdapterState, classify_adapter, is_virtual_or_tun_ip};
use crate::domain::profile::cidr_to_mask;
use crate::platform::PlatformError;

pub struct WinAdapterInfo {
    pub if_index: u32,
    pub luid: NET_LUID_LH,
    pub guid: String,
    pub state: AdapterState,
}

pub fn is_elevated() -> bool {
    let mut token = HANDLE::default();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION::default();
    let mut len = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
    }
    .is_ok();
    let _ = unsafe { CloseHandle(token) };
    ok && elevation.TokenIsElevated != 0
}

fn format_mac(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 6 || bytes.iter().all(|&b| b == 0) {
        return None;
    }
    Some(
        bytes[..6]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

fn read_arp_table() -> HashMap<(u32, Ipv4Addr), String> {
    let mut map = HashMap::new();
    let mut size = 8192u32;
    let mut buf = vec![0u32; (size as usize).div_ceil(4)];
    let mut ret = unsafe { GetIpNetTable(Some(buf.as_mut_ptr().cast()), &mut size, false) };
    if ret == ERROR_INSUFFICIENT_BUFFER.0 {
        buf.resize((size as usize).div_ceil(4), 0);
        ret = unsafe { GetIpNetTable(Some(buf.as_mut_ptr().cast()), &mut size, false) };
    }
    if ret != NO_ERROR.0 || (size as usize) < size_of::<MIB_IPNETTABLE>() {
        return map;
    }
    let tbl = unsafe { &*buf.as_ptr().cast::<MIB_IPNETTABLE>() };
    let hdr_offset = (tbl.table.as_ptr() as usize).saturating_sub(buf.as_ptr() as usize);
    let max_rows = (size as usize)
        .min(std::mem::size_of_val(&buf))
        .saturating_sub(hdr_offset)
        / std::mem::size_of_val(&tbl.table[0]);
    let row_count = (tbl.dwNumEntries as usize).min(max_rows);
    let rows = unsafe { std::slice::from_raw_parts(tbl.table.as_ptr(), row_count) };
    for row in rows {
        let len = (row.dwPhysAddrLen as usize).min(row.bPhysAddr.len());
        if let Some(mac) = format_mac(&row.bPhysAddr[..len]) {
            let ip = Ipv4Addr::from(row.dwAddr.to_ne_bytes());
            map.insert((row.dwIndex, ip), mac);
        }
    }
    map
}

fn sockaddr_to_ip(sa: *const SOCKADDR) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    let family = unsafe { (*sa).sa_family };
    if family == AF_INET {
        let s4 = unsafe { &*sa.cast::<SOCKADDR_IN>() };
        let addr = u32::from_be(unsafe { s4.sin_addr.S_un.S_addr });
        Some(IpAddr::V4(Ipv4Addr::from(addr)))
    } else if family == AF_INET6 {
        let s6 = unsafe { &*sa.cast::<SOCKADDR_IN6>() };
        Some(IpAddr::V6(Ipv6Addr::from(unsafe { s6.sin6_addr.u.Byte })))
    } else {
        None
    }
}

fn read_static_dns<T: FromStr>(service: &str, guid: &str) -> (bool, Vec<T>) {
    let subkey: Vec<u16> =
        format!(r"SYSTEM\CurrentControlSet\Services\{service}\Parameters\Interfaces\{guid}")
            .encode_utf16()
            .chain(Some(0))
            .collect();
    let val_name: Vec<u16> = "NameServer".encode_utf16().chain(Some(0)).collect();
    let mut bytes = 512u32;
    let mut buf = vec![0u16; 256];
    let err = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            PCWSTR(val_name.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut bytes),
        )
    };
    if err != ERROR_SUCCESS {
        return (false, Vec::new());
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let raw = String::from_utf16_lossy(&buf[..len]);
    let servers: Vec<T> = raw
        .split([',', ' '])
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    (!servers.is_empty(), servers)
}

pub fn list_adapters_with_luids() -> Result<Vec<WinAdapterInfo>, PlatformError> {
    let mut len = 16 * 1024u32;
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    let flags = GAA_FLAG_INCLUDE_GATEWAYS;
    let mut ret = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC.0 as u32,
            flags,
            None,
            Some(buf.as_mut_ptr().cast()),
            &mut len,
        )
    };
    if ret == ERROR_BUFFER_OVERFLOW.0 {
        buf.resize((len as usize).div_ceil(8), 0);
        ret = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr().cast()),
                &mut len,
            )
        };
    }
    if ret != ERROR_SUCCESS.0 {
        return Err(PlatformError::Win32 {
            context: "GetAdaptersAddresses",
            code: ret,
        });
    }
    if len == 0 {
        return Ok(Vec::new());
    }

    let arp_map = read_arp_table();
    let mut result = Vec::new();
    let mut ptr: *const IP_ADAPTER_ADDRESSES_LH = buf.as_ptr().cast();
    while !ptr.is_null() {
        let adp = unsafe { &*ptr };
        ptr = adp.Next;
        if adp.IfType == 24 {
            continue;
        }
        let name = unsafe { adp.FriendlyName.to_string() }.unwrap_or_default();
        let description = unsafe { adp.Description.to_string() }.unwrap_or_default();
        let guid = unsafe { adp.AdapterName.to_string() }.unwrap_or_default();
        if name.is_empty() {
            continue;
        }

        let if_index = unsafe { adp.Anonymous1.Anonymous.IfIndex };
        let mac_len = (adp.PhysicalAddressLength as usize).min(adp.PhysicalAddress.len());
        let mac_address = format_mac(&adp.PhysicalAddress[..mac_len]);

        let (dns4_static, static_v4) = read_static_dns::<Ipv4Addr>("Tcpip", &guid);
        let (dns6_static, static_v6) = read_static_dns::<Ipv6Addr>("Tcpip6", &guid);
        let mut state = AdapterState {
            name,
            description,
            is_up: adp.OperStatus == IfOperStatusUp,
            dhcp_enabled: (unsafe { adp.Anonymous2.Flags } & IP_ADAPTER_DHCP_ENABLED) != 0,
            mac_address,
            dns4_static,
            dns6_static,
            link_speed_mbps: (adp.ReceiveLinkSpeed > 0 && adp.ReceiveLinkSpeed != u64::MAX)
                .then_some(adp.ReceiveLinkSpeed / 1_000_000),
            ..Default::default()
        };

        let mut u = adp.FirstUnicastAddress;
        while !u.is_null() {
            let item = unsafe { &*u };
            u = item.Next;
            match sockaddr_to_ip(item.Address.lpSockaddr) {
                Some(IpAddr::V4(v4)) if state.ipv4.is_none() && !is_virtual_or_tun_ip(v4) => {
                    state.ipv4 = Some(v4);
                    state.subnet_mask = cidr_to_mask(item.OnLinkPrefixLength);
                }
                Some(IpAddr::V6(v6))
                    if state.ipv6.is_none() && (v6.segments()[0] & 0xffc0) != 0xfe80 =>
                {
                    state.ipv6 = Some(v6);
                    state.prefix6 = Some(item.OnLinkPrefixLength);
                }
                _ => {}
            }
        }

        let mut g = adp.FirstGatewayAddress;
        while !g.is_null() {
            let item = unsafe { &*g };
            g = item.Next;
            match sockaddr_to_ip(item.Address.lpSockaddr) {
                Some(IpAddr::V4(v4)) if state.gateway.is_none() && !v4.is_unspecified() => {
                    state.gateway = Some(v4);
                    state.gateway_mac = arp_map.get(&(if_index, v4)).cloned();
                }
                Some(IpAddr::V6(v6)) if state.gateway6.is_none() && !v6.is_unspecified() => {
                    state.gateway6 = Some(v6);
                }
                _ => {}
            }
        }

        let mut d = adp.FirstDnsServerAddress;
        while !d.is_null() {
            let item = unsafe { &*d };
            d = item.Next;
            match sockaddr_to_ip(item.Address.lpSockaddr) {
                Some(IpAddr::V4(v4)) => state.dns4.push(v4),
                Some(IpAddr::V6(v6)) if v6.segments()[0] != 0xfec0 => state.dns6.push(v6),
                _ => {}
            }
        }
        if dns4_static && state.dns4.is_empty() {
            state.dns4 = static_v4;
        }
        if dns6_static && state.dns6.is_empty() {
            state.dns6 = static_v6;
        }

        let mut row = MIB_IPINTERFACE_ROW::default();
        unsafe { InitializeIpInterfaceEntry(&mut row) };
        row.Family = AF_INET;
        row.InterfaceLuid = adp.Luid;
        if unsafe { GetIpInterfaceEntry(&mut row) } == ERROR_SUCCESS {
            state.metric = Some(row.Metric);
            state.automatic_metric = row.UseAutomaticMetric;
        }

        result.push(WinAdapterInfo {
            if_index,
            luid: adp.Luid,
            guid,
            state,
        });
    }
    Ok(result)
}

pub fn default_active_from(adapters: &[WinAdapterInfo]) -> Option<String> {
    let mut dst = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: 80u16.to_be(),
        ..Default::default()
    };
    dst.sin_addr.S_un.S_addr = u32::from_ne_bytes(Ipv4Addr::new(8, 8, 8, 8).octets());
    let mut best_idx = 0u32;
    if unsafe { GetBestInterfaceEx((&dst as *const SOCKADDR_IN).cast(), &mut best_idx) }
        == ERROR_SUCCESS.0
        && let Some(found) = adapters.iter().find(|a| a.if_index == best_idx)
    {
        let kind = classify_adapter(&found.state.name);
        let tun_ip = found.state.ipv4.is_some_and(is_virtual_or_tun_ip);
        if !matches!(kind, AdapterKind::Vpn | AdapterKind::Virtual) && !tun_ip {
            return Some(found.state.name.clone());
        }
    }
    let physical = adapters.iter().find(|a| {
        a.state.is_up
            && !matches!(
                classify_adapter(&a.state.name),
                AdapterKind::Vpn | AdapterKind::Virtual
            )
            && a.state.ipv4.is_some_and(|ip| !is_virtual_or_tun_ip(ip))
    });
    physical
        .or_else(|| adapters.first())
        .map(|a| a.state.name.clone())
}

pub fn default_active_adapter() -> Result<Option<String>, PlatformError> {
    let adapters = list_adapters_with_luids()?;
    Ok(default_active_from(&adapters))
}
