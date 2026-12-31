use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::dns_engine::server::ProxyPidGuard;
use crate::domain::profile::{DnsEndpoint, DnsEndpointKind};

use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_CLASS, TCP_TABLE_OWNER_PID_ALL,
    TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::PWSTR;

fn alloc_and_query_table(mut call: impl FnMut(*mut u8, &mut u32) -> u32) -> Vec<u32> {
    let mut size = 8192u32;
    let mut buf = vec![0u32; (size as usize).div_ceil(4)];
    let mut ret = call(buf.as_mut_ptr().cast(), &mut size);
    if ret == ERROR_INSUFFICIENT_BUFFER.0 {
        buf.resize((size as usize).div_ceil(4), 0);
        ret = call(buf.as_mut_ptr().cast(), &mut size);
    }
    if ret == NO_ERROR.0 { buf } else { Vec::new() }
}

unsafe fn bounded_table_rows<T>(buf: &[u32], rows_ptr: *const T, count: u32) -> &[T] {
    let base = buf.as_ptr() as usize;
    let offset = (rows_ptr as usize).saturating_sub(base);
    let avail = std::mem::size_of_val(buf).saturating_sub(offset);
    let max_rows = avail / std::mem::size_of::<T>().max(1);
    let len = (count as usize).min(max_rows);
    if len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(rows_ptr, len) }
    }
}

fn query_tcp_table(family: u32, class: TCP_TABLE_CLASS) -> Vec<u32> {
    alloc_and_query_table(|ptr, sz| unsafe {
        GetExtendedTcpTable(Some(ptr.cast()), sz, false, family, class, 0)
    })
}

fn query_udp_table(family: u32) -> Vec<u32> {
    alloc_and_query_table(|ptr, sz| unsafe {
        GetExtendedUdpTable(Some(ptr.cast()), sz, false, family, UDP_TABLE_OWNER_PID, 0)
    })
}

pub fn find_tcp_listener_pids(port: u16) -> Vec<u32> {
    let mut pids = Vec::new();

    let buf4 = query_tcp_table(AF_INET.0 as u32, TCP_TABLE_OWNER_PID_LISTENER);
    if std::mem::size_of_val(&buf4[..]) >= std::mem::size_of::<MIB_TCPTABLE_OWNER_PID>() {
        let tbl = unsafe { &*buf4.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>() };
        let rows = unsafe { bounded_table_rows(&buf4, tbl.table.as_ptr(), tbl.dwNumEntries) };
        for r in rows {
            if u16::from_be(r.dwLocalPort as u16) == port && !pids.contains(&r.dwOwningPid) {
                pids.push(r.dwOwningPid);
            }
        }
    }

    let buf6 = query_tcp_table(AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_LISTENER);
    if std::mem::size_of_val(&buf6[..]) >= std::mem::size_of::<MIB_TCP6TABLE_OWNER_PID>() {
        let tbl = unsafe { &*buf6.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>() };
        let rows = unsafe { bounded_table_rows(&buf6, tbl.table.as_ptr(), tbl.dwNumEntries) };
        for r in rows {
            if u16::from_be(r.dwLocalPort as u16) == port && !pids.contains(&r.dwOwningPid) {
                pids.push(r.dwOwningPid);
            }
        }
    }
    pids
}

pub fn sender_pid_for_peer(peer: SocketAddr, is_tcp: bool) -> Option<u32> {
    let port = peer.port();
    if peer.is_ipv4() {
        if !is_tcp {
            let buf = query_udp_table(AF_INET.0 as u32);
            if std::mem::size_of_val(&buf[..]) < std::mem::size_of::<MIB_UDPTABLE_OWNER_PID>() {
                return None;
            }
            let tbl = unsafe { &*buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>() };
            let rows = unsafe { bounded_table_rows(&buf, tbl.table.as_ptr(), tbl.dwNumEntries) };
            return rows
                .iter()
                .find(|r| u16::from_be(r.dwLocalPort as u16) == port)
                .map(|r| r.dwOwningPid);
        }
        let buf = query_tcp_table(AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL);
        if std::mem::size_of_val(&buf[..]) < std::mem::size_of::<MIB_TCPTABLE_OWNER_PID>() {
            return None;
        }
        let tbl = unsafe { &*buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>() };
        let rows = unsafe { bounded_table_rows(&buf, tbl.table.as_ptr(), tbl.dwNumEntries) };
        return rows
            .iter()
            .find(|r| {
                u16::from_be(r.dwLocalPort as u16) == port
                    && u16::from_be(r.dwRemotePort as u16) == 53
            })
            .map(|r| r.dwOwningPid);
    }

    if !is_tcp {
        let buf = query_udp_table(AF_INET6.0 as u32);
        if std::mem::size_of_val(&buf[..]) < std::mem::size_of::<MIB_UDP6TABLE_OWNER_PID>() {
            return None;
        }
        let tbl = unsafe { &*buf.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>() };
        let rows = unsafe { bounded_table_rows(&buf, tbl.table.as_ptr(), tbl.dwNumEntries) };
        return rows
            .iter()
            .find(|r| u16::from_be(r.dwLocalPort as u16) == port)
            .map(|r| r.dwOwningPid);
    }
    let buf = query_tcp_table(AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_ALL);
    if std::mem::size_of_val(&buf[..]) < std::mem::size_of::<MIB_TCP6TABLE_OWNER_PID>() {
        return None;
    }
    let tbl = unsafe { &*buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>() };
    let rows = unsafe { bounded_table_rows(&buf, tbl.table.as_ptr(), tbl.dwNumEntries) };
    rows.iter()
        .find(|r| {
            u16::from_be(r.dwLocalPort as u16) == port && u16::from_be(r.dwRemotePort as u16) == 53
        })
        .map(|r| r.dwOwningPid)
}

pub fn process_name_for_pid(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let mut buf = [0u16; 260];
    let mut len = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
    }
    .is_ok();
    let _ = unsafe { CloseHandle(h) };
    ok.then(|| {
        String::from_utf16_lossy(&buf[..len as usize])
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    })
}

pub fn is_vpn_or_proxy_pid(pid: u32, proxy_pids: &[u32]) -> bool {
    if proxy_pids.contains(&pid) {
        return true;
    }
    let Some(name) = process_name_for_pid(pid) else {
        return false;
    };
    [
        "throne", "sing-box", "xray", "v2ray", "clash", "mihomo", "nekoray", "nekobox", "hiddify",
        "v2rayn", "flclash",
    ]
    .iter()
    .any(|k| name.contains(k))
}

/// Windows PID-based loop guard preventing proxy/TUN DNS requests from re-entering Proxy upstreams.
pub struct WinProxyPidGuard {
    cache: Mutex<(Instant, Vec<u32>)>,
}

impl Default for WinProxyPidGuard {
    fn default() -> Self {
        Self {
            cache: Mutex::new((Instant::now() - Duration::from_secs(10), Vec::new())),
        }
    }
}

impl ProxyPidGuard for WinProxyPidGuard {
    fn is_proxy_sender(&self, peer: SocketAddr, is_tcp: bool, endpoints: &[DnsEndpoint]) -> bool {
        let Some(pid) = sender_pid_for_peer(peer, is_tcp) else {
            return false;
        };
        let cached_ports = if let Ok(mut g) = self.cache.lock() {
            if g.0.elapsed() > Duration::from_secs(3) {
                let mut pids = Vec::new();
                for ep in endpoints
                    .iter()
                    .filter(|e| e.enabled && e.kind == DnsEndpointKind::Proxy)
                {
                    if let Some(port) = ep
                        .target
                        .trim()
                        .rsplit(':')
                        .next()
                        .and_then(|s| s.trim_end_matches('/').parse::<u16>().ok())
                    {
                        pids.extend(find_tcp_listener_pids(port));
                    }
                }
                *g = (Instant::now(), pids);
            }
            g.1.clone()
        } else {
            Vec::new()
        };
        is_vpn_or_proxy_pid(pid, &cached_ports)
    }
}
