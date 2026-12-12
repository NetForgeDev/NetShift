use std::net::SocketAddr;

use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCPTABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::AF_INET;
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::PWSTR;

fn query_tcp_table(class: windows::Win32::NetworkManagement::IpHelper::TCP_TABLE_CLASS) -> Vec<u8> {
    let mut size = 8192u32;
    let mut buf = vec![0u8; size as usize];
    let mut ret = unsafe { GetExtendedTcpTable(Some(buf.as_mut_ptr().cast()), &mut size, false, AF_INET.0 as u32, class, 0) };
    if ret == ERROR_INSUFFICIENT_BUFFER.0 {
        buf.resize(size as usize, 0);
        ret = unsafe { GetExtendedTcpTable(Some(buf.as_mut_ptr().cast()), &mut size, false, AF_INET.0 as u32, class, 0) };
    }
    if ret == NO_ERROR.0 { buf } else { Vec::new() }
}

pub fn find_tcp_listener_pids(port: u16) -> Vec<u32> {
    let buf = query_tcp_table(TCP_TABLE_OWNER_PID_LISTENER);
    if buf.is_empty() { return Vec::new(); }
    let tbl = unsafe { &*buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>() };
    let rows = unsafe { std::slice::from_raw_parts(tbl.table.as_ptr(), tbl.dwNumEntries as usize) };
    rows.iter().filter(|r| u16::from_be(r.dwLocalPort as u16) == port).map(|r| r.dwOwningPid).collect()
}

pub fn sender_pid_for_peer(peer: SocketAddr, is_tcp: bool) -> Option<u32> {
    if !peer.is_ipv4() { return None; }
    let port = peer.port();
    if !is_tcp {
        let mut size = 8192u32;
        let mut buf = vec![0u8; size as usize];
        let mut ret = unsafe { GetExtendedUdpTable(Some(buf.as_mut_ptr().cast()), &mut size, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0) };
        if ret == ERROR_INSUFFICIENT_BUFFER.0 {
            buf.resize(size as usize, 0);
            ret = unsafe { GetExtendedUdpTable(Some(buf.as_mut_ptr().cast()), &mut size, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0) };
        }
        if ret == NO_ERROR.0 {
            let tbl = unsafe { &*buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>() };
            let rows = unsafe { std::slice::from_raw_parts(tbl.table.as_ptr(), tbl.dwNumEntries as usize) };
            return rows.iter().find(|r| u16::from_be(r.dwLocalPort as u16) == port).map(|r| r.dwOwningPid);
        }
        return None;
    }
    let tbuf = query_tcp_table(TCP_TABLE_OWNER_PID_ALL);
    if tbuf.is_empty() { return None; }
    let tbl = unsafe { &*tbuf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>() };
    let rows = unsafe { std::slice::from_raw_parts(tbl.table.as_ptr(), tbl.dwNumEntries as usize) };
    rows.iter().find(|r| u16::from_be(r.dwLocalPort as u16) == port && u16::from_be(r.dwRemotePort as u16) == 53).map(|r| r.dwOwningPid)
}

pub fn process_path_for_pid(pid: u32) -> Option<String> {
    if pid == 0 { return None; }
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let mut buf = [0u16; 260];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len) }.is_ok();
    let _ = unsafe { CloseHandle(h) };
    ok.then(|| String::from_utf16_lossy(&buf[..len as usize]).to_ascii_lowercase())
}

pub fn process_name_for_pid(pid: u32) -> Option<String> {
    process_path_for_pid(pid).and_then(|p| p.rsplit(['\\', '/']).next().map(str::to_string))
}

pub fn is_vpn_or_proxy_pid(pid: u32, proxy_pids: &[u32]) -> bool {
    if proxy_pids.contains(&pid) { return true; }
    let Some(name) = process_name_for_pid(pid) else { return false; };
    ["throne", "sing-box", "xray", "v2ray", "clash", "mihomo", "nekoray", "nekobox", "hiddify"]
        .iter().any(|k| name.contains(k))
}