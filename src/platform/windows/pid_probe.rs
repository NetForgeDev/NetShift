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

pub fn find_tcp_listener_pids(port: u16) -> Vec<u32> {
    let mut size = 4096u32;
    let mut buf = vec![0u8; size as usize];
    let mut ret = unsafe { GetExtendedTcpTable(Some(buf.as_mut_ptr().cast()), &mut size, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_LISTENER, 0) };
    if ret == ERROR_INSUFFICIENT_BUFFER.0 {
        buf.resize(size as usize, 0);
        ret = unsafe { GetExtendedTcpTable(Some(buf.as_mut_ptr().cast()), &mut size, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_LISTENER, 0) };
    }
    if ret != NO_ERROR.0 { return Vec::new(); }
    let tbl = unsafe { &*buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>() };
    let rows = unsafe { std::slice::from_raw_parts(tbl.table.as_ptr(), tbl.dwNumEntries as usize) };
    rows.iter().filter(|r| u16::from_be(r.dwLocalPort as u16) == port).map(|r| r.dwOwningPid).collect()
}

pub fn sender_pid_for_peer(peer: SocketAddr) -> Option<u32> {
    if !peer.is_ipv4() { return None; }
    let port = peer.port();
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
        if let Some(r) = rows.iter().find(|r| u16::from_be(r.dwLocalPort as u16) == port) {
            return Some(r.dwOwningPid);
        }
    }
    let mut tsize = 8192u32;
    let mut tbuf = vec![0u8; tsize as usize];
    let mut tret = unsafe { GetExtendedTcpTable(Some(tbuf.as_mut_ptr().cast()), &mut tsize, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0) };
    if tret == ERROR_INSUFFICIENT_BUFFER.0 {
        tbuf.resize(tsize as usize, 0);
        tret = unsafe { GetExtendedTcpTable(Some(tbuf.as_mut_ptr().cast()), &mut tsize, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0) };
    }
    if tret == NO_ERROR.0 {
        let tbl = unsafe { &*tbuf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>() };
        let rows = unsafe { std::slice::from_raw_parts(tbl.table.as_ptr(), tbl.dwNumEntries as usize) };
        if let Some(r) = rows.iter().find(|r| u16::from_be(r.dwLocalPort as u16) == port && u16::from_be(r.dwRemotePort as u16) == 53) {
            return Some(r.dwOwningPid);
        }
    }
    None
}

pub fn is_vpn_or_proxy_pid(pid: u32, proxy_pids: &[u32]) -> bool {
    if proxy_pids.contains(&pid) { return true; }
    let Ok(h) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else { return false; };
    let mut buf = [0u16; 260];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len) }.is_ok();
    let _ = unsafe { CloseHandle(h) };
    if !ok { return false; }
    let path = String::from_utf16_lossy(&buf[..len as usize]).to_ascii_lowercase();
    ["throne", "sing-box", "xray", "v2ray", "clash", "mihomo", "nekoray", "nekobox", "hiddify"]
        .iter().any(|k| path.contains(k))
}