use std::ffi::c_void;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Threading::{GetCurrentProcess, SetProcessWorkingSetSize};
use windows::Win32::NetworkManagement::WiFi::{
    WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST, WlanCloseHandle, WlanEnumInterfaces,
    WlanFreeMemory, WlanOpenHandle, WlanQueryInterface, wlan_interface_state_connected,
    wlan_intf_opcode_current_connection,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::PCWSTR;

use crate::platform::PlatformError;


pub fn current_wifi_ssid() -> Option<String> {
    let mut ver = 0u32;
    let mut client = HANDLE::default();
    if unsafe { WlanOpenHandle(2, None, &mut ver, &mut client) } != 0 {
        return None;
    }

    let mut list_ptr: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
    let mut ssid = None;
    if unsafe { WlanEnumInterfaces(client, None, &mut list_ptr) } == 0 && !list_ptr.is_null() {
        let list = unsafe { &*list_ptr };
        let ifaces = unsafe { std::slice::from_raw_parts(list.InterfaceInfo.as_ptr(), list.dwNumberOfItems as usize) };
        for iface in ifaces {
            if iface.isState != wlan_interface_state_connected {
                continue;
            }
            let mut size = 0u32;
            let mut data: *mut c_void = std::ptr::null_mut();
            if unsafe { WlanQueryInterface(client, &iface.InterfaceGuid, wlan_intf_opcode_current_connection, None, &mut size, &mut data, None) } == 0
                && !data.is_null()
            {
                let attr = unsafe { &*data.cast::<WLAN_CONNECTION_ATTRIBUTES>() };
                let raw = &attr.wlanAssociationAttributes.dot11Ssid;
                let len = (raw.uSSIDLength as usize).min(raw.ucSSID.len());
                if len > 0 {
                    ssid = Some(String::from_utf8_lossy(&raw.ucSSID[..len]).to_string());
                }
                unsafe { WlanFreeMemory(data) };
                if ssid.is_some() { break; }
            }
        }
        unsafe { WlanFreeMemory(list_ptr.cast()) };
    }
    let _ = unsafe { WlanCloseHandle(client, None) };
    ssid
}


pub fn open_url(url: &str) -> Result<(), PlatformError> {
    let op: Vec<u16> = "open".encode_utf16().chain(Some(0)).collect();
    let target: Vec<u16> = url.encode_utf16().chain(Some(0)).collect();
    let h = unsafe { ShellExecuteW(None, PCWSTR(op.as_ptr()), PCWSTR(target.as_ptr()), None, None, SW_SHOWNORMAL) };
    if (h.0 as isize) <= 32 {
        return Err(PlatformError::Win32 { context: "ShellExecuteW", code: h.0 as u32 });
    }
    Ok(())
}

pub fn relaunch_as_admin() -> Result<(), PlatformError> {
    let exe = std::env::current_exe()?;
    let verb: Vec<u16> = "runas".encode_utf16().chain(Some(0)).collect();
    let file: Vec<u16> = exe.to_string_lossy().encode_utf16().chain(Some(0)).collect();
    let h = unsafe { ShellExecuteW(None, PCWSTR(verb.as_ptr()), PCWSTR(file.as_ptr()), None, None, SW_SHOWNORMAL) };
    if (h.0 as isize) <= 32 {
        return Err(PlatformError::Win32 { context: "ShellExecuteW(runas)", code: h.0 as u32 });
    }
    Ok(())
}

pub fn trim_working_set() {
    let _ = unsafe { SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX) };
}