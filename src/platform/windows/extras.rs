use std::ffi::c_void;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::OnceLock;

use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows::Win32::NetworkManagement::WiFi::{
    WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST, WlanCloseHandle, WlanEnumInterfaces,
    WlanFreeMemory, WlanOpenHandle, WlanQueryInterface, wlan_interface_state_connected,
    wlan_intf_opcode_current_connection,
};
use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows::Win32::System::Threading::{GetCurrentProcess, SetProcessWorkingSetSize};
use windows::Win32::Foundation::{LPARAM, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{
    SEE_MASK_INVOKEIDLIST, SHELLEXECUTEINFOW, ShellExecuteExW, ShellExecuteW,
};
use windows::Win32::Foundation::RECT;
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, GetSystemMetrics, GetWindowRect, ICON_BIG, ICON_SMALL, IMAGE_ICON, IsIconic,
    LR_DEFAULTCOLOR, LoadImageW, SM_CXSCREEN, SM_CYSCREEN, SW_SHOWNORMAL, SWP_NOACTIVATE,
    SWP_NOSIZE, SWP_NOZORDER, SendMessageW, SetWindowPos, WM_SETICON,
};
use windows::core::PCWSTR;

use crate::platform::PlatformError;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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
        let ifaces = unsafe {
            std::slice::from_raw_parts(list.InterfaceInfo.as_ptr(), list.dwNumberOfItems as usize)
        };
        for iface in ifaces {
            if iface.isState != wlan_interface_state_connected {
                continue;
            }
            let mut size = 0u32;
            let mut data: *mut c_void = std::ptr::null_mut();
            if unsafe {
                WlanQueryInterface(
                    client,
                    &iface.InterfaceGuid,
                    wlan_intf_opcode_current_connection,
                    None,
                    &mut size,
                    &mut data,
                    None,
                )
            } == 0
                && !data.is_null()
            {
                let attr = unsafe { &*data.cast::<WLAN_CONNECTION_ATTRIBUTES>() };
                let raw = &attr.wlanAssociationAttributes.dot11Ssid;
                let len = (raw.uSSIDLength as usize).min(raw.ucSSID.len());
                if len > 0 {
                    ssid = Some(String::from_utf8_lossy(&raw.ucSSID[..len]).to_string());
                }
                unsafe { WlanFreeMemory(data) };
                if ssid.is_some() {
                    break;
                }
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
    let h = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(op.as_ptr()),
            PCWSTR(target.as_ptr()),
            None,
            None,
            SW_SHOWNORMAL,
        )
    };
    if (h.0 as isize) <= 32 {
        return Err(PlatformError::Win32 {
            context: "ShellExecuteW",
            code: h.0 as u32,
        });
    }
    Ok(())
}

/// Opens classic Windows Network Connections (`ncpa.cpl`) listing all network adapters.
pub fn open_network_connections() -> Result<(), PlatformError> {
    Command::new("control.exe").arg("ncpa.cpl").spawn()?;
    Ok(())
}

/// Opens the classic Windows Adapter Properties dialog (e.g., "Ethernet Properties")
/// for the specific adapter by invoking the Shell "properties" verb on its CLSID GUID path.
pub fn open_adapter_settings(adapter_name: &str) -> Result<(), PlatformError> {
    let guid = super::inspect::list_adapters_with_luids()
        .ok()
        .and_then(|list| {
            list.into_iter()
                .find(|a| a.state.name.eq_ignore_ascii_case(adapter_name))
                .map(|a| a.guid)
        });

    if let Some(g) = guid
        && !g.trim().is_empty()
    {
        let shell_path = format!(
            "shell:::{{7007ACC7-3202-11D1-AAD2-00805FC1270E}}\\{}",
            g.trim()
        );
        let verb: Vec<u16> = "properties".encode_utf16().chain(Some(0)).collect();
        let file: Vec<u16> = shell_path.encode_utf16().chain(Some(0)).collect();
        let mut info = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_INVOKEIDLIST,
            lpVerb: PCWSTR(verb.as_ptr()),
            lpFile: PCWSTR(file.as_ptr()),
            nShow: SW_SHOWNORMAL.0,
            ..Default::default()
        };
        if unsafe { ShellExecuteExW(&mut info) }.is_ok() {
            return Ok(());
        }
    }
    open_network_connections()
}

pub fn relaunch_as_admin() -> Result<(), PlatformError> {
    let exe = std::env::current_exe()?;
    let verb: Vec<u16> = "runas".encode_utf16().chain(Some(0)).collect();
    let file: Vec<u16> = exe.to_string_lossy().encode_utf16().chain(Some(0)).collect();
    let h = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            None,
            None,
            SW_SHOWNORMAL,
        )
    };
    if (h.0 as isize) <= 32 {
        return Err(PlatformError::Win32 {
            context: "ShellExecuteW(runas)",
            code: h.0 as u32,
        });
    }
    Ok(())
}

pub fn spawn_self(args: &[&str]) -> Result<(), PlatformError> {
    let exe = std::env::current_exe()?;
    let mut cmd = Command::new(exe);
    cmd.args(args);
    if args.contains(&"--tray-worker") {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.spawn()?;
    Ok(())
}

pub fn trim_working_set() {
    let _ = unsafe { SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX) };
}

/// Applies the embedded Win32 `.ico` resource (compiled by `winresource` from `assets/netshift.ico`)
/// to the Slint/winit window titlebar (`ICON_SMALL`) and taskbar/Alt-Tab (`ICON_BIG`).
pub fn apply_window_icon(window_title: &str) {
    let title: Vec<u16> = window_title.encode_utf16().chain(Some(0)).collect();
    let Ok(hwnd) = (unsafe { FindWindowW(None, PCWSTR(title.as_ptr())) }) else {
        return;
    };
    let Ok(hinst) = (unsafe { GetModuleHandleW(None) }) else {
        return;
    };
    // winresource embeds the main application icon at resource ID 1
    let res_id = PCWSTR(std::ptr::without_provenance::<u16>(1));
    if let Ok(h_small) = unsafe { LoadImageW(Some(hinst.into()), res_id, IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR) } {
        unsafe {
            SendMessageW(hwnd, WM_SETICON, Some(WPARAM(ICON_SMALL as usize)), Some(LPARAM(h_small.0 as isize)));
        }
    }
    if let Ok(h_big) = unsafe { LoadImageW(Some(hinst.into()), res_id, IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR) } {
        unsafe {
            SendMessageW(hwnd, WM_SETICON, Some(WPARAM(ICON_BIG as usize)), Some(LPARAM(h_big.0 as isize)));
        }
    }
}

/// Centers the application window on the primary display cleanly on startup.
pub fn center_window(window_title: &str) {
    let title: Vec<u16> = window_title.encode_utf16().chain(Some(0)).collect();
    let Ok(hwnd) = (unsafe { FindWindowW(None, PCWSTR(title.as_ptr())) }) else {
        return;
    };
    let mut rect = RECT::default();
    if unsafe { GetWindowRect(hwnd, &mut rect) }.is_err() {
        return;
    }
    let win_w = rect.right - rect.left;
    let win_h = rect.bottom - rect.top;
    let scr_w = unsafe { GetSystemMetrics(SM_CXSCREEN) };
    let scr_h = unsafe { GetSystemMetrics(SM_CYSCREEN) };
    if scr_w <= 0 || scr_h <= 0 || win_w <= 0 || win_h <= 0 {
        return;
    }
    let x = ((scr_w - win_w) / 2).max(0);
    let y = ((scr_h - win_h) / 2).max(0);
    let _ = unsafe {
        SetWindowPos(
            hwnd,
            None,
            x,
            y,
            0,
            0,
            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        )
    };
}

/// Returns true when the top-level window with `window_title` is currently minimized.
pub fn is_window_minimized(window_title: &str) -> bool {
    let title: Vec<u16> = window_title.encode_utf16().chain(Some(0)).collect();
    let Ok(hwnd) = (unsafe { FindWindowW(None, PCWSTR(title.as_ptr())) }) else {
        return false;
    };
    unsafe { IsIconic(hwnd).as_bool() }
}

pub fn os_build_number() -> u32 {
    let subkey: Vec<u16> = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let val: Vec<u16> = "CurrentBuildNumber".encode_utf16().chain(Some(0)).collect();
    let mut bytes = 64u32;
    let mut buf = vec![0u16; 32];
    let err = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            PCWSTR(val.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut bytes),
        )
    };
    if err != ERROR_SUCCESS {
        return 0;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
        .trim()
        .parse()
        .unwrap_or(0)
}

pub fn is_windows_11() -> bool {
    os_build_number() >= 22_000
}

pub fn supports_native_doh() -> bool {
    static CAPABLE: OnceLock<bool> = OnceLock::new();
    *CAPABLE.get_or_init(|| {
        if os_build_number() < 22_000 {
            return false;
        }
        Command::new("netsh")
            .args(["dns", "show", "encryption"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .is_ok_and(|o| o.status.success())
    })
}

pub fn set_gui_autostart(enabled: bool) -> Result<(), PlatformError> {
    let out = if enabled {
        let exe = std::env::current_exe()?;
        let cmd = format!("\"{}\" --autostart", exe.display());
        Command::new("schtasks")
            .args([
                "/Create",
                "/TN",
                "NetShift",
                "/TR",
                &cmd,
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
                "/F",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()?
    } else {
        Command::new("schtasks")
            .args(["/Delete", "/TN", "NetShift", "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()?
    };
    if out.status.success() || (!enabled && out.status.code() == Some(1)) {
        return Ok(());
    }
    Err(PlatformError::CommandFailed {
        command: "schtasks".into(),
        details: String::from_utf8_lossy(&out.stderr).trim().to_string(),
    })
}