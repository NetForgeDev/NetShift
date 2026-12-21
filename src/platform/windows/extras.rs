use std::ffi::c_void;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::OnceLock;

use windows::Win32::Foundation::HWND;
use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows::Win32::Foundation::{LPARAM, WPARAM};
use windows::Win32::Graphics::Gdi::InvalidateRect;
use windows::Win32::NetworkManagement::WiFi::{
    WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST, WlanCloseHandle, WlanEnumInterfaces,
    WlanFreeMemory, WlanOpenHandle, WlanQueryInterface, wlan_interface_state_connected,
    wlan_intf_opcode_current_connection,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows::Win32::System::Threading::GetCurrentProcessId;
use windows::Win32::System::Threading::{GetCurrentProcess, SetProcessWorkingSetSize};
use windows::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT,
    OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows::Win32::UI::Shell::{
    SEE_MASK_INVOKEIDLIST, SHELLEXECUTEINFOW, ShellExecuteExW, ShellExecuteW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, FindWindowW, GCLP_HICON, GCLP_HICONSM, GetForegroundWindow, GetSystemMetrics,
    GetWindowTextW, GetWindowThreadProcessId, ICON_BIG, ICON_SMALL, IMAGE_ICON, IsIconic,
    IsWindowVisible, LR_DEFAULTCOLOR, LoadImageW, SM_CXSCREEN, SM_CYSCREEN, SW_SHOWNORMAL,
    SendMessageW, SetClassLongPtrW, WM_SETICON,
};
use windows::core::BOOL;
use windows::core::PWSTR;

unsafe extern "system" fn find_own_hwnd_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let target = unsafe { &mut *(lparam.0 as *mut (u32, Option<HWND>)) };
    let mut pid = 0u32;
    unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
    if pid == target.0 && unsafe { IsWindowVisible(hwnd).as_bool() } {
        let mut buf = [0u16; 64];
        let len = unsafe { GetWindowTextW(hwnd, &mut buf) };
        if len > 0 {
            let title = String::from_utf16_lossy(&buf[..len as usize]);
            if title.starts_with("NetShift") {
                target.1 = Some(hwnd);
                return BOOL(0);
            }
        }
    }
    BOOL(1)
}

fn find_own_window(fallback_title: &str) -> Option<HWND> {
    let mut state: (u32, Option<HWND>) = (unsafe { GetCurrentProcessId() }, None);
    let _ = unsafe {
        EnumWindows(
            Some(find_own_hwnd_cb),
            LPARAM(&mut state as *mut _ as isize),
        )
    };
    if state.1.is_some() {
        return state.1;
    }
    let title: Vec<u16> = fallback_title.encode_utf16().chain(Some(0)).collect();
    unsafe { FindWindowW(None, PCWSTR(title.as_ptr())) }.ok()
}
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
    let file: Vec<u16> = exe
        .to_string_lossy()
        .encode_utf16()
        .chain(Some(0))
        .collect();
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
/// to this process's visible window titlebar (`ICON_SMALL`) and taskbar/Alt-Tab (`ICON_BIG`).
/// Returns `true` once the HWND was found and both icons were applied.
pub fn apply_window_icon(window_title: &str) -> bool {
    let Some(hwnd) = find_own_window(window_title) else {
        return false;
    };
    let Ok(hinst) = (unsafe { GetModuleHandleW(None) }) else {
        return false;
    };
    // winresource embeds the main application icon at resource ID 1
    let res_id = PCWSTR(std::ptr::without_provenance::<u16>(1));
    let mut applied = false;
    if let Ok(h_small) = unsafe {
        LoadImageW(
            Some(hinst.into()),
            res_id,
            IMAGE_ICON,
            16,
            16,
            LR_DEFAULTCOLOR,
        )
    } {
        unsafe {
            SetClassLongPtrW(hwnd, GCLP_HICONSM, h_small.0 as isize);
            SendMessageW(
                hwnd,
                WM_SETICON,
                Some(WPARAM(ICON_SMALL as usize)),
                Some(LPARAM(h_small.0 as isize)),
            );
        }
        applied = true;
    }
    if let Ok(h_big) = unsafe {
        LoadImageW(
            Some(hinst.into()),
            res_id,
            IMAGE_ICON,
            32,
            32,
            LR_DEFAULTCOLOR,
        )
    } {
        unsafe {
            SetClassLongPtrW(hwnd, GCLP_HICON, h_big.0 as isize);
            SendMessageW(
                hwnd,
                WM_SETICON,
                Some(WPARAM(ICON_BIG as usize)),
                Some(LPARAM(h_big.0 as isize)),
            );
        }
        applied = true;
    }
    applied
}

pub fn is_window_foreground(window_title: &str) -> bool {
    let Some(hwnd) = find_own_window(window_title) else {
        return false;
    };
    unsafe { GetForegroundWindow() == hwnd }
}

pub fn force_win32_repaint(window_title: &str) {
    if let Some(hwnd) = find_own_window(window_title) {
        let _ = unsafe { InvalidateRect(Some(hwnd), None, false) };
    }
}

/// Layout- & CapsLock-independent shortcut detection using Windows hardware virtual-key codes.
pub fn active_ctrl_shortcut_key() -> &'static str {
    unsafe extern "system" {
        fn GetKeyState(n_virt_key: i32) -> i16;
    }
    const SHORTCUTS: &[(i32, &str)] = &[
        (0x41, "a"), // VK_A
        (0x43, "c"), // VK_C
        (0x56, "v"), // VK_V
        (0x58, "x"), // VK_X
        (0x4B, "k"), // VK_K
    ];
    for &(vk, name) in SHORTCUTS {
        if unsafe { GetKeyState(vk) } < 0 {
            return name;
        }
    }
    ""
}

unsafe extern "system" {
    fn GetDpiForSystem() -> u32;
}

/// Computes the centered physical screen position for a window of `(logical_w, logical_h)`
/// so `Window::set_position` can be applied *before* showing the window (zero startup flash).
pub fn centered_window_pos(logical_w: f32, logical_h: f32) -> (i32, i32) {
    let scr_w = unsafe { GetSystemMetrics(SM_CXSCREEN) };
    let scr_h = unsafe { GetSystemMetrics(SM_CYSCREEN) };
    let dpi = unsafe { GetDpiForSystem() };
    let scale = if dpi >= 96 { dpi as f32 / 96.0 } else { 1.0 };
    let win_w = (logical_w * scale).round() as i32;
    let win_h = ((logical_h + 36.0) * scale).round() as i32;
    (((scr_w - win_w) / 2).max(0), ((scr_h - win_h) / 2).max(0))
}

/// Returns true when the top-level window with `window_title` is currently minimized.
pub fn is_window_minimized(window_title: &str) -> bool {
    let Some(hwnd) = find_own_window(window_title) else {
        return false;
    };
    unsafe { IsIconic(hwnd).as_bool() }
}

/// Opens a native Windows Save File dialog for exporting a `.json` backup.
pub fn pick_save_json_file(default_name: &str) -> Option<std::path::PathBuf> {
    let filter: Vec<u16> = "NetShift Backup (*.json)\0*.json\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let def_ext: Vec<u16> = "json\0".encode_utf16().collect();
    let title: Vec<u16> = "Export NetShift Backup\0".encode_utf16().collect();
    let mut file_buf = vec![0u16; 1024];
    for (dst, src) in file_buf.iter_mut().zip(default_name.encode_utf16()) {
        *dst = src;
    }
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: file_buf.len() as u32,
        lpstrTitle: PCWSTR(title.as_ptr()),
        lpstrDefExt: PCWSTR(def_ext.as_ptr()),
        Flags: OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        ..Default::default()
    };
    if unsafe { GetSaveFileNameW(&mut ofn).as_bool() } {
        let len = file_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(file_buf.len());
        let path = String::from_utf16_lossy(&file_buf[..len]);
        return (!path.is_empty()).then(|| std::path::PathBuf::from(path));
    }
    None
}

/// Opens a native Windows Open File dialog for restoring a `.json` backup.
pub fn pick_open_json_file() -> Option<std::path::PathBuf> {
    let filter: Vec<u16> = "NetShift Backup (*.json)\0*.json\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title: Vec<u16> = "Restore NetShift Backup\0".encode_utf16().collect();
    let mut file_buf = vec![0u16; 1024];
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: file_buf.len() as u32,
        lpstrTitle: PCWSTR(title.as_ptr()),
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        ..Default::default()
    };
    if unsafe { GetOpenFileNameW(&mut ofn).as_bool() } {
        let len = file_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(file_buf.len());
        let path = String::from_utf16_lossy(&file_buf[..len]);
        return (!path.is_empty()).then(|| std::path::PathBuf::from(path));
    }
    None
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
                "/Create", "/TN", "NetShift", "/TR", &cmd, "/SC", "ONLOGON", "/RL", "HIGHEST", "/F",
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
