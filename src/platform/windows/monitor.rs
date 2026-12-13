use std::ffi::c_void;
use std::sync::{Arc, mpsc};

use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, WAIT_OBJECT_0};
use windows::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, NotifyIpInterfaceChange,
};
use windows::Win32::Networking::WinSock::AF_UNSPEC;
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_NOTIFY, REG_NOTIFY_CHANGE_LAST_SET, RegCloseKey,
    RegNotifyChangeKeyValue, RegOpenKeyExW,
};
use windows::Win32::System::Threading::{CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects};
use windows::core::PCWSTR;

use crate::platform::PlatformError;

pub struct NetworkMonitor {
    iface_handle: usize,
    ctx_ptr: usize,
    stop_event: usize,
    reg_thread: Option<std::thread::JoinHandle<()>>,
}

unsafe extern "system" fn on_iface_change(
    ctx: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    if !ctx.is_null() {
        let tx = unsafe { &*ctx.cast::<mpsc::Sender<()>>() };
        let _ = tx.send(());
    }
}

fn spawn_registry_watcher(tx: mpsc::Sender<()>) -> (usize, Option<std::thread::JoinHandle<()>>) {
    let Ok(stop_h) = (unsafe { CreateEventW(None, true, false, None) }) else {
        return (0, None);
    };
    let stop_raw = stop_h.0 as usize;
    let handle = std::thread::spawn(move || {
        let subkey: Vec<u16> = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut hkey = HKEY::default();
        if unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey.as_ptr()),
                Some(0),
                KEY_NOTIFY,
                &mut hkey,
            )
        } != ERROR_SUCCESS
        {
            return;
        }
        let Ok(reg_ev) = (unsafe { CreateEventW(None, false, false, None) }) else {
            let _ = unsafe { RegCloseKey(hkey) };
            return;
        };
        let handles = [HANDLE(stop_raw as *mut c_void), reg_ev];
        loop {
            if unsafe {
                RegNotifyChangeKeyValue(
                    hkey,
                    true,
                    REG_NOTIFY_CHANGE_LAST_SET,
                    Some(reg_ev),
                    true,
                )
            } != ERROR_SUCCESS
            {
                break;
            }
            if unsafe { WaitForMultipleObjects(&handles, false, INFINITE) } == WAIT_OBJECT_0 {
                break;
            }
            if tx.send(()).is_err() {
                break;
            }
        }
        let _ = unsafe { CloseHandle(reg_ev) };
        let _ = unsafe { RegCloseKey(hkey) };
    });
    (stop_raw, Some(handle))
}

impl NetworkMonitor {
    pub fn start(tx: mpsc::Sender<()>) -> Result<Self, PlatformError> {
        let reg_tx = tx.clone();
        let ctx_ptr = Arc::into_raw(Arc::new(tx));
        let mut iface_h = HANDLE::default();

        let err = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(on_iface_change),
                Some(ctx_ptr.cast()),
                false,
                &mut iface_h,
            )
        };
        if err != ERROR_SUCCESS {
            unsafe { drop(Arc::from_raw(ctx_ptr)) };
            return Err(PlatformError::Win32 {
                context: "NotifyIpInterfaceChange",
                code: err.0,
            });
        }

        let (stop_event, reg_thread) = spawn_registry_watcher(reg_tx);
        Ok(Self {
            iface_handle: iface_h.0 as usize,
            ctx_ptr: ctx_ptr as usize,
            stop_event,
            reg_thread,
        })
    }
}

impl Drop for NetworkMonitor {
    fn drop(&mut self) {
        if self.stop_event != 0 {
            let ev = HANDLE(self.stop_event as *mut c_void);
            let _ = unsafe { SetEvent(ev) };
            if let Some(t) = self.reg_thread.take() {
                let _ = t.join();
            }
            let _ = unsafe { CloseHandle(ev) };
        }
        let _ = unsafe { CancelMibChangeNotify2(HANDLE(self.iface_handle as *mut c_void)) };
        unsafe { drop(Arc::from_raw(self.ctx_ptr as *const mpsc::Sender<()>)) };
    }
}