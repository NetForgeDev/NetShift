use std::ffi::c_void;
use std::sync::{Arc, mpsc};

use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    NotifyIpInterfaceChange, NotifyRouteChange2,
};
use windows::Win32::Networking::WinSock::AF_UNSPEC;

use crate::platform::PlatformError;

pub struct NetworkMonitor {
    iface_handle: usize,
    route_handle: usize,
    ctx_ptr: usize,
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

unsafe extern "system" fn on_route_change(
    ctx: *const c_void,
    _row: *const MIB_IPFORWARD_ROW2,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    if !ctx.is_null() {
        let tx = unsafe { &*ctx.cast::<mpsc::Sender<()>>() };
        let _ = tx.send(());
    }
}

impl NetworkMonitor {
    pub fn start(tx: mpsc::Sender<()>) -> Result<Self, PlatformError> {
        let ctx_ptr = Arc::into_raw(Arc::new(tx));
        let mut iface_h = HANDLE::default();
        let mut route_h = HANDLE::default();

        let err1 = unsafe {
            NotifyIpInterfaceChange(AF_UNSPEC, Some(on_iface_change), Some(ctx_ptr.cast()), false, &mut iface_h)
        };
        if err1 != ERROR_SUCCESS {
            unsafe { drop(Arc::from_raw(ctx_ptr)) };
            return Err(PlatformError::Win32 { context: "NotifyIpInterfaceChange", code: err1.0 });
        }

        let err2 = unsafe {
            NotifyRouteChange2(AF_UNSPEC, Some(on_route_change), ctx_ptr.cast(), false, &mut route_h)
        };
        if err2 != ERROR_SUCCESS {
            let _ = unsafe { CancelMibChangeNotify2(iface_h) };
            unsafe { drop(Arc::from_raw(ctx_ptr)) };
            return Err(PlatformError::Win32 { context: "NotifyRouteChange2", code: err2.0 });
        }

        Ok(Self { iface_handle: iface_h.0 as usize, route_handle: route_h.0 as usize, ctx_ptr: ctx_ptr as usize })
    }
}

impl Drop for NetworkMonitor {
    fn drop(&mut self) {
        let _ = unsafe { CancelMibChangeNotify2(HANDLE(self.iface_handle as *mut c_void)) };
        let _ = unsafe { CancelMibChangeNotify2(HANDLE(self.route_handle as *mut c_void)) };
        unsafe { drop(Arc::from_raw(self.ctx_ptr as *const mpsc::Sender<()>)) };
    }
}