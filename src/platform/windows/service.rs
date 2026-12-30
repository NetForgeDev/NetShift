use std::ffi::OsString;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::platform::PlatformError;
pub use crate::platform::ServiceStatusInfo;

pub const SERVICE_NAME: &str = "NetShiftDns";

fn svc_err(e: windows_service::Error) -> PlatformError {
    PlatformError::CommandFailed {
        command: "Windows Service Manager".into(),
        details: e.to_string(),
    }
}

fn build_service_info(exe: std::path::PathBuf, autostart: bool) -> ServiceInfo {
    ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from("NetShift DNS Engine"),
        service_type: ServiceType::OWN_PROCESS,
        start_type: if autostart {
            ServiceStartType::AutoStart
        } else {
            ServiceStartType::OnDemand
        },
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec![OsString::from("--service")],
        dependencies: Vec::new(),
        account_name: None,
        account_password: None,
    }
}

pub fn query_service_status() -> ServiceStatusInfo {
    let Ok(mgr) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    else {
        return ServiceStatusInfo::default();
    };
    let Ok(svc) = mgr.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) else {
        return ServiceStatusInfo::default();
    };
    let running = svc
        .query_status()
        .is_ok_and(|s| s.current_state == ServiceState::Running);
    ServiceStatusInfo {
        installed: true,
        running,
    }
}

pub fn install_and_start(autostart: bool) -> Result<(), PlatformError> {
    let exe = std::env::current_exe()?;
    let info = build_service_info(exe, autostart);
    let mgr = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(svc_err)?;

    let access = ServiceAccess::QUERY_STATUS
        | ServiceAccess::CHANGE_CONFIG
        | ServiceAccess::START
        | ServiceAccess::STOP;
    let svc = match mgr.open_service(SERVICE_NAME, access) {
        Ok(existing) => {
            if existing
                .query_status()
                .is_ok_and(|s| s.current_state == ServiceState::Running)
            {
                let _ = existing.stop();
                for _ in 0..15 {
                    if existing
                        .query_status()
                        .is_ok_and(|s| s.current_state == ServiceState::Stopped)
                    {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(150));
                }
            }
            existing.change_config(&info).map_err(svc_err)?;
            existing
        }
        Err(_) => {
            let created = mgr.create_service(&info, access).map_err(svc_err)?;
            let _ = created.set_description("NetShift local encrypted DNS and Split-DNS engine");
            created
        }
    };
    if !svc
        .query_status()
        .is_ok_and(|s| s.current_state == ServiceState::Running)
    {
        svc.start(&[] as &[&str]).map_err(svc_err)?;
    }
    Ok(())
}

pub fn set_service_autostart(autostart: bool) -> Result<(), PlatformError> {
    let Ok(mgr) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    else {
        return Ok(());
    };
    let Ok(svc) = mgr.open_service(SERVICE_NAME, ServiceAccess::CHANGE_CONFIG) else {
        return Ok(());
    };
    let exe = std::env::current_exe()?;
    svc.change_config(&build_service_info(exe, autostart))
        .map_err(svc_err)
}

pub fn stop_and_uninstall() -> Result<(), PlatformError> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(svc_err)?;
    let Ok(svc) = mgr.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    ) else {
        return Ok(());
    };
    let _ = svc.stop();
    for _ in 0..15 {
        if svc
            .query_status()
            .is_ok_and(|s| s.current_state == ServiceState::Stopped)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    svc.delete().map_err(svc_err)
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_args: Vec<OsString>) {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_notify = Arc::new(tokio::sync::Notify::new());
    let clear_saved_on_stop = Arc::new(AtomicBool::new(false));
    let (stop_ctrl, notify_ctrl, clear_ctrl) = (
        stop.clone(),
        stop_notify.clone(),
        clear_saved_on_stop.clone(),
    );
    let Ok(status_h) = service_control_handler::register(SERVICE_NAME, move |ctrl| match ctrl {
        ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
            // Restore adapter DNS cleanly on stop/shutdown while preserving active_local_profile for next start/boot
            clear_ctrl.store(false, Ordering::Relaxed);
            stop_ctrl.store(true, Ordering::Relaxed);
            notify_ctrl.notify_waiters();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }) else {
        return;
    };

    let set_state = |state: ServiceState| {
        let _ = status_h.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: ServiceControlAccept::STOP
                | ServiceControlAccept::SHUTDOWN
                | ServiceControlAccept::PRESHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
    };
    set_state(ServiceState::Running);

    crate::engine_host::run_headless_engine_with_notify(
        "service",
        stop,
        stop_notify,
        clear_saved_on_stop,
    );

    set_state(ServiceState::Stopped);
}

pub fn run_service_dispatcher() -> Result<(), String> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| e.to_string())
}
