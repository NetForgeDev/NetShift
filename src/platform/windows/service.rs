use std::ffi::OsString;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::dns_engine::log::{ServiceFileLogger, service_log_path};
use crate::dns_engine::server::{EngineConfig, LocalDnsServer};

use crate::platform::PlatformError;
use super::{apply, inspect};
use crate::storage::{ProfileStore, default_config_path, load_store, save_store};

pub const SERVICE_NAME: &str = "NetShiftDns";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServiceStatusInfo {
    pub installed: bool,
    pub running: bool,
}

fn svc_err(e: windows_service::Error) -> PlatformError {
    PlatformError::CommandFailed { command: "Windows Service Manager".into(), details: e.to_string() }
}

fn build_service_info(exe: std::path::PathBuf, autostart: bool) -> ServiceInfo {
    ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from("NetShift DNS Engine"),
        service_type: ServiceType::OWN_PROCESS,
        start_type: if autostart { ServiceStartType::AutoStart } else { ServiceStartType::OnDemand },
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec![OsString::from("--service")],
        dependencies: Vec::new(),
        account_name: None,
        account_password: None,
    }
}

pub fn query_service_status() -> ServiceStatusInfo {
    let Ok(mgr) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) else {
        return ServiceStatusInfo::default();
    };
    let Ok(svc) = mgr.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) else {
        return ServiceStatusInfo::default();
    };
    let running = svc.query_status().is_ok_and(|s| s.current_state == ServiceState::Running);
    ServiceStatusInfo { installed: true, running }
}

pub fn install_and_start(autostart: bool) -> Result<(), PlatformError> {
    let exe = std::env::current_exe()?;
    let info = build_service_info(exe, autostart);
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE).map_err(svc_err)?;

    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::STOP;
    let svc = match mgr.open_service(SERVICE_NAME, access) {
        Ok(existing) => {
            if existing.query_status().is_ok_and(|s| s.current_state == ServiceState::Running) {
                let _ = existing.stop();
                std::thread::sleep(Duration::from_millis(600));
            }
            existing.change_config(&info).map_err(svc_err)?;
            existing
        }
        Err(_) => {
            let created = mgr.create_service(&info, access).map_err(svc_err)?;
            let _ = created.set_description("NetShift local encrypted DNS and Hosts engine");
            created
        }
    };
    if !svc.query_status().is_ok_and(|s| s.current_state == ServiceState::Running) {
        svc.start(&[] as &[&str]).map_err(svc_err)?;
    }
    Ok(())
}

pub fn set_service_autostart(autostart: bool) -> Result<(), PlatformError> {
    let Ok(mgr) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) else { return Ok(()); };
    let Ok(svc) = mgr.open_service(SERVICE_NAME, ServiceAccess::CHANGE_CONFIG) else { return Ok(()); };
    let exe = std::env::current_exe()?;
    svc.change_config(&build_service_info(exe, autostart)).map_err(svc_err)
}

pub fn stop_and_uninstall() -> Result<(), PlatformError> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(svc_err)?;
    let Ok(svc) = mgr.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE) else {
        return Ok(());
    };
    let _ = svc.stop();
    for _ in 0..10 {
        if svc.query_status().is_ok_and(|s| s.current_state == ServiceState::Stopped) { break; }
        std::thread::sleep(Duration::from_millis(150));
    }
    svc.delete().map_err(svc_err)
}

fn system_has_ipv6() -> bool {
    inspect::list_adapters_with_luids().ok().is_some_and(|list| {
        list.iter().any(|a| a.state.is_up && a.state.ipv6.is_some() && a.state.gateway6.is_some())
    })
}

fn build_engine_cfg(store: &ProfileStore) -> EngineConfig {
    let has_ipv6 = system_has_ipv6();
    let active = store.active_local_profile.as_deref().and_then(|n| store.profiles.iter().find(|p| p.name == n));
    if let Some(p) = active {
        let fb = p.plain_dns4().primary.map(IpAddr::V4).or_else(|| p.plain_dns6().primary.map(IpAddr::V6)).or(store.last_system_dns);
        EngineConfig { profile_name: p.name.clone(), endpoints: p.dns_list.clone(), fallback_dns: fb, host_rules: store.host_rules.clone(), poison_ips: store.settings.poison_ips.clone(), optimize_fastest_ip: store.settings.optimize_fastest_ip, has_ipv6 }
    } else {
        EngineConfig { profile_name: "Hosts Only".into(), endpoints: Vec::new(), fallback_dns: store.last_system_dns, host_rules: store.host_rules.clone(), poison_ips: store.settings.poison_ips.clone(), optimize_fastest_ip: store.settings.optimize_fastest_ip, has_ipv6 }
    }
}

define_windows_service!(ffi_service_main, service_main);

fn cleanup_adapters_on_stop(cfg_path: &std::path::Path, clear_saved_profile: bool) {
    let mut store = load_store(cfg_path).unwrap_or_default();
    apply::reset_dangling_local_dns(store.active_local_adapter.as_deref());
    if clear_saved_profile {
        store.active_local_profile = None;
        store.active_local_adapter = None;
        let _ = save_store(cfg_path, &store);
    }
}

fn service_main(_args: Vec<OsString>) {
    let stop = Arc::new(AtomicBool::new(false));
    let manual_stop = Arc::new(AtomicBool::new(false));
    let (stop_ctrl, man_ctrl) = (stop.clone(), manual_stop.clone());
    let Ok(status_h) = service_control_handler::register(SERVICE_NAME, move |ctrl| match ctrl {
        ServiceControl::Stop => { man_ctrl.store(true, Ordering::Relaxed); stop_ctrl.store(true, Ordering::Relaxed); ServiceControlHandlerResult::NoError }
        ServiceControl::Shutdown | ServiceControl::Preshutdown => { stop_ctrl.store(true, Ordering::Relaxed); ServiceControlHandlerResult::NoError }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }) else { return; };

    let set_state = |state: ServiceState| {
        let _ = status_h.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN | ServiceControlAccept::PRESHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
    };
    set_state(ServiceState::Running);

    let cfg_path = default_config_path();
    let logger = ServiceFileLogger::new(service_log_path(&cfg_path));
    let store = match load_store(&cfg_path) {
        Ok(s) => s,
        Err(e) => { logger.log_error("CONFIG", &e.to_string()); ProfileStore::default() }
    };
    let mut server: Option<LocalDnsServer> = None;
    if store.active_local_profile.is_some() {
        let bind_ip: Ipv4Addr = store.settings.local_dns_ip.parse().unwrap_or(Ipv4Addr::new(127, 53, 53, 1));
        match LocalDnsServer::start_with_logger(bind_ip, build_engine_cfg(&store), Some(logger.clone())) {
            Ok(srv) => {
                if let Some(adp) = &store.active_local_adapter {
                    for _ in 0..5 {
                        if apply::apply_local_dns_redirect(adp, srv.bound_ip, srv.bound_ip6).is_ok() { break; }
                        if stop.load(Ordering::Relaxed) { break; }
                        std::thread::sleep(Duration::from_secs(2));
                    }
                }
                server = Some(srv);
            }
            Err(e) => logger.log_error("SERVICE", &format!("Failed to bind DNS server: {e}")),
        }
    }
    let mut last_mod: Option<SystemTime> = fs::metadata(&cfg_path).and_then(|m| m.modified()).ok();

    while !stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_secs(2));
        let cur_mod = fs::metadata(&cfg_path).and_then(|m| m.modified()).ok();
        if cur_mod != last_mod {
            last_mod = cur_mod;
            match load_store(&cfg_path) {
                Ok(new_store) => {
                    if new_store.active_local_profile.is_some() {
                        if let Some(srv) = &server {
                            srv.update_config(build_engine_cfg(&new_store));
                        } else {
                            let bind_ip: Ipv4Addr = new_store.settings.local_dns_ip.parse().unwrap_or(Ipv4Addr::new(127, 53, 53, 1));
                            match LocalDnsServer::start_with_logger(bind_ip, build_engine_cfg(&new_store), Some(logger.clone())) {
                                Ok(srv) => server = Some(srv),
                                Err(e) => logger.log_error("SERVICE", &format!("Reload bind failed: {e}")),
                            }
                        }
                    } else {
                        server = None;
                    }
                }
                Err(e) => logger.log_error("CONFIG", &e.to_string()),
            }
        }
    }
    drop(server);
    cleanup_adapters_on_stop(&cfg_path, manual_stop.load(Ordering::Relaxed));
    set_state(ServiceState::Stopped);
}

pub fn run_service_dispatcher() -> Result<(), String> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| e.to_string())
}