#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::ExitCode;

#[cfg(windows)]
fn run_tray_worker() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    let Some(_guard) = acquire_single_instance("Local\\NetShift_TrayWorker_v2", false) else {
        return;
    };
    let stop = Arc::new(AtomicBool::new(false));
    let clear_on_stop = Arc::new(AtomicBool::new(false));
    let (s_eng, c_eng) = (stop.clone(), clear_on_stop.clone());
    let eng_thread = std::thread::spawn(move || {
        netshift::engine_host::run_headless_engine("tray_worker", s_eng, c_eng);
    });
    netshift::platform::windows::tray::run_tray_ui_loop(stop);
    let _ = eng_thread.join();
}

#[cfg(windows)]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    if let Ok(exe) = std::env::current_exe() {
        let old = exe.with_extension("exe.old");
        if old.exists() {
            let _ = std::fs::remove_file(old);
        }
    }

    use std::net::{IpAddr, Ipv4Addr};
    use netshift::diagnostics::dns_bench::direct_lookup_sync;
    use netshift::domain::matcher::resolve_target_adapter;
    use netshift::domain::profile::DnsEndpoint;
    use netshift::platform::NetworkBackend;
    use netshift::platform::windows::WindowsBackend;
    use netshift::platform::windows::ipc::{self, IpcRequest, IpcResponse};
    use netshift::storage::{BackgroundMode, default_config_path, load_store};

    let args: Vec<String> = std::env::args().skip(1).collect();
    let backend = WindowsBackend;
    match args.first().map(String::as_str) {
        None => {
            let Some(_guard) = acquire_single_instance("Local\\NetShift_SingleInstance_v2", true)
            else {
                return Ok(());
            };
            netshift::ui::bridge::run_gui()?;
        }
        Some("--autostart") => {
            let cfg_path = default_config_path();
            let store = load_store(&cfg_path).unwrap_or_default();
            if store.settings.background_mode == BackgroundMode::TrayWorker
                && store.active_local_profile.is_some()
            {
                run_tray_worker();
            } else {
                // Clean up any dangling 127.53.53.x DNS left after a sudden power loss
                if !ipc::is_daemon_alive() {
                    netshift::platform::windows::apply::restore_emergency_or_reset(&cfg_path, None);
                }
            }
        }
        Some("--tray-worker") => {
            run_tray_worker();
        }
        Some("--service") => {
            netshift::platform::windows::service::run_service_dispatcher()?;
        }
        Some("status") => {
            let as_json = args.iter().any(|a| a == "--json");
            let def = backend.default_active_adapter()?;
            let adapters = backend.list_adapters()?;
            let engine = match ipc::send_request(&IpcRequest::GetStatus) {
                Ok(IpcResponse::Status(s)) => Some(s),
                _ => None,
            };
            if as_json {
                let payload = serde_json::json!({
                    "elevated": backend.is_elevated(),
                    "default_adapter": def,
                    "engine": engine,
                    "adapters": adapters,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!(
                    "Elevated: {} | Default adapter: {}",
                    backend.is_elevated(),
                    def.as_deref().unwrap_or("None")
                );
                if let Some(e) = engine {
                    println!(
                        "Engine: {} running={} bind={}:53 queries={} cache_hits={} hosts={} blocked={}",
                        e.host_mode, e.running, e.bound_ip, e.queries, e.cache_hits, e.hosts_hits, e.blocked_hits
                    );
                }
                for a in adapters {
                    println!(
                        "- {} [{}] dhcp={} ip4={:?} gw={:?} gw_mac={:?} dns4={:?} metric={:?}(auto={})",
                        a.name,
                        if a.is_up { "UP" } else { "DOWN" },
                        a.dhcp_enabled,
                        a.ipv4,
                        a.gateway,
                        a.gateway_mac,
                        a.dns4,
                        a.metric,
                        a.automatic_metric
                    );
                }
            }
        }
        Some("apply" | "switch") => {
            let name = args
                .get(1)
                .ok_or("Usage: netshift switch <profile-name>")?;
            if ipc::is_daemon_alive() {
                match ipc::send_request(&IpcRequest::ApplyProfile { name: name.clone() })? {
                    IpcResponse::Ok { message } => println!("{message}"),
                    IpcResponse::Error { message } => return Err(message.into()),
                    _ => {}
                }
            } else {
                let store = load_store(&default_config_path())?;
                let profile = store
                    .profiles
                    .iter()
                    .find(|p| p.name.eq_ignore_ascii_case(name))
                    .ok_or_else(|| format!("Profile '{name}' not found"))?;
                let def = backend.default_active_adapter()?;
                let target = resolve_target_adapter(&profile.target, def.as_deref())
                    .ok_or("No active adapter resolved")?;
                backend.apply_profile(profile, target, false)?;
                println!("Applied '{}' to '{target}'.", profile.name);
            }
        }
        Some("reset") => {
            let adp = args
                .get(1)
                .ok_or("Usage: netshift reset <adapter-name>")?;
            if ipc::is_daemon_alive() {
                match ipc::send_request(&IpcRequest::ResetAdapter {
                    adapter: adp.clone(),
                    reset_ip: true,
                    reset_dns: true,
                })? {
                    IpcResponse::Ok { message } => println!("{message}"),
                    IpcResponse::Error { message } => return Err(message.into()),
                    _ => {}
                }
            } else {
                backend.reset_adapter(adp, true, true)?;
                println!("Reset '{adp}' to DHCP.");
            }
        }
        Some("lookup") => {
            let domain = args
                .get(1)
                .ok_or("Usage: netshift lookup <domain> [A|AAAA|HTTPS|TXT|MX|CNAME]")?;
            let qtype = match args.get(2).map(|s| s.to_ascii_uppercase()).as_deref() {
                Some("AAAA") => 28u16,
                Some("HTTPS") => 65,
                Some("TXT") => 16,
                Some("MX") => 15,
                Some("CNAME") => 5,
                _ => 1,
            };
            if let Ok(IpcResponse::LookupResult(r)) = ipc::send_request(&IpcRequest::Lookup {
                domain: domain.clone(),
                qtype,
            }) {
                println!(
                    "{} ({}) [{} · {} · {}ms] -> {}",
                    r.domain,
                    r.qtype,
                    r.route,
                    r.status,
                    r.elapsed_ms,
                    r.answers.join(", ")
                );
            } else {
                let ep = DnsEndpoint::plain(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
                let (ms, ans) = direct_lookup_sync(&ep, domain, qtype)?;
                println!("{domain} [DIRECT 1.1.1.1 · {ms}ms] -> {}", ans.join(", "));
            }
        }
        Some("flush-dns") => {
            backend.flush_dns_cache()?;
            println!("Windows DNS resolver cache flushed.");
        }
        Some(other) => {
            return Err(format!(
                "Unknown command '{other}'. Try: status [--json] | switch <profile> | reset <adapter> | lookup <domain> [type] | flush-dns"
            )
            .into());
        }
    }
    Ok(())
}

#[cfg(windows)]
struct SingleInstanceGuard(usize);

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        let _ = unsafe {
            windows::Win32::Foundation::CloseHandle(windows::Win32::Foundation::HANDLE(
                self.0 as *mut std::ffi::c_void,
            ))
        };
    }
}

#[cfg(windows)]
fn acquire_single_instance(mutex_name: &str, focus_existing: bool) -> Option<SingleInstanceGuard> {
    use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError};
    use windows::Win32::System::Threading::CreateMutexW;
    use windows::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SW_RESTORE, SetForegroundWindow, ShowWindow,
    };
    use windows::core::PCWSTR;

    let name: Vec<u16> = mutex_name.encode_utf16().chain(Some(0)).collect();
    let handle = unsafe { CreateMutexW(None, false, PCWSTR(name.as_ptr())) }.ok()?;
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        let _ = unsafe { CloseHandle(handle) };
        if focus_existing {
            let title: Vec<u16> = "NetShift".encode_utf16().chain(Some(0)).collect();
            if let Ok(hwnd) = unsafe { FindWindowW(None, PCWSTR(title.as_ptr())) } {
                let _ = unsafe { ShowWindow(hwnd, SW_RESTORE) };
                let _ = unsafe { SetForegroundWindow(hwnd) };
            }
        }
        return None;
    }
    Some(SingleInstanceGuard(handle.0 as usize))
}

fn main() -> ExitCode {
    #[cfg(windows)]
    if let Err(err) = run() {
        eprintln!("Error: {err}");
        return ExitCode::FAILURE;
    }
    #[cfg(not(windows))]
    eprintln!("NetShift requires Windows.");
    ExitCode::SUCCESS
}