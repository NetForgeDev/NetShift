use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

use iced::Task;

use crate::app_ops::spawn_bg;
use crate::dns_engine::server::{EngineConfig, LocalDnsServer};
use crate::domain::hosts::HostRule;
use crate::domain::matcher::{ResetAction, plan_profile_reset, resolve_target_adapter, should_preserve_active_dns};
use crate::domain::presets::GLOBAL_DNS_PRESETS;
use crate::domain::profile::{AdapterTarget, DnsEndpoint, DnsEndpointKind, NetworkProfile, ProfileMode};
use crate::platform::{AdapterSnapshot, NetworkBackend};
use crate::platform::windows::{WindowsBackend, apply, extras, inspect, service};
use crate::storage::ProfileStore;
use crate::ui::messages::{ActionFeedback, Message, ProfileEditorState};

pub fn build_engine_cfg(p: Option<&NetworkProfile>, rules: &[HostRule], system_fallback: Option<IpAddr>) -> EngineConfig {
    if let Some(prof) = p {
        let fb = prof.plain_dns4().primary.map(IpAddr::V4).or_else(|| prof.plain_dns6().primary.map(IpAddr::V6)).or(system_fallback);
        EngineConfig { profile_name: prof.name.clone(), endpoints: prof.dns_list.clone(), fallback_dns: fb, host_rules: rules.to_vec() }
    } else {
        EngineConfig { profile_name: "Hosts Only".into(), endpoints: Vec::new(), fallback_dns: system_fallback, host_rules: rules.to_vec() }
    }
}

pub fn ensure_watchdog(guard_handle: &Arc<Mutex<Option<usize>>>) {
    use std::os::windows::process::CommandExt;
    use windows::Win32::System::Threading::CreateEventW;
    use windows::core::PCWSTR;
    let Ok(mut g) = guard_handle.lock() else { return; };
    if g.is_some() { return; }
    let pid = std::process::id();
    let ev_name = format!("Local\\NetShiftCleanExit_{pid}");
    let ev_w: Vec<u16> = ev_name.encode_utf16().chain(Some(0)).collect();
    if let Ok(h) = unsafe { CreateEventW(None, true, false, PCWSTR(ev_w.as_ptr())) } {
        if let Ok(exe) = std::env::current_exe() {
            let _ = std::process::Command::new(exe).args(["--watchdog", &pid.to_string(), &ev_name]).creation_flags(0x0800_0000).spawn();
        }
        *g = Some(h.0 as usize);
    }
}

pub fn signal_watchdog_clean_exit(guard_handle: &Arc<Mutex<Option<usize>>>) {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Threading::SetEvent;
    if let Ok(mut g) = guard_handle.lock() && let Some(raw) = g.take() {
        let h = HANDLE(raw as *mut std::ffi::c_void);
        let _ = unsafe { SetEvent(h) };
        let _ = unsafe { CloseHandle(h) };
    }
}

pub struct ApplyProfileParams<'a> {
    pub profile: NetworkProfile,
    pub target: String,
    pub active_refs: Vec<&'a NetworkProfile>,
    pub default_adapter: Option<&'a str>,
    pub prev: Option<AdapterSnapshot>,
    pub system_dns_fallback: Option<IpAddr>,
    pub rollback_secs: u64,
    pub host_rules: Vec<HostRule>,
    pub local_ip: Ipv4Addr,
    pub engine: Arc<Mutex<Option<LocalDnsServer>>>,
}

fn start_or_update_local(
    engine: &Arc<Mutex<Option<LocalDnsServer>>>,
    local_ip: Ipv4Addr,
    cfg: EngineConfig,
) -> Result<(Ipv4Addr, Option<std::net::Ipv6Addr>), String> {
    if service::query_service_status().running {
        if let Ok(mut guard) = engine.lock() { *guard = None; }
        return Ok((local_ip, None));
    }
    let mut guard = engine.lock().map_err(|_| "Engine lock poisoned")?;
    if let Some(srv) = guard.as_ref() {
        srv.update_config(cfg);
        return Ok((srv.bound_ip, srv.bound_ip6));
    }
    let srv = LocalDnsServer::start(local_ip, cfg)?;
    let res = (srv.bound_ip, srv.bound_ip6);
    *guard = Some(srv);
    Ok(res)
}

pub fn apply_profile_task(params: ApplyProfileParams<'_>, watchdog: Arc<Mutex<Option<usize>>>) -> Task<Message> {
    let ApplyProfileParams { profile: p, target, active_refs, default_adapter, prev, system_dns_fallback, rollback_secs, host_rules, local_ip, engine } = params;
    let skip_dns = should_preserve_active_dns(&p, &target, &active_refs, default_adapter);
    let ask_rollback = p.mode == ProfileMode::StaticIpAndDns && rollback_secs > 0;
    let native_doh = extras::supports_native_doh();
    let needs_local = p.requires_local_engine(native_doh) && !skip_dns;
    let has_doh = p.enabled_dns().any(|e| e.kind == DnsEndpointKind::DoH);
    let cfg = build_engine_cfg(Some(&p), &host_rules, system_dns_fallback);

    spawn_bg(move || {
        if !needs_local {
            if let Ok(mut guard) = engine.lock() { *guard = None; }
            signal_watchdog_clean_exit(&watchdog);
            match WindowsBackend.apply_profile(&p, &target, skip_dns) {
                Ok(()) => return Ok(ActionFeedback {
                    message: if skip_dns { format!("Applied '{}' IP (DNS preserved)", p.name) } else { format!("Applied '{}' to '{target}'", p.name) },
                    rollback_snapshot: if ask_rollback { prev } else { None },
                }),
                Err(_) if !skip_dns && has_doh => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        let using_svc = service::query_service_status().running;
        let (bound4, bound6) = start_or_update_local(&engine, local_ip, cfg)?;
        if !using_svc { ensure_watchdog(&watchdog); }
        WindowsBackend.apply_profile(&p, &target, true).map_err(|e| e.to_string())?;
        apply::apply_local_dns_redirect(&target, bound4, bound6).map_err(|e| e.to_string())?;
        let via = if using_svc { "Windows Service" } else { "Local Engine" };
        Ok(ActionFeedback { message: format!("Applied '{}' via {via} ({bound4}:53)", p.name), rollback_snapshot: if ask_rollback { prev } else { None } })
    }, Message::ActionFinished)
}

pub fn cleanup_local_dns_on_exit(adapter: Option<&str>, undo: Option<&AdapterSnapshot>, engine: &Arc<Mutex<Option<LocalDnsServer>>>) {
    let running = engine.lock().ok().is_some_and(|mut g| g.take().is_some());
    if !running { return; }
    if let Some(snap) = undo {
        let _ = WindowsBackend.restore_snapshot(snap);
    } else if let Some(adp) = adapter {
        let _ = WindowsBackend.reset_adapter(adp, false, true);
    }
    if let Ok(adapters) = inspect::list_adapters_with_luids() {
        for a in adapters {
            if a.state.dns4.iter().any(|ip| ip.octets()[0] == 127 && ip.octets()[1] == 53) {
                let _ = apply::reset_adapter(&a.state.name, false, true);
            }
        }
    }
}

pub fn reset_profile_task(
    p: &NetworkProfile, target: String, active_refs: &[&NetworkProfile],
    default_adapter: Option<&str>, engine: Arc<Mutex<Option<LocalDnsServer>>>,
) -> Task<Message> {
    let action = plan_profile_reset(p, &target, active_refs, default_adapter);
    spawn_bg(move || {
        if let Ok(mut guard) = engine.lock() { *guard = None; }
        let msg = match action {
            ResetAction::RevertDnsToProfile { dns4, dns6, source_name } => { WindowsBackend.apply_dns(&target, dns4, dns6).map_err(|e| e.to_string())?; format!("Reverted DNS to '{source_name}'") }
            ResetAction::ResetDnsOnlyToDhcp => { WindowsBackend.reset_adapter(&target, false, true).map_err(|e| e.to_string())?; format!("Reset DNS on '{target}' to DHCP") }
            ResetAction::ResetIpOnlyKeepDns => { WindowsBackend.reset_adapter(&target, true, false).map_err(|e| e.to_string())?; format!("Reset IP on '{target}' (DNS kept)") }
            ResetAction::ResetAllToDhcp => { WindowsBackend.reset_adapter(&target, true, true).map_err(|e| e.to_string())?; format!("Reset '{target}' to DHCP") }
        };
        Ok(ActionFeedback { message: msg, rollback_snapshot: None })
    }, Message::ActionFinished)
}

pub fn quick_reset_task(target: String, engine: Arc<Mutex<Option<LocalDnsServer>>>) -> Task<Message> {
    spawn_bg(move || {
        if let Ok(mut guard) = engine.lock() { *guard = None; }
        WindowsBackend.reset_adapter(&target, true, true).map_err(|e| e.to_string())?;
        Ok(ActionFeedback { message: format!("Reset '{target}' to DHCP"), rollback_snapshot: None })
    }, Message::ActionFinished)
}

pub fn flush_dns_task() -> Task<Message> {
    spawn_bg(|| { WindowsBackend.flush_dns_cache().map_err(|e| e.to_string())?; Ok(ActionFeedback { message: "Windows DNS resolver cache flushed".into(), rollback_snapshot: None }) }, Message::ActionFinished)
}

pub fn undo_task(snap: AdapterSnapshot) -> Task<Message> {
    spawn_bg(move || { WindowsBackend.restore_snapshot(&snap).map_err(|e| e.to_string())?; Ok(ActionFeedback { message: format!("Restored '{}'", snap.adapter_name), rollback_snapshot: None }) }, Message::ActionFinished)
}

pub fn resolve_target(target: &AdapterTarget, def: Option<&str>) -> Option<String> { resolve_target_adapter(target, def).map(str::to_string) }

pub fn save_editor_to_store(store: &mut ProfileStore, ed: &ProfileEditorState) -> Result<String, String> {
    let p = ed.to_profile()?;
    let orig = ed.original_name.as_deref();
    if orig != Some(p.name.as_str()) && store.profiles.iter().any(|x| x.name.eq_ignore_ascii_case(&p.name)) {
        return Err(format!("'{}' already exists", p.name));
    }
    store.learned.learn_from(&p);
    if let Some(i) = orig.and_then(|o| store.profiles.iter().position(|x| x.name == o)) { store.profiles[i] = p.clone(); } else { store.profiles.push(p.clone()); }
    Ok(p.name)
}

pub fn import_global_presets(store: &mut ProfileStore) -> usize {
    let mut added = 0;
    for preset in GLOBAL_DNS_PRESETS {
        if store.profiles.iter().any(|p| p.name.eq_ignore_ascii_case(preset.name)) { continue; }
        let (v4s, v6s) = (preset.dns4.servers(), preset.dns6.servers());
        let dns_list: Vec<DnsEndpoint> = (0..v4s.len().max(v6s.len())).map(|i| DnsEndpoint {
            enabled: true,
            kind: DnsEndpointKind::Plain,
            target: v4s.get(i).map_or_else(String::new, ToString::to_string),
            secondary: v6s.get(i).map_or_else(String::new, ToString::to_string),
        }).collect();
        store.profiles.push(NetworkProfile { name: preset.name.into(), target: AdapterTarget::Auto, mode: ProfileMode::DnsOnly, dns_list, ..Default::default() });
        added += 1;
    }
    added
}