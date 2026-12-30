use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::ComponentHandle;

use super::{open_confirm, profiles::run_benchmark_bg, send_ipc_ok, update_setting_and_reload};
use crate::diagnostics::dns_bench::detect_public_ecs_subnet;
use crate::dns_engine::codec::parse_ecs_v4;
use crate::dns_engine::log::service_log_path;
use crate::domain::profile::IpPriority;
use crate::platform::ipc_proto::IpcRequest;
use crate::platform::os::{apply, extras, ipc, service};
use crate::platform::{CurrentBackend, NetworkBackend};
use crate::storage::{
    BackgroundMode, ThemePreset, default_config_path, export_backup_json, load_store,
    parse_portable_backup, save_store,
};
use crate::ui::state::{
    AppState, PendingConfirm, ensure_daemon_running, notify_engine_reload, refresh_snapshot_async,
    show_toast, sync_palette, trigger_apply_profile,
};
use crate::ui::{AppWindow, Theme};
use crate::updater::{CURRENT_VERSION, REPO_URL, check_latest_release};

pub(super) fn wire_settings_and_overlay_callbacks(app: &AppWindow, state: &Arc<Mutex<AppState>>) {
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_detect_ecs_subnet(move || {
            let w2 = weak.clone();
            let s2 = st_arc.clone();
            show_toast(&weak, &st_arc, 0, "Detecting public IPv4 /24 subnet...");
            std::thread::spawn(move || {
                let local_pub = s2
                    .lock()
                    .ok()
                    .and_then(|st| st.selected_adapter().and_then(|a| a.ipv4));
                let res = detect_public_ecs_subnet(local_pub);
                let _ = slint::invoke_from_event_loop(move || match res {
                    Ok(cidr) => {
                        if let Some(app) = w2.upgrade() {
                            app.set_ecs_subnet(cidr.clone().into());
                        }
                        if let Ok(mut st) = s2.lock() {
                            st.store.settings.ecs_subnet = cidr.clone();
                            let _ = st.save();
                        }
                        notify_engine_reload();
                        show_toast(&w2, &s2, 1, format!("Detected & saved ECS: {cidr}"));
                    }
                    Err(e) => show_toast(&w2, &s2, 3, format!("ECS detect failed: {e}")),
                });
            });
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_theme_changed(move |idx| {
            if let (Ok(mut st), Some(app)) = (st_arc.lock(), weak.upgrade()) {
                st.store.settings.theme = ThemePreset::from_index(idx.max(0) as usize);
                let _ = st.save();
                app.global::<Theme>().set_theme_index(idx);
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_ui_scale_changed(move |scale| {
            let clamped = scale.clamp(0.85, 1.35);
            if let (Ok(mut st), Some(app)) = (st_arc.lock(), weak.upgrade()) {
                st.store.settings.ui_scale = clamped;
                let _ = st.save();
                app.global::<Theme>().set_scale(clamped);
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_app_proxy_saved(move |proxy| {
            let clean = proxy.trim().to_string();
            if !clean.is_empty() {
                let low = clean.to_ascii_lowercase();
                if !(low.starts_with("socks5://")
                    || low.starts_with("socks5h://")
                    || low.starts_with("http://")
                    || low.starts_with("https://"))
                {
                    return show_toast(
                        &weak,
                        &st_arc,
                        2,
                        "Proxy must start with socks5:// or http:// (or leave empty)",
                    );
                }
            }
            if let Ok(mut st) = st_arc.lock() {
                st.store.settings.app_proxy = clean.clone();
                let _ = st.save();
            }
            show_toast(
                &weak,
                &st_arc,
                1,
                if clean.is_empty() {
                    "Download proxy cleared (direct connection)"
                } else {
                    "Download proxy saved"
                },
            );
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_bg_mode_changed(move |idx| {
            let new_mode = if idx == 1 {
                BackgroundMode::WindowsService
            } else {
                BackgroundMode::TrayWorker
            };
            let (autostart, cfg_path, saved_prof, saved_adp) = if let Ok(mut st) = st_arc.lock() {
                st.store.settings.background_mode = new_mode;
                let _ = st.save();
                (
                    st.store.settings.start_with_windows,
                    st.config_path.clone(),
                    st.store.active_local_profile.clone(),
                    st.store.active_local_adapter.clone(),
                )
            } else {
                (false, default_config_path(), None, None)
            };
            let w2 = weak.clone();
            let s2 = st_arc.clone();
            std::thread::spawn(move || {
                if autostart {
                    let _ = extras::set_gui_autostart(new_mode == BackgroundMode::TrayWorker);
                    let _ =
                        service::set_service_autostart(new_mode == BackgroundMode::WindowsService);
                }
                let msg = match new_mode {
                    BackgroundMode::WindowsService => {
                        // Seamless handoff: stop tray worker WITHOUT resetting active profile/DNS
                        let _ = ipc::send_request(&IpcRequest::HandoffStop);
                        std::thread::sleep(Duration::from_millis(300));
                        service::install_and_start(autostart)
                            .map(|()| "Switched to Windows Service (seamless handoff)".to_string())
                            .map_err(|e| e.to_string())
                    }
                    BackgroundMode::TrayWorker => {
                        let _ = ipc::send_request(&IpcRequest::HandoffStop);
                        std::thread::sleep(Duration::from_millis(200));
                        let _ = service::stop_and_uninstall();
                        if let Some(pname) = saved_prof {
                            if let Ok(mut st) = load_store(&cfg_path) {
                                st.active_local_profile = Some(pname.clone());
                                st.active_local_adapter = saved_adp;
                                let _ = save_store(&cfg_path, &st);
                            }
                            match ensure_daemon_running(BackgroundMode::TrayWorker) {
                                Ok(()) => Ok(format!("Switched '{pname}' to Tray Worker")),
                                Err(e) => Err(e),
                            }
                        } else {
                            Ok("Switched to Lightweight Tray Worker mode".to_string())
                        }
                    }
                };
                let _ = slint::invoke_from_event_loop(move || {
                    match msg {
                        Ok(m) => show_toast(&w2, &s2, 1, m),
                        Err(e) => show_toast(&w2, &s2, 3, e),
                    }
                    refresh_snapshot_async(w2, s2);
                });
            });
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_local_ip_saved(move |ip| {
            if ip.trim().parse::<Ipv4Addr>().is_err() {
                return show_toast(&weak, &st_arc, 2, "Enter a valid IPv4 loopback address");
            }
            if let Ok(mut st) = st_arc.lock() {
                st.store.settings.local_dns_ip = ip.trim().into();
                let _ = st.save();
            }
            notify_engine_reload();
            show_toast(&weak, &st_arc, 1, "Local bind IP updated");
        });
    }
    {
        let st_arc = state.clone();
        app.on_toggle_fastest_ip(move |v| {
            update_setting_and_reload(&st_arc, true, |s| s.optimize_fastest_ip = v);
        });
    }
    {
        let st_arc = state.clone();
        app.on_toggle_serve_stale(move |v| {
            update_setting_and_reload(&st_arc, true, |s| s.serve_stale_cache = v);
        });
    }
    {
        let st_arc = state.clone();
        app.on_toggle_skip_https(move |v| {
            update_setting_and_reload(&st_arc, true, |s| s.skip_https_svcb = v);
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_ip_priority_changed(move |idx| {
            let pref = IpPriority::from_index(idx);
            update_setting_and_reload(&st_arc, true, |s| s.ip_priority = pref);
            show_toast(
                &weak,
                &st_arc,
                1,
                format!("IP priority set to {}", pref.label()),
            );
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_ecs_subnet_saved(move |raw| {
            let clean = raw.trim().to_string();
            if !clean.is_empty() && parse_ecs_v4(&clean).is_none() {
                return show_toast(
                    &weak,
                    &st_arc,
                    2,
                    "Enter a valid IPv4 or CIDR (e.g. 185.10.20.0/24) or leave empty",
                );
            }
            if let Ok(mut st) = st_arc.lock() {
                st.store.settings.ecs_subnet = clean.clone();
                let _ = st.save();
            }
            notify_engine_reload();
            show_toast(
                &weak,
                &st_arc,
                1,
                if clean.is_empty() {
                    "EDNS Client Subnet (ECS) disabled"
                } else {
                    "EDNS Client Subnet (ECS) saved"
                },
            );
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_toggle_lan_dns(move |v| {
            if let Ok(mut st) = st_arc.lock() {
                st.store.settings.allow_lan_dns = v;
                let _ = st.save();
            }
            let w2 = weak.clone();
            let s2 = st_arc.clone();
            std::thread::spawn(move || {
                apply::set_lan_dns_firewall(v);
                notify_engine_reload();
                let _ = slint::invoke_from_event_loop(move || {
                    show_toast(
                        &w2,
                        &s2,
                        1,
                        if v {
                            "LAN DNS sharing enabled (Port 53 · LocalSubnet)"
                        } else {
                            "LAN DNS sharing disabled"
                        },
                    );
                    refresh_snapshot_async(w2, s2);
                });
            });
        });
    }
    {
        let st_arc = state.clone();
        app.on_toggle_auto_updates(move |v| {
            update_setting_and_reload(&st_arc, false, |s| s.auto_check_updates = v);
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_toggle_autostart(move |v| {
            let mode = st_arc
                .lock()
                .map(|s| s.store.settings.background_mode)
                .unwrap_or(BackgroundMode::TrayWorker);
            let res = match mode {
                BackgroundMode::TrayWorker => {
                    let _ = service::set_service_autostart(false);
                    extras::set_gui_autostart(v)
                }
                BackgroundMode::WindowsService => {
                    let _ = extras::set_gui_autostart(false);
                    service::set_service_autostart(v)
                }
            };
            match res {
                Ok(()) => {
                    if let Ok(mut st) = st_arc.lock() {
                        st.store.settings.start_with_windows = v;
                        let _ = st.save();
                    }
                    show_toast(&weak, &st_arc, 1, "Startup preference updated");
                }
                Err(e) => show_toast(&weak, &st_arc, 3, e.to_string()),
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_save_poison_ips(move |txt| {
            let ips: Vec<String> = txt
                .split(['\n', '\r', ',', ';', ' '])
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let n = ips.len();
            if let Ok(mut st) = st_arc.lock() {
                st.store.settings.poison_ips = ips;
                let _ = st.save();
            }
            notify_engine_reload();
            show_toast(&weak, &st_arc, 1, format!("Saved {n} filter IPs"));
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_service_install_start(move || {
            let auto = st_arc.lock().ok().is_some_and(|s| {
                s.store.settings.start_with_windows
                    && s.store.settings.background_mode == BackgroundMode::WindowsService
            });
            let w2 = weak.clone();
            let s2 = st_arc.clone();
            std::thread::spawn(move || {
                let _ = ipc::send_request(&IpcRequest::HandoffStop);
                std::thread::sleep(Duration::from_millis(300));
                let res = service::install_and_start(auto);
                let _ = slint::invoke_from_event_loop(move || {
                    match res {
                        Ok(()) => show_toast(&w2, &s2, 1, "Windows Service installed & started"),
                        Err(e) => show_toast(&w2, &s2, 3, e.to_string()),
                    }
                    refresh_snapshot_async(w2, s2);
                });
            });
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_service_stop_remove(move || {
            open_confirm(
                &weak,
                &st_arc,
                PendingConfirm::RemoveService,
                "Stop & Remove Windows Service",
                "Stop and uninstall the NetShiftDns Windows Service?".into(),
                "Stop & Remove",
                true,
            );
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_open_service_log(move || {
            let p = service_log_path(&default_config_path());
            if p.exists() {
                let _ = extras::open_url(&p.to_string_lossy());
            } else {
                show_toast(&weak, &st_arc, 0, "No service errors logged yet");
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_check_updates(move || {
            if let Some(app) = weak.upgrade() {
                app.set_update_busy(true);
                app.set_update_status_text("Checking GitHub Releases...".into());
            }
            let app_proxy = st_arc
                .lock()
                .map(|s| s.store.settings.app_proxy.clone())
                .unwrap_or_default();
            let w2 = weak.clone();
            let s2 = st_arc.clone();
            std::thread::spawn(move || {
                let proxy = (!app_proxy.trim().is_empty()).then_some(app_proxy.as_str());
                let res = check_latest_release(proxy);
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = w2.upgrade() else { return };
                    app.set_update_busy(false);
                    match res {
                        Ok(Some(info)) => {
                            app.set_update_available(true);
                            app.set_update_version_label(info.version.clone().into());
                            app.set_update_status_text(
                                format!("New verified release v{} available!", info.version).into(),
                            );
                            if let Ok(mut st) = s2.lock() {
                                st.latest_release = Some(info);
                            }
                        }
                        Ok(None) => app.set_update_status_text(
                            format!("You are up to date (v{CURRENT_VERSION}).").into(),
                        ),
                        Err(e) => app.set_update_status_text(e.into()),
                    }
                });
            });
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_install_update(move || {
            open_confirm(
                &weak,
                &st_arc,
                PendingConfirm::InstallUpdate,
                "Install Verified Update",
                "Download the latest NetShift release, verify its SHA-256 checksum, and restart?"
                    .into(),
                "Download & Install",
                false,
            );
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_open_repo(move || {
            if let Err(e) = extras::open_url(REPO_URL) {
                show_toast(&weak, &st_arc, 3, e.to_string());
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_export_backup(move || {
            let Some(dest) = extras::pick_save_json_file("netshift-backup.json") else {
                return;
            };
            let res = st_arc
                .lock()
                .map_err(|_| "State lock error".to_string())
                .and_then(|st| {
                    let json = export_backup_json(&st.store).map_err(|e| e.to_string())?;
                    std::fs::write(&dest, json).map_err(|e| e.to_string())
                });
            match res {
                Ok(()) => show_toast(
                    &weak,
                    &st_arc,
                    1,
                    format!("Backup saved to {}", dest.display()),
                ),
                Err(e) => show_toast(&weak, &st_arc, 3, format!("Backup failed: {e}")),
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_import_backup(move || {
            let Some(src) = extras::pick_open_json_file() else {
                return;
            };
            let adapter_names: Vec<String> = st_arc
                .lock()
                .map(|st| st.adapters.iter().map(|a| a.name.clone()).collect())
                .unwrap_or_default();
            let parsed = std::fs::read_to_string(&src)
                .map_err(|e| e.to_string())
                .and_then(|raw| parse_portable_backup(&raw, &adapter_names));
            match parsed {
                Ok(store) => {
                    let p_cnt = store.profiles.len();
                    let h_cnt = store.host_rules.len();
                    let g_cnt = store.rule_groups.len();
                    open_confirm(
                        &weak,
                        &st_arc,
                        PendingConfirm::RestoreBackup(Box::new(store)),
                        "Restore NetShift Backup",
                        format!(
                            "Replace current configuration with backup ({p_cnt} profiles, {h_cnt} Split-DNS rules, {g_cnt} blocklists)?"
                        ),
                        "Restore Backup",
                        true,
                    );
                }
                Err(e) => show_toast(&weak, &st_arc, 3, e),
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_confirm_rollback(move || {
            if let Ok(mut st) = st_arc.lock() {
                st.pending_rollback = None;
            }
            if let Some(app) = weak.upgrade() {
                app.set_rollback_active(false);
            }
            show_toast(&weak, &st_arc, 1, "Static IP configuration confirmed");
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_cancel_rollback(move || {
            let snap = st_arc
                .lock()
                .ok()
                .and_then(|mut s| s.pending_rollback.take().map(|(x, _)| x));
            if let Some(app) = weak.upgrade() {
                app.set_rollback_active(false);
            }
            if let Some(snap) = snap {
                let w2 = weak.clone();
                let s2 = st_arc.clone();
                std::thread::spawn(move || {
                    let res = CurrentBackend.restore_snapshot(&snap);
                    let _ = slint::invoke_from_event_loop(move || {
                        match res {
                            Ok(()) => {
                                show_toast(&w2, &s2, 2, format!("Reverted '{}'", snap.adapter_name))
                            }
                            Err(e) => show_toast(&w2, &s2, 3, e.to_string()),
                        }
                        refresh_snapshot_async(w2, s2);
                    });
                });
            }
        });
    }
    {
        let weak = app.as_weak();
        app.on_dismiss_toast(move || {
            if let Some(app) = weak.upgrade() {
                app.set_toast_visible(false);
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_palette_query_changed(move |q| {
            if let (Ok(st), Some(app)) = (st_arc.lock(), weak.upgrade()) {
                sync_palette(&app, &st, &q);
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_palette_execute(move |id| {
            let cmd = id.to_string();
            if let Some(pname) = cmd.strip_prefix("apply:") {
                trigger_apply_profile(weak.clone(), st_arc.clone(), pname.to_string());
            } else if cmd == "cmd:flush" {
                let w2 = weak.clone();
                let s2 = st_arc.clone();
                std::thread::spawn(move || {
                    let res = if ipc::is_daemon_alive() {
                        send_ipc_ok(IpcRequest::FlushDns, "Flushed DNS caches")
                    } else {
                        CurrentBackend
                            .flush_dns_cache()
                            .map(|()| "DNS cache flushed".into())
                            .map_err(|e| e.to_string())
                    };
                    let _ = slint::invoke_from_event_loop(move || match res {
                        Ok(m) => show_toast(&w2, &s2, 1, m),
                        Err(e) => show_toast(&w2, &s2, 3, e),
                    });
                });
            } else if cmd == "cmd:reset" {
                open_confirm(
                    &weak,
                    &st_arc,
                    PendingConfirm::ResetDhcp,
                    "Reset Adapter to DHCP",
                    "Reset IPv4, IPv6, and DNS settings back to automatic DHCP?".into(),
                    "Reset to DHCP",
                    true,
                );
            } else if cmd == "cmd:bench" {
                run_benchmark_bg(weak.clone(), st_arc.clone());
            } else if cmd == "cmd:refresh" {
                refresh_snapshot_async(weak.clone(), st_arc.clone());
            }
        });
    }
}
