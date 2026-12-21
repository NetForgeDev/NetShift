use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::{ComponentHandle, ModelRc, SharedString, Timer, TimerMode, VecModel, Weak};

use super::state::{
    AppState, PendingConfirm, ensure_daemon_running, notify_engine_reload, refresh_snapshot_async,
    show_toast, sync_all_ui, sync_editor_dns, sync_filtered_logs, sync_live_telemetry,
    sync_palette, trigger_apply_profile,
};
use super::suggestions::{SuggestField, suggestions_for};
use super::{AppWindow, PlatformInput, Theme};
use crate::diagnostics::dns_bench::{
    benchmark_profiles_sync, detect_public_ecs_subnet, direct_lookup_sync,
    run_network_quality_test, target_for_profile,
};
use crate::dns_engine::codec::parse_ecs_v4;
use crate::dns_engine::log::service_log_path;
use crate::domain::hosts::{
    GLOBAL_BLOCKLIST_PRESETS, GroupAction, HostAction, HostRule, RuleGroup,
    collect_effective_rules, export_host_rules, format_policy_summary, normalize_domain,
    normalize_pattern_list, parse_host_rules_bulk, resolve_domain_policy,
};
use crate::domain::matcher::is_local_engine_dns;
use crate::domain::presets::GLOBAL_DNS_PRESETS;
use crate::domain::profile::{
    AdapterTarget, AutoTrigger, DnsEndpoint, DnsEndpointKind, IpPriority, IpV4Config, IpV6Config,
    NetworkProfile, ProfileMode, UpstreamStrategy, cidr_to_mask, normalize_mac,
};
use crate::engine_host::{
    fetch_and_store_blocklist, reset_profile_direct, run_due_blocklist_updates,
};
use crate::platform::ipc_proto::{EngineStatusDto, IpcRequest, IpcResponse};
use crate::platform::os::monitor::NetworkMonitor;
use crate::platform::os::{apply, extras, inspect, ipc, service};
use crate::platform::{CurrentBackend, NetworkBackend};
use crate::storage::{
    BackgroundMode, ThemePreset, blocklist_file_path, default_config_path, delete_blocklist_file,
    export_backup_json, export_profile_json, import_global_presets, load_stats, load_store,
    parse_portable_backup, sanitize_group_id, save_stats, save_store,
};
use crate::updater::{CURRENT_VERSION, REPO_URL, check_latest_release, download_and_apply_update};

const fn dns_kind_from_idx(idx: i32) -> DnsEndpointKind {
    match idx {
        1 => DnsEndpointKind::DoH,
        2 => DnsEndpointKind::DoT,
        3 => DnsEndpointKind::DoQ,
        4 => DnsEndpointKind::Proxy,
        _ => DnsEndpointKind::Plain,
    }
}

fn non_empty_proxy(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

fn send_ipc_ok(req: IpcRequest, default_ok: &str) -> Result<String, String> {
    match ipc::send_request(&req)? {
        IpcResponse::Ok { message } => Ok(message),
        IpcResponse::Error { message } => Err(message),
        _ => Ok(default_ok.to_string()),
    }
}

fn update_setting_and_reload<F>(state: &Arc<Mutex<AppState>>, reload_engine: bool, f: F)
where
    F: FnOnce(&mut crate::storage::AppSettings),
{
    if let Ok(mut st) = state.lock() {
        f(&mut st.store.settings);
        let _ = st.save();
    }
    if reload_engine {
        notify_engine_reload();
    }
}

fn update_editor_suggestions(app: &AppWindow, st: &AppState, field_idx: i32, query: &str) {
    let Some(field) = SuggestField::from_index(field_idx) else {
        app.set_ed_suggest_field(0);
        app.set_ed_suggestions(ModelRc::new(VecModel::from(Vec::<SharedString>::new())));
        return;
    };
    let kind = dns_kind_from_idx(app.get_ed_new_kind_idx());
    let items: Vec<SharedString> = suggestions_for(field, query, kind, &st.store.learned)
        .into_iter()
        .map(SharedString::from)
        .collect();
    app.set_ed_suggest_field(field_idx);
    app.set_ed_suggestions(ModelRc::new(VecModel::from(items)));
}

fn open_confirm(
    weak: &Weak<AppWindow>,
    st_arc: &Arc<Mutex<AppState>>,
    act: PendingConfirm,
    title: &str,
    body: String,
    btn: &str,
    danger: bool,
) {
    if let Ok(mut st) = st_arc.lock() {
        st.pending_confirm = Some(act);
    }
    if let Some(app) = weak.upgrade() {
        app.set_confirm_title(title.into());
        app.set_confirm_body(body.into());
        app.set_confirm_label(btn.into());
        app.set_confirm_danger(danger);
        app.set_confirm_open(true);
    }
}

fn open_editor_for(
    weak: &Weak<AppWindow>,
    st_arc: &Arc<Mutex<AppState>>,
    existing: Option<String>,
) {
    let Some(app) = weak.upgrade() else { return };
    let Ok(mut st) = st_arc.lock() else { return };
    let mut opts: Vec<SharedString> = vec![st.default_adapter.as_ref().map_or_else(
        || "Auto (Physical)".into(),
        |n| format!("Auto ({n})").into(),
    )];
    opts.extend(
        st.adapters
            .iter()
            .map(|a| SharedString::from(a.name.as_str())),
    );
    app.set_ed_adapter_options(ModelRc::new(VecModel::from(opts)));

    st.ed_editing_dns_idx = None;
    app.set_ed_new_kind_idx(0);
    app.set_ed_new_target("".into());
    app.set_ed_new_secondary("".into());

    if let Some(name) = existing
        && let Some(p) = st.store.profiles.iter().find(|x| x.name == name).cloned()
    {
        st.ed_original_name = Some(p.name.clone());
        st.ed_dns_list = p.dns_list.clone();
        app.set_editor_heading(format!("Edit Profile: {}", p.name).into());
        app.set_editor_is_edit(true);
        app.set_ed_name(p.name.into());
        let adp_idx = match &p.target {
            AdapterTarget::Auto => 0,
            AdapterTarget::Named(n) => st
                .adapters
                .iter()
                .position(|a| &a.name == n)
                .map_or(0, |i| i + 1),
        };
        app.set_ed_adapter_idx(adp_idx as i32);
        app.set_ed_mode_idx(if p.mode == ProfileMode::StaticIpAndDns {
            1
        } else {
            0
        });
        app.set_ed_strategy_idx(match p.strategy {
            UpstreamStrategy::Failover => 0,
            UpstreamStrategy::Parallel => 1,
            UpstreamStrategy::LoadBalance => 2,
            UpstreamStrategy::Adaptive => 3,
        });
        match &p.auto_trigger {
            AutoTrigger::Manual => {
                app.set_ed_trigger_idx(0);
                app.set_ed_trigger_target("".into());
            }
            AutoTrigger::OnWifiSsid { ssid } => {
                app.set_ed_trigger_idx(1);
                app.set_ed_trigger_target(ssid.clone().into());
            }
            AutoTrigger::OnAdapterConnect { adapter } => {
                app.set_ed_trigger_idx(2);
                app.set_ed_trigger_target(adapter.clone().into());
            }
            AutoTrigger::OnGatewayMac { mac } => {
                app.set_ed_trigger_idx(3);
                app.set_ed_trigger_target(mac.clone().into());
            }
        }
        app.set_ed_use_local(p.use_local_engine);
        app.set_ed_pinned(p.pinned);
        app.set_ed_ip4(
            p.ipv4
                .address
                .map_or(String::new(), |v| v.to_string())
                .into(),
        );
        app.set_ed_mask4(
            p.ipv4
                .subnet_mask
                .map_or(String::new(), |v| v.to_string())
                .into(),
        );
        app.set_ed_gw4(
            p.ipv4
                .gateway
                .map_or(String::new(), |v| v.to_string())
                .into(),
        );
        app.set_ed_ip6(
            p.ipv6
                .address
                .map_or(String::new(), |v| v.to_string())
                .into(),
        );
        app.set_ed_prefix6(
            p.ipv6
                .prefix_length
                .map_or(String::new(), |v| v.to_string())
                .into(),
        );
        app.set_ed_gw6(
            p.ipv6
                .gateway
                .map_or(String::new(), |v| v.to_string())
                .into(),
        );
    } else {
        st.ed_original_name = None;
        st.ed_dns_list.clear();
        app.set_editor_heading("New Profile".into());
        app.set_editor_is_edit(false);
        app.set_ed_name("".into());
        app.set_ed_adapter_idx(0);
        app.set_ed_mode_idx(0);
        app.set_ed_strategy_idx(0);
        app.set_ed_trigger_idx(0);
        app.set_ed_trigger_target("".into());
        app.set_ed_use_local(false);
        app.set_ed_pinned(false);
        app.set_ed_ip4("".into());
        app.set_ed_mask4("".into());
        app.set_ed_gw4("".into());
        app.set_ed_ip6("".into());
        app.set_ed_prefix6("".into());
        app.set_ed_gw6("".into());
    }
    sync_editor_dns(&app, &st);
    update_editor_suggestions(&app, &st, 1, "");
    app.set_editor_open(true);
}

fn run_benchmark_bg(weak: Weak<AppWindow>, st_arc: Arc<Mutex<AppState>>) {
    let targets = st_arc
        .lock()
        .ok()
        .map(|st| {
            st.store
                .profiles
                .iter()
                .filter_map(target_for_profile)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if let Some(app) = weak.upgrade() {
        app.set_benching(true);
    }
    std::thread::spawn(move || {
        let results = benchmark_profiles_sync(targets);
        let _ = slint::invoke_from_event_loop(move || {
            if let Ok(mut st) = st_arc.lock() {
                st.latencies = results.into_iter().collect();
                if let Some(app) = weak.upgrade() {
                    app.set_benching(false);
                    sync_all_ui(&app, &st);
                }
            }
            show_toast(&weak, &st_arc, 1, "Protocol latency benchmark completed");
        });
    });
}

pub fn run_gui() -> Result<(), Box<dyn std::error::Error>> {
    let app = AppWindow::new()?;
    let state = Arc::new(Mutex::new(AppState::new()));
    app.global::<PlatformInput>()
        .on_ctrl_key(|| extras::active_ctrl_shortcut_key().into());
    let icon_rgba = crate::ui::icon::render_rgba(32);
    let icon_buf =
        slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(&icon_rgba, 32, 32);
    app.set_app_icon(slint::Image::from_rgba8(icon_buf));

    // Center the window BEFORE showing it so it opens directly centered with zero startup flash
    let (cx, cy) = extras::centered_window_pos(1140.0, 730.0);
    app.window()
        .set_position(slint::PhysicalPosition::new(cx, cy));

    // Retry applying native Win32 .ico via PID + title matched HWND for up to 10s on slow cold boots
    let init_win_timer = Rc::new(Timer::default());
    {
        let timer_ref = init_win_timer.clone();
        let attempts = std::sync::atomic::AtomicU8::new(0);
        init_win_timer.start(TimerMode::Repeated, Duration::from_millis(100), move || {
            let n = attempts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if extras::apply_window_icon("NetShift") || n >= 100 {
                timer_ref.stop();
            }
        });
    }

    // Crash / abrupt power-off DNS auto-recovery + scheduled blocklist check on GUI startup
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        std::thread::spawn(move || {
            let cfg_path = default_config_path();
            let store = load_store(&cfg_path).unwrap_or_default();
            if !ipc::is_daemon_alive() {
                if let Some(active_prof) = store.active_local_profile.clone() {
                    // Automatically resume the last active local profile after Tray exit, reboot, or crash
                    if ensure_daemon_running(store.settings.background_mode).is_ok() {
                        let _ = ipc::send_request(&IpcRequest::ApplyProfile {
                            name: active_prof.clone(),
                        });
                        let w2 = weak.clone();
                        let s2 = st_arc.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            show_toast(
                                &w2,
                                &s2,
                                1,
                                format!("Resumed local DNS profile '{active_prof}'"),
                            );
                            refresh_snapshot_async(w2, s2);
                        });
                    }
                } else if let Ok(list) = inspect::list_adapters_with_luids()
                    && list
                        .iter()
                        .any(|a| a.state.dns4.iter().copied().any(is_local_engine_dns))
                {
                    apply::restore_emergency_or_reset(&cfg_path, None);
                    let w2 = weak.clone();
                    let s2 = st_arc.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        show_toast(
                            &w2,
                            &s2,
                            2,
                            "Restored dangling local DNS from previous unexpected exit",
                        );
                        refresh_snapshot_async(w2, s2);
                    });
                }
            }
            if run_due_blocklist_updates(&cfg_path) {
                notify_engine_reload();
                refresh_snapshot_async(weak, st_arc);
            }
        });
    }

    if let Ok(st) = state.lock() {
        app.set_poison_ips_text(st.store.settings.poison_ips.join("\n").into());
        sync_all_ui(&app, &st);
    }

    refresh_snapshot_async(app.as_weak(), state.clone());
    {
        let (auto_upd, app_proxy) = state
            .lock()
            .ok()
            .map(|s| {
                (
                    s.store.settings.auto_check_updates,
                    s.store.settings.app_proxy.clone(),
                )
            })
            .unwrap_or((false, String::new()));
        if auto_upd {
            let weak = app.as_weak();
            let st_arc = state.clone();
            std::thread::spawn(move || {
                let proxy = (!app_proxy.trim().is_empty()).then_some(app_proxy.as_str());
                let res = check_latest_release(proxy);
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak.upgrade() else { return };
                    match res {
                        Ok(Some(info)) => {
                            app.set_update_available(true);
                            app.set_update_version_label(info.version.clone().into());
                            app.set_update_status_text(
                                format!("New verified release v{} is available!", info.version)
                                    .into(),
                            );
                            if let Ok(mut st) = st_arc.lock() {
                                st.latest_release = Some(info);
                            }
                        }
                        Ok(None) => app.set_update_status_text(
                            format!("You are on the latest version (v{CURRENT_VERSION}).").into(),
                        ),
                        Err(e) => app.set_update_status_text(e.into()),
                    }
                });
            });
        }
    }

    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        std::thread::spawn(move || {
            let (tx, rx) = std::sync::mpsc::channel();
            let Ok(_mon) = NetworkMonitor::start(tx) else {
                return;
            };
            while rx.recv().is_ok() {
                std::thread::sleep(Duration::from_millis(850));
                while rx.try_recv().is_ok() {}
                refresh_snapshot_async(weak.clone(), st_arc.clone());
            }
        });
    }

    let tick_timer = Timer::default();
    // Detect minimize->restore or focus regain and force a subtle, zero-flash full-surface repaint
    let restore_timer = Timer::default();
    let settle_timer = Rc::new(Timer::default());
    {
        let weak = app.as_weak();
        let settle_ref = settle_timer.clone();
        let was_min = std::sync::atomic::AtomicBool::new(false);
        let was_fg = std::sync::atomic::AtomicBool::new(true);
        restore_timer.start(TimerMode::Repeated, Duration::from_millis(250), move || {
            let is_min = extras::is_window_minimized("NetShift");
            let prev_min = was_min.swap(is_min, std::sync::atomic::Ordering::Relaxed);
            let is_fg = !is_min && extras::is_window_foreground("NetShift");
            let prev_fg = was_fg.swap(is_fg, std::sync::atomic::Ordering::Relaxed);

            if ((prev_min && !is_min) || (!prev_fg && is_fg))
                && let Some(app) = weak.upgrade()
            {
                extras::apply_window_icon("NetShift");
                extras::force_win32_repaint("NetShift");
                app.set_repaint_toggle(false);
                app.window().request_redraw();

                let w2 = weak.clone();
                settle_ref.start(
                    TimerMode::SingleShot,
                    Duration::from_millis(55),
                    move || {
                        if let Some(app) = w2.upgrade() {
                            app.set_repaint_toggle(true);
                            app.window().request_redraw();
                        }
                    },
                );
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        tick_timer.start(
            TimerMode::Repeated,
            Duration::from_millis(1200),
            move || {
                let Some(app) = weak.upgrade() else { return };
                let revert_snap = if let Ok(mut st) = st_arc.lock() {
                    if let Some((_, secs)) = &mut st.pending_rollback {
                        if *secs <= 1 {
                            app.set_rollback_active(false);
                            st.pending_rollback.take().map(|(s, _)| s)
                        } else {
                            *secs -= 1;
                            app.set_rollback_secs(*secs as i32);
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(snap) = revert_snap {
                    let w2 = weak.clone();
                    let s2 = st_arc.clone();
                    std::thread::spawn(move || {
                        let res = CurrentBackend.restore_snapshot(&snap);
                        let _ = slint::invoke_from_event_loop(move || {
                            match res {
                                Ok(()) => {
                                    show_toast(&w2, &s2, 2, "Reverted previous network config")
                                }
                                Err(e) => show_toast(&w2, &s2, 3, e.to_string()),
                            }
                            refresh_snapshot_async(w2, s2);
                        });
                    });
                }

                let want_logs = app.get_active_tab() == 4 && !app.get_log_paused();
                let w2 = weak.clone();
                let s2 = st_arc.clone();
                std::thread::spawn(move || {
                    let status = match ipc::send_request(&IpcRequest::GetStatus) {
                        Ok(IpcResponse::Status(s)) => s,
                        _ => EngineStatusDto::default(),
                    };
                    let logs = if want_logs && status.running && status.log_enabled {
                        match ipc::send_request(&IpcRequest::GetLogs) {
                            Ok(IpcResponse::Logs { entries }) => Some(entries),
                            _ => None,
                        }
                    } else {
                        None
                    };
                    let _ = slint::invoke_from_event_loop(move || {
                        let Ok(mut st) = s2.lock() else { return };
                        let status_changed = st.engine_status != status;
                        let logs_changed = logs.as_ref().is_some_and(|l| *l != st.raw_logs);
                        if !status_changed && !logs_changed {
                            return;
                        }
                        if status_changed {
                            st.engine_status = status;
                        }
                        if let Some(entries) = logs {
                            st.raw_logs = entries;
                        }
                        if let Some(app) = w2.upgrade() {
                            if status_changed {
                                sync_live_telemetry(&app, &st);
                            }
                            if logs_changed {
                                sync_filtered_logs(&app, &st);
                            }
                        }
                    });
                });
            },
        );
    }

    wire_overview_and_confirm_callbacks(&app, &state);
    wire_profile_and_editor_callbacks(&app, &state);
    wire_hosts_and_inspector_callbacks(&app, &state);
    wire_settings_and_overlay_callbacks(&app, &state);

    let jump_updates_timer = Rc::new(Timer::default());
    {
        let weak = app.as_weak();
        let timer_ref = jump_updates_timer.clone();
        app.on_jump_to_updates(move || {
            let w2 = weak.clone();
            // Trigger scroll after Slint mounts & lays out SettingsView
            timer_ref.start(
                TimerMode::SingleShot,
                Duration::from_millis(55),
                move || {
                    if let Some(app) = w2.upgrade() {
                        app.set_settings_scroll_seq(app.get_settings_scroll_seq() + 1);
                    }
                },
            );
        });
    }

    extras::trim_working_set();
    app.run()?;
    Ok(())
}

fn wire_overview_and_confirm_callbacks(app: &AppWindow, state: &Arc<Mutex<AppState>>) {
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_open_adapter_settings(move || {
            let name = st_arc
                .lock()
                .ok()
                .and_then(|st| st.selected_adapter().map(|a| a.name.clone()))
                .unwrap_or_default();
            if let Err(e) = extras::open_adapter_settings(&name) {
                show_toast(&weak, &st_arc, 3, e.to_string());
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_open_network_connections(move || {
            if let Err(e) = extras::open_network_connections() {
                show_toast(&weak, &st_arc, 3, e.to_string());
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_toggle_quick_power(move || {
            let (is_running, active_name, fallback_name) = st_arc
                .lock()
                .ok()
                .map(|st| {
                    let running = st.engine_status.running;
                    let act = st.engine_status.active_profile.clone().or_else(|| {
                        st.selected_adapter()
                            .and_then(|a| st.active_names_for(&a.name).into_iter().next())
                    });
                    let fb = st
                        .store
                        .active_local_profile
                        .clone()
                        .or_else(|| {
                            st.store
                                .profiles
                                .iter()
                                .find(|p| p.pinned)
                                .map(|p| p.name.clone())
                        })
                        .or_else(|| st.store.profiles.first().map(|p| p.name.clone()));
                    (running, act, fb)
                })
                .unwrap_or((false, None, None));

            if is_running || active_name.is_some() {
                let Some(adp) = st_arc
                    .lock()
                    .ok()
                    .and_then(|st| st.selected_adapter().map(|a| a.name.clone()))
                else {
                    return;
                };
                if let Some(app) = weak.upgrade() {
                    app.set_busy(true);
                }
                let w2 = weak.clone();
                let s2 = st_arc.clone();
                std::thread::spawn(move || {
                    let res = if let Some(pname) = active_name {
                        let cfg_path = s2
                            .lock()
                            .map(|s| s.config_path.clone())
                            .unwrap_or_else(|_| default_config_path());
                        if ipc::is_daemon_alive() {
                            let _ = ipc::send_request(&IpcRequest::HandoffStop);
                            std::thread::sleep(Duration::from_millis(200));
                        }
                        reset_profile_direct(&cfg_path, &pname)
                    } else {
                        CurrentBackend
                            .reset_adapter(&adp, false, true)
                            .map(|()| format!("Disconnected DNS on '{adp}'"))
                            .map_err(|e| e.to_string())
                    };
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = w2.upgrade() {
                            app.set_busy(false);
                        }
                        match res {
                            Ok(m) => show_toast(&w2, &s2, 1, m),
                            Err(e) => show_toast(&w2, &s2, 3, e),
                        }
                        refresh_snapshot_async(w2, s2);
                    });
                });
            } else if let Some(target_prof) = fallback_name {
                trigger_apply_profile(weak.clone(), st_arc.clone(), target_prof);
            } else {
                show_toast(&weak, &st_arc, 2, "Create or import a DNS profile first");
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_relaunch_admin(move || match extras::relaunch_as_admin() {
            Ok(()) => std::process::exit(0),
            Err(e) => show_toast(&weak, &st_arc, 3, e.to_string()),
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_refresh_clicked(move || {
            refresh_snapshot_async(weak.clone(), st_arc.clone());
            show_toast(&weak, &st_arc, 0, "Network adapters refreshed");
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_adapter_selected(move |idx| {
            if let Ok(mut st) = st_arc.lock() {
                st.selected_adapter_idx = idx.max(0) as usize;
                if let Some(app) = weak.upgrade() {
                    sync_all_ui(&app, &st);
                }
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_route_selected(move |idx| {
            let target = st_arc.lock().ok().and_then(|st| {
                if idx <= 0 {
                    None
                } else {
                    st.adapters.get((idx - 1) as usize).map(|a| a.name.clone())
                }
            });
            let w2 = weak.clone();
            let s2 = st_arc.clone();
            std::thread::spawn(move || {
                let res = CurrentBackend.set_default_internet_metric(target.as_deref());
                let _ = slint::invoke_from_event_loop(move || {
                    match res {
                        Ok(()) => show_toast(
                            &w2,
                            &s2,
                            1,
                            target.map_or_else(
                                || "Automatic metric restored".into(),
                                |n| format!("Default internet route set to '{n}'"),
                            ),
                        ),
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
        app.on_renew_dhcp_clicked(move || {
            let Some(adp) = st_arc
                .lock()
                .ok()
                .and_then(|st| st.selected_adapter().map(|a| a.name.clone()))
            else {
                return;
            };
            if let Some(app) = weak.upgrade() {
                app.set_busy(true);
            }
            let w2 = weak.clone();
            let s2 = st_arc.clone();
            std::thread::spawn(move || {
                let res = CurrentBackend.renew_dhcp_lease(&adp);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = w2.upgrade() {
                        app.set_busy(false);
                    }
                    match res {
                        Ok(()) => show_toast(&w2, &s2, 1, format!("DHCP lease renewed on '{adp}'")),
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
        app.on_flush_dns_clicked(move || {
            open_confirm(
                &weak,
                &st_arc,
                PendingConfirm::FlushDns,
                "Flush DNS Cache",
                "Clear the Windows system DNS resolver cache now?".into(),
                "Flush DNS",
                false,
            );
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_reset_dhcp_clicked(move || {
            open_confirm(
                &weak,
                &st_arc,
                PendingConfirm::ResetDhcp,
                "Reset Adapter to DHCP",
                "Reset IPv4, IPv6, and DNS settings on the selected adapter back to automatic DHCP?"
                    .into(),
                "Reset to DHCP",
                true,
            );
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_reset_stats_clicked(move || {
            open_confirm(
                &weak,
                &st_arc,
                PendingConfirm::ResetStats,
                "Reset Engine Statistics",
                "Reset all cumulative query, cache, hosts, and blocked counters back to zero?"
                    .into(),
                "Reset Counters",
                true,
            );
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_reset_profile(move |name| {
            let n = name.to_string();
            open_confirm(
                &weak,
                &st_arc,
                PendingConfirm::ResetProfile(n.clone()),
                "Reset Active Profile",
                format!("Reset network configuration applied by '{n}'?"),
                "Reset",
                true,
            );
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_request_delete_profile(move |name| {
            let n = name.to_string();
            open_confirm(
                &weak,
                &st_arc,
                PendingConfirm::DeleteProfile(n.clone()),
                "Delete Profile",
                format!("Permanently delete profile '{n}'? This cannot be undone."),
                "Delete",
                true,
            );
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_cancel_confirm(move || {
            if let Ok(mut st) = st_arc.lock() {
                st.pending_confirm = None;
            }
            if let Some(app) = weak.upgrade() {
                app.set_confirm_open(false);
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_execute_confirm(move || {
            if let Some(app) = weak.upgrade() {
                app.set_confirm_open(false);
            }
            let act = st_arc
                .lock()
                .ok()
                .and_then(|mut s| s.pending_confirm.take());
            let Some(act) = act else { return };
            match act {
                PendingConfirm::FlushDns => {
                    let w2 = weak.clone();
                    let s2 = st_arc.clone();
                    std::thread::spawn(move || {
                        let res = if ipc::is_daemon_alive() {
                            send_ipc_ok(IpcRequest::FlushDns, "Flushed DNS caches")
                        } else {
                            CurrentBackend
                                .flush_dns_cache()
                                .map(|()| "OS DNS resolver cache flushed".into())
                                .map_err(|e| e.to_string())
                        };
                        let _ = slint::invoke_from_event_loop(move || match res {
                            Ok(m) => show_toast(&w2, &s2, 1, m),
                            Err(e) => show_toast(&w2, &s2, 3, e),
                        });
                    });
                }
                PendingConfirm::ResetStats => {
                    let cfg_path = st_arc
                        .lock()
                        .map(|s| s.config_path.clone())
                        .unwrap_or_else(|_| default_config_path());
                    let w2 = weak.clone();
                    let s2 = st_arc.clone();
                    std::thread::spawn(move || {
                        if ipc::is_daemon_alive() {
                            let _ = ipc::send_request(&IpcRequest::ResetStats);
                        }
                        let mut ps = load_stats(&cfg_path);
                        ps.total_queries = 0;
                        ps.hosts_hits = 0;
                        ps.cache_hits = 0;
                        ps.blocked_hits = 0;
                        let _ = save_stats(&cfg_path, &ps);
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Ok(mut st) = s2.lock() {
                                st.engine_status.queries = 0;
                                st.engine_status.hosts_hits = 0;
                                st.engine_status.cache_hits = 0;
                                st.engine_status.blocked_hits = 0;
                                if let Some(app) = w2.upgrade() {
                                    sync_live_telemetry(&app, &st);
                                }
                            }
                            show_toast(&w2, &s2, 1, "Engine statistics reset");
                        });
                    });
                }
                PendingConfirm::ResetDhcp => {
                    let Some(adp) = st_arc
                        .lock()
                        .ok()
                        .and_then(|s| s.selected_adapter().map(|a| a.name.clone()))
                    else {
                        return;
                    };
                    let w2 = weak.clone();
                    let s2 = st_arc.clone();
                    std::thread::spawn(move || {
                        let res = if ipc::is_daemon_alive() {
                            match ipc::send_request(&IpcRequest::ResetAdapter {
                                adapter: adp.clone(),
                                reset_ip: true,
                                reset_dns: true,
                            }) {
                                Ok(IpcResponse::Ok { message }) => Ok(message),
                                Ok(IpcResponse::Error { message }) => Err(message),
                                Err(e) => Err(e),
                                _ => Ok(format!("Reset '{adp}' to DHCP")),
                            }
                        } else {
                            CurrentBackend
                                .reset_adapter(&adp, true, true)
                                .map(|()| format!("Reset '{adp}' to DHCP"))
                                .map_err(|e| e.to_string())
                        };
                        let _ = slint::invoke_from_event_loop(move || {
                            match res {
                                Ok(m) => show_toast(&w2, &s2, 1, m),
                                Err(e) => show_toast(&w2, &s2, 3, e),
                            }
                            refresh_snapshot_async(w2, s2);
                        });
                    });
                }
                PendingConfirm::ResetProfile(name) => {
                    let cfg_path = st_arc
                        .lock()
                        .map(|s| s.config_path.clone())
                        .unwrap_or_else(|_| default_config_path());
                    let w2 = weak.clone();
                    let s2 = st_arc.clone();
                    std::thread::spawn(move || {
                        let res = reset_profile_direct(&cfg_path, &name);
                        notify_engine_reload();
                        let _ = slint::invoke_from_event_loop(move || {
                            match res {
                                Ok(m) => show_toast(&w2, &s2, 1, m),
                                Err(e) => show_toast(&w2, &s2, 3, e),
                            }
                            refresh_snapshot_async(w2, s2);
                        });
                    });
                }
                PendingConfirm::DeleteProfile(name) => {
                    if let Ok(mut st) = st_arc.lock() {
                        st.store.profiles.retain(|p| p.name != name);
                        let _ = st.save();
                        if let Some(app) = weak.upgrade() {
                            app.set_editor_open(false);
                            sync_all_ui(&app, &st);
                        }
                    }
                    show_toast(&weak, &st_arc, 0, format!("Deleted '{name}'"));
                }
                PendingConfirm::DeleteHostRule(i, pat) => {
                    if let Ok(mut st) = st_arc.lock()
                        && i < st.store.host_rules.len()
                    {
                        st.store.host_rules.remove(i);
                        let _ = st.save();
                        if let Some(app) = weak.upgrade() {
                            sync_all_ui(&app, &st);
                        }
                    }
                    notify_engine_reload();
                    show_toast(&weak, &st_arc, 0, format!("Removed rule '{pat}'"));
                }
                PendingConfirm::DeleteRuleGroup(i, gname) => {
                    if let Ok(mut st) = st_arc.lock()
                        && i < st.store.rule_groups.len()
                    {
                        let removed = st.store.rule_groups.remove(i);
                        if !removed.id.is_empty() {
                            delete_blocklist_file(&st.config_path, &removed.id);
                        }
                        let _ = st.save();
                        if let Some(app) = weak.upgrade() {
                            sync_all_ui(&app, &st);
                        }
                    }
                    notify_engine_reload();
                    show_toast(&weak, &st_arc, 0, format!("Removed blocklist '{gname}'"));
                }
                PendingConfirm::RemoveService => {
                    let w2 = weak.clone();
                    let s2 = st_arc.clone();
                    std::thread::spawn(move || {
                        let res = service::stop_and_uninstall();
                        let _ = slint::invoke_from_event_loop(move || {
                            match res {
                                Ok(()) => show_toast(&w2, &s2, 1, "Windows Service removed"),
                                Err(e) => show_toast(&w2, &s2, 3, e.to_string()),
                            }
                            refresh_snapshot_async(w2, s2);
                        });
                    });
                }
                PendingConfirm::RestoreBackup(restored) => {
                    let missing_jobs: Vec<(usize, String, String)> = if let Ok(mut st) =
                        st_arc.lock()
                    {
                        let active_p = st.store.active_local_profile.clone();
                        let active_a = st.store.active_local_adapter.clone();
                        st.store = *restored;
                        if active_p
                            .as_deref()
                            .is_some_and(|n| st.store.profiles.iter().any(|p| p.name == n))
                        {
                            st.store.active_local_profile = active_p;
                            st.store.active_local_adapter = active_a;
                        }
                        let _ = st.save();
                        if let Some(app) = weak.upgrade() {
                            app.set_poison_ips_text(st.store.settings.poison_ips.join("\n").into());
                            sync_all_ui(&app, &st);
                        }
                        st.store
                            .rule_groups
                            .iter()
                            .enumerate()
                            .filter(|(_, g)| {
                                g.enabled
                                    && !g.source_url.trim().is_empty()
                                    && !blocklist_file_path(&st.config_path, &g.id).exists()
                            })
                            .map(|(i, g)| {
                                let gid = if g.id.is_empty() {
                                    sanitize_group_id(&g.name)
                                } else {
                                    g.id.clone()
                                };
                                (i, gid, g.source_url.clone())
                            })
                            .collect()
                    } else {
                        Vec::new()
                    };
                    notify_engine_reload();
                    if missing_jobs.is_empty() {
                        show_toast(&weak, &st_arc, 1, "Portable backup restored");
                    } else {
                        show_toast(
                            &weak,
                            &st_arc,
                            0,
                            format!(
                                "Backup restored · syncing {} missing list(s)...",
                                missing_jobs.len()
                            ),
                        );
                        let w2 = weak.clone();
                        let s2 = st_arc.clone();
                        let (cfg_path, app_proxy) = st_arc
                            .lock()
                            .map(|st| (st.config_path.clone(), st.store.settings.app_proxy.clone()))
                            .unwrap_or_else(|_| (default_config_path(), String::new()));
                        std::thread::spawn(move || {
                            let proxy = non_empty_proxy(&app_proxy);
                            let mut synced = Vec::new();
                            for (i, gid, url) in missing_jobs {
                                if let Ok((u, c, stamp)) =
                                    fetch_and_store_blocklist(&cfg_path, &gid, &url, proxy)
                                {
                                    synced.push((i, gid, u, c, stamp));
                                }
                            }
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Ok(mut st) = s2.lock() {
                                    for (i, gid, u, c, stamp) in synced {
                                        if let Some(g) = st.store.rule_groups.get_mut(i) {
                                            g.id = gid;
                                            g.source_url = u;
                                            g.rule_count = c;
                                            g.last_updated = stamp;
                                        }
                                    }
                                    let _ = st.save();
                                    if let Some(app) = w2.upgrade() {
                                        sync_all_ui(&app, &st);
                                    }
                                }
                                notify_engine_reload();
                                show_toast(&w2, &s2, 1, "Backup & blocklists synced");
                            });
                        });
                    }
                }
                PendingConfirm::InstallUpdate => {
                    let (rel, app_proxy) = st_arc
                        .lock()
                        .ok()
                        .map(|s| (s.latest_release.clone(), s.store.settings.app_proxy.clone()))
                        .unwrap_or((None, String::new()));
                    let Some(info) = rel else { return };
                    if info.download_url.is_none() {
                        let _ = extras::open_url(&info.html_url);
                        return;
                    }
                    if let Some(app) = weak.upgrade() {
                        app.set_update_busy(true);
                        app.set_update_status_text("Downloading & verifying SHA-256...".into());
                    }
                    let w2 = weak.clone();
                    let s2 = st_arc.clone();
                    std::thread::spawn(move || {
                        let proxy = (!app_proxy.trim().is_empty()).then_some(app_proxy.as_str());
                        let res = download_and_apply_update(&info, proxy);
                        let _ = slint::invoke_from_event_loop(move || match res {
                            Ok(()) => std::process::exit(0),
                            Err(e) => {
                                if let Some(app) = w2.upgrade() {
                                    app.set_update_busy(false);
                                    app.set_update_status_text(e.clone().into());
                                }
                                show_toast(&w2, &s2, 3, e);
                            }
                        });
                    });
                }
            }
        });
    }
}

fn wire_profile_and_editor_callbacks(app: &AppWindow, state: &Arc<Mutex<AppState>>) {
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_profile_search_changed(move |_| {
            if let (Ok(st), Some(app)) = (st_arc.lock(), weak.upgrade()) {
                sync_all_ui(&app, &st);
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_profile_filter_changed(move |f| {
            if let (Ok(st), Some(app)) = (st_arc.lock(), weak.upgrade()) {
                app.set_profile_filter(f);
                sync_all_ui(&app, &st);
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_import_presets(move || {
            let added = if let Ok(mut st) = st_arc.lock() {
                let n = import_global_presets(&mut st.store);
                let _ = st.save();
                if let Some(app) = weak.upgrade() {
                    sync_all_ui(&app, &st);
                }
                n
            } else {
                0
            };
            show_toast(
                &weak,
                &st_arc,
                1,
                if added > 0 {
                    format!("Added {added} global DNS presets")
                } else {
                    "All global presets already exist".into()
                },
            );
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_run_benchmark(move || run_benchmark_bg(weak.clone(), st_arc.clone()));
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_toggle_sort_ping(move || {
            if let Ok(mut st) = st_arc.lock() {
                st.sort_by_ping = !st.sort_by_ping;
                if let Some(app) = weak.upgrade() {
                    sync_all_ui(&app, &st);
                }
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_apply_profile(move |name| {
            trigger_apply_profile(weak.clone(), st_arc.clone(), name.to_string());
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_toggle_pin(move |name| {
            let n = name.to_string();
            if let Ok(mut st) = st_arc.lock()
                && let Some(p) = st.store.profiles.iter_mut().find(|x| x.name == n)
            {
                p.pinned = !p.pinned;
                let _ = st.save();
                if let Some(app) = weak.upgrade() {
                    sync_all_ui(&app, &st);
                }
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_clone_profile(move |name| {
            let n = name.to_string();
            if let Ok(mut st) = st_arc.lock()
                && let Some(orig) = st.store.profiles.iter().find(|x| x.name == n).cloned()
            {
                let mut copy = orig;
                copy.name = format!("{} (Copy)", copy.name);
                copy.pinned = false;
                st.store.profiles.push(copy.clone());
                let _ = st.save();
                if let Some(app) = weak.upgrade() {
                    sync_all_ui(&app, &st);
                }
                show_toast(&weak, &st_arc, 1, format!("Cloned as '{}'", copy.name));
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_open_new_editor(move || open_editor_for(&weak, &st_arc, None));
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_open_edit_editor(move |n| open_editor_for(&weak, &st_arc, Some(n.to_string())));
    }
    {
        let weak = app.as_weak();
        app.on_editor_close(move || {
            if let Some(app) = weak.upgrade() {
                app.set_editor_open(false);
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_editor_use_current_gw_mac(move || {
            if let (Ok(st), Some(app)) = (st_arc.lock(), weak.upgrade())
                && let Some(mac) = st.selected_adapter().and_then(|a| a.gateway_mac.clone())
            {
                app.set_ed_trigger_target(mac.into());
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_editor_apply_preset(move |id| {
            let id_str = id.to_string();
            let Some(preset) = GLOBAL_DNS_PRESETS.iter().find(|p| p.id == id_str) else {
                return;
            };
            if let (Ok(mut st), Some(app)) = (st_arc.lock(), weak.upgrade()) {
                if app.get_ed_name().trim().is_empty() {
                    app.set_ed_name(preset.name.into());
                }
                let boot = preset.dns4.primary.map_or(String::new(), |v| v.to_string());
                match app.get_ed_new_kind_idx() {
                    1 => st.ed_dns_list.push(DnsEndpoint {
                        enabled: true,
                        kind: DnsEndpointKind::DoH,
                        target: preset.doh_url.into(),
                        secondary: boot,
                    }),
                    2 => st.ed_dns_list.push(DnsEndpoint {
                        enabled: true,
                        kind: DnsEndpointKind::DoT,
                        target: format!("{}:853", preset.dot_host),
                        secondary: boot,
                    }),
                    _ => {
                        let (v4s, v6s) = (preset.dns4.servers(), preset.dns6.servers());
                        for i in 0..v4s.len().max(v6s.len()) {
                            st.ed_dns_list.push(DnsEndpoint {
                                enabled: true,
                                kind: DnsEndpointKind::Plain,
                                target: v4s.get(i).map_or_else(String::new, ToString::to_string),
                                secondary: v6s.get(i).map_or_else(String::new, ToString::to_string),
                            });
                        }
                    }
                }
                sync_editor_dns(&app, &st);
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_editor_add_dns(move || {
            let Some(app) = weak.upgrade() else { return };
            let kind = dns_kind_from_idx(app.get_ed_new_kind_idx());
            let ep = DnsEndpoint {
                enabled: true,
                kind,
                target: app.get_ed_new_target().trim().into(),
                secondary: app.get_ed_new_secondary().trim().into(),
            };
            if let Err(e) = ep.validate() {
                return show_toast(&weak, &st_arc, 2, e);
            }
            if let Ok(mut st) = st_arc.lock() {
                if let Some(idx) = st.ed_editing_dns_idx.take()
                    && idx < st.ed_dns_list.len()
                {
                    st.ed_dns_list[idx] = ep;
                } else {
                    st.ed_dns_list.push(ep);
                }
                app.set_ed_new_target("".into());
                app.set_ed_new_secondary("".into());
                sync_editor_dns(&app, &st);
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_editor_edit_dns(move |idx| {
            let i = idx.max(0) as usize;
            if let (Ok(mut st), Some(app)) = (st_arc.lock(), weak.upgrade())
                && let Some(ep) = st.ed_dns_list.get(i).cloned()
            {
                st.ed_editing_dns_idx = Some(i);
                app.set_ed_new_kind_idx(match ep.kind {
                    DnsEndpointKind::Plain => 0,
                    DnsEndpointKind::DoH => 1,
                    DnsEndpointKind::DoT => 2,
                    DnsEndpointKind::DoQ => 3,
                    DnsEndpointKind::Proxy => 4,
                });
                app.set_ed_new_target(ep.target.into());
                app.set_ed_new_secondary(ep.secondary.into());
                sync_editor_dns(&app, &st);
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_editor_cancel_dns_edit(move || {
            if let (Ok(mut st), Some(app)) = (st_arc.lock(), weak.upgrade()) {
                st.ed_editing_dns_idx = None;
                app.set_ed_new_target("".into());
                app.set_ed_new_secondary("".into());
                sync_editor_dns(&app, &st);
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_editor_toggle_dns(move |idx, val| {
            if let (Ok(mut st), Some(app)) = (st_arc.lock(), weak.upgrade())
                && let Some(ep) = st.ed_dns_list.get_mut(idx.max(0) as usize)
            {
                ep.enabled = val;
                sync_editor_dns(&app, &st);
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_editor_move_dns(move |from, to| {
            let (f, t) = (from.max(0) as usize, to.max(0) as usize);
            if let (Ok(mut st), Some(app)) = (st_arc.lock(), weak.upgrade())
                && f < st.ed_dns_list.len()
                && t < st.ed_dns_list.len()
            {
                let item = st.ed_dns_list.remove(f);
                st.ed_dns_list.insert(t, item);
                st.ed_editing_dns_idx = None;
                sync_editor_dns(&app, &st);
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_editor_remove_dns(move |idx| {
            let i = idx.max(0) as usize;
            if let (Ok(mut st), Some(app)) = (st_arc.lock(), weak.upgrade())
                && i < st.ed_dns_list.len()
            {
                st.ed_dns_list.remove(i);
                if st.ed_editing_dns_idx == Some(i) {
                    st.ed_editing_dns_idx = None;
                }
                sync_editor_dns(&app, &st);
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_editor_export_json(move || {
            if let Ok(st) = st_arc.lock()
                && let Some(orig) = &st.ed_original_name
                && let Some(p) = st.store.profiles.iter().find(|x| &x.name == orig)
                && let Ok(json) = export_profile_json(p)
            {
                let out_path = st
                    .config_path
                    .with_file_name(format!("{}.profile.json", p.name));
                match std::fs::write(&out_path, json) {
                    Ok(()) => show_toast(
                        &weak,
                        &st_arc,
                        1,
                        format!("Exported to {}", out_path.display()),
                    ),
                    Err(e) => show_toast(&weak, &st_arc, 3, e.to_string()),
                }
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_editor_save(move || save_editor_profile(&weak, &st_arc));
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_editor_suggest_query(move |field_idx, query| {
            if let (Ok(st), Some(app)) = (st_arc.lock(), weak.upgrade()) {
                update_editor_suggestions(&app, &st, field_idx, &query);
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_editor_pick_suggestion(move |val| {
            if let Some(app) = weak.upgrade() {
                match app.get_ed_suggest_field() {
                    1 => app.set_ed_new_target(val),
                    2 => app.set_ed_new_secondary(val),
                    3 => app.set_ed_mask4(val),
                    4 => app.set_ed_gw4(val),
                    5 => app.set_ed_prefix6(val),
                    6 => app.set_ed_gw6(val),
                    _ => {}
                }
                app.set_ed_suggest_field(0);
                app.set_ed_suggestions(ModelRc::new(VecModel::from(Vec::<SharedString>::new())));
            }
            let _ = &st_arc;
        });
    }
}

fn save_editor_profile(weak: &Weak<AppWindow>, st_arc: &Arc<Mutex<AppState>>) {
    let Some(app) = weak.upgrade() else { return };
    let parse_v4 = |raw: &str, lbl: &str| -> Result<Option<Ipv4Addr>, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Ok(None);
        }
        if let Some(c) = s.strip_prefix('/').and_then(|v| v.parse::<u8>().ok())
            && let Some(m) = cidr_to_mask(c)
        {
            return Ok(Some(m));
        }
        s.parse::<Ipv4Addr>()
            .map(Some)
            .map_err(|_| format!("Invalid {lbl}"))
    };
    let parse_v6 = |raw: &str, lbl: &str| -> Result<Option<Ipv6Addr>, String> {
        let s = raw.trim();
        if s.is_empty() {
            Ok(None)
        } else {
            s.parse::<Ipv6Addr>()
                .map(Some)
                .map_err(|_| format!("Invalid {lbl}"))
        }
    };

    let ip4 = match parse_v4(&app.get_ed_ip4(), "IPv4 address") {
        Ok(v) => v,
        Err(e) => return show_toast(weak, st_arc, 2, e),
    };
    let mask4 = match parse_v4(&app.get_ed_mask4(), "subnet mask") {
        Ok(v) => v,
        Err(e) => return show_toast(weak, st_arc, 2, e),
    };
    let gw4 = match parse_v4(&app.get_ed_gw4(), "IPv4 gateway") {
        Ok(v) => v,
        Err(e) => return show_toast(weak, st_arc, 2, e),
    };
    let ip6 = match parse_v6(&app.get_ed_ip6(), "IPv6 address") {
        Ok(v) => v,
        Err(e) => return show_toast(weak, st_arc, 2, e),
    };
    let gw6 = match parse_v6(&app.get_ed_gw6(), "IPv6 gateway") {
        Ok(v) => v,
        Err(e) => return show_toast(weak, st_arc, 2, e),
    };
    let pfx_raw = app.get_ed_prefix6();
    let prefix6 = if pfx_raw.trim().is_empty() {
        None
    } else {
        match pfx_raw.trim().parse::<u8>() {
            Ok(v) => Some(v),
            Err(_) => return show_toast(weak, st_arc, 2, "Invalid IPv6 prefix length"),
        }
    };

    let reapply_name = {
        let Ok(mut st) = st_arc.lock() else { return };
        let mut dns_list = st.ed_dns_list.clone();
        if !app.get_ed_new_target().trim().is_empty() {
            let kind = dns_kind_from_idx(app.get_ed_new_kind_idx());
            let ep = DnsEndpoint {
                enabled: true,
                kind,
                target: app.get_ed_new_target().trim().into(),
                secondary: app.get_ed_new_secondary().trim().into(),
            };
            if let Err(e) = ep.validate() {
                drop(st);
                return show_toast(weak, st_arc, 2, e);
            }
            dns_list.push(ep);
        }

        let target = match app.get_ed_adapter_idx() {
            i if i > 0 => st
                .adapters
                .get((i - 1) as usize)
                .map_or(AdapterTarget::Auto, |a| {
                    AdapterTarget::Named(a.name.clone())
                }),
            _ => AdapterTarget::Auto,
        };
        let trigger_val = app.get_ed_trigger_target().trim().to_string();
        let auto_trigger = match app.get_ed_trigger_idx() {
            1 => AutoTrigger::OnWifiSsid { ssid: trigger_val },
            2 => AutoTrigger::OnAdapterConnect {
                adapter: trigger_val,
            },
            3 => AutoTrigger::OnGatewayMac {
                mac: normalize_mac(&trigger_val),
            },
            _ => AutoTrigger::Manual,
        };

        let profile = NetworkProfile {
            name: app.get_ed_name().trim().into(),
            target,
            mode: if app.get_ed_mode_idx() == 1 {
                ProfileMode::StaticIpAndDns
            } else {
                ProfileMode::DnsOnly
            },
            ipv4: IpV4Config {
                address: ip4,
                subnet_mask: mask4,
                gateway: gw4,
            },
            ipv6: IpV6Config {
                address: ip6,
                prefix_length: prefix6,
                gateway: gw6,
            },
            dns_list,
            strategy: match app.get_ed_strategy_idx() {
                1 => UpstreamStrategy::Parallel,
                2 => UpstreamStrategy::LoadBalance,
                3 => UpstreamStrategy::Adaptive,
                _ => UpstreamStrategy::Failover,
            },
            use_local_engine: app.get_ed_use_local(),
            auto_trigger,
            pinned: app.get_ed_pinned(),
            tags: Vec::new(),
        }
        .normalized();

        if let Err(e) = profile.validate() {
            drop(st);
            return show_toast(weak, st_arc, 2, e.to_string());
        }

        let orig = st.ed_original_name.clone();
        if orig.as_deref() != Some(profile.name.as_str())
            && st
                .store
                .profiles
                .iter()
                .any(|x| x.name.eq_ignore_ascii_case(&profile.name))
        {
            drop(st);
            return show_toast(
                weak,
                st_arc,
                2,
                format!("'{}' already exists", profile.name),
            );
        }

        let was_active = orig
            .as_deref()
            .is_some_and(|o| st.store.active_local_profile.as_deref() == Some(o));
        st.store.learned.learn_from(&profile);
        if let Some(pos) = orig
            .as_deref()
            .and_then(|o| st.store.profiles.iter().position(|x| x.name == o))
        {
            st.store.profiles[pos] = profile.clone();
        } else {
            st.store.profiles.push(profile.clone());
        }
        let _ = st.save();
        app.set_editor_open(false);
        sync_all_ui(&app, &st);
        if was_active { Some(profile.name) } else { None }
    };

    if let Some(name) = reapply_name {
        trigger_apply_profile(weak.clone(), st_arc.clone(), name);
    } else {
        show_toast(weak, st_arc, 1, "Profile saved");
    }
}

fn wire_hosts_and_inspector_callbacks(app: &AppWindow, state: &Arc<Mutex<AppState>>) {
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_save_host_rule(move || {
            let Some(app) = weak.upgrade() else { return };
            let pattern = normalize_pattern_list(&app.get_host_draft_pattern());
            if pattern.is_empty() {
                return show_toast(&weak, &st_arc, 2, "Domain pattern cannot be empty");
            }
            let action = match app.get_host_draft_kind_idx() {
                1 => HostAction::Block,
                2 => {
                    let s = app.get_host_draft_target().trim().to_string();
                    if s.is_empty() {
                        return show_toast(&weak, &st_arc, 2, "Enter a custom DNS IP or DoH URL");
                    }
                    HostAction::ForwardDns { server: s }
                }
                3 => {
                    let p = app.get_host_draft_target().trim().to_string();
                    let u = app.get_host_draft_secondary().trim().to_string();
                    if p.is_empty() || u.is_empty() {
                        return show_toast(
                            &weak,
                            &st_arc,
                            2,
                            "Enter both proxy URL and upstream DNS",
                        );
                    }
                    HostAction::ForwardProxy {
                        proxy_url: p,
                        upstream: u,
                    }
                }
                4 => HostAction::Bypass,
                5 => {
                    let targets: Vec<String> = app
                        .get_host_draft_target()
                        .split([',', ' ', ';', '|'])
                        .map(normalize_domain)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if targets.is_empty() {
                        return show_toast(
                            &weak,
                            &st_arc,
                            2,
                            "Enter at least one target domain to resolve from",
                        );
                    }
                    HostAction::ResolveAlias { targets }
                }
                6 => HostAction::PreferIp {
                    priority: IpPriority::from_index(app.get_host_draft_ip_pref_idx()),
                },
                _ => {
                    let (mut v4, mut v6) = (Vec::new(), Vec::new());
                    for tok in app
                        .get_host_draft_target()
                        .split([',', ' ', ';'])
                        .filter(|s| !s.trim().is_empty())
                    {
                        match tok.trim().parse::<IpAddr>() {
                            Ok(IpAddr::V4(ip)) => v4.push(ip),
                            Ok(IpAddr::V6(ip)) => v6.push(ip),
                            Err(_) => {
                                return show_toast(&weak, &st_arc, 2, format!("Invalid IP: {tok}"));
                            }
                        }
                    }
                    if v4.is_empty() && v6.is_empty() {
                        return show_toast(&weak, &st_arc, 2, "Enter at least one IP address");
                    }
                    HostAction::StaticIps { ipv4: v4, ipv6: v6 }
                }
            };
            let rule = HostRule {
                pattern,
                action,
                enabled: true,
                note: app.get_host_draft_note().trim().into(),
            };
            if let Ok(mut st) = st_arc.lock() {
                if let Some(idx) = st.host_editing_idx.take()
                    && idx < st.store.host_rules.len()
                {
                    st.store.host_rules[idx] = rule;
                } else {
                    st.store.host_rules.push(rule);
                }
                let _ = st.save();
                app.set_host_draft_pattern("".into());
                app.set_host_draft_target("".into());
                app.set_host_draft_secondary("".into());
                app.set_host_draft_note("".into());
                app.set_host_editing_idx(-1);
                sync_all_ui(&app, &st);
            }
            notify_engine_reload();
            show_toast(&weak, &st_arc, 1, "Host rule saved & synced");
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_edit_host_rule(move |idx| {
            let i = idx.max(0) as usize;
            if let (Ok(mut st), Some(app)) = (st_arc.lock(), weak.upgrade())
                && let Some(r) = st.store.host_rules.get(i).cloned()
            {
                st.host_editing_idx = Some(i);
                app.set_host_editing_idx(i as i32);
                app.set_host_draft_pattern(r.pattern.into());
                app.set_host_draft_note(r.note.into());
                match r.action {
                    HostAction::StaticIps { ipv4, ipv6 } => {
                        app.set_host_draft_kind_idx(0);
                        let mut all: Vec<String> = ipv4.iter().map(ToString::to_string).collect();
                        all.extend(ipv6.iter().map(ToString::to_string));
                        app.set_host_draft_target(all.join(", ").into());
                    }
                    HostAction::Block => app.set_host_draft_kind_idx(1),
                    HostAction::ForwardDns { server } => {
                        app.set_host_draft_kind_idx(2);
                        app.set_host_draft_target(server.into());
                    }
                    HostAction::ForwardProxy {
                        proxy_url,
                        upstream,
                    } => {
                        app.set_host_draft_kind_idx(3);
                        app.set_host_draft_target(proxy_url.into());
                        app.set_host_draft_secondary(upstream.into());
                    }
                    HostAction::Bypass => app.set_host_draft_kind_idx(4),
                    HostAction::ResolveAlias { targets } => {
                        app.set_host_draft_kind_idx(5);
                        app.set_host_draft_target(targets.join(", ").into());
                    }
                    HostAction::PreferIp { priority } => {
                        app.set_host_draft_kind_idx(6);
                        app.set_host_draft_ip_pref_idx(priority.to_index());
                    }
                }
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_cancel_host_edit(move || {
            if let (Ok(mut st), Some(app)) = (st_arc.lock(), weak.upgrade()) {
                st.host_editing_idx = None;
                app.set_host_editing_idx(-1);
                app.set_host_draft_pattern("".into());
                app.set_host_draft_target("".into());
                app.set_host_draft_secondary("".into());
                app.set_host_draft_note("".into());
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_toggle_host_rule(move |idx, val| {
            if let (Ok(mut st), Some(app)) = (st_arc.lock(), weak.upgrade())
                && let Some(r) = st.store.host_rules.get_mut(idx.max(0) as usize)
            {
                r.enabled = val;
                let _ = st.save();
                sync_all_ui(&app, &st);
            }
            notify_engine_reload();
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_delete_host_rule(move |idx| {
            let i = idx.max(0) as usize;
            let pat = st_arc
                .lock()
                .ok()
                .and_then(|st| st.store.host_rules.get(i).map(|r| r.pattern.clone()));
            if let Some(p) = pat {
                open_confirm(
                    &weak,
                    &st_arc,
                    PendingConfirm::DeleteHostRule(i, p.clone()),
                    "Delete Host Rule",
                    format!("Remove custom Split-DNS / Host rule for '{p}'?"),
                    "Delete Rule",
                    true,
                );
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_test_host_match(move |dom| {
            if let (Ok(st), Some(app)) = (st_arc.lock(), weak.upgrade()) {
                let effective =
                    collect_effective_rules(&st.store.host_rules, &st.store.rule_groups);
                let policy =
                    resolve_domain_policy(&effective, dom.trim(), st.store.settings.ip_priority);
                app.set_host_test_result(format_policy_summary(&policy).into());
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_open_host_bulk(move || {
            if let (Ok(st), Some(app)) = (st_arc.lock(), weak.upgrade()) {
                app.set_host_bulk_text(export_host_rules(&st.store.host_rules).into());
                app.set_host_bulk_open(true);
            }
        });
    }
    {
        let weak = app.as_weak();
        app.on_close_host_bulk(move || {
            if let Some(app) = weak.upgrade() {
                app.set_host_bulk_open(false);
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_save_host_bulk(move |txt| match parse_host_rules_bulk(&txt) {
            Ok(rules) => {
                let n = rules.len();
                if let (Ok(mut st), Some(app)) = (st_arc.lock(), weak.upgrade()) {
                    st.store.host_rules = rules;
                    let _ = st.save();
                    app.set_host_bulk_open(false);
                    sync_all_ui(&app, &st);
                }
                notify_engine_reload();
                show_toast(&weak, &st_arc, 1, format!("Saved {n} host rules"));
            }
            Err(e) => show_toast(&weak, &st_arc, 2, e),
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_add_blocklist_preset(move |id| {
            let id_str = id.to_string();
            let Some(preset) = GLOBAL_BLOCKLIST_PRESETS.iter().find(|p| p.id == id_str) else {
                return;
            };
            let already = st_arc
                .lock()
                .ok()
                .is_some_and(|st| st.store.rule_groups.iter().any(|g| g.id == preset.id));
            if already {
                return show_toast(
                    &weak,
                    &st_arc,
                    0,
                    format!("'{}' is already subscribed", preset.name),
                );
            }
            let (cfg_path, app_proxy) = st_arc
                .lock()
                .map(|s| (s.config_path.clone(), s.store.settings.app_proxy.clone()))
                .unwrap_or_else(|_| (default_config_path(), String::new()));
            if let Some(app) = weak.upgrade() {
                app.set_blocklists_busy(true);
            }
            show_toast(
                &weak,
                &st_arc,
                0,
                format!("Downloading '{}'...", preset.name),
            );
            let w2 = weak.clone();
            let s2 = st_arc.clone();
            std::thread::spawn(move || {
                let res = fetch_and_store_blocklist(
                    &cfg_path,
                    preset.id,
                    preset.url,
                    non_empty_proxy(&app_proxy),
                );
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = w2.upgrade() {
                        app.set_blocklists_busy(false);
                    }
                    match res {
                        Ok((url, count, stamp)) => {
                            if let Ok(mut st) = s2.lock() {
                                st.store.rule_groups.push(RuleGroup {
                                    id: preset.id.into(),
                                    name: preset.name.into(),
                                    enabled: true,
                                    action: GroupAction::Block,
                                    source_url: url,
                                    rule_count: count,
                                    last_updated: stamp,
                                    rules: Vec::new(),
                                });
                                let _ = st.save();
                                if let Some(app) = w2.upgrade() {
                                    sync_all_ui(&app, &st);
                                }
                            }
                            notify_engine_reload();
                            show_toast(
                                &w2,
                                &s2,
                                1,
                                format!("Added '{}' ({count} blocked domains)", preset.name),
                            );
                        }
                        Err(e) => show_toast(&w2, &s2, 3, format!("Download failed: {e}")),
                    }
                });
            });
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_add_rule_group(move |name, url| {
            let Some(app) = weak.upgrade() else { return };
            let group_action = match app.get_host_new_group_action_idx() {
                1 => GroupAction::Bypass,
                2 => {
                    let srv = app.get_host_new_group_action_target().trim().to_string();
                    if srv.is_empty() {
                        return show_toast(
                            &weak,
                            &st_arc,
                            2,
                            "Enter a custom DNS server for this list",
                        );
                    }
                    GroupAction::ForwardDns { server: srv }
                }
                3 => {
                    let p = app.get_host_new_group_action_target().trim().to_string();
                    let u = app.get_host_new_group_action_secondary().trim().to_string();
                    if p.is_empty() || u.is_empty() {
                        return show_toast(
                            &weak,
                            &st_arc,
                            2,
                            "Enter both Proxy URL and Upstream DNS",
                        );
                    }
                    GroupAction::ForwardProxy {
                        proxy_url: p,
                        upstream: u,
                    }
                }
                4 => {
                    let targets: Vec<String> = app
                        .get_host_new_group_action_target()
                        .split([',', ' ', ';', '|'])
                        .map(normalize_domain)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if targets.is_empty() {
                        return show_toast(
                            &weak,
                            &st_arc,
                            2,
                            "Enter at least one target CDN/mirror domain",
                        );
                    }
                    GroupAction::ResolveAlias { targets }
                }
                _ => GroupAction::Block,
            };

            let editing = st_arc.lock().ok().and_then(|st| st.group_editing_idx);
            if let Some(edit_i) = editing {
                let gname = name.trim().to_string();
                let gurl = url.trim().to_string();
                if gname.is_empty() || gurl.is_empty() {
                    return show_toast(&weak, &st_arc, 2, "Enter both list name and URL/file path");
                }
                let url_changed = st_arc.lock().ok().is_some_and(|st| {
                    st.store
                        .rule_groups
                        .get(edit_i)
                        .is_some_and(|g| g.source_url.trim() != gurl)
                });
                if !url_changed {
                    if let Ok(mut st) = st_arc.lock() {
                        if let Some(g) = st.store.rule_groups.get_mut(edit_i) {
                            g.name = gname.clone();
                            g.action = group_action;
                        }
                        st.group_editing_idx = None;
                        let _ = st.save();
                        app.set_group_editing_idx(-1);
                        app.set_host_new_group_name("".into());
                        app.set_host_new_group_url("".into());
                        app.set_host_new_group_action_idx(0);
                        app.set_host_new_group_action_target("".into());
                        app.set_host_new_group_action_secondary("".into());
                        sync_all_ui(&app, &st);
                    }
                    notify_engine_reload();
                    return show_toast(&weak, &st_arc, 1, format!("Saved changes to '{gname}'"));
                }
                let (cfg_path, app_proxy, gid) = match st_arc.lock() {
                    Ok(st) => {
                        let id = st
                            .store
                            .rule_groups
                            .get(edit_i)
                            .map(|g| {
                                if g.id.is_empty() {
                                    sanitize_group_id(&gname)
                                } else {
                                    g.id.clone()
                                }
                            })
                            .unwrap_or_else(|| sanitize_group_id(&gname));
                        (
                            st.config_path.clone(),
                            st.store.settings.app_proxy.clone(),
                            id,
                        )
                    }
                    Err(_) => return,
                };
                if let Some(app) = weak.upgrade() {
                    app.set_blocklists_busy(true);
                }
                show_toast(&weak, &st_arc, 0, format!("Updating '{gname}'..."));
                let w2 = weak.clone();
                let s2 = st_arc.clone();
                std::thread::spawn(move || {
                    let res = fetch_and_store_blocklist(
                        &cfg_path,
                        &gid,
                        &gurl,
                        non_empty_proxy(&app_proxy),
                    );
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = w2.upgrade() {
                            app.set_blocklists_busy(false);
                        }
                        match res {
                            Ok((new_url, count, stamp)) => {
                                if let Ok(mut st) = s2.lock() {
                                    if let Some(g) = st.store.rule_groups.get_mut(edit_i) {
                                        g.id = gid;
                                        g.name = gname.clone();
                                        g.action = group_action;
                                        g.source_url = new_url;
                                        g.rule_count = count;
                                        g.last_updated = stamp;
                                        g.rules.clear();
                                    }
                                    st.group_editing_idx = None;
                                    let _ = st.save();
                                    if let Some(app) = w2.upgrade() {
                                        app.set_group_editing_idx(-1);
                                        app.set_host_new_group_name("".into());
                                        app.set_host_new_group_url("".into());
                                        sync_all_ui(&app, &st);
                                    }
                                }
                                notify_engine_reload();
                                show_toast(
                                    &w2,
                                    &s2,
                                    1,
                                    format!("Saved '{gname}' ({count} domains)"),
                                );
                            }
                            Err(e) => show_toast(&w2, &s2, 3, format!("Fetch failed: {e}")),
                        }
                    });
                });
                return;
            }
            let gname = name.trim().to_string();
            let gurl = url.trim().to_string();
            if gname.is_empty() || gurl.is_empty() {
                return show_toast(&weak, &st_arc, 2, "Enter both list name and URL/file path");
            }
            let gid = sanitize_group_id(&gname);
            let (cfg_path, app_proxy) = st_arc
                .lock()
                .map(|s| (s.config_path.clone(), s.store.settings.app_proxy.clone()))
                .unwrap_or_else(|_| (default_config_path(), String::new()));
            if let Some(app) = weak.upgrade() {
                app.set_blocklists_busy(true);
            }
            show_toast(&weak, &st_arc, 0, format!("Fetching '{gname}'..."));
            let w2 = weak.clone();
            let s2 = st_arc.clone();
            std::thread::spawn(move || {
                let res =
                    fetch_and_store_blocklist(&cfg_path, &gid, &gurl, non_empty_proxy(&app_proxy));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = w2.upgrade() {
                        app.set_blocklists_busy(false);
                    }
                    match res {
                        Ok((url, count, stamp)) => {
                            if let Ok(mut st) = s2.lock() {
                                st.store.rule_groups.push(RuleGroup {
                                    id: gid,
                                    name: gname.clone(),
                                    enabled: true,
                                    action: group_action,
                                    source_url: url,
                                    rule_count: count,
                                    last_updated: stamp,
                                    rules: Vec::new(),
                                });
                                let _ = st.save();
                                if let Some(app) = w2.upgrade() {
                                    app.set_host_new_group_name("".into());
                                    app.set_host_new_group_url("".into());
                                    sync_all_ui(&app, &st);
                                }
                            }
                            notify_engine_reload();
                            show_toast(&w2, &s2, 1, format!("Added '{gname}' ({count} domains)"));
                        }
                        Err(e) => show_toast(&w2, &s2, 3, format!("Fetch failed: {e}")),
                    }
                });
            });
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_update_rule_group(move |idx| {
            let i = idx.max(0) as usize;
            let item = st_arc.lock().ok().and_then(|st| {
                st.store.rule_groups.get(i).map(|g| {
                    let gid = if g.id.is_empty() {
                        sanitize_group_id(&g.name)
                    } else {
                        g.id.clone()
                    };
                    (
                        st.config_path.clone(),
                        st.store.settings.app_proxy.clone(),
                        gid,
                        g.name.clone(),
                        g.source_url.clone(),
                    )
                })
            });
            let Some((cfg_path, app_proxy, gid, gname, gurl)) = item else {
                return;
            };
            if let Some(app) = weak.upgrade() {
                app.set_blocklists_busy(true);
            }
            let w2 = weak.clone();
            let s2 = st_arc.clone();
            std::thread::spawn(move || {
                let res =
                    fetch_and_store_blocklist(&cfg_path, &gid, &gurl, non_empty_proxy(&app_proxy));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = w2.upgrade() {
                        app.set_blocklists_busy(false);
                    }
                    match res {
                        Ok((url, count, stamp)) => {
                            if let Ok(mut st) = s2.lock()
                                && let Some(g) = st.store.rule_groups.get_mut(i)
                            {
                                g.id = gid;
                                g.source_url = url;
                                g.rule_count = count;
                                g.last_updated = stamp;
                                g.rules.clear();
                                let _ = st.save();
                                if let Some(app) = w2.upgrade() {
                                    sync_all_ui(&app, &st);
                                }
                            }
                            notify_engine_reload();
                            show_toast(&w2, &s2, 1, format!("Updated '{gname}' ({count} domains)"));
                        }
                        Err(e) => show_toast(&w2, &s2, 3, format!("Update failed: {e}")),
                    }
                });
            });
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_update_all_rule_groups(move || {
            let (cfg_path, app_proxy, jobs) = match st_arc.lock() {
                Ok(st) => (
                    st.config_path.clone(),
                    st.store.settings.app_proxy.clone(),
                    st.store
                        .rule_groups
                        .iter()
                        .enumerate()
                        .map(|(i, g)| {
                            let gid = if g.id.is_empty() {
                                sanitize_group_id(&g.name)
                            } else {
                                g.id.clone()
                            };
                            (i, gid, g.source_url.clone())
                        })
                        .collect::<Vec<_>>(),
                ),
                Err(_) => return,
            };
            if jobs.is_empty() {
                return;
            }
            if let Some(app) = weak.upgrade() {
                app.set_blocklists_busy(true);
            }
            let w2 = weak.clone();
            let s2 = st_arc.clone();
            std::thread::spawn(move || {
                let proxy = non_empty_proxy(&app_proxy);
                let mut updated = Vec::new();
                for (i, gid, url) in jobs {
                    if let Ok((new_url, count, stamp)) =
                        fetch_and_store_blocklist(&cfg_path, &gid, &url, proxy)
                    {
                        updated.push((i, gid, new_url, count, stamp));
                    }
                }
                let ok_count = updated.len();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = w2.upgrade() {
                        app.set_blocklists_busy(false);
                    }
                    if let Ok(mut st) = s2.lock() {
                        for (i, gid, new_url, count, stamp) in updated {
                            if let Some(g) = st.store.rule_groups.get_mut(i) {
                                g.id = gid;
                                g.source_url = new_url;
                                g.rule_count = count;
                                g.last_updated = stamp;
                                g.rules.clear();
                            }
                        }
                        let _ = st.save();
                        if let Some(app) = w2.upgrade() {
                            sync_all_ui(&app, &st);
                        }
                    }
                    notify_engine_reload();
                    show_toast(&w2, &s2, 1, format!("Updated {ok_count} blocklist(s)"));
                });
            });
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_toggle_rule_group(move |idx, val| {
            if let (Ok(mut st), Some(app)) = (st_arc.lock(), weak.upgrade())
                && let Some(g) = st.store.rule_groups.get_mut(idx.max(0) as usize)
            {
                g.enabled = val;
                let _ = st.save();
                sync_all_ui(&app, &st);
            }
            notify_engine_reload();
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_toggle_split_dns_master(move |on| {
            if let (Ok(mut st), Some(app)) = (st_arc.lock(), weak.upgrade()) {
                st.store.settings.split_dns_enabled = on;
                let _ = st.save();
                sync_all_ui(&app, &st);
            }
            notify_engine_reload();
            show_toast(
                &weak,
                &st_arc,
                1,
                if on {
                    "Split-DNS & Hosts enabled"
                } else {
                    "Split-DNS & Hosts paused"
                },
            );
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_toggle_adblock_master(move |on| {
            if let (Ok(mut st), Some(app)) = (st_arc.lock(), weak.upgrade()) {
                st.store.settings.adblock_enabled = on;
                let _ = st.save();
                sync_all_ui(&app, &st);
            }
            notify_engine_reload();
            show_toast(
                &weak,
                &st_arc,
                1,
                if on {
                    "Adblock & Blocklists enabled"
                } else {
                    "Adblock paused (blocklist memory freed)"
                },
            );
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_edit_rule_group(move |idx| {
            let i = idx.max(0) as usize;
            if let (Ok(mut st), Some(app)) = (st_arc.lock(), weak.upgrade())
                && let Some(g) = st.store.rule_groups.get(i).cloned()
            {
                st.group_editing_idx = Some(i);
                app.set_group_editing_idx(i as i32);
                app.set_host_new_group_name(g.name.into());
                app.set_host_new_group_url(g.source_url.into());
                match g.action {
                    GroupAction::Block => {
                        app.set_host_new_group_action_idx(0);
                        app.set_host_new_group_action_target("".into());
                        app.set_host_new_group_action_secondary("".into());
                    }
                    GroupAction::Bypass => {
                        app.set_host_new_group_action_idx(1);
                        app.set_host_new_group_action_target("".into());
                        app.set_host_new_group_action_secondary("".into());
                    }
                    GroupAction::ForwardDns { server } => {
                        app.set_host_new_group_action_idx(2);
                        app.set_host_new_group_action_target(server.into());
                        app.set_host_new_group_action_secondary("".into());
                    }
                    GroupAction::ForwardProxy {
                        proxy_url,
                        upstream,
                    } => {
                        app.set_host_new_group_action_idx(3);
                        app.set_host_new_group_action_target(proxy_url.into());
                        app.set_host_new_group_action_secondary(upstream.into());
                    }
                    GroupAction::ResolveAlias { targets } => {
                        app.set_host_new_group_action_idx(4);
                        app.set_host_new_group_action_target(targets.join(", ").into());
                        app.set_host_new_group_action_secondary("".into());
                    }
                }
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_cancel_rule_group_edit(move || {
            if let (Ok(mut st), Some(app)) = (st_arc.lock(), weak.upgrade()) {
                st.group_editing_idx = None;
                app.set_group_editing_idx(-1);
                app.set_host_new_group_name("".into());
                app.set_host_new_group_url("".into());
                app.set_host_new_group_action_idx(0);
                app.set_host_new_group_action_target("".into());
                app.set_host_new_group_action_secondary("".into());
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_blocklist_auto_update_changed(move |idx| {
            let hours = match idx {
                0 => 0,
                1 => 6,
                2 => 12,
                3 => 24,
                4 => 72,
                _ => 168,
            };
            if let Ok(mut st) = st_arc.lock() {
                st.store.settings.blocklist_auto_update_hours = hours;
                let _ = st.save();
            }
            show_toast(
                &weak,
                &st_arc,
                1,
                if hours == 0 {
                    "Blocklist auto-update disabled".into()
                } else {
                    format!("Blocklists will auto-update every {hours}h")
                },
            );
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_delete_rule_group(move |idx| {
            let i = idx.max(0) as usize;
            let name = st_arc
                .lock()
                .ok()
                .and_then(|st| st.store.rule_groups.get(i).map(|g| g.name.clone()));
            if let Some(n) = name {
                open_confirm(
                    &weak,
                    &st_arc,
                    PendingConfirm::DeleteRuleGroup(i, n.clone()),
                    "Remove Blocklist",
                    format!("Delete blocklist '{n}' and its cached domain file?"),
                    "Remove",
                    true,
                );
            }
        });
    }
    {
        let weak = app.as_weak();
        app.on_run_lookup(move |dom, q_idx| {
            let _ = &weak;
            let domain = dom.trim().to_string();
            if domain.is_empty() {
                return;
            }
            let qtype = match q_idx {
                1 => 28u16,
                2 => 65,
                3 => 16,
                4 => 15,
                5 => 5,
                _ => 1,
            };
            if let Some(app) = weak.upgrade() {
                app.set_lookup_busy(true);
            }
            let w2 = weak.clone();
            std::thread::spawn(move || {
                let out = match ipc::send_request(&IpcRequest::Lookup {
                    domain: domain.clone(),
                    qtype,
                }) {
                    Ok(IpcResponse::LookupResult(r)) => Ok((
                        format!("{} · {} · {}ms", r.route, r.status, r.elapsed_ms),
                        r.answers.join(", "),
                    )),
                    _ => {
                        let ep = DnsEndpoint::plain(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
                        direct_lookup_sync(&ep, &domain, qtype)
                            .map(|(ms, ans)| (format!("DIRECT 1.1.1.1 · {ms}ms"), ans.join(", ")))
                    }
                };
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = w2.upgrade() else { return };
                    app.set_lookup_busy(false);
                    match out {
                        Ok((meta, res)) => {
                            app.set_lookup_meta_text(meta.into());
                            app.set_lookup_result_text(res.into());
                        }
                        Err(e) => {
                            app.set_lookup_meta_text("ERROR".into());
                            app.set_lookup_result_text(e.into());
                        }
                    }
                });
            });
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_run_quality_diag(move || {
            let (gw, active_dns) = st_arc
                .lock()
                .ok()
                .and_then(|st| {
                    st.selected_adapter()
                        .map(|a| (a.gateway, a.dns4.first().copied()))
                })
                .unwrap_or((None, None));
            if let Some(app) = weak.upgrade() {
                app.set_diag_busy(true);
            }
            let w2 = weak.clone();
            let s2 = st_arc.clone();
            std::thread::spawn(move || {
                let rep = run_network_quality_test(gw, active_dns);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = w2.upgrade() {
                        app.set_diag_busy(false);
                        app.set_diag_gw_text(rep.gateway_summary.into());
                        app.set_diag_inet_text(rep.internet_summary.into());
                        app.set_diag_mtu_text(
                            rep.optimal_mtu
                                .map_or_else(|| "N/A".into(), |m| format!("{m} B"))
                                .into(),
                        );
                        app.set_diag_resolver_text(rep.resolver_seen.into());
                    }
                    show_toast(&w2, &s2, 1, "Line quality, MTU & DNS diagnostics completed");
                });
            });
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_toggle_log_enabled(move |on| {
            let _ = ipc::send_request(&IpcRequest::SetLogEnabled { enabled: on });
            if let (Ok(mut st), Some(app)) = (st_arc.lock(), weak.upgrade()) {
                st.engine_status.log_enabled = on;
                app.set_log_enabled(on);
            }
        });
    }
    {
        let weak = app.as_weak();
        app.on_toggle_log_pause(move || {
            if let Some(app) = weak.upgrade() {
                app.set_log_paused(!app.get_log_paused());
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_clear_logs(move || {
            let _ = ipc::send_request(&IpcRequest::ClearLogs);
            if let (Ok(mut st), Some(app)) = (st_arc.lock(), weak.upgrade()) {
                st.raw_logs.clear();
                sync_filtered_logs(&app, &st);
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_max_log_changed(move |idx| {
            let cap = match idx {
                0 => 100,
                1 => 250,
                2 => 500,
                3 => 1000,
                _ => 2000,
            };
            if let Ok(mut st) = st_arc.lock() {
                st.store.settings.max_log_entries = cap;
                let _ = st.save();
            }
            notify_engine_reload();
            show_toast(
                &weak,
                &st_arc,
                1,
                format!("Live log buffer set to {cap} queries"),
            );
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_log_search_changed(move |_| {
            if let (Ok(st), Some(app)) = (st_arc.lock(), weak.upgrade()) {
                sync_filtered_logs(&app, &st);
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_log_filter_changed(move |f| {
            if let (Ok(st), Some(app)) = (st_arc.lock(), weak.upgrade()) {
                app.set_log_filter(f);
                sync_filtered_logs(&app, &st);
            }
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_quick_block_domain(move |dom| {
            let d = normalize_domain(&dom);
            if let Ok(mut st) = st_arc.lock() {
                st.store.host_rules.push(HostRule {
                    pattern: d.clone(),
                    action: HostAction::Block,
                    enabled: true,
                    note: "Blocked from Inspector".into(),
                });
                let _ = st.save();
                if let Some(app) = weak.upgrade() {
                    sync_all_ui(&app, &st);
                }
            }
            notify_engine_reload();
            show_toast(&weak, &st_arc, 1, format!("Blocked '{d}'"));
        });
    }
    {
        let weak = app.as_weak();
        let st_arc = state.clone();
        app.on_quick_bypass_domain(move |dom| {
            let d = normalize_domain(&dom);
            if let Ok(mut st) = st_arc.lock() {
                st.store.host_rules.push(HostRule {
                    pattern: d.clone(),
                    action: HostAction::Bypass,
                    enabled: true,
                    note: "Bypassed from Inspector".into(),
                });
                let _ = st.save();
                if let Some(app) = weak.upgrade() {
                    sync_all_ui(&app, &st);
                }
            }
            notify_engine_reload();
            show_toast(&weak, &st_arc, 1, format!("Added Bypass rule for '{d}'"));
        });
    }
}

fn wire_settings_and_overlay_callbacks(app: &AppWindow, state: &Arc<Mutex<AppState>>) {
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
