mod overview;
mod profiles;
mod rules_inspector;
mod settings;

use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::{ComponentHandle, Timer, TimerMode, Weak};

use super::state::{
    AppState, PendingConfirm, ensure_daemon_running, notify_engine_reload, refresh_snapshot_async,
    show_toast, sync_all_ui, sync_filtered_logs, sync_live_telemetry,
};
use super::{AppWindow, PlatformInput};
use crate::domain::matcher::is_local_engine_dns;
use crate::engine_host::run_due_blocklist_updates;
use crate::platform::ipc_proto::{EngineStatusDto, IpcRequest, IpcResponse};
use crate::platform::os::monitor::NetworkMonitor;
use crate::platform::os::{apply, extras, inspect, ipc};
use crate::platform::{CurrentBackend, NetworkBackend};
use crate::storage::{default_config_path, load_store};
use crate::updater::{CURRENT_VERSION, check_latest_release};

pub(super) fn non_empty_proxy(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

pub(super) fn send_ipc_ok(req: IpcRequest, default_ok: &str) -> Result<String, String> {
    match ipc::send_request(&req)? {
        IpcResponse::Ok { message } => Ok(message),
        IpcResponse::Error { message } => Err(message),
        _ => Ok(default_ok.to_string()),
    }
}

pub(super) fn update_setting_and_reload<F>(state: &Arc<Mutex<AppState>>, reload_engine: bool, f: F)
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

pub(super) fn open_confirm(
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

    overview::wire_overview_and_confirm_callbacks(&app, &state);
    profiles::wire_profile_and_editor_callbacks(&app, &state);
    rules_inspector::wire_hosts_and_inspector_callbacks(&app, &state);
    settings::wire_settings_and_overlay_callbacks(&app, &state);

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
