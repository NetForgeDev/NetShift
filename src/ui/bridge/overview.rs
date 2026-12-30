use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::ComponentHandle;

use super::{AppWindow, non_empty_proxy, open_confirm, send_ipc_ok};
use crate::engine_host::{fetch_and_store_blocklist, reset_profile_direct};
use crate::platform::ipc_proto::{IpcRequest, IpcResponse};
use crate::platform::os::{extras, ipc, service};
use crate::platform::{CurrentBackend, NetworkBackend};
use crate::storage::{
    blocklist_file_path, default_config_path, delete_blocklist_file, load_stats, sanitize_group_id,
    save_stats,
};
use crate::ui::state::{
    AppState, PendingConfirm, notify_engine_reload, refresh_snapshot_async, show_toast,
    sync_all_ui, sync_live_telemetry, trigger_apply_profile,
};
use crate::updater::download_and_apply_update;

pub(super) fn wire_overview_and_confirm_callbacks(app: &AppWindow, state: &Arc<Mutex<AppState>>) {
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
                    let missing_jobs: Vec<(String, String, String)> = if let Ok(mut st) =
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
                            .filter(|g| {
                                g.enabled
                                    && !g.source_url.trim().is_empty()
                                    && !blocklist_file_path(&st.config_path, &g.id).exists()
                            })
                            .map(|g| {
                                let gid = if g.id.is_empty() {
                                    sanitize_group_id(&g.name)
                                } else {
                                    g.id.clone()
                                };
                                (gid, g.name.clone(), g.source_url.clone())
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
                            for (gid, gname, url) in missing_jobs {
                                if let Ok((u, c, stamp)) =
                                    fetch_and_store_blocklist(&cfg_path, &gid, &url, proxy)
                                {
                                    synced.push((gid, gname, u, c, stamp));
                                }
                            }
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Ok(mut st) = s2.lock() {
                                    for (gid, gname, u, c, stamp) in synced {
                                        if let Some(g) = st.store.rule_groups.iter_mut().find(|x| {
                                            x.id == gid || (x.id.is_empty() && x.name == gname)
                                        }) {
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
