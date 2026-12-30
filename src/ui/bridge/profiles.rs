use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use slint::{ComponentHandle, ModelRc, SharedString, VecModel, Weak};

use crate::diagnostics::dns_bench::{benchmark_profiles_sync, target_for_profile};
use crate::domain::presets::GLOBAL_DNS_PRESETS;
use crate::domain::profile::{
    AdapterTarget, AutoTrigger, DnsEndpoint, DnsEndpointKind, IpV4Config, IpV6Config,
    NetworkProfile, ProfileMode, UpstreamStrategy, cidr_to_mask, normalize_mac,
};
use crate::storage::{export_profile_json, import_global_presets};
use crate::ui::AppWindow;
use crate::ui::state::{AppState, show_toast, sync_all_ui, sync_editor_dns, trigger_apply_profile};
use crate::ui::suggestions::{SuggestField, suggestions_for};

fn update_editor_suggestions(app: &AppWindow, st: &AppState, field_idx: i32, query: &str) {
    let Some(field) = SuggestField::from_index(field_idx) else {
        app.set_ed_suggest_field(0);
        app.set_ed_suggestions(ModelRc::new(VecModel::from(Vec::<SharedString>::new())));
        return;
    };
    let kind = DnsEndpointKind::from_index(app.get_ed_new_kind_idx());
    let items: Vec<SharedString> = suggestions_for(field, query, kind, &st.store.learned)
        .into_iter()
        .map(SharedString::from)
        .collect();
    app.set_ed_suggest_field(field_idx);
    app.set_ed_suggestions(ModelRc::new(VecModel::from(items)));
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
        app.set_ed_strategy_idx(p.strategy.to_index());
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

pub(super) fn run_benchmark_bg(weak: Weak<AppWindow>, st_arc: Arc<Mutex<AppState>>) {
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

pub(super) fn wire_profile_and_editor_callbacks(app: &AppWindow, state: &Arc<Mutex<AppState>>) {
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
            let kind = DnsEndpointKind::from_index(app.get_ed_new_kind_idx());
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
                app.set_ed_new_kind_idx(ep.kind.to_index());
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
            let kind = DnsEndpointKind::from_index(app.get_ed_new_kind_idx());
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
            if let Some(edit_idx) = st.ed_editing_dns_idx.take()
                && let Some(slot) = dns_list.get_mut(edit_idx)
            {
                let keep_enabled = slot.enabled;
                *slot = DnsEndpoint {
                    enabled: keep_enabled,
                    ..ep
                };
            } else {
                dns_list.push(ep);
            }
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
            strategy: UpstreamStrategy::from_index(app.get_ed_strategy_idx()),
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
