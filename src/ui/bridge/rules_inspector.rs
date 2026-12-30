use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

use slint::ComponentHandle;

use super::{non_empty_proxy, open_confirm};
use crate::diagnostics::dns_bench::{direct_lookup_sync, run_network_quality_test};
use crate::domain::hosts::{
    GLOBAL_BLOCKLIST_PRESETS, GroupAction, HostAction, HostRule, RuleGroup,
    collect_effective_rules, export_host_rules, format_policy_summary, normalize_domain,
    normalize_pattern_list, parse_host_rules_bulk, resolve_domain_policy,
};
use crate::domain::profile::{DnsEndpoint, IpPriority};
use crate::engine_host::fetch_and_store_blocklist;
use crate::platform::ipc_proto::{IpcRequest, IpcResponse};
use crate::platform::os::ipc;
use crate::storage::{default_config_path, load_store, sanitize_group_id};
use crate::ui::AppWindow;
use crate::ui::state::{
    AppState, PendingConfirm, notify_engine_reload, show_toast, sync_all_ui, sync_filtered_logs,
};

pub(super) fn wire_hosts_and_inspector_callbacks(app: &AppWindow, state: &Arc<Mutex<AppState>>) {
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
            let (cfg_path, has_groups) = match st_arc.lock() {
                Ok(st) => (st.config_path.clone(), !st.store.rule_groups.is_empty()),
                Err(_) => return,
            };
            if !has_groups {
                return;
            }
            if let Some(app) = weak.upgrade() {
                app.set_blocklists_busy(true);
            }
            let w2 = weak.clone();
            let s2 = st_arc.clone();
            std::thread::spawn(move || {
                let res = crate::storage::update_all_blocklists(&cfg_path, false);
                let fresh = load_store(&cfg_path).ok();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = w2.upgrade() {
                        app.set_blocklists_busy(false);
                    }
                    match res {
                        Ok((updated, total)) => {
                            if let (Some(store), Ok(mut st)) = (fresh, s2.lock()) {
                                st.store = store;
                                if let Some(app) = w2.upgrade() {
                                    sync_all_ui(&app, &st);
                                }
                            }
                            notify_engine_reload();
                            show_toast(
                                &w2,
                                &s2,
                                1,
                                format!("Updated {updated} of {total} blocklist(s)"),
                            );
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
