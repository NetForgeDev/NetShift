pub mod tun_loop;

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use jni::JNIEnv;
use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint, jstring};
use serde::Serialize;

use netshift_core::diagnostics::dns_bench::{
    benchmark_profiles_sync, detect_public_ecs_subnet, direct_lookup_sync,
    run_network_quality_test, target_for_profile,
};
use netshift_core::dns_engine::server::{EngineConfig, LocalDnsServer};
use netshift_core::domain::hosts::{
    CompactBlocklist, GroupAction, HostAction, RuleGroup, collect_effective_rules,
    export_host_rules, find_matching_rule, parse_host_rules_bulk,
};
use netshift_core::domain::profile::{DnsEndpoint, NetworkProfile};
use netshift_core::storage::{
    PersistedStats, ProfileStore, build_http_agent, delete_blocklist_file, export_backup_json,
    fetch_and_store_blocklist, import_global_presets, load_all_enabled_blocked_domains,
    load_enabled_routing_groups, load_stats, load_store, migrate_legacy_json,
    parse_portable_backup, record_profile_usage, run_due_blocklist_updates, sanitize_group_id,
    save_stats, save_store, update_all_blocklists,
};

use crate::tun_loop::TunWorker;

struct AndroidBridgeState {
    config_path: PathBuf,
    store: ProfileStore,
    server: Option<Arc<LocalDnsServer>>,
    tun_worker: Option<TunWorker>,
    bound_addr: String,
    active_profile: Option<String>,
    has_ipv6: bool,
}

static STATE: OnceLock<Mutex<AndroidBridgeState>> = OnceLock::new();

fn state_lock() -> Result<std::sync::MutexGuard<'static, AndroidBridgeState>, String> {
    let lock = STATE.get_or_init(|| {
        Mutex::new(AndroidBridgeState {
            config_path: PathBuf::from("netshift_android.json"),
            store: ProfileStore::default(),
            server: None,
            tun_worker: None,
            bound_addr: String::new(),
            active_profile: None,
            has_ipv6: true,
        })
    });
    Ok(lock.lock().unwrap_or_else(|e| e.into_inner()))
}

fn jstr_to_string(env: &mut JNIEnv, s: &JString) -> String {
    if s.is_null() {
        return String::new();
    }
    env.get_string(s).map(String::from).unwrap_or_default()
}

fn to_jstring(env: &mut JNIEnv, text: &str) -> jstring {
    env.new_string(text)
        .map(JString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

fn ok_json(msg: &str) -> String {
    serde_json::json!({ "ok": true, "message": msg }).to_string()
}

fn err_json(msg: &str) -> String {
    serde_json::json!({ "ok": false, "error": msg }).to_string()
}

fn build_android_engine_cfg(
    config_path: &Path,
    store: &ProfileStore,
    profile: Option<&NetworkProfile>,
    has_ipv6: bool,
) -> EngineConfig {
    let effective_rules = if store.settings.split_dns_enabled {
        collect_effective_rules(&store.host_rules, &store.rule_groups)
    } else {
        Vec::new()
    };
    let blocked_domains = if store.settings.adblock_enabled {
        Arc::new(load_all_enabled_blocked_domains(
            config_path,
            &store.rule_groups,
        ))
    } else {
        Arc::new(CompactBlocklist::default())
    };
    let routing_groups = if store.settings.split_dns_enabled {
        Arc::new(load_enabled_routing_groups(config_path, &store.rule_groups))
    } else {
        Arc::new(Vec::new())
    };
    let ps = load_stats(config_path);
    let initial_stats = (
        ps.total_queries,
        ps.hosts_hits,
        ps.cache_hits,
        ps.blocked_hits,
    );

    if let Some(p) = profile {
        let fb = p
            .plain_dns4()
            .primary
            .map(IpAddr::V4)
            .or_else(|| p.plain_dns6().primary.map(IpAddr::V6))
            .or(store.last_system_dns);
        EngineConfig {
            profile_name: p.name.clone(),
            endpoints: p.dns_list.clone(),
            strategy: p.strategy,
            fallback_dns: fb,
            host_rules: effective_rules,
            blocked_domains,
            routing_groups,
            poison_ips: store.settings.poison_ips.clone(),
            optimize_fastest_ip: store.settings.optimize_fastest_ip,
            serve_stale_cache: store.settings.serve_stale_cache,
            skip_https_svcb: store.settings.skip_https_svcb,
            ecs_subnet: store.settings.ecs_subnet.clone(),
            ip_priority: store.settings.ip_priority,
            has_ipv6,
            lan_bind_ips: Vec::new(),
            initial_stats,
            max_log_entries: store.settings.max_log_entries,
            pid_guard: None,
        }
    } else {
        EngineConfig {
            profile_name: "Hosts Only".into(),
            endpoints: Vec::new(),
            strategy: Default::default(),
            fallback_dns: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            host_rules: effective_rules,
            blocked_domains,
            routing_groups,
            poison_ips: store.settings.poison_ips.clone(),
            optimize_fastest_ip: store.settings.optimize_fastest_ip,
            serve_stale_cache: store.settings.serve_stale_cache,
            skip_https_svcb: store.settings.skip_https_svcb,
            ecs_subnet: store.settings.ecs_subnet.clone(),
            ip_priority: store.settings.ip_priority,
            has_ipv6,
            lan_bind_ips: Vec::new(),
            initial_stats,
            max_log_entries: store.settings.max_log_entries,
            pid_guard: None,
        }
    }
}

fn persist_stats_from_server(st: &AndroidBridgeState) {
    if let Some(srv) = &st.server {
        let (q, h, c, b) = srv.stats();
        let mut ps = load_stats(&st.config_path);
        ps.total_queries = q;
        ps.hosts_hits = h;
        ps.cache_hits = c;
        ps.blocked_hits = b;
        let _ = save_stats(&st.config_path, &ps);
    }
}

fn sync_live_engine(st: &AndroidBridgeState) {
    if let Some(srv) = &st.server {
        let active_name = st
            .active_profile
            .clone()
            .or_else(|| st.store.active_local_profile.clone());
        let prof = active_name
            .as_deref()
            .and_then(|n| st.store.profiles.iter().find(|p| p.name == n));
        let cfg = build_android_engine_cfg(&st.config_path, &st.store, prof, st.has_ipv6);
        srv.update_config(cfg);
    }
}

#[derive(Serialize)]
struct AndroidStatusDto {
    running: bool,
    vpn_attached: bool,
    bound_addr: String,
    active_profile: Option<String>,
    queries: u64,
    hosts_hits: u64,
    cache_hits: u64,
    blocked_hits: u64,
    log_enabled: bool,
}

#[derive(Serialize)]
struct AndroidLogDto {
    time: String,
    domain: String,
    qtype: String,
    route: String,
    status: String,
    elapsed_ms: u32,
    answer: String,
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_init(
    mut env: JNIEnv,
    _cls: JClass,
    data_dir: JString,
) -> jstring {
    let dir = jstr_to_string(&mut env, &data_dir);
    let cfg_path = PathBuf::from(dir).join("netshift.json");
    let mut store = load_store(&cfg_path).unwrap_or_default();
    if store.profiles.is_empty() {
        import_global_presets(&mut store);
        let _ = save_store(&cfg_path, &store);
    }
    match state_lock() {
        Ok(mut st) => {
            st.config_path = cfg_path;
            st.store = store;
            to_jstring(&mut env, &ok_json("Initialized"))
        }
        Err(e) => to_jstring(&mut env, &err_json(&e)),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_startLocalListener(
    mut env: JNIEnv,
    _cls: JClass,
    profile_name: JString,
    port: jint,
    has_ipv6: jboolean,
) -> jstring {
    let pname = jstr_to_string(&mut env, &profile_name);
    let listen_port = u16::try_from(port).unwrap_or(1053).max(1024);
    let v6 = has_ipv6 != 0;

    let mut st = match state_lock() {
        Ok(g) => g,
        Err(e) => return to_jstring(&mut env, &err_json(&e)),
    };
    st.store = load_store(&st.config_path).unwrap_or_else(|_| st.store.clone());
    st.has_ipv6 = v6;

    let prof = if pname.trim().is_empty() {
        st.store.profiles.first().cloned()
    } else {
        st.store
            .profiles
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(&pname))
            .cloned()
    };
    let chosen_name = prof.as_ref().map(|p| p.name.clone());
    if let Some(ref name) = chosen_name {
        st.store.active_local_profile = Some(name.clone());
        let _ = save_store(&st.config_path, &st.store);
        record_profile_usage(&st.config_path, name);
    }

    let cfg = build_android_engine_cfg(&st.config_path, &st.store, prof.as_ref(), v6);
    if let Some(srv) = &st.server {
        srv.update_config(cfg);
        st.active_profile = chosen_name;
        let msg = serde_json::json!({
            "ok": true,
            "bound": st.bound_addr,
            "profile": st.active_profile
        })
        .to_string();
        return to_jstring(&mut env, &msg);
    }

    // Bind 127.0.0.1:<port> so external proxy/VPN apps (e.g. v2rayNG / NekoBox) can use it directly
    match LocalDnsServer::start_on_port(Ipv4Addr::LOCALHOST, listen_port, cfg, None) {
        Ok(srv) => {
            let bound = format!("{}:{}", srv.bound_ip, listen_port);
            st.server = Some(Arc::new(srv));
            st.bound_addr = bound.clone();
            st.active_profile = chosen_name;
            let msg = serde_json::json!({
                "ok": true,
                "bound": bound,
                "profile": st.active_profile
            })
            .to_string();
            to_jstring(&mut env, &msg)
        }
        Err(e) => to_jstring(&mut env, &err_json(&e)),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_attachTunFd(
    mut env: JNIEnv,
    _cls: JClass,
    tun_fd: jint,
) -> jstring {
    let mut st = match state_lock() {
        Ok(g) => g,
        Err(e) => return to_jstring(&mut env, &err_json(&e)),
    };
    st.tun_worker = None;
    let Some(srv) = st.server.clone() else {
        return to_jstring(&mut env, &err_json("Local DNS server must be started first"));
    };
    match TunWorker::start(tun_fd, srv) {
        Ok(worker) => {
            st.tun_worker = Some(worker);
            to_jstring(&mut env, &ok_json("VPN TUN DNS interceptor attached"))
        }
        Err(e) => to_jstring(&mut env, &err_json(&e)),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_detachTunFd(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    match state_lock() {
        Ok(mut st) => {
            st.tun_worker = None;
            to_jstring(&mut env, &ok_json("VPN TUN detached"))
        }
        Err(e) => to_jstring(&mut env, &err_json(&e)),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_stopEngine(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    match state_lock() {
        Ok(mut st) => {
            st.tun_worker = None;
            persist_stats_from_server(&st);
            st.server = None;
            st.bound_addr.clear();
            to_jstring(&mut env, &ok_json("Engine stopped"))
        }
        Err(e) => to_jstring(&mut env, &err_json(&e)),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_reloadConfig(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    let mut st = match state_lock() {
        Ok(g) => g,
        Err(e) => return to_jstring(&mut env, &err_json(&e)),
    };
    if let Ok(fresh) = load_store(&st.config_path) {
        st.store = fresh;
    }
    sync_live_engine(&st);
    to_jstring(&mut env, &ok_json("Engine configuration reloaded"))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_getStatusJson(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    let st = match state_lock() {
        Ok(g) => g,
        Err(e) => return to_jstring(&mut env, &err_json(&e)),
    };
    let dto = if let Some(srv) = &st.server {
        let (queries, hosts_hits, cache_hits, blocked_hits) = srv.stats();
        AndroidStatusDto {
            running: true,
            vpn_attached: st.tun_worker.is_some(),
            bound_addr: st.bound_addr.clone(),
            active_profile: st.active_profile.clone(),
            queries,
            hosts_hits,
            cache_hits,
            blocked_hits,
            log_enabled: srv.is_log_enabled(),
        }
    } else {
        let ps = load_stats(&st.config_path);
        AndroidStatusDto {
            running: false,
            vpn_attached: false,
            bound_addr: String::new(),
            active_profile: st.store.active_local_profile.clone(),
            queries: ps.total_queries,
            hosts_hits: ps.hosts_hits,
            cache_hits: ps.cache_hits,
            blocked_hits: ps.blocked_hits,
            log_enabled: false,
        }
    };
    let json = serde_json::to_string(&dto).unwrap_or_else(|_| "{}".into());
    to_jstring(&mut env, &json)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_getLogsJson(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    let entries: Vec<AndroidLogDto> = state_lock()
        .ok()
        .and_then(|st| st.server.as_ref().map(|s| s.recent_logs()))
        .unwrap_or_default()
        .into_iter()
        .map(|e| AndroidLogDto {
            time: e.time,
            domain: e.domain,
            qtype: e.qtype.into(),
            route: e.route.into(),
            status: e.status.into(),
            elapsed_ms: e.elapsed_ms,
            answer: e.answer,
        })
        .collect();
    let json = serde_json::to_string(&entries).unwrap_or_else(|_| "[]".into());
    to_jstring(&mut env, &json)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_setLogEnabled(
    mut env: JNIEnv,
    _cls: JClass,
    enabled: jboolean,
) -> jstring {
    if let Ok(st) = state_lock()
        && let Some(srv) = &st.server
    {
        srv.set_log_enabled(enabled != 0);
    }
    to_jstring(&mut env, &ok_json("Log state updated"))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_clearLogs(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    if let Ok(st) = state_lock()
        && let Some(srv) = &st.server
    {
        srv.clear_logs();
    }
    to_jstring(&mut env, &ok_json("Logs cleared"))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_resetStats(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    if let Ok(st) = state_lock() {
        if let Some(srv) = &st.server {
            srv.reset_stats();
        }
        let mut ps: PersistedStats = load_stats(&st.config_path);
        ps.total_queries = 0;
        ps.hosts_hits = 0;
        ps.cache_hits = 0;
        ps.blocked_hits = 0;
        let _ = save_stats(&st.config_path, &ps);
    }
    to_jstring(&mut env, &ok_json("Statistics reset"))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_flushCaches(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    if let Ok(st) = state_lock()
        && let Some(srv) = &st.server
    {
        srv.clear_caches();
    }
    to_jstring(&mut env, &ok_json("NetShift DNS caches flushed"))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_getStoreJson(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    let json = match state_lock() {
        Ok(st) => serde_json::to_string(&st.store).unwrap_or_else(|_| "{}".into()),
        Err(e) => err_json(&e),
    };
    to_jstring(&mut env, &json)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_saveStoreJson(
    mut env: JNIEnv,
    _cls: JClass,
    raw_json: JString,
) -> jstring {
    let raw = jstr_to_string(&mut env, &raw_json);
    let mut val: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => return to_jstring(&mut env, &err_json(&format!("Invalid JSON: {e}"))),
    };
    migrate_legacy_json(&mut val);
    let mut store: ProfileStore = match serde_json::from_value(val) {
        Ok(s) => s,
        Err(e) => return to_jstring(&mut env, &err_json(&format!("Invalid store format: {e}"))),
    };
    for p in &store.profiles {
        store.learned.learn_from(p);
    }
    for r in &mut store.host_rules {
        r.pattern = netshift_core::domain::hosts::normalize_pattern_list(&r.pattern);
    }
    let mut st = match state_lock() {
        Ok(g) => g,
        Err(e) => return to_jstring(&mut env, &err_json(&e)),
    };
    if let Err(e) = save_store(&st.config_path, &store) {
        return to_jstring(&mut env, &err_json(&e.to_string()));
    }
    st.store = store;
    sync_live_engine(&st);
    to_jstring(&mut env, &ok_json("Saved"))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_getProfileUsageJson(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    let json = match state_lock() {
        Ok(st) => {
            let ps = load_stats(&st.config_path);
            serde_json::to_string(&ps.profile_usage).unwrap_or_else(|_| "{}".into())
        }
        Err(_) => "{}".into(),
    };
    to_jstring(&mut env, &json)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_getEndpointSuggestions(
    mut env: JNIEnv,
    _cls: JClass,
    kind_str: JString,
    secondary: jboolean,
    query: JString,
) -> jstring {
    use netshift_core::domain::profile::DnsEndpointKind;
    let kind = match jstr_to_string(&mut env, &kind_str).as_str() {
        "do_h" => DnsEndpointKind::DoH,
        "do_t" => DnsEndpointKind::DoT,
        "do_q" => DnsEndpointKind::DoQ,
        "proxy" => DnsEndpointKind::Proxy,
        _ => DnsEndpointKind::Plain,
    };
    let q = jstr_to_string(&mut env, &query);
    let items = state_lock()
        .map(|st| st.store.learned.endpoint_suggestions(kind, secondary != 0, &q))
        .unwrap_or_default();
    let json = serde_json::to_string(&items).unwrap_or_else(|_| "[]".into());
    to_jstring(&mut env, &json)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_fetchBlocklist(
    mut env: JNIEnv,
    _cls: JClass,
    group_id: JString,
    name: JString,
    source_url: JString,
    action_json: JString,
) -> jstring {
    let gid_raw = jstr_to_string(&mut env, &group_id);
    let gname = jstr_to_string(&mut env, &name);
    let raw_url = jstr_to_string(&mut env, &source_url);
    let act_raw = jstr_to_string(&mut env, &action_json);

    let gid = if gid_raw.trim().is_empty() {
        sanitize_group_id(&gname)
    } else {
        sanitize_group_id(&gid_raw)
    };
    let action: GroupAction = if act_raw.trim().is_empty() {
        GroupAction::Block
    } else {
        serde_json::from_str(&act_raw).unwrap_or(GroupAction::Block)
    };
    let (cfg_path, app_proxy) = match state_lock() {
        Ok(st) => (st.config_path.clone(), st.store.settings.app_proxy.clone()),
        Err(e) => return to_jstring(&mut env, &err_json(&e)),
    };
    let proxy = (!app_proxy.trim().is_empty()).then_some(app_proxy.as_str());
    let (effective_url, count, stamp) =
        match fetch_and_store_blocklist(&cfg_path, &gid, &raw_url, proxy) {
            Ok(res) => res,
            Err(e) => return to_jstring(&mut env, &err_json(&format!("Fetch failed: {e}"))),
        };

    if let Ok(mut st) = state_lock() {
        if let Some(existing) = st.store.rule_groups.iter_mut().find(|g| g.id == gid) {
            existing.name = gname;
            existing.action = action;
            existing.source_url = effective_url;
            existing.rule_count = count;
            existing.last_updated = stamp.clone();
            existing.rules.clear();
        } else {
            st.store.rule_groups.push(RuleGroup {
                id: gid,
                name: gname,
                enabled: true,
                action,
                source_url: effective_url,
                rule_count: count,
                last_updated: stamp.clone(),
                rules: Vec::new(),
            });
        }
        let _ = save_store(&st.config_path, &st.store);
        sync_live_engine(&st);
    }

    let msg = serde_json::json!({
        "ok": true,
        "count": count,
        "updated": stamp
    })
    .to_string();
    to_jstring(&mut env, &msg)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_deleteBlocklistFile(
    mut env: JNIEnv,
    _cls: JClass,
    group_id: JString,
) -> jstring {
    let gid = jstr_to_string(&mut env, &group_id);
    if let Ok(st) = state_lock() {
        delete_blocklist_file(&st.config_path, &gid);
    }
    to_jstring(&mut env, &ok_json("Deleted"))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_updateAllBlocklists(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    let cfg_path = match state_lock() {
        Ok(st) => st.config_path.clone(),
        Err(e) => return to_jstring(&mut env, &err_json(&e)),
    };
    let (updated, total) = match update_all_blocklists(&cfg_path, false) {
        Ok(res) => res,
        Err(e) => return to_jstring(&mut env, &err_json(&e)),
    };
    if let Ok(mut st) = state_lock() {
        if let Ok(fresh) = load_store(&st.config_path) {
            st.store = fresh;
        }
        sync_live_engine(&st);
    }
    let msg = serde_json::json!({
        "ok": true,
        "updated": updated,
        "total": total
    })
    .to_string();
    to_jstring(&mut env, &msg)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_runDueBlocklistUpdates(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    let cfg_path = match state_lock() {
        Ok(st) => st.config_path.clone(),
        Err(e) => return to_jstring(&mut env, &err_json(&e)),
    };
    let did_update = run_due_blocklist_updates(&cfg_path);
    if did_update && let Ok(mut st) = state_lock() {
        if let Ok(fresh) = load_store(&st.config_path) {
            st.store = fresh;
        }
        sync_live_engine(&st);
    }
    let msg = serde_json::json!({ "ok": true, "updated": did_update }).to_string();
    to_jstring(&mut env, &msg)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_testHostMatch(
    mut env: JNIEnv,
    _cls: JClass,
    domain: JString,
) -> jstring {
    let dom = jstr_to_string(&mut env, &domain);
    let msg = match state_lock() {
        Ok(st) => {
            let effective = collect_effective_rules(&st.store.host_rules, &st.store.rule_groups);
            match find_matching_rule(&effective, dom.trim()) {
                Some(r) => match &r.action {
                    HostAction::Block => format!("Matched '{}' -> BLOCK", r.pattern),
                    HostAction::Bypass => format!("Matched '{}' -> BYPASS", r.pattern),
                    HostAction::StaticIps { ipv4, ipv6 } => format!(
                        "Matched '{}' -> {} v4 / {} v6 IP(s)",
                        r.pattern,
                        ipv4.len(),
                        ipv6.len()
                    ),
                    HostAction::ForwardDns { server } => {
                        format!("Matched '{}' -> DNS {server}", r.pattern)
                    }
                    HostAction::ForwardProxy { proxy_url, .. } => {
                        format!("Matched '{}' -> Proxy {proxy_url}", r.pattern)
                    }
                    HostAction::ResolveAlias { targets } => {
                        format!("Matched '{}' -> Alias ({})", r.pattern, targets.join(", "))
                    }
                    HostAction::PreferIp { priority } => {
                        format!("Matched '{}' -> {}", r.pattern, priority.label())
                    }
                },
                None => "No custom rule matched (uses active profile / blocklist)".into(),
            }
        }
        Err(e) => e,
    };
    to_jstring(&mut env, &msg)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_lookupDomain(
    mut env: JNIEnv,
    _cls: JClass,
    domain: JString,
    qtype: jint,
) -> jstring {
    let dom = jstr_to_string(&mut env, &domain);
    let qt = u16::try_from(qtype).unwrap_or(1);
    let srv_opt = state_lock().ok().and_then(|st| st.server.clone());
    let json = if let Some(srv) = srv_opt {
        let out = srv.lookup_domain_blocking(&dom, qt);
        serde_json::json!({
            "ok": true,
            "route": out.route,
            "status": out.status,
            "elapsed_ms": out.elapsed_ms,
            "answers": out.answers,
        })
        .to_string()
    } else {
        let ep = DnsEndpoint::plain(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        match direct_lookup_sync(&ep, &dom, qt) {
            Ok((ms, ans)) => serde_json::json!({
                "ok": true,
                "route": "DIRECT 1.1.1.1",
                "status": "OK",
                "elapsed_ms": ms,
                "answers": ans,
            })
            .to_string(),
            Err(e) => err_json(&e),
        }
    };
    to_jstring(&mut env, &json)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_benchmarkProfiles(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    let targets = state_lock()
        .ok()
        .map(|st| {
            st.store
                .profiles
                .iter()
                .filter_map(target_for_profile)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let results = benchmark_profiles_sync(targets);
    let map: std::collections::HashMap<String, Option<u32>> = results.into_iter().collect();
    let json = serde_json::to_string(&map).unwrap_or_else(|_| "{}".into());
    to_jstring(&mut env, &json)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_detectEcsSubnet(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    let res = match detect_public_ecs_subnet(None) {
        Ok(cidr) => serde_json::json!({ "ok": true, "cidr": cidr }).to_string(),
        Err(e) => err_json(&e),
    };
    to_jstring(&mut env, &res)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_runLineQualityDiag(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    let rep = run_network_quality_test(None, None);
    let json = serde_json::json!({
        "ok": true,
        "internet": rep.internet_summary,
        "resolver": rep.resolver_seen,
    })
    .to_string();
    to_jstring(&mut env, &json)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_exportHostRulesBulk(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    let text = match state_lock() {
        Ok(st) => export_host_rules(&st.store.host_rules),
        Err(_) => String::new(),
    };
    to_jstring(&mut env, &text)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_saveHostRulesBulk(
    mut env: JNIEnv,
    _cls: JClass,
    raw_text: JString,
) -> jstring {
    let raw = jstr_to_string(&mut env, &raw_text);
    let rules = match parse_host_rules_bulk(&raw) {
        Ok(r) => r,
        Err(e) => return to_jstring(&mut env, &err_json(&e)),
    };
    let count = rules.len();
    let mut st = match state_lock() {
        Ok(g) => g,
        Err(e) => return to_jstring(&mut env, &err_json(&e)),
    };
    st.store.host_rules = rules;
    if let Err(e) = save_store(&st.config_path, &st.store) {
        return to_jstring(&mut env, &err_json(&e.to_string()));
    }
    sync_live_engine(&st);
    let msg = serde_json::json!({ "ok": true, "count": count }).to_string();
    to_jstring(&mut env, &msg)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_exportBackupJson(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    let json = match state_lock() {
        Ok(st) => export_backup_json(&st.store).unwrap_or_else(|e| err_json(&e.to_string())),
        Err(e) => err_json(&e),
    };
    to_jstring(&mut env, &json)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_importBackupJson(
    mut env: JNIEnv,
    _cls: JClass,
    raw_json: JString,
) -> jstring {
    let raw = jstr_to_string(&mut env, &raw_json);
    let restored = match parse_portable_backup(&raw, &[]) {
        Ok(s) => s,
        Err(e) => return to_jstring(&mut env, &err_json(&e)),
    };
    let mut st = match state_lock() {
        Ok(g) => g,
        Err(e) => return to_jstring(&mut env, &err_json(&e)),
    };
    let active_p = st.active_profile.clone();
    st.store = restored;
    if active_p
        .as_deref()
        .is_some_and(|n| st.store.profiles.iter().any(|p| p.name == n))
    {
        st.store.active_local_profile = active_p;
    }
    if let Err(e) = save_store(&st.config_path, &st.store) {
        return to_jstring(&mut env, &err_json(&e.to_string()));
    }
    sync_live_engine(&st);
    to_jstring(&mut env, &ok_json("Portable backup restored"))
}

fn parse_semver(raw: &str) -> (u64, u64, u64) {
    let clean = raw.trim().trim_start_matches(['v', 'V']);
    let mut parts = clean
        .split('.')
        .filter_map(|p| p.split('-').next()?.parse::<u64>().ok());
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_netforge_netshift_NativeBridge_checkLatestRelease(
    mut env: JNIEnv,
    _cls: JClass,
    abi: JString,
) -> jstring {
    let target_abi = jstr_to_string(&mut env, &abi);
    let app_proxy = state_lock()
        .map(|s| s.store.settings.app_proxy.clone())
        .unwrap_or_default();
    let proxy = (!app_proxy.trim().is_empty()).then_some(app_proxy.as_str());

    let agent = match build_http_agent(proxy, 15) {
        Ok(a) => a,
        Err(e) => return to_jstring(&mut env, &err_json(&e)),
    };

    let mut res = match agent
        .get("https://api.github.com/repos/NetForgeDev/NetShift/releases/latest")
        .header("User-Agent", "NetShift-Android")
        .header("Accept", "application/vnd.github+json")
        .call()
    {
        Ok(r) => r,
        Err(e) => return to_jstring(&mut env, &err_json(&format!("Update check failed: {e}"))),
    };

    let body: serde_json::Value = match res.body_mut().read_json() {
        Ok(v) => v,
        Err(e) => return to_jstring(&mut env, &err_json(&format!("Invalid release JSON: {e}"))),
    };
    let tag = body.get("tag_name").and_then(|v| v.as_str()).unwrap_or("");
    let html_url = body
        .get("html_url")
        .and_then(|v| v.as_str())
        .unwrap_or("https://github.com/NetForgeDev/NetShift/releases");
    let current = env!("CARGO_PKG_VERSION");

    if parse_semver(tag) <= parse_semver(current) {
        let out = serde_json::json!({
            "ok": true,
            "available": false,
            "current": current,
            "html_url": html_url
        });
        return to_jstring(&mut env, &out.to_string());
    }

    let assets = body
        .get("assets")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let find_apk = |needle: &str| {
        assets.iter().find_map(|a| {
            let name = a.get("name")?.as_str()?;
            let url = a.get("browser_download_url")?.as_str()?;
            (name.to_ascii_lowercase().ends_with(".apk")
                && name.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()))
            .then(|| url.to_string())
        })
    };
    let download_url = find_apk(&target_abi)
        .or_else(|| find_apk("universal"))
        .unwrap_or_else(|| html_url.to_string());

    let out = serde_json::json!({
        "ok": true,
        "available": true,
        "version": tag.trim_start_matches(['v', 'V']),
        "current": current,
        "download_url": download_url,
        "html_url": html_url
    });
    to_jstring(&mut env, &out.to_string())
}