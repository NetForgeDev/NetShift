use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::dns_engine::log::{ServiceFileLogger, local_hm, service_log_path};
use crate::dns_engine::server::{EngineConfig, LocalDnsServer, ProxyPidGuard};
#[cfg(windows)]
use std::net::SocketAddr;
#[cfg(windows)]
use std::time::Instant;
use crate::domain::hosts::{
    CompactBlocklist, collect_effective_rules, normalize_blocklist_url, parse_blocklist_domains,
};
use crate::domain::matcher::{
    AdapterKind, AdapterState, classify_adapter, find_auto_triggered_profile, is_local_engine_dns,
    is_virtual_or_tun_ip, matches_profile, plan_profile_reset, resolve_target_adapter,
    should_preserve_active_dns,
};
use crate::domain::profile::{AdapterTarget, DnsEndpointKind, NetworkProfile};
use crate::platform::ipc_proto::{
    DnsLogDto, EngineStatusDto, IpcRequest, IpcResponse, LookupResultDto,
};
use crate::platform::os::ipc::run_ipc_server;
use crate::platform::os::monitor::NetworkMonitor;
use crate::platform::os::{apply, extras, inspect, tray};
use crate::platform::{CurrentBackend, NetworkBackend};
use crate::storage::{
    EmergencySnapshot, ProfileStore, clear_emergency_snapshot, default_config_path,
    load_all_enabled_blocked_domains, load_enabled_routing_groups, load_stats, load_store,
    record_profile_usage, sanitize_group_id, save_blocklist_domains, save_emergency_snapshot,
    save_stats, save_store,
};
use crate::updater::build_http_agent;

#[cfg(windows)]
struct WinProxyPidGuard {
    cache: Mutex<(Instant, Vec<u32>)>,
}

#[cfg(windows)]
impl Default for WinProxyPidGuard {
    fn default() -> Self {
        Self {
            cache: Mutex::new((Instant::now() - Duration::from_secs(10), Vec::new())),
        }
    }
}

#[cfg(windows)]
impl ProxyPidGuard for WinProxyPidGuard {
    fn is_proxy_sender(
        &self,
        peer: SocketAddr,
        is_tcp: bool,
        endpoints: &[crate::domain::profile::DnsEndpoint],
    ) -> bool {
        let Some(pid) = crate::platform::windows::pid_probe::sender_pid_for_peer(peer, is_tcp)
        else {
            return false;
        };
        let cached_ports = if let Ok(mut g) = self.cache.lock() {
            if g.0.elapsed() > Duration::from_secs(3) {
                let mut pids = Vec::new();
                for ep in endpoints
                    .iter()
                    .filter(|e| e.enabled && e.kind == DnsEndpointKind::Proxy)
                {
                    if let Some(port) = ep
                        .target
                        .trim()
                        .rsplit(':')
                        .next()
                        .and_then(|s| s.trim_end_matches('/').parse::<u16>().ok())
                    {
                        pids.extend(
                            crate::platform::windows::pid_probe::find_tcp_listener_pids(port),
                        );
                    }
                }
                *g = (Instant::now(), pids);
            }
            g.1.clone()
        } else {
            Vec::new()
        };
        crate::platform::windows::pid_probe::is_vpn_or_proxy_pid(pid, &cached_ports)
    }
}

fn platform_pid_guard() -> Option<Arc<dyn ProxyPidGuard>> {
    #[cfg(windows)]
    {
        Some(Arc::new(WinProxyPidGuard::default()))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}


/// Single DRY blocklist downloader/parser/cache writer shared by GUI manual updates and background scheduler.
pub fn fetch_and_store_blocklist(
    config_path: &Path,
    group_id: &str,
    source_url: &str,
    proxy_url: Option<&str>,
) -> Result<(String, usize, String), String> {
    let effective_url = normalize_blocklist_url(source_url);
    let raw = if effective_url.to_ascii_lowercase().starts_with("http") {
        let agent = build_http_agent(proxy_url, 45)?;
        agent
            .get(effective_url)
            .header("User-Agent", "NetShift/2.1")
            .call()
            .map_err(|e| e.to_string())?
            .body_mut()
            .read_to_string()
            .map_err(|e| e.to_string())?
    } else {
        std::fs::read_to_string(effective_url).map_err(|e| e.to_string())?
    };
    let domains = parse_blocklist_domains(&raw);
    let count = domains.len();
    save_blocklist_domains(config_path, group_id, &domains).map_err(|e| e.to_string())?;
    Ok((effective_url.to_string(), count, local_hm()))
}

pub fn run_due_blocklist_updates(config_path: &Path) -> bool {
    let Ok(mut store) = load_store(config_path) else {
        return false;
    };
    let interval_hrs = store.settings.blocklist_auto_update_hours;
    if interval_hrs == 0 || store.rule_groups.is_empty() {
        return false;
    }
    let now = now_epoch_secs();
    if now.saturating_sub(store.settings.last_blocklist_auto_update_epoch) < interval_hrs * 3600 {
        return false;
    }
    let proxy = (!store.settings.app_proxy.trim().is_empty())
        .then_some(store.settings.app_proxy.as_str());

    let mut any_updated = false;
    for g in store.rule_groups.iter_mut().filter(|g| g.enabled) {
        let gid = if g.id.is_empty() {
            sanitize_group_id(&g.name)
        } else {
            g.id.clone()
        };
        if let Ok((url, count, stamp)) =
            fetch_and_store_blocklist(config_path, &gid, &g.source_url, proxy)
        {
            g.id = gid;
            g.source_url = url;
            g.rule_count = count;
            g.last_updated = stamp;
            g.rules.clear();
            any_updated = true;
        }
    }
    store.settings.last_blocklist_auto_update_epoch = now;
    let _ = save_store(config_path, &store);
    any_updated
}

pub fn physical_lan_ipv4s(adapters: &[AdapterState]) -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();
    for a in adapters {
        if !a.is_up {
            continue;
        }
        if matches!(classify_adapter(&a.name), AdapterKind::Vpn | AdapterKind::Virtual) {
            continue;
        }
        if let Some(ip) = a.ipv4
            && !ip.is_loopback()
            && !ip.is_unspecified()
            && !is_virtual_or_tun_ip(ip)
            && !ips.contains(&ip)
        {
            ips.push(ip);
        }
    }
    ips
}

pub fn system_has_ipv6(adapters: &[AdapterState]) -> bool {
    adapters
        .iter()
        .any(|a| a.is_up && a.ipv6.is_some() && a.gateway6.is_some())
}

pub fn build_engine_cfg(
    config_path: &Path,
    store: &ProfileStore,
    has_ipv6: bool,
    lan_bind_ips: Vec<Ipv4Addr>,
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
    let active = store
        .active_local_profile
        .as_deref()
        .and_then(|n| store.profiles.iter().find(|p| p.name == n));
    if let Some(p) = active {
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
            has_ipv6,
            lan_bind_ips,
            initial_stats,
            max_log_entries: store.settings.max_log_entries,
            pid_guard: platform_pid_guard(),
        }
    } else {
        EngineConfig {
            profile_name: "Hosts Only".into(),
            endpoints: Vec::new(),
            strategy: Default::default(),
            fallback_dns: store.last_system_dns,
            host_rules: effective_rules,
            blocked_domains,
            routing_groups,
            poison_ips: store.settings.poison_ips.clone(),
            optimize_fastest_ip: store.settings.optimize_fastest_ip,
            serve_stale_cache: store.settings.serve_stale_cache,
            skip_https_svcb: store.settings.skip_https_svcb,
            ecs_subnet: store.settings.ecs_subnet.clone(),
            has_ipv6,
            lan_bind_ips,
            initial_stats,
            max_log_entries: store.settings.max_log_entries,
            pid_guard: platform_pid_guard(),
        }
    }
}

struct HostState {
    host_mode: String,
    config_path: std::path::PathBuf,
    store: ProfileStore,
    server: Option<LocalDnsServer>,
    logger: ServiceFileLogger,
}

impl HostState {
    fn persist_live_stats(&self) {
        if let Some(srv) = &self.server {
            let (q, h, c, b) = srv.stats();
            let mut ps = load_stats(&self.config_path);
            ps.total_queries = q;
            ps.hosts_hits = h;
            ps.cache_hits = c;
            ps.blocked_hits = b;
            let _ = save_stats(&self.config_path, &ps);
        }
    }

    fn ensure_server_matches_store(
        &mut self,
        has_ipv6: bool,
        adapters: &[AdapterState],
    ) -> Result<Option<(Ipv4Addr, Option<std::net::Ipv6Addr>)>, String> {
        if self.store.active_local_profile.is_none() {
            self.persist_live_stats();
            self.server = None;
            return Ok(None);
        }
        let desired_lan = if self.store.settings.allow_lan_dns {
            physical_lan_ipv4s(adapters)
        } else {
            Vec::new()
        };
        let needs_rebind = self
            .server
            .as_ref()
            .is_some_and(|srv| srv.bound_lan_ips != desired_lan);
        if needs_rebind {
            self.persist_live_stats();
            self.server = None;
            apply::set_lan_dns_firewall(self.store.settings.allow_lan_dns);
        }
        let cfg = build_engine_cfg(&self.config_path, &self.store, has_ipv6, desired_lan);
        if let Some(srv) = &self.server {
            srv.update_config(cfg);
            return Ok(Some((srv.bound_ip, srv.bound_ip6)));
        }
        if self.store.settings.allow_lan_dns {
            apply::set_lan_dns_firewall(true);
        }
        let bind_ip: Ipv4Addr = self
            .store
            .settings
            .local_dns_ip
            .parse()
            .unwrap_or(Ipv4Addr::new(127, 53, 53, 1));
        #[cfg(target_os = "macos")]
        apply::ensure_loopback_alias(bind_ip);
        let srv = LocalDnsServer::start_with_logger(bind_ip, cfg, Some(self.logger.clone()))?;
        let bound = (srv.bound_ip, srv.bound_ip6);
        self.server = Some(srv);
        Ok(Some(bound))
    }

    fn apply_profile_by_name(&mut self, name: &str) -> Result<String, String> {
        self.store = load_store(&self.config_path).unwrap_or_else(|_| self.store.clone());
        let profile = self
            .store
            .profiles
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
            .cloned()
            .ok_or_else(|| format!("Profile '{name}' not found"))?;

        let raw = inspect::list_adapters_with_luids().map_err(|e| e.to_string())?;
        let def = inspect::default_active_from(&raw);
        let adapters: Vec<AdapterState> = raw.into_iter().map(|a| a.state).collect();
        let target = resolve_target_adapter(&profile.target, def.as_deref())
            .ok_or("No active network adapter found")?
            .to_string();

        let target_state = adapters.iter().find(|a| a.name == target);
        let active_refs: Vec<&NetworkProfile> = target_state
            .map(|st| {
                let is_local = st.dns4.first().copied().is_some_and(is_local_engine_dns);
                self.store
                    .profiles
                    .iter()
                    .filter(|cand| {
                        resolve_target_adapter(&cand.target, def.as_deref()) == Some(target.as_str())
                            && ((is_local
                                && self.store.active_local_profile.as_deref()
                                    == Some(cand.name.as_str()))
                                || matches_profile(cand, st))
                    })
                    .collect()
            })
            .unwrap_or_default();

        if let Some(st) = target_state {
            if !st.dns4.iter().copied().any(is_local_engine_dns) {
                let _ = save_emergency_snapshot(
                    &self.config_path,
                    &EmergencySnapshot {
                        adapter_name: target.clone(),
                        previous_state: st.clone(),
                    },
                );
            }
            if let Some(fb) = st
                .dns4
                .iter()
                .find(|ip| ip.octets()[0] != 127)
                .copied()
                .map(IpAddr::V4)
            {
                self.store.last_system_dns = Some(fb);
            }
        }

        let skip_dns = should_preserve_active_dns(&profile, &target, &active_refs, def.as_deref());
        let native_doh = extras::supports_native_doh();
        let needs_local = profile.requires_local_engine(native_doh) && !skip_dns;
        let has_doh = profile
            .enabled_dns()
            .any(|e| e.kind == DnsEndpointKind::DoH);

        if !needs_local {
            match CurrentBackend.apply_profile(&profile, &target, skip_dns) {
                Ok(()) => {
                    self.persist_live_stats();
                    self.server = None;
                    self.store.active_local_profile = None;
                    self.store.active_local_adapter = None;
                    let _ = save_store(&self.config_path, &self.store);
                    record_profile_usage(&self.config_path, &profile.name);
                    return Ok(if skip_dns {
                        format!("Applied '{}' IP (DNS preserved)", profile.name)
                    } else {
                        format!("Applied '{}' to '{target}'", profile.name)
                    });
                }
                Err(_) if !skip_dns && has_doh => {}
                Err(e) => return Err(e.to_string()),
            }
        }

        self.store.active_local_profile = Some(profile.name.clone());
        self.store.active_local_adapter = Some(target.clone());
        let _ = save_store(&self.config_path, &self.store);
        record_profile_usage(&self.config_path, &profile.name);

        let has_v6 = system_has_ipv6(&adapters);
        let Some((b4, b6)) = self.ensure_server_matches_store(has_v6, &adapters)? else {
            return Err("Failed to initialize local DNS engine".into());
        };
        CurrentBackend
            .apply_profile(&profile, &target, true)
            .map_err(|e| e.to_string())?;
        apply::apply_local_dns_redirect(&target, b4, b6).map_err(|e| e.to_string())?;
        Ok(format!(
            "Applied '{}' via {} ({b4}:53)",
            profile.name, self.host_mode
        ))
    }

    fn reset_adapter(&mut self, adapter: &str, reset_ip: bool, reset_dns: bool) -> Result<String, String> {
        if reset_dns {
            self.persist_live_stats();
            self.server = None;
            self.store.active_local_profile = None;
            self.store.active_local_adapter = None;
            let _ = save_store(&self.config_path, &self.store);
            clear_emergency_snapshot(&self.config_path);
        }
        CurrentBackend
            .reset_adapter(adapter, reset_ip, reset_dns)
            .map_err(|e| e.to_string())?;
        Ok(format!("Reset '{adapter}' to DHCP"))
    }

    fn status_dto(&self) -> EngineStatusDto {
        if let Some(srv) = &self.server {
            let (queries, hosts_hits, cache_hits, blocked_hits) = srv.stats();
            EngineStatusDto {
                host_mode: self.host_mode.clone(),
                running: true,
                bound_ip: srv.bound_ip.to_string(),
                lan_ips: srv.bound_lan_ips.iter().map(ToString::to_string).collect(),
                active_profile: self.store.active_local_profile.clone(),
                active_adapter: self.store.active_local_adapter.clone(),
                queries,
                hosts_hits,
                cache_hits,
                blocked_hits,
                log_enabled: srv.is_log_enabled(),
                uptime_secs: srv.uptime_secs(),
            }
        } else {
            let ps = load_stats(&self.config_path);
            EngineStatusDto {
                host_mode: self.host_mode.clone(),
                running: false,
                bound_ip: self.store.settings.local_dns_ip.clone(),
                lan_ips: Vec::new(),
                active_profile: self.store.active_local_profile.clone(),
                active_adapter: self.store.active_local_adapter.clone(),
                queries: ps.total_queries,
                hosts_hits: ps.hosts_hits,
                cache_hits: ps.cache_hits,
                blocked_hits: ps.blocked_hits,
                ..Default::default()
            }
        }
    }
}

pub fn reset_profile_direct(
    config_path: &Path,
    profile_name: &str,
) -> Result<String, String> {
    let mut store = load_store(config_path).map_err(|e| e.to_string())?;
    let profile = store
        .profiles
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(profile_name))
        .cloned()
        .ok_or_else(|| format!("Profile '{profile_name}' not found"))?;
    let raw = inspect::list_adapters_with_luids().map_err(|e| e.to_string())?;
    let def = inspect::default_active_from(&raw);
    let adapters: Vec<AdapterState> = raw.into_iter().map(|a| a.state).collect();
    let target = resolve_target_adapter(&profile.target, def.as_deref())
        .ok_or("No active adapter resolved")?
        .to_string();
    let target_state = adapters.iter().find(|a| a.name == target);
    let active_refs: Vec<&NetworkProfile> = target_state
        .map(|st| {
            let is_local = st.dns4.first().copied().is_some_and(is_local_engine_dns);
            store
                .profiles
                .iter()
                .filter(|c| {
                    resolve_target_adapter(&c.target, def.as_deref()) == Some(target.as_str())
                        && ((is_local
                            && store.active_local_profile.as_deref() == Some(c.name.as_str()))
                            || matches_profile(c, st))
                })
                .collect()
        })
        .unwrap_or_default();

    let action = plan_profile_reset(&profile, &target, &active_refs, def.as_deref());
    store.active_local_profile = None;
    store.active_local_adapter = None;
    let _ = save_store(config_path, &store);
    clear_emergency_snapshot(config_path);

    let msg = match action {
        crate::domain::matcher::ResetAction::RevertDnsToProfile {
            dns4,
            dns6,
            source_name,
        } => {
            CurrentBackend
                .apply_dns(&target, dns4, dns6)
                .map_err(|e| e.to_string())?;
            format!("Reverted DNS to '{source_name}'")
        }
        crate::domain::matcher::ResetAction::ResetDnsOnlyToDhcp => {
            CurrentBackend
                .reset_adapter(&target, false, true)
                .map_err(|e| e.to_string())?;
            format!("Reset DNS on '{target}' to DHCP")
        }
        crate::domain::matcher::ResetAction::ResetIpOnlyKeepDns => {
            CurrentBackend
                .reset_adapter(&target, true, false)
                .map_err(|e| e.to_string())?;
            format!("Reset IP on '{target}' (DNS preserved)")
        }
        crate::domain::matcher::ResetAction::ResetAllToDhcp => {
            CurrentBackend
                .reset_adapter(&target, true, true)
                .map_err(|e| e.to_string())?;
            format!("Reset '{target}' to DHCP")
        }
    };
    Ok(msg)
}

pub fn run_headless_engine(
    host_mode: &str,
    stop: Arc<AtomicBool>,
    clear_saved_on_stop: Arc<AtomicBool>,
) {
    let cfg_path = default_config_path();
    // Emergency panic hook: guarantee dangling 127.53.53.x DNS is restored even on unexpected panic
    let panic_cfg = cfg_path.clone();
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        apply::restore_emergency_or_reset(&panic_cfg, None);
        prev_hook(info);
    }));
    let logger = ServiceFileLogger::new(service_log_path(&cfg_path));
    let store = match load_store(&cfg_path) {
        Ok(s) => s,
        Err(e) => {
            logger.log_error("CONFIG", &e.to_string());
            ProfileStore::default()
        }
    };

    let init_adapters = inspect::list_adapters_with_luids()
        .map(|l| l.into_iter().map(|a| a.state).collect::<Vec<_>>())
        .unwrap_or_default();
    let init_v6 = system_has_ipv6(&init_adapters);

    let state = Arc::new(Mutex::new(HostState {
        host_mode: host_mode.to_string(),
        config_path: cfg_path.clone(),
        store,
        server: None,
        logger: logger.clone(),
    }));

    // Boot active local profile if configured
    if let Ok(mut st) = state.lock()
        && st.store.active_local_profile.is_some()
    {
        match st.ensure_server_matches_store(init_v6, &init_adapters) {
            Ok(Some((b4, b6))) => {
                if let Some(adp) = st.store.active_local_adapter.clone() {
                    for _ in 0..5 {
                        if apply::apply_local_dns_redirect(&adp, b4, b6).is_ok() {
                            break;
                        }
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        std::thread::sleep(Duration::from_secs(2));
                    }
                }
            }
            Ok(None) => {}
            Err(e) => logger.log_error("ENGINE", &format!("Startup bind failed: {e}")),
        }
    }

    extras::trim_working_set();

    // Background network monitor for Auto-Switch & IPv6 route changes
    let mon_stop = stop.clone();
    // Lightweight periodic scheduler for automatic blocklist updates & stats persistence
    let sched_stop = stop.clone();
    let sched_state = state.clone();
    let sched_cfg = cfg_path.clone();
    std::thread::spawn(move || {
        let mut ticks = 0u64;
        while !sched_stop.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_secs(15));
            if sched_stop.load(Ordering::Relaxed) {
                break;
            }
            ticks += 1;
            // Persist live stats every 60s so counters survive abrupt power loss
            if ticks.is_multiple_of(4)
                && let Ok(g) = sched_state.lock()
            {
                g.persist_live_stats();
            }
            // Check due scheduled blocklist updates every 10 minutes
            if ticks.is_multiple_of(40) && run_due_blocklist_updates(&sched_cfg) {
                let adapters: Vec<AdapterState> = inspect::list_adapters_with_luids()
                    .map(|l| l.into_iter().map(|a| a.state).collect())
                    .unwrap_or_default();
                let has_v6 = system_has_ipv6(&adapters);
                if let Ok(mut g) = sched_state.lock()
                    && let Ok(fresh) = load_store(&g.config_path)
                {
                    g.store = fresh;
                    let _ = g.ensure_server_matches_store(has_v6, &adapters);
                }
            }
        }
    });
    let mon_state = state.clone();
    std::thread::spawn(move || {
        let (tx, rx) = std::sync::mpsc::channel();
        let Ok(_mon) = NetworkMonitor::start(tx) else {
            return;
        };
        let mut prev_adapters = init_adapters;
        let mut prev_ssid = extras::current_wifi_ssid();
        let mut prev_gw_macs: Vec<String> = prev_adapters
            .iter()
            .filter_map(|a| a.gateway_mac.clone())
            .collect();
        let mut prev_def = inspect::default_active_adapter().ok().flatten();
        let mut prev_v6 = init_v6;

        while !mon_stop.load(Ordering::Relaxed) {
            if rx.recv_timeout(Duration::from_secs(2)).is_err() {
                continue;
            }
            std::thread::sleep(Duration::from_millis(900));
            while rx.try_recv().is_ok() {}
            if mon_stop.load(Ordering::Relaxed) {
                break;
            }

            let Ok(raw) = inspect::list_adapters_with_luids() else {
                continue;
            };
            let new_def = inspect::default_active_from(&raw);
            let new_adapters: Vec<AdapterState> = raw.into_iter().map(|a| a.state).collect();
            let newly_up: Vec<String> = new_adapters
                .iter()
                .filter(|a| {
                    a.is_up
                        && !prev_adapters
                            .iter()
                            .any(|old| old.name == a.name && old.is_up)
                })
                .map(|a| a.name.clone())
                .collect();
            let new_ssid = extras::current_wifi_ssid();
            let ssid_changed = new_ssid != prev_ssid;
            let new_gw_macs: Vec<String> = new_adapters
                .iter()
                .filter_map(|a| a.gateway_mac.clone())
                .collect();
            let gw_mac_changed = new_gw_macs != prev_gw_macs;
            let new_v6 = system_has_ipv6(&new_adapters);

            let ips_or_gw_changed = new_adapters.iter().any(|cur| {
                prev_adapters.iter().find(|o| o.name == cur.name).is_none_or(|old| {
                    old.ipv4 != cur.ipv4
                        || old.gateway != cur.gateway
                        || old.ipv6 != cur.ipv6
                        || old.gateway6 != cur.gateway6
                        || old.is_up != cur.is_up
                })
            });

            if let Ok(mut st) = mon_state.lock() {
                st.store = load_store(&st.config_path).unwrap_or_else(|_| st.store.clone());

                // Refresh non-loopback fallback DNS whenever a new network connects
                if let Some(def_name) = new_def.as_deref()
                    && let Some(def_adp) = new_adapters.iter().find(|a| a.name == def_name)
                    && let Some(fb) = def_adp
                        .dns4
                        .iter()
                        .find(|ip| ip.octets()[0] != 127)
                        .copied()
                        .map(IpAddr::V4)
                {
                    st.store.last_system_dns = Some(fb);
                }

                // Purge zombie TLS/QUIC/SOCKS5 sockets, reset tripped circuit breakers, and sync IPv6/LAN state
                if (new_v6 != prev_v6 || ips_or_gw_changed || new_def != prev_def || ssid_changed)
                    && st.server.is_some()
                {
                    let lan_ips = if st.store.settings.allow_lan_dns {
                        physical_lan_ipv4s(&new_adapters)
                    } else {
                        Vec::new()
                    };
                    if st.server.as_ref().is_some_and(|s| s.bound_lan_ips != lan_ips) {
                        let _ = st.ensure_server_matches_store(new_v6, &new_adapters);
                    } else {
                        let cfg = build_engine_cfg(&st.config_path, &st.store, new_v6, lan_ips);
                        if let Some(srv) = &st.server {
                            srv.on_network_change(cfg);
                        }
                    }
                }

                if let Some(trig) = find_auto_triggered_profile(
                    &st.store.profiles,
                    new_ssid.as_deref(),
                    ssid_changed,
                    &newly_up,
                    &new_gw_macs,
                    gw_mac_changed,
                )
                .map(|p| p.name.clone())
                {
                    let _ = st.apply_profile_by_name(&trig);
                } else if new_def != prev_def
                    && let Some(lname) = st.store.active_local_profile.clone()
                    && st
                        .store
                        .profiles
                        .iter()
                        .any(|p| p.name == lname && matches!(p.target, AdapterTarget::Auto))
                {
                    // Clean local DNS off the old adapter before migrating Auto profile to the new default adapter
                    if let Some(old_adp) = st.store.active_local_adapter.clone()
                        && new_def.as_deref() != Some(old_adp.as_str())
                    {
                        let _ = CurrentBackend.reset_adapter(&old_adp, false, true);
                    }
                    let _ = st.apply_profile_by_name(&lname);
                } else if let Some(active_adp) = st.store.active_local_adapter.clone()
                    && let Some(srv) = &st.server
                    && newly_up.iter().any(|u| u.eq_ignore_ascii_case(&active_adp))
                {
                    // Re-apply local DNS redirect if the active adapter reconnected and DHCP reset its DNS
                    let missing_local = new_adapters
                        .iter()
                        .find(|a| a.name.eq_ignore_ascii_case(&active_adp))
                        .is_some_and(|a| !a.dns4.iter().copied().any(is_local_engine_dns));
                    if missing_local {
                        let _ = apply::apply_local_dns_redirect(
                            &active_adp,
                            srv.bound_ip,
                            srv.bound_ip6,
                        );
                    }
                }
            }

            prev_adapters = new_adapters;
            prev_ssid = new_ssid;
            prev_gw_macs = new_gw_macs;
            prev_def = new_def;
            prev_v6 = new_v6;
        }
    });

    // Lightweight 1-worker Tokio runtime for Named Pipe IPC server (blocking ops run in spawn_blocking)
    let Ok(ipc_rt) = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(8)
        .enable_all()
        .build()
    else {
        return;
    };

    let skip_adapter_cleanup = Arc::new(AtomicBool::new(false));
    let is_tray_worker = host_mode == "tray_worker";

    let ipc_state = state.clone();
    let ipc_stop = stop.clone();
    let ipc_clear = clear_saved_on_stop.clone();
    let ipc_skip_cleanup = skip_adapter_cleanup.clone();
    let handler = Arc::new(move |req: IpcRequest| {
        let st_arc = ipc_state.clone();
        let stop_arc = ipc_stop.clone();
        let clear_arc = ipc_clear.clone();
        let skip_arc = ipc_skip_cleanup.clone();
        async move {
            match req {
                IpcRequest::Ping => IpcResponse::Pong,
                IpcRequest::GetStatus => {
                    let g = st_arc.lock().unwrap_or_else(|e| e.into_inner());
                    IpcResponse::Status(g.status_dto())
                }
                IpcRequest::GetLogs => {
                    let g = st_arc.lock().unwrap_or_else(|e| e.into_inner());
                    let entries = g
                        .server
                        .as_ref()
                        .map(LocalDnsServer::recent_logs)
                        .unwrap_or_default()
                        .into_iter()
                        .map(|e| DnsLogDto {
                            time: e.time,
                            domain: e.domain,
                            qtype: e.qtype.into(),
                            route: e.route.into(),
                            status: e.status.into(),
                            elapsed_ms: e.elapsed_ms,
                            answer: e.answer,
                        })
                        .collect();
                    IpcResponse::Logs { entries }
                }
                IpcRequest::SetLogEnabled { enabled } => {
                    let g = st_arc.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(srv) = &g.server {
                        srv.set_log_enabled(enabled);
                    }
                    IpcResponse::Ok {
                        message: if enabled {
                            "Live log enabled".into()
                        } else {
                            "Live log disabled".into()
                        },
                    }
                }
                IpcRequest::ClearLogs => {
                    let g = st_arc.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(srv) = &g.server {
                        srv.clear_logs();
                    }
                    IpcResponse::Ok {
                        message: "Logs cleared".into(),
                    }
                }
                IpcRequest::ResetStats => {
                    let g = st_arc.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(srv) = &g.server {
                        srv.reset_stats();
                    }
                    let mut ps = load_stats(&g.config_path);
                    ps.total_queries = 0;
                    ps.hosts_hits = 0;
                    ps.cache_hits = 0;
                    ps.blocked_hits = 0;
                    let _ = save_stats(&g.config_path, &ps);
                    IpcResponse::Ok {
                        message: "Engine statistics reset".into(),
                    }
                }
                IpcRequest::HandoffStop => {
                    // Stop cleanly for Tray <-> Service handoff WITHOUT wiping active profile or adapter DNS
                    skip_arc.store(true, Ordering::Relaxed);
                    clear_arc.store(false, Ordering::Relaxed);
                    stop_arc.store(true, Ordering::Relaxed);
                    if is_tray_worker {
                        tray::wake_and_quit_tray();
                    }
                    IpcResponse::Ok {
                        message: "Engine released for handoff".into(),
                    }
                }
                IpcRequest::Shutdown => {
                    // Cleanly restore adapter DNS on exit while keeping active_local_profile so reopening NetShift resumes automatically
                    clear_arc.store(false, Ordering::Relaxed);
                    stop_arc.store(true, Ordering::Relaxed);
                    if is_tray_worker {
                        tray::wake_and_quit_tray();
                    }
                    IpcResponse::Ok {
                        message: "Shutting down NetShift engine".into(),
                    }
                }
                blocking_req => tokio::task::spawn_blocking(move || match blocking_req {
                    IpcRequest::ReloadConfig => {
                        let adapters: Vec<AdapterState> = inspect::list_adapters_with_luids()
                            .map(|l| l.into_iter().map(|a| a.state).collect())
                            .unwrap_or_default();
                        let has_v6 = system_has_ipv6(&adapters);
                        let mut g = st_arc.lock().unwrap_or_else(|e| e.into_inner());
                        match load_store(&g.config_path) {
                            Ok(s) => {
                                g.store = s;
                                match g.ensure_server_matches_store(has_v6, &adapters) {
                                    Ok(_) => {
                                        if is_tray_worker && g.server.is_none() {
                                            skip_arc.store(true, Ordering::Relaxed);
                                            clear_arc.store(false, Ordering::Relaxed);
                                            stop_arc.store(true, Ordering::Relaxed);
                                            tray::wake_and_quit_tray();
                                        }
                                        IpcResponse::Ok {
                                            message: "Engine configuration reloaded".into(),
                                        }
                                    }
                                    Err(e) => IpcResponse::Error { message: e },
                                }
                            }
                            Err(e) => IpcResponse::Error {
                                message: e.to_string(),
                            },
                        }
                    }
                    IpcRequest::ApplyProfile { name } => {
                        let mut g = st_arc.lock().unwrap_or_else(|e| e.into_inner());
                        match g.apply_profile_by_name(&name) {
                            Ok(message) => {
                                // If switched to Plain DNS / Native DoH, exit Tray Worker cleanly
                                if is_tray_worker && g.server.is_none() {
                                    skip_arc.store(true, Ordering::Relaxed);
                                    clear_arc.store(false, Ordering::Relaxed);
                                    stop_arc.store(true, Ordering::Relaxed);
                                    tray::wake_and_quit_tray();
                                }
                                IpcResponse::Ok { message }
                            }
                            Err(message) => IpcResponse::Error { message },
                        }
                    }
                    IpcRequest::ResetAdapter {
                        adapter,
                        reset_ip,
                        reset_dns,
                    } => {
                        let mut g = st_arc.lock().unwrap_or_else(|e| e.into_inner());
                        let res = g.reset_adapter(&adapter, reset_ip, reset_dns);
                        if is_tray_worker && g.server.is_none() {
                            skip_arc.store(true, Ordering::Relaxed);
                            clear_arc.store(false, Ordering::Relaxed);
                            stop_arc.store(true, Ordering::Relaxed);
                            tray::wake_and_quit_tray();
                        }
                        match res {
                            Ok(message) => IpcResponse::Ok { message },
                            Err(message) => IpcResponse::Error { message },
                        }
                    }
                    IpcRequest::Lookup { domain, qtype } => {
                        let g = st_arc.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(srv) = &g.server {
                            let out = srv.lookup_domain_blocking(&domain, qtype);
                            IpcResponse::LookupResult(LookupResultDto {
                                domain: out.domain,
                                qtype: out.qtype.into(),
                                route: out.route.into(),
                                status: out.status.into(),
                                elapsed_ms: out.elapsed_ms,
                                answers: out.answers,
                            })
                        } else {
                            IpcResponse::Error {
                                message: "Local DNS engine is idle".into(),
                            }
                        }
                    }
                    IpcRequest::FlushDns => {
                        let g = st_arc.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(srv) = &g.server {
                            srv.clear_caches();
                        }
                        drop(g);
                        match CurrentBackend.flush_dns_cache() {
                            Ok(()) => IpcResponse::Ok {
                                message: "Flushed OS & NetShift DNS caches".into(),
                            },
                            Err(e) => IpcResponse::Error {
                                message: e.to_string(),
                            },
                        }
                    }
                    _ => IpcResponse::Pong,
                })
                .await
                .unwrap_or_else(|e| IpcResponse::Error {
                    message: format!("Engine worker error: {e}"),
                }),
            }
        }
    });

    if let Err(e) = ipc_rt.block_on(run_ipc_server(handler, stop.clone())) {
        logger.log_error("IPC", &e);
    }

    // Graceful cleanup on stop / shutdown (skipped when handing off or already cleanly transitioned to plain DNS)
    let saved_adapter = if let Ok(mut g) = state.lock() {
        g.persist_live_stats();
        g.server = None;
        let adp = g.store.active_local_adapter.clone();
        if clear_saved_on_stop.load(Ordering::Relaxed) {
            g.store.active_local_profile = None;
            g.store.active_local_adapter = None;
            let _ = save_store(&g.config_path, &g.store);
        }
        adp
    } else {
        None
    };
    if !skip_adapter_cleanup.load(Ordering::Relaxed) {
        apply::restore_emergency_or_reset(&cfg_path, saved_adapter.as_deref());
    }
    if is_tray_worker {
        tray::wake_and_quit_tray();
    }
}