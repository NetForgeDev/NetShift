use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::{ComponentHandle, ModelRc, SharedString, VecModel, Weak};

use super::{
    AppWindow, CommandItem, DnsEndpointItem, HostRuleItem, LogEntryItem, ProfileItem,
    RuleGroupItem, Theme,
};
use crate::domain::hosts::HostAction;
use crate::domain::matcher::{
    AdapterKind, AdapterState, classify_adapter, is_local_engine_dns, matches_profile,
    resolve_target_adapter,
};
use crate::domain::profile::{
    AdapterTarget, AutoTrigger, DnsEndpoint, DnsEndpointKind, NetworkProfile, ProfileMode,
    UpstreamStrategy, mask_to_cidr,
};
use crate::platform::ipc_proto::{DnsLogDto, EngineStatusDto, IpcRequest, IpcResponse};
use crate::platform::os::{extras, inspect, ipc, service};
use crate::platform::{AdapterSnapshot, CurrentBackend, NetworkBackend, ServiceStatusInfo};
use crate::storage::{
    BackgroundMode, ProfileStore, default_config_path, is_portable_mode, load_stats, load_store,
    record_profile_usage, save_store,
};
use crate::updater::{CURRENT_VERSION, ReleaseInfo};

#[derive(Clone)]
pub enum PendingConfirm {
    FlushDns,
    ResetDhcp,
    ResetStats,
    ResetProfile(String),
    DeleteProfile(String),
    DeleteHostRule(usize, String),
    DeleteRuleGroup(usize, String),
    RemoveService,
    RestoreBackup(Box<ProfileStore>),
    InstallUpdate,
}

pub struct AppState {
    pub config_path: PathBuf,
    pub store: ProfileStore,
    pub elevated: bool,
    pub is_win11: bool,
    pub default_adapter: Option<String>,
    pub default_metric_adapter: Option<String>,
    pub adapters: Vec<AdapterState>,
    pub selected_adapter_idx: usize,
    pub engine_status: EngineStatusDto,
    pub service_status: ServiceStatusInfo,
    pub raw_logs: Vec<DnsLogDto>,
    pub latencies: HashMap<String, Option<u32>>,
    pub sort_by_ping: bool,
    pub ed_original_name: Option<String>,
    pub ed_dns_list: Vec<DnsEndpoint>,
    pub ed_editing_dns_idx: Option<usize>,
    pub host_editing_idx: Option<usize>,
    pub group_editing_idx: Option<usize>,
    pub pending_confirm: Option<PendingConfirm>,
    pub pending_rollback: Option<(AdapterSnapshot, u64)>,
    pub latest_release: Option<ReleaseInfo>,
    pub toast_seq: u64,
}

impl AppState {
    pub fn new() -> Self {
        let config_path = default_config_path();
        let store = load_store(&config_path).unwrap_or_default();
        Self {
            config_path,
            store,
            elevated: inspect::is_elevated(),
            is_win11: extras::supports_native_doh(),
            default_adapter: None,
            default_metric_adapter: None,
            adapters: Vec::new(),
            selected_adapter_idx: 0,
            engine_status: EngineStatusDto::default(),
            service_status: ServiceStatusInfo::default(),
            raw_logs: Vec::new(),
            latencies: HashMap::new(),
            sort_by_ping: false,
            ed_original_name: None,
            ed_dns_list: Vec::new(),
            ed_editing_dns_idx: None,
            host_editing_idx: None,
            group_editing_idx: None,
            pending_confirm: None,
            pending_rollback: None,
            latest_release: None,
            toast_seq: 0,
        }
    }

    pub fn selected_adapter(&self) -> Option<&AdapterState> {
        if self.selected_adapter_idx == 0 {
            let def = self.default_adapter.as_deref()?;
            self.adapters.iter().find(|a| a.name == def)
        } else {
            self.adapters.get(self.selected_adapter_idx - 1)
        }
    }

    pub fn active_names_for(&self, adapter: &str) -> Vec<String> {
        let Some(state) = self.adapters.iter().find(|a| a.name == adapter) else {
            return Vec::new();
        };
        let is_local = state.dns4.first().copied().is_some_and(is_local_engine_dns);
        self.store
            .profiles
            .iter()
            .filter(|p| {
                let same = resolve_target_adapter(&p.target, self.default_adapter.as_deref())
                    == Some(adapter);
                same && ((is_local
                    && self.store.active_local_profile.as_deref() == Some(p.name.as_str()))
                    || matches_profile(p, state))
            })
            .map(|p| p.name.clone())
            .collect()
    }

    pub fn save(&self) -> Result<(), String> {
        save_store(&self.config_path, &self.store).map_err(|e| e.to_string())
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

pub fn ensure_daemon_running(mode: BackgroundMode) -> Result<(), String> {
    if ipc::is_daemon_alive() {
        return Ok(());
    }
    match mode {
        BackgroundMode::WindowsService => {
            if !service::query_service_status().running {
                service::install_and_start(false).map_err(|e| e.to_string())?;
            }
        }
        BackgroundMode::TrayWorker => {
            extras::spawn_self(&["--tray-worker"]).map_err(|e| e.to_string())?;
        }
    }
    for _ in 0..25 {
        if ipc::is_daemon_alive() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    Err("Timed out waiting for NetShift background engine IPC".into())
}

pub fn notify_engine_reload() {
    if ipc::is_daemon_alive() {
        let _ = ipc::send_request(&IpcRequest::ReloadConfig);
    }
}

pub fn profile_summary(p: &NetworkProfile) -> String {
    let mut parts = Vec::new();
    if p.mode == ProfileMode::StaticIpAndDns
        && let Some(ip4) = p.ipv4.address
    {
        let cidr = p
            .ipv4
            .subnet_mask
            .and_then(mask_to_cidr)
            .map_or(String::new(), |c| format!("/{c}"));
        parts.push(format!("{ip4}{cidr}"));
    }
    let enabled: Vec<_> = p.enabled_dns().collect();
    for ep in enabled.iter().take(2) {
        if ep.secondary.is_empty() {
            parts.push(format!("[{}] {}", ep.kind.tag(), ep.target));
        } else {
            parts.push(format!(
                "[{}] {} ({})",
                ep.kind.tag(),
                ep.target,
                ep.secondary
            ));
        }
    }
    if enabled.len() > 2 {
        parts.push(format!("+{} more", enabled.len() - 2));
    }
    if parts.is_empty() {
        "Local Hosts / System DNS".into()
    } else {
        parts.join("  ·  ")
    }
}

fn to_profile_item(
    p: &NetworkProfile,
    active_names: &[String],
    latencies: &HashMap<String, Option<u32>>,
    is_win11: bool,
) -> ProfileItem {
    let is_active = active_names.iter().any(|n| n == &p.name);
    let adapter_tag = match &p.target {
        AdapterTarget::Auto => "AUTO",
        AdapterTarget::Named(n) => classify_adapter(n).tag(),
    };
    let proto_tag = p
        .enabled_dns()
        .next()
        .filter(|e| e.kind != DnsEndpointKind::Plain)
        .map_or("", |e| e.kind.tag());
    let strategy_tag = match p.strategy {
        UpstreamStrategy::Failover => "",
        UpstreamStrategy::Parallel => "PARALLEL",
        UpstreamStrategy::LoadBalance => "LB",
        UpstreamStrategy::Adaptive => "EWMA",
    };
    let trigger_tag = match &p.auto_trigger {
        AutoTrigger::Manual => "",
        AutoTrigger::OnWifiSsid { .. } => "WIFI-AUTO",
        AutoTrigger::OnAdapterConnect { .. } => "LINK-AUTO",
        AutoTrigger::OnGatewayMac { .. } => "GW-MAC",
    };
    let (latency_text, latency_level) = match latencies.get(&p.name) {
        Some(Some(ms)) => (
            format!("{ms} ms"),
            if *ms <= 65 {
                1
            } else if *ms <= 140 {
                2
            } else {
                3
            },
        ),
        Some(None) => ("Timeout".into(), 3),
        None => (String::new(), 0),
    };
    ProfileItem {
        name: p.name.clone().into(),
        summary: profile_summary(p).into(),
        adapter_tag: adapter_tag.into(),
        mode_tag: if p.mode == ProfileMode::DnsOnly {
            "DNS".into()
        } else {
            "STATIC".into()
        },
        proto_tag: proto_tag.into(),
        strategy_tag: strategy_tag.into(),
        trigger_tag: trigger_tag.into(),
        latency_text: latency_text.into(),
        latency_level,
        is_active,
        pinned: p.pinned,
        uses_local: p.requires_local_engine(is_win11),
    }
}

pub fn show_toast(
    weak: &Weak<AppWindow>,
    state: &Arc<Mutex<AppState>>,
    kind: i32,
    msg: impl Into<String>,
) {
    let text = msg.into();
    let seq = if let Ok(mut st) = state.lock() {
        st.toast_seq += 1;
        st.toast_seq
    } else {
        0
    };
    if let Some(app) = weak.upgrade() {
        app.set_toast_kind(kind);
        app.set_toast_message(text.into());
        app.set_toast_visible(true);
    }
    let w2 = weak.clone();
    let st2 = state.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(3));
        let _ = slint::invoke_from_event_loop(move || {
            if let Ok(st) = st2.lock()
                && st.toast_seq == seq
                && let Some(app) = w2.upgrade()
            {
                app.set_toast_visible(false);
            }
        });
    });
}

pub fn sync_filtered_logs(app: &AppWindow, st: &AppState) {
    let q = app.get_log_search().to_string().trim().to_ascii_lowercase();
    let flt = app.get_log_filter();
    let items: Vec<LogEntryItem> = st
        .raw_logs
        .iter()
        .filter(|e| {
            let f_ok = match flt {
                1 => e.status == "BLK" || e.route == "BLOCK",
                2 => !matches!(e.status.as_str(), "OK" | "NXD" | "BLK"),
                3 => e.route.starts_with("HOST") || e.route == "BYPASS" || e.route == "BLOCK",
                4 => matches!(e.route.as_str(), "DoH" | "DoT" | "DoQ" | "PROXY"),
                _ => true,
            };
            f_ok && (q.is_empty()
                || e.domain.to_ascii_lowercase().contains(&q)
                || e.answer.to_ascii_lowercase().contains(&q)
                || e.route.to_ascii_lowercase().contains(&q))
        })
        .map(|e| LogEntryItem {
            time: e.time.clone().into(),
            domain: e.domain.clone().into(),
            qtype: e.qtype.clone().into(),
            route: e.route.clone().into(),
            status: e.status.clone().into(),
            elapsed_ms: e.elapsed_ms as i32,
            answer: e.answer.clone().into(),
        })
        .collect();
    app.set_live_logs(ModelRc::new(VecModel::from(items)));
}

pub fn sync_editor_dns(app: &AppWindow, st: &AppState) {
    let items: Vec<DnsEndpointItem> = st
        .ed_dns_list
        .iter()
        .map(|e| DnsEndpointItem {
            enabled: e.enabled,
            kind_tag: e.kind.tag().into(),
            target: e.target.clone().into(),
            secondary: e.secondary.clone().into(),
        })
        .collect();
    app.set_ed_dns_list(ModelRc::new(VecModel::from(items)));
    app.set_ed_editing_dns_idx(st.ed_editing_dns_idx.map_or(-1, |i| i as i32));
}

pub fn sync_palette(app: &AppWindow, st: &AppState, query: &str) {
    let q = query.trim().to_ascii_lowercase();
    let mut cmds = Vec::new();
    for p in &st.store.profiles {
        if q.is_empty() || p.name.to_ascii_lowercase().contains(&q) {
            cmds.push(CommandItem {
                id: format!("apply:{}", p.name).into(),
                title: format!("Switch to {}", p.name).into(),
                subtitle: profile_summary(p).into(),
                badge: "PROFILE".into(),
            });
        }
    }
    let builtins = [
        (
            "cmd:flush",
            "Flush Windows DNS Cache",
            "Clear system resolver cache",
            "ACTION",
        ),
        (
            "cmd:reset",
            "Reset Active Adapter to DHCP",
            "Restore automatic IP & DNS",
            "ACTION",
        ),
        (
            "cmd:bench",
            "Benchmark All Profiles",
            "Measure real protocol RTT latency",
            "TOOL",
        ),
        (
            "cmd:refresh",
            "Refresh Network Snapshot",
            "Re-scan Win32 adapters & ARP table",
            "TOOL",
        ),
    ];
    for (id, title, sub, badge) in builtins {
        if q.is_empty()
            || title.to_ascii_lowercase().contains(&q)
            || sub.to_ascii_lowercase().contains(&q)
        {
            cmds.push(CommandItem {
                id: id.into(),
                title: title.into(),
                subtitle: sub.into(),
                badge: badge.into(),
            });
        }
    }
    app.set_palette_items(ModelRc::new(VecModel::from(cmds)));
}

pub fn sync_all_ui(app: &AppWindow, st: &AppState) {
    sync_live_telemetry(app, st);
    app.global::<Theme>()
        .set_theme_index(st.store.settings.theme.index() as i32);
    app.global::<Theme>()
        .set_scale(st.store.settings.ui_scale.clamp(0.85, 1.35));
    app.set_is_elevated(st.elevated);
    app.set_current_version(CURRENT_VERSION.into());
    app.set_is_portable(is_portable_mode());
    app.set_profiles_count_badge(st.store.profiles.len().to_string().into());
    app.set_split_dns_enabled(st.store.settings.split_dns_enabled);
    app.set_adblock_enabled(st.store.settings.adblock_enabled);
    app.set_rules_count_badge(
        if st.store.settings.split_dns_enabled {
            st.store.host_rules.len().to_string()
        } else {
            "OFF".into()
        }
        .into(),
    );
    let total_blocked: usize = st
        .store
        .rule_groups
        .iter()
        .filter(|g| g.enabled)
        .map(|g| {
            if g.rule_count > 0 {
                g.rule_count
            } else {
                g.rules.len()
            }
        })
        .sum();
    let bl_badge = if !st.store.settings.adblock_enabled {
        "OFF".into()
    } else if total_blocked >= 1000 {
        format!("{}k", total_blocked / 1000)
    } else {
        total_blocked.to_string()
    };
    app.set_blocklists_count_badge(bl_badge.into());
    app.set_blocklists_total_label(format!("{total_blocked} domains active").into());

    let mut adp_opts: Vec<SharedString> = vec![st.default_adapter.as_ref().map_or_else(
        || "Auto (Physical)".into(),
        |n| format!("Auto ({n})").into(),
    )];
    adp_opts.extend(
        st.adapters
            .iter()
            .map(|a| SharedString::from(a.name.as_str())),
    );
    app.set_adapter_names(ModelRc::new(VecModel::from(adp_opts)));
    app.set_selected_adapter_idx(st.selected_adapter_idx as i32);

    let mut route_opts: Vec<SharedString> = vec!["Automatic (Windows Default)".into()];
    route_opts.extend(
        st.adapters
            .iter()
            .map(|a| SharedString::from(a.name.as_str())),
    );
    let route_idx = st
        .default_metric_adapter
        .as_ref()
        .and_then(|n| st.adapters.iter().position(|a| &a.name == n))
        .map_or(0, |i| i + 1);
    app.set_route_options(ModelRc::new(VecModel::from(route_opts)));
    app.set_selected_route_idx(route_idx as i32);

    let active_names = st
        .selected_adapter()
        .map(|a| st.active_names_for(&a.name))
        .unwrap_or_default();

    if let Some(s) = st.selected_adapter() {
        app.set_adapter_title(s.name.clone().into());
        app.set_adapter_desc(s.description.clone().into());
        app.set_adapter_kind(classify_adapter(&s.name).tag().into());
        app.set_adapter_up(s.is_up);
        let link = s
            .link_speed_mbps
            .map_or_else(|| "Connected".into(), |m| format!("{m} Mbps"));
        app.set_adapter_link(link.into());
        app.set_adapter_has_active_profile(!active_names.is_empty());
        let status_txt = if !active_names.is_empty() {
            active_names.join(" + ")
        } else if s.dhcp_enabled && !s.dns4_static && !s.dns6_static {
            "Default (DHCP)".into()
        } else {
            "Custom / Static".into()
        };
        app.set_adapter_status_text(status_txt.into());

        let cidr = s
            .subnet_mask
            .and_then(mask_to_cidr)
            .map_or(String::new(), |c| format!(" /{c}"));
        app.set_ipv4_text(
            s.ipv4
                .map_or_else(|| "None".into(), |ip| format!("{ip}{cidr}"))
                .into(),
        );
        app.set_gateway_text(
            s.gateway
                .map_or_else(|| "None".into(), |g| g.to_string())
                .into(),
        );
        let dns_str = if s.dns4.is_empty() {
            if s.dhcp_enabled {
                "DHCP Automatic".into()
            } else {
                "None".into()
            }
        } else {
            s.dns4
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        app.set_dns_text(dns_str.into());
        app.set_ipv6_text(format_ipv6_display(s, &st.engine_status).into());
        app.set_mac_text(s.mac_address.clone().unwrap_or_else(|| "—".into()).into());
        app.set_gateway_mac_text(s.gateway_mac.clone().unwrap_or_else(|| "—".into()).into());
    }

    let q = app
        .get_profile_search()
        .to_string()
        .trim()
        .to_ascii_lowercase();
    let mode_f = app.get_profile_filter();
    let mut visible: Vec<&NetworkProfile> = st
        .store
        .profiles
        .iter()
        .filter(|p| {
            let mode_ok = match mode_f {
                1 => p.mode == ProfileMode::DnsOnly,
                2 => p.mode == ProfileMode::StaticIpAndDns,
                _ => true,
            };
            mode_ok
                && (q.is_empty()
                    || p.name.to_ascii_lowercase().contains(&q)
                    || profile_summary(p).to_ascii_lowercase().contains(&q))
        })
        .collect();
    if st.sort_by_ping {
        visible.sort_by_key(|p| match st.latencies.get(&p.name) {
            Some(Some(ms)) => (0u8, *ms),
            Some(None) => (1, u32::MAX),
            None => (2, u32::MAX),
        });
    }
    let profile_items: Vec<ProfileItem> = visible
        .iter()
        .map(|p| to_profile_item(p, &active_names, &st.latencies, st.is_win11))
        .collect();
    app.set_profiles(ModelRc::new(VecModel::from(profile_items)));
    app.set_sort_by_ping(st.sort_by_ping);

    let stats = load_stats(&st.config_path);
    let mut ranked: Vec<(usize, &NetworkProfile)> = st.store.profiles.iter().enumerate().collect();
    ranked.sort_by_key(|(idx, p)| {
        let is_act = active_names.iter().any(|n| n == &p.name);
        let uses = stats.profile_usage.get(&p.name).copied().unwrap_or(0);
        (!is_act, !p.pinned, std::cmp::Reverse(uses), *idx)
    });
    let has_pinned = st.store.profiles.iter().any(|p| p.pinned);
    let quick_src: Vec<&NetworkProfile> = ranked
        .into_iter()
        .map(|(_, p)| p)
        .take(if has_pinned { 6 } else { 5 })
        .collect();
    let hint = if has_pinned {
        "Active first · Pinned & most used"
    } else {
        "Active first · Sorted by most used"
    };
    app.set_quick_profiles_hint(hint.into());
    let quick_items: Vec<ProfileItem> = quick_src
        .into_iter()
        .map(|p| to_profile_item(p, &active_names, &st.latencies, st.is_win11))
        .collect();
    app.set_quick_profiles(ModelRc::new(VecModel::from(quick_items)));

    let host_items: Vec<HostRuleItem> = st
        .store
        .host_rules
        .iter()
        .map(|r| {
            let (kind_tag, summary) = match &r.action {
                HostAction::StaticIps { ipv4, ipv6 } => {
                    let mut all: Vec<String> = ipv4.iter().map(ToString::to_string).collect();
                    all.extend(ipv6.iter().map(ToString::to_string));
                    ("IP", all.join(", "))
                }
                HostAction::Block => ("BLOCK", "0.0.0.0 / :: / NXDOMAIN".into()),
                HostAction::ForwardDns { server } => ("DNS", server.clone()),
                HostAction::ForwardProxy {
                    proxy_url,
                    upstream,
                } => ("PROXY", format!("{proxy_url} -> {upstream}")),
                HostAction::ResolveAlias { targets } => {
                    ("ALIAS", format!("-> {}", targets.join(", ")))
                }
                HostAction::PreferIp { priority } => ("IP-PREF", priority.label().into()),
                HostAction::Bypass => ("BYPASS", "Direct System DNS".into()),
            };
            HostRuleItem {
                pattern: r.pattern.clone().into(),
                kind_tag: kind_tag.into(),
                summary: summary.into(),
                note: r.note.clone().into(),
                enabled: r.enabled,
            }
        })
        .collect();
    app.set_host_rules(ModelRc::new(VecModel::from(host_items)));

    let group_items: Vec<RuleGroupItem> = st
        .store
        .rule_groups
        .iter()
        .map(|g| RuleGroupItem {
            name: g.name.clone().into(),
            action_tag: g.action.tag().into(),
            source_url: g.source_url.clone().into(),
            rule_count: if g.rule_count > 0 {
                g.rule_count as i32
            } else {
                g.rules.len() as i32
            },
            last_updated: g.last_updated.clone().into(),
            enabled: g.enabled,
        })
        .collect();
    app.set_rule_groups(ModelRc::new(VecModel::from(group_items)));

    app.set_bg_mode_idx(match st.store.settings.background_mode {
        BackgroundMode::TrayWorker => 0,
        BackgroundMode::WindowsService => 1,
    });
    app.set_local_dns_ip(st.store.settings.local_dns_ip.clone().into());
    app.set_app_proxy(st.store.settings.app_proxy.clone().into());
    app.set_allow_lan_dns(st.store.settings.allow_lan_dns);
    app.set_serve_stale_cache(st.store.settings.serve_stale_cache);
    app.set_skip_https_svcb(st.store.settings.skip_https_svcb);
    app.set_ecs_subnet(st.store.settings.ecs_subnet.clone().into());
    app.set_ip_priority_idx(st.store.settings.ip_priority.to_index());
    let bl_idx = match st.store.settings.blocklist_auto_update_hours {
        0 => 0,
        6 => 1,
        12 => 2,
        24 => 3,
        72 => 4,
        _ => 5,
    };
    app.set_blocklist_auto_update_idx(bl_idx);
    let log_idx = match st.store.settings.max_log_entries {
        0..=150 => 0,
        151..=350 => 1,
        351..=750 => 2,
        751..=1500 => 3,
        _ => 4,
    };
    app.set_max_log_idx(log_idx);
    app.set_start_with_windows(st.store.settings.start_with_windows);
    app.set_optimize_fastest_ip(st.store.settings.optimize_fastest_ip);
    app.set_auto_check_updates(st.store.settings.auto_check_updates);
    app.set_service_installed(st.service_status.installed);
    app.set_service_running(st.service_status.running);
    app.set_service_status_label(
        if st.service_status.running {
            "Running"
        } else if st.service_status.installed {
            "Stopped"
        } else {
            "Not Installed"
        }
        .into(),
    );

    sync_filtered_logs(app, st);
}

fn format_ipv6_display(s: &AdapterState, eng: &EngineStatusDto) -> String {
    let Some(ip) = s.ipv6 else {
        return "None".into();
    };
    let pfx = s.prefix6.unwrap_or(64);
    if eng.running && !eng.ipv6_reachable {
        format!("{ip}/{pfx} (No WAN v6)")
    } else {
        format!("{ip}/{pfx}")
    }
}

/// Lightweight update path used by the periodic IPC poller so idle GUI stays at ~0% CPU.
pub fn sync_live_telemetry(app: &AppWindow, st: &AppState) {
    let eng = &st.engine_status;
    app.set_engine_running(eng.running);
    if eng.running {
        let mode_lbl = if eng.host_mode == "service" {
            "Service Engine"
        } else {
            "Tray Engine"
        };
        app.set_engine_pill_title(format!("{mode_lbl} Active").into());
        app.set_engine_pill_sub(format!("{}:53", eng.bound_ip).into());
    } else if st.service_status.running {
        app.set_engine_pill_title("Service Running (Idle)".into());
        app.set_engine_pill_sub("Waiting for local profile".into());
    } else {
        app.set_engine_pill_title("Engine Idle".into());
        app.set_engine_pill_sub("Direct system / native DoH".into());
    }

    let (queries, hosts_hits, cache_hits, blocked_hits) = if eng.running {
        (
            eng.queries,
            eng.hosts_hits,
            eng.cache_hits,
            eng.blocked_hits,
        )
    } else {
        let ps = load_stats(&st.config_path);
        (
            ps.total_queries,
            ps.hosts_hits,
            ps.cache_hits,
            ps.blocked_hits,
        )
    };
    app.set_stat_queries(queries.to_string().into());
    let hit_pct = (cache_hits * 100).checked_div(queries).unwrap_or(0);
    app.set_stat_cache_rate(format!("{hit_pct}%").into());
    app.set_stat_cache_sub(format!("{cache_hits} cache hits").into());
    app.set_stat_hosts(hosts_hits.to_string().into());
    app.set_stat_blocked(blocked_hits.to_string().into());
    app.set_log_enabled(eng.log_enabled);

    let lan_lbl = if !st.store.settings.allow_lan_dns {
        String::new()
    } else if !eng.lan_ips.is_empty() {
        format!("LAN: {}:53", eng.lan_ips.join(", "))
    } else if eng.running {
        "LAN bind pending".into()
    } else {
        "Ready (activate local DNS profile)".into()
    };
    app.set_lan_dns_status(lan_lbl.into());
    if let Some(s) = st.selected_adapter() {
        app.set_ipv6_text(format_ipv6_display(s, eng).into());
    }
}

pub fn refresh_snapshot_async(weak: Weak<AppWindow>, state: Arc<Mutex<AppState>>) {
    std::thread::spawn(move || {
        let raw = inspect::list_adapters_with_luids();
        let svc = service::query_service_status();
        let eng_status = match ipc::send_request(&IpcRequest::GetStatus) {
            Ok(IpcResponse::Status(s)) => s,
            _ => EngineStatusDto::default(),
        };
        let _ = slint::invoke_from_event_loop(move || {
            let Ok(mut st) = state.lock() else { return };
            st.service_status = svc;
            st.engine_status = eng_status;
            if let Ok(list) = raw {
                st.default_adapter = inspect::default_active_from(&list);
                st.adapters = list.into_iter().map(|a| a.state).collect();
                st.default_metric_adapter = st
                    .adapters
                    .iter()
                    .find(|a| {
                        !a.automatic_metric
                            && a.metric == Some(1)
                            && !matches!(
                                classify_adapter(&a.name),
                                AdapterKind::Vpn | AdapterKind::Virtual
                            )
                    })
                    .map(|a| a.name.clone());
                if st.selected_adapter_idx > st.adapters.len() {
                    st.selected_adapter_idx = 0;
                }
            }
            if let Ok(fresh) = load_store(&st.config_path) {
                st.store = fresh;
            }
            if let Some(app) = weak.upgrade() {
                sync_all_ui(&app, &st);
            }
        });
    });
}

pub fn trigger_apply_profile(weak: Weak<AppWindow>, state: Arc<Mutex<AppState>>, name: String) {
    if let Some(app) = weak.upgrade() {
        app.set_busy(true);
    }
    std::thread::spawn(move || {
        let (mode, profile_opt, prev_snap, rollback_secs) = {
            let Ok(st) = state.lock() else { return };
            let prof = st.store.profiles.iter().find(|p| p.name == name).cloned();
            let snap = prof.as_ref().and_then(|p| {
                let target = resolve_target_adapter(&p.target, st.default_adapter.as_deref())?;
                st.adapters
                    .iter()
                    .find(|a| a.name == target)
                    .cloned()
                    .map(|s| AdapterSnapshot {
                        adapter_name: target.to_string(),
                        previous_state: s,
                    })
            });
            (
                st.store.settings.background_mode,
                prof,
                snap,
                st.store.settings.rollback_confirm_secs,
            )
        };

        let Some(prof) = profile_opt else {
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = weak.upgrade() {
                    app.set_busy(false);
                }
            });
            return;
        };

        let native_doh = extras::supports_native_doh();
        let needs_local = prof.requires_local_engine(native_doh);
        let ask_rollback = prof.mode == ProfileMode::StaticIpAndDns && rollback_secs > 0;

        let res: Result<String, String> = if needs_local || ipc::is_daemon_alive() {
            match ensure_daemon_running(mode) {
                Ok(()) => match ipc::send_request(&IpcRequest::ApplyProfile { name: name.clone() })
                {
                    Ok(IpcResponse::Ok { message }) => Ok(message),
                    Ok(IpcResponse::Error { message }) => Err(message),
                    Err(e) => Err(e),
                    _ => Err("Unexpected IPC response".into()),
                },
                Err(e) => Err(e),
            }
        } else {
            let target = prev_snap
                .as_ref()
                .map(|s| s.adapter_name.clone())
                .ok_or_else(|| "No active adapter found".to_string());
            match target {
                Ok(t) => CurrentBackend
                    .apply_profile(&prof, &t, false)
                    .map(|()| {
                        record_profile_usage(&default_config_path(), &prof.name);
                        format!("Applied '{}' to '{t}'", prof.name)
                    })
                    .map_err(|e| e.to_string()),
                Err(e) => Err(e),
            }
        };

        let _ = slint::invoke_from_event_loop(move || {
            if let Some(app) = weak.upgrade() {
                app.set_busy(false);
            }
            match res {
                Ok(msg) => {
                    if ask_rollback
                        && let Some(snap) = prev_snap
                        && let Ok(mut st) = state.lock()
                    {
                        st.pending_rollback = Some((snap, rollback_secs));
                        if let Some(app) = weak.upgrade() {
                            app.set_rollback_active(true);
                            app.set_rollback_secs(rollback_secs as i32);
                        }
                    }
                    show_toast(&weak, &state, 1, msg);
                    refresh_snapshot_async(weak, state);
                }
                Err(e) => show_toast(&weak, &state, 3, e),
            }
        });
    });
}
