use std::sync::{Arc, Mutex};

use iced::Task;

use crate::app_actions::build_engine_cfg;
use crate::dns_engine::server::LocalDnsServer;
use crate::domain::hosts::{HostAction, find_matching_rule, parse_hosts_import};
use crate::platform::windows::service;
use crate::storage::ProfileStore;
use crate::dns_engine::log::DnsLogEntry;
use crate::ui::messages::{ContextMenuTarget, EngineTelemetry, HostRuleDraft, LogFilter, Message, ProfileEditorState};

pub fn sync_engine_rules(store: &ProfileStore, engine: &Arc<Mutex<Option<LocalDnsServer>>>) {
    let active_p = store.active_local_profile.as_deref().and_then(|n| store.profiles.iter().find(|p| p.name == n));
    let cfg = build_engine_cfg(active_p, &store.host_rules, store.last_system_dns, store.settings.poison_ips.clone(), store.settings.optimize_fastest_ip);
    if let Ok(guard) = engine.lock() && let Some(srv) = guard.as_ref() {
        srv.update_config(cfg);
    }
}

pub fn refresh_telemetry(store: &ProfileStore, engine: &Arc<Mutex<Option<LocalDnsServer>>>, include_logs: bool) -> EngineTelemetry {
    let svc = service::query_service_status();
    if let Ok(guard) = engine.lock() && let Some(srv) = guard.as_ref() {
        let (queries, hosts_hits, cache_hits) = srv.stats();
        return EngineTelemetry {
            running_in_app: true,
            bound_ip: srv.bound_ip.to_string(),
            active_profile: store.active_local_profile.clone(),
            queries, hosts_hits, cache_hits, service: svc,
            live_logs: if include_logs { srv.recent_logs() } else { Vec::new() },
            log_enabled: srv.is_log_enabled(),
        };
    }
    EngineTelemetry {
        running_in_app: false,
        bound_ip: store.settings.local_dns_ip.clone(),
        active_profile: store.active_local_profile.clone(),
        service: svc,
        ..Default::default()
    }
}

pub fn run_host_test(store: &ProfileStore, draft: &mut HostRuleDraft) {
    let dom = draft.test_domain.trim();
    if dom.is_empty() {
        draft.test_result = Some("Enter a domain first".into());
        return;
    }
    draft.test_result = Some(match find_matching_rule(&store.host_rules, dom) {
        Some(r) => match &r.action {
            HostAction::StaticIps { ipv4, ipv6 } => format!("Matched '{}' -> {} v4 / {} v6 IP(s)", r.pattern, ipv4.len(), ipv6.len()),
            HostAction::ForwardDns { server } => format!("Matched '{}' -> DNS {server}", r.pattern),
            HostAction::ForwardProxy { proxy_url, .. } => format!("Matched '{}' -> Proxy {proxy_url}", r.pattern),
            HostAction::TunnelProxy { proxy_url } => format!("Matched '{}' -> SNI Tunnel via {proxy_url}", r.pattern),
        },
        None => "No host rule matched (uses profile upstream)".into(),
    });
}

pub fn apply_hosts_import(store: &mut ProfileStore, draft: &mut HostRuleDraft) -> usize {
    let imported = parse_hosts_import(&draft.import_text);
    let count = imported.len();
    store.host_rules.extend(imported);
    draft.import_text.clear();
    draft.show_import = false;
    count
}

pub fn get_target_text(
    target: ContextMenuTarget,
    editor: Option<&ProfileEditorState>,
    draft: &HostRuleDraft,
    search: &str,
    local_ip: &str,
) -> String {
    match target {
        ContextMenuTarget::Editor(f) => editor.map_or(String::new(), |e| e.value(f).to_string()),
        ContextMenuTarget::Host(f) => draft.value(f).to_string(),
        ContextMenuTarget::Search => search.to_string(),
        ContextMenuTarget::LocalDnsIp | ContextMenuTarget::PoisonIps => local_ip.to_string(),
    }
}

pub fn set_target_text(
    target: ContextMenuTarget,
    val: String,
    editor: &mut Option<ProfileEditorState>,
    draft: &mut HostRuleDraft,
    search: &mut String,
    local_ip: &mut String,
) {
    match target {
        ContextMenuTarget::Editor(f) => { if let Some(ed) = editor { ed.set_value(f, val); } }
        ContextMenuTarget::Host(f) => draft.set_value(f, val),
        ContextMenuTarget::Search => *search = val,
        ContextMenuTarget::LocalDnsIp | ContextMenuTarget::PoisonIps => *local_ip = val,
    }
}

pub fn format_filtered_log_text(logs: &[DnsLogEntry], filter: LogFilter, search: &str) -> String {
    let q = search.trim().to_ascii_lowercase();
    let lines: Vec<String> = logs.iter().filter(|e| {
        let f_ok = match filter {
            LogFilter::All => true,
            LogFilter::Errors => !matches!(e.status, "OK" | "NXD"),
            LogFilter::Hosts => e.route.starts_with("HOST") || e.route == "SNI-PROXY",
            LogFilter::Encrypted => matches!(e.route, "DoH" | "DoT" | "DoQ" | "PROXY" | "SNI-PROXY"),
        };
        f_ok && (q.is_empty() || e.domain.to_ascii_lowercase().contains(&q) || e.answer.to_ascii_lowercase().contains(&q) || e.app.to_ascii_lowercase().contains(&q) || e.route.to_ascii_lowercase().contains(&q))
    }).map(|e| {
        let app = if e.app.is_empty() { String::new() } else { format!(" [{}]", e.app) };
        format!("[{}] [{:<4} {:>4}ms] [{:<9}]{} {} ({}) -> {}", e.time, e.status, e.elapsed_ms, e.route, app, e.domain, e.qtype, e.answer)
    }).collect();
    if lines.is_empty() { "No matching DNS log entries.".into() } else { lines.join("\n") }
}

pub fn handoff_service_to_in_app(
    store: ProfileStore,
    config_path: std::path::PathBuf,
    engine: &Arc<Mutex<Option<LocalDnsServer>>>,
    watchdog: &Arc<Mutex<Option<usize>>>,
) -> Task<Message> {
    let eng = engine.clone();
    let wd = watchdog.clone();
    run_service_bg(move || {
        let saved_prof = store.active_local_profile.clone();
        let saved_adp = store.active_local_adapter.clone();
        let _ = service::stop_and_uninstall();
        if let (Some(pname), Some(adp)) = (saved_prof, saved_adp)
            && let Some(prof) = store.profiles.iter().find(|p| p.name == pname)
        {
            let mut restored = store.clone();
            restored.active_local_profile = Some(pname.clone());
            restored.active_local_adapter = Some(adp.clone());
            let _ = crate::storage::save_store(&config_path, &restored);
            let bind_ip: std::net::Ipv4Addr = restored.settings.local_dns_ip.parse().unwrap_or(std::net::Ipv4Addr::new(127, 53, 53, 1));
            let cfg = build_engine_cfg(Some(prof), &restored.host_rules, restored.last_system_dns, restored.settings.poison_ips.clone(), restored.settings.optimize_fastest_ip);
            let srv = LocalDnsServer::start(bind_ip, cfg)?;
            let (b4, b6) = (srv.bound_ip, srv.bound_ip6);
            if let Ok(mut g) = eng.lock() { *g = Some(srv); }
            crate::app_actions::ensure_watchdog(&wd);
            crate::platform::windows::apply::apply_local_dns_redirect(&adp, b4, b6).map_err(|e| e.to_string())?;
            return Ok(format!("Switched '{pname}' to In-App Local Engine ({b4}:53)"));
        }
        Ok("Windows Service stopped".into())
    })
}

pub fn run_service_bg<F>(work: F) -> Task<Message>
where
    F: FnOnce() -> Result<String, String> + Send + 'static,
{
    Task::perform(async move { work() }, Message::ServiceActionDone)
}

pub fn handoff_to_service(
    engine: &Arc<Mutex<Option<LocalDnsServer>>>,
    watchdog: &Arc<Mutex<Option<usize>>>,
    autostart: bool,
) -> Task<Message> {
    let eng = engine.clone();
    let wd = watchdog.clone();
    run_service_bg(move || {
        if let Ok(mut g) = eng.lock() { *g = None; }
        crate::app_actions::signal_watchdog_clean_exit(&wd);
        service::install_and_start(autostart).map(|()| "Windows Service active (handoff complete)".into()).map_err(|e| e.to_string())
    })
}
