use std::sync::{Arc, Mutex};

use iced::Task;

use crate::app_actions::build_engine_cfg;
use crate::dns_engine::server::LocalDnsServer;
use crate::domain::hosts::{HostAction, find_matching_rule, parse_hosts_import};
use crate::platform::windows::service;
use crate::storage::ProfileStore;
use crate::ui::messages::{ContextMenuTarget, EngineTelemetry, HostRuleDraft, Message, ProfileEditorState};

pub fn sync_engine_rules(store: &ProfileStore, engine: &Arc<Mutex<Option<LocalDnsServer>>>) {
    let active_p = store.active_local_profile.as_deref().and_then(|n| store.profiles.iter().find(|p| p.name == n));
    let cfg = build_engine_cfg(active_p, &store.host_rules, store.last_system_dns, store.settings.poison_ips.clone());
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
    poison_txt: &str,
) -> String {
    match target {
        ContextMenuTarget::Editor(f) => editor.map_or(String::new(), |e| e.value(f).to_string()),
        ContextMenuTarget::Host(f) => draft.value(f).to_string(),
        ContextMenuTarget::Search => search.to_string(),
        ContextMenuTarget::LocalDnsIp => local_ip.to_string(),
        ContextMenuTarget::PoisonIps => poison_txt.to_string(),
    }
}

pub fn set_target_text(
    target: ContextMenuTarget,
    val: String,
    editor: &mut Option<ProfileEditorState>,
    draft: &mut HostRuleDraft,
    search: &mut String,
    local_ip: &mut String,
    poison_txt: &mut String,
) {
    match target {
        ContextMenuTarget::Editor(f) => { if let Some(ed) = editor { ed.set_value(f, val); } }
        ContextMenuTarget::Host(f) => draft.set_value(f, val),
        ContextMenuTarget::Search => *search = val,
        ContextMenuTarget::LocalDnsIp => *local_ip = val,
        ContextMenuTarget::PoisonIps => *poison_txt = val,
    }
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
