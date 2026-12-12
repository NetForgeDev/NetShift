use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use iced::widget::{Stack, button, column, container, row, space, text, text_editor};
use iced::{Alignment, Element, Length, Point, Size, Subscription, Task, Theme, window};

use crate::app_actions::{ApplyProfileParams, apply_profile_task, cleanup_local_dns_on_exit, flush_dns_task, import_global_presets, quick_reset_task, reset_profile_task, resolve_target, save_editor_to_store, undo_task};
use crate::app_ops::{check_update_task, engine_stats_stream, install_update_task, load_network_snapshot, monitor_stream, rollback_tick_stream, run_profiles_bench_task, spawn_bg, toast_timeout_task, tray_stream};
use crate::app_ui_ops::{apply_hosts_import, format_filtered_log_text, get_target_text, handoff_service_to_in_app, handoff_to_service, refresh_telemetry, run_host_test, run_service_bg, set_target_text, sync_engine_rules};
use crate::dns_engine::server::LocalDnsServer;
use crate::dns_engine::log::service_log_path;
use crate::domain::matcher::{AdapterState, matches_profile};
use crate::domain::hosts::{HostAction, HostRule, export_host_rules, parse_host_rules_bulk};
use crate::domain::presets::GLOBAL_DNS_PRESETS;
use crate::domain::profile::{AdapterTarget, AutoTrigger, DnsEndpoint, DnsEndpointKind};
use crate::platform::{AdapterSnapshot, NetworkBackend};
use crate::platform::windows::{WindowsBackend, extras, service, tray::TrayCommand};
use crate::storage::{BackgroundMode, ProfileStore, default_config_path, load_store, save_store};
use crate::ui::components::{confirm_dialog, context_menu_overlay, floating_suggestions_overlay, floating_toast, suggest_box_origin};
use crate::ui::hosts_view::{HostsViewProps, view_hosts};
use crate::ui::messages::{ActionFeedback, ActiveTab, AdapterChoice, ConfirmAction, ContextMenuTarget, EngineTelemetry, HostRuleDraft, LogFilter, Message, ModeFilter, NetworkSnapshotData, ProfileEditorState, ToastKind, UpdateStatus};
use crate::ui::profiles_view::{ProfilesViewProps, view_profiles};
use crate::ui::settings_view::{SettingsViewProps, view_settings};
use crate::ui::sidebar::{SidebarProps, view_sidebar};
use crate::ui::theme::{BtnTone, banner_style, btn_style, netshift_theme, tokens};
use crate::updater::REPO_URL;

pub struct NetShiftApp {
    config_path: PathBuf, store: ProfileStore, snapshot: NetworkSnapshotData, inspected: AdapterChoice,
    active_tab: ActiveTab, search: String, mode_filter: ModeFilter, editor: Option<ProfileEditorState>,
    host_draft: HostRuleDraft, engine: Arc<Mutex<Option<LocalDnsServer>>>, engine_telemetry: EngineTelemetry,
    bulk_mode: bool, bulk_content: text_editor::Content, active_local_adapter: Option<String>,
    show_live_log: bool, log_paused: bool, log_filter: LogFilter, log_search: String, log_content: text_editor::Content, show_filter_editor: bool, filter_content: text_editor::Content,
    undo_snapshot: Option<AdapterSnapshot>, pending_rollback: Option<(AdapterSnapshot, u64)>, pending_confirm: Option<ConfirmAction>,
    toast: Option<(u64, ToastKind, String)>, toast_seq: u64, latencies: HashMap<String, Option<u32>>,
    benching: bool, sort_by_ping: bool, update_status: UpdateStatus, last_auto_ssid: Option<String>,
    trimmed_once: bool, busy: bool, context_menu: Option<(ContextMenuTarget, Point)>,
    suggest_anchor: Point,
    autostart_mode: bool,
}

fn window_size_for(scale: f32) -> Size { Size::new((980.0 * scale).round(), (680.0 * scale).round()) }

static AUTOSTART_FLAG: AtomicBool = AtomicBool::new(false);
static CURSOR_XY: (AtomicU32, AtomicU32) = (AtomicU32::new(0), AtomicU32::new(0));

fn current_cursor() -> Point {
    Point::new(f32::from_bits(CURSOR_XY.0.load(Ordering::Relaxed)), f32::from_bits(CURSOR_XY.1.load(Ordering::Relaxed)))
}

pub fn run_gui() -> iced::Result {
    AUTOSTART_FLAG.store(false, Ordering::Relaxed);
    launch_gui()
}

pub fn run_gui_autostart() -> iced::Result {
    AUTOSTART_FLAG.store(true, Ordering::Relaxed);
    launch_gui()
}

fn launch_gui() -> iced::Result {
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        crate::platform::windows::apply::reset_dangling_local_dns(None);
        prev_hook(info);
    }));
    let init_scale = load_store(&default_config_path()).map_or(1.08, |s| s.settings.ui_scale);
    iced::application(NetShiftApp::boot, NetShiftApp::update, NetShiftApp::view)
        .title("NetShift").theme(NetShiftApp::theme).scale_factor(NetShiftApp::scale_factor)
        .subscription(NetShiftApp::subscription)
        .window(window::Settings { min_size: Some(Size::new(780.0, 520.0)), icon: window::icon::from_rgba(crate::ui::icon::render_rgba(32), 32, 32).ok(), ..Default::default() })
        .exit_on_close_request(false)
        .window_size(window_size_for(init_scale)).centered().run()
}

impl NetShiftApp {
    fn boot() -> (Self, Task<Message>) {
        let config_path = default_config_path();
        let (store, warn) = match load_store(&config_path) { Ok(s) => (s, None), Err(e) => (ProfileStore::default(), Some(format!("Config warning: {e}"))) };
        let auto_upd = store.settings.auto_check_updates;
        let engine = Arc::new(Mutex::new(None));
        let engine_telemetry = refresh_telemetry(&store, &engine, false);
        let mut app = Self {
            config_path, store, editor: None, host_draft: HostRuleDraft::default(), bulk_mode: false, bulk_content: text_editor::Content::new(), show_live_log: false, log_paused: false, log_filter: LogFilter::All, log_search: String::new(), log_content: text_editor::Content::new(), show_filter_editor: false, filter_content: text_editor::Content::new(), active_local_adapter: None, engine, engine_telemetry,
            snapshot: NetworkSnapshotData { elevated: false, is_win11: false, default_adapter: None, adapters: Vec::new(), default_metric_adapter: None, current_ssid: None },
            inspected: AdapterChoice::Auto(None), active_tab: ActiveTab::Profiles, search: String::new(), mode_filter: ModeFilter::All,
            undo_snapshot: None, pending_rollback: None, pending_confirm: None, toast: None, toast_seq: 0,
            latencies: HashMap::new(), benching: false, sort_by_ping: false,
            update_status: if auto_upd { UpdateStatus::Checking } else { UpdateStatus::Idle },
            last_auto_ssid: None, trimmed_once: false, busy: false, suggest_anchor: Point::ORIGIN, autostart_mode: AUTOSTART_FLAG.load(Ordering::Relaxed), context_menu: None,
        };
        let mut tasks = vec![Self::refresh_task()];
        if auto_upd { tasks.push(check_update_task()); }
        if let Some(w) = warn { tasks.push(app.show_toast(ToastKind::Warning, w)); }
        (app, Task::batch(tasks))
    }

    fn refresh_task() -> Task<Message> { Task::perform(async { load_network_snapshot() }, Message::NetworkLoaded) }
    fn theme(&self) -> Theme { netshift_theme(self.store.settings.theme) }
    fn scale_factor(&self) -> f32 { self.store.settings.ui_scale }

    fn subscription(&self) -> Subscription<Message> {
        let mut subs = vec![
            Subscription::run(monitor_stream), Subscription::run(tray_stream), Subscription::run(engine_stats_stream),
            window::close_requests().map(Message::WindowCloseRequested),
            iced::event::listen_with(|ev, _, _| match ev {
                iced::Event::Mouse(iced::mouse::Event::CursorMoved { position }) => {
                    CURSOR_XY.0.store(position.x.to_bits(), Ordering::Relaxed);
                    CURSOR_XY.1.store(position.y.to_bits(), Ordering::Relaxed);
                    None
                }
                iced::Event::Mouse(iced::mouse::Event::ButtonPressed(iced::mouse::Button::Left)) => Some(Message::LeftClickAt(Point::ORIGIN)),
                iced::Event::Mouse(iced::mouse::Event::ButtonReleased(iced::mouse::Button::Left)) => Some(Message::EditorDragEnd),
                iced::Event::Keyboard(iced::keyboard::Event::KeyPressed { key: iced::keyboard::Key::Named(iced::keyboard::key::Named::Escape), .. }) => Some(Message::CloseSuggestions),
                _ => None,
            }),
        ];
        if self.pending_rollback.is_some() { subs.push(Subscription::run(rollback_tick_stream)); }
        Subscription::batch(subs)
    }

    fn show_toast(&mut self, kind: ToastKind, msg: impl Into<String>) -> Task<Message> {
        self.toast_seq += 1; self.toast = Some((self.toast_seq, kind, msg.into())); toast_timeout_task(self.toast_seq)
    }

    fn resolved_inspected_name(&self) -> Option<&str> {
        match &self.inspected { AdapterChoice::Auto(_) => self.snapshot.default_adapter.as_deref(), AdapterChoice::Named(n) => Some(n.as_str()) }
    }

    fn has_ipv6_route(&self) -> bool {
        self.snapshot.adapters.iter().any(|a| a.is_up && a.ipv6.is_some() && a.gateway6.is_some())
    }

    fn active_names_for(&self, adapter: &str) -> Vec<String> {
        let Some(state) = self.snapshot.adapters.iter().find(|a| a.name == adapter) else { return Vec::new(); };
        let is_local = state.dns4.first().is_some_and(|ip| ip.octets()[0] == 127 && ip.octets()[1] == 53);
        self.store.profiles.iter().filter(|p| {
            let same_adp = resolve_target(&p.target, self.snapshot.default_adapter.as_deref()).as_deref() == Some(adapter);
            same_adp && ((is_local && self.store.active_local_profile.as_deref() == Some(p.name.as_str())) || matches_profile(p, state))
        }).map(|p| p.name.clone()).collect()
    }

    fn snapshot_for(&self, adapter: &str) -> Option<AdapterSnapshot> {
        self.snapshot.adapters.iter().find(|a| a.name == adapter).cloned().map(|s| AdapterSnapshot { adapter_name: adapter.into(), previous_state: s })
    }

    fn persist_store(&mut self) -> Task<Message> {
        match save_store(&self.config_path, &self.store) { Ok(()) => Task::none(), Err(e) => self.show_toast(ToastKind::Error, format!("Save error: {e}")) }
    }

    fn sync_log_editor(&mut self) {
        if !self.show_live_log { return; }
        let formatted = if !self.engine_telemetry.log_enabled {
            "Live Log is currently OFF (zero resource usage). Check 'Enable Log' above to start capturing queries.".to_string()
        } else {
            format_filtered_log_text(&self.engine_telemetry.live_logs, self.log_filter, &self.log_search)
        };
        if self.log_content.text().trim() != formatted.trim() {
            self.log_content = text_editor::Content::with_text(&formatted);
        }
    }

    fn update(&mut self, msg: Message) -> Task<Message> {
        match msg {
            Message::SwitchTab(t) => self.active_tab = t,
            Message::RefreshNetwork | Message::NetworkEventTick => return Self::refresh_task(),
            Message::EngineStatsTick => { self.engine_telemetry = refresh_telemetry(&self.store, &self.engine, self.show_live_log && !self.log_paused); if !self.log_paused { self.sync_log_editor(); } }
            Message::NetworkLoaded(Ok(data)) => {
                if let AdapterChoice::Auto(_) = self.inspected { self.inspected = AdapterChoice::Auto(data.default_adapter.clone()); }
                let newly_up: Vec<String> = data.adapters.iter().filter(|a| a.is_up && !self.snapshot.adapters.iter().any(|old| old.name == a.name && old.is_up)).map(|a| a.name.clone()).collect();
                let old_def = self.snapshot.default_adapter.clone();
                let ssid = data.current_ssid.clone();
                self.snapshot = data;
                self.engine_telemetry = refresh_telemetry(&self.store, &self.engine, self.show_live_log && !self.log_paused);
                if self.engine_telemetry.running_in_app { sync_engine_rules(&self.store, &self.engine, self.has_ipv6_route()); }
                let first_load = !self.trimmed_once;
                if first_load {
                    self.trimmed_once = true;
                    extras::trim_working_set();
                    let has_dangling_local = self.snapshot.adapters.iter().any(|a| a.dns4.iter().any(|ip| ip.octets()[0] == 127 && ip.octets()[1] == 53));
                    if !self.engine_telemetry.running_in_app && !self.engine_telemetry.service.running
                        && let Some(lname) = self.store.active_local_profile.clone()
                        && (self.autostart_mode || has_dangling_local)
                    {
                        let mut tasks = vec![self.update(Message::ApplyProfile(lname))];
                        if self.autostart_mode && self.store.settings.background_mode == BackgroundMode::TrayWhenEngineActive {
                            tasks.push(window::latest().then(|id| id.map_or_else(Task::none, |w| window::set_mode(w, window::Mode::Hidden))));
                        }
                        return Task::batch(tasks);
                    }
                }
                let ssid_changed = ssid != self.last_auto_ssid;
                self.last_auto_ssid = ssid.clone();
                if let Some(p) = self.store.profiles.iter().find(|p| match &p.auto_trigger {
                    AutoTrigger::Manual => false,
                    AutoTrigger::OnWifiSsid { ssid: target } => ssid_changed && ssid.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(target)),
                    AutoTrigger::OnAdapterConnect { adapter } => newly_up.iter().any(|u| u.eq_ignore_ascii_case(adapter)),
                }) { return self.update(Message::ApplyProfile(p.name.clone())); }
                if old_def != self.snapshot.default_adapter && let Some(lname) = self.store.active_local_profile.clone()
                    && self.store.profiles.iter().any(|p| p.name == lname && matches!(p.target, AdapterTarget::Auto))
                {
                    return self.update(Message::ApplyProfile(lname));
                }
            }
            Message::NetworkLoaded(Err(e)) => return self.show_toast(ToastKind::Error, e),
            Message::SelectInspectedAdapter(c) => self.inspected = c,
            Message::SetDefaultInternet(c) => {
                self.busy = true;
                let target = match c { AdapterChoice::Auto(_) => None, AdapterChoice::Named(n) => Some(n) };
                return spawn_bg(move || { WindowsBackend.set_default_internet_metric(target.as_deref()).map_err(|e| e.to_string())?; Ok(ActionFeedback { message: target.map_or_else(|| "Automatic metric restored".into(), |n| format!("Default route set to '{n}'")), rollback_snapshot: None }) }, Message::ActionFinished);
            }
            Message::ApplyProfile(name) => {
                let Some(p) = self.store.profiles.iter().find(|x| x.name == name).cloned() else { return Task::none(); };
                let Some(target) = resolve_target(&p.target, self.snapshot.default_adapter.as_deref()) else { return self.show_toast(ToastKind::Warning, "No target adapter"); };
                let active = self.active_names_for(&target);
                let prev = self.snapshot_for(&target);
                let needs_local = p.requires_local_engine(self.snapshot.is_win11);
                let sys_fallback = self.snapshot.adapters.iter().find(|a| a.name == target)
                    .and_then(|s| s.dns4.iter().find(|ip| ip.octets()[0] != 127).copied().map(IpAddr::V4));
                let local_ip = self.store.settings.local_dns_ip.parse().unwrap_or(Ipv4Addr::new(127, 53, 53, 1));
                let target_copy = target.clone();
                let task = {
                    let refs: Vec<_> = self.store.profiles.iter().filter(|c| active.contains(&c.name)).collect();
                    apply_profile_task(ApplyProfileParams {
                        profile: p, target, active_refs: refs, default_adapter: self.snapshot.default_adapter.as_deref(),
                        prev, system_dns_fallback: sys_fallback, rollback_secs: self.store.settings.rollback_confirm_secs,
                        host_rules: self.store.host_rules.clone(), poison_ips: self.store.settings.poison_ips.clone(),
                        optimize_fastest_ip: self.store.settings.optimize_fastest_ip, has_ipv6: self.has_ipv6_route(),
                        local_ip, engine: self.engine.clone(),
                    })
                };
                if let Some(fb) = sys_fallback { self.store.last_system_dns = Some(fb); } self.store.active_local_profile = needs_local.then_some(name); self.store.active_local_adapter = needs_local.then_some(target_copy.clone());
                self.active_local_adapter = needs_local.then_some(target_copy);
                let save_t = self.persist_store();
                self.busy = true;
                return Task::batch([save_t, task]);
            }
            Message::ResetProfile(name) => {
                let Some(p) = self.store.profiles.iter().find(|x| x.name == name).cloned() else { return Task::none(); };
                let Some(target) = resolve_target(&p.target, self.snapshot.default_adapter.as_deref()) else { return Task::none(); };
                let active = self.active_names_for(&target);
                self.undo_snapshot = self.snapshot_for(&target);
                let task = {
                    let refs: Vec<_> = self.store.profiles.iter().filter(|c| active.contains(&c.name)).collect();
                    reset_profile_task(&p, target, &refs, self.snapshot.default_adapter.as_deref(), self.engine.clone())
                };
                
                self.store.active_local_profile = None;
                self.store.active_local_adapter = None;
                let save_t = self.persist_store();
                self.busy = true;
                return Task::batch([save_t, task]);
            }
            Message::QuickResetDhcp => { let Some(t) = self.resolved_inspected_name().map(str::to_string) else { return Task::none(); };  self.store.active_local_profile = None; self.store.active_local_adapter = None; let s = self.persist_store(); self.undo_snapshot = self.snapshot_for(&t); self.busy = true; return Task::batch([s, quick_reset_task(t, self.engine.clone())]); }
            Message::FlushDns => { self.busy = true; return flush_dns_task(); }
            Message::UndoLastChange | Message::CancelRollback => { let Some(s) = self.pending_rollback.take().map(|(s, _)| s).or_else(|| self.undo_snapshot.take()) else { return Task::none(); }; self.busy = true; return undo_task(s); }
            Message::ConfirmRollback => { if let Some((s, _)) = self.pending_rollback.take() { self.undo_snapshot = Some(s); return self.show_toast(ToastKind::Success, "Configuration confirmed"); } }
            Message::RollbackTick => { if let Some((_, r)) = &mut self.pending_rollback { if *r <= 1 { return self.update(Message::CancelRollback); } *r -= 1; } }
            Message::RequestConfirm(act) => self.pending_confirm = Some(act),
            Message::CancelConfirm => self.pending_confirm = None,
            Message::ExecuteConfirmed => {
                let Some(act) = self.pending_confirm.take() else { return Task::none(); };
                return match act {
                    ConfirmAction::FlushDns => self.update(Message::FlushDns), ConfirmAction::QuickResetDhcp => self.update(Message::QuickResetDhcp),
                    ConfirmAction::ResetProfile(n) => self.update(Message::ResetProfile(n)), ConfirmAction::DeleteProfile(n) => self.update(Message::DeleteProfile(n)),
                    ConfirmAction::InstallUpdate => if let UpdateStatus::Available(info) = &self.update_status {
                        if let Some(url) = info.download_url.clone() { self.update_status = UpdateStatus::Downloading; install_update_task(url) } else { let _ = extras::open_url(&info.html_url); Task::none() }
                    } else { Task::none() },
                };
            }
            Message::ActionFinished(Ok(fb)) => { self.busy = false; if let Some(s) = fb.rollback_snapshot { self.pending_rollback = Some((s, self.store.settings.rollback_confirm_secs)); } self.engine_telemetry = refresh_telemetry(&self.store, &self.engine, self.show_live_log && !self.log_paused); let t = self.show_toast(ToastKind::Success, fb.message); return Task::batch([Self::refresh_task(), t]); }
            Message::ActionFinished(Err(e)) => { self.busy = false; return self.show_toast(ToastKind::Error, e); }
            Message::SearchChanged(s) => self.search = s,
            Message::SetModeFilter(f) => self.mode_filter = f,
            Message::OpenNewEditor => self.editor = Some(ProfileEditorState::empty(self.snapshot.default_adapter.clone())),
            Message::OpenEditEditor(n) => { if let Some(p) = self.store.profiles.iter().find(|x| x.name == n) { self.editor = Some(ProfileEditorState::from_profile(p, self.snapshot.default_adapter.clone())); } }
            Message::CloseEditor => self.editor = None,
            Message::EditorChanged(f, v) => { if let Some(ed) = &mut self.editor { if ed.focused_field != Some(f) { self.suggest_anchor = current_cursor(); } ed.set_value(f, v); ed.focused_field = Some(f); } }
            Message::EditorFocus(f) => { if let Some(ed) = &mut self.editor { self.suggest_anchor = current_cursor(); ed.focused_field = if ed.focused_field == Some(f) { None } else { Some(f) }; } }
            Message::EditorTargetChanged(t) => { if let Some(ed) = &mut self.editor { ed.target = t; } }
            Message::EditorModeChanged(m) => { if let Some(ed) = &mut self.editor { ed.mode = m; } }
            Message::EditorNewDnsKind(k) => { if let Some(ed) = &mut self.editor { ed.new_dns_kind = k; ed.new_dns_secondary.clear(); } }
            Message::EditorAddDns => { if let Some(ed) = &mut self.editor && let Err(e) = ed.add_dns_entry() { return self.show_toast(ToastKind::Warning, e); } }
            Message::EditorEditDns(i) => { if let Some(ed) = &mut self.editor { ed.edit_dns(i); } }
            Message::EditorCancelDnsEdit => { if let Some(ed) = &mut self.editor { ed.cancel_dns_edit(); } }
            Message::EditorToggleDns(i, v) => { if let Some(ed) = &mut self.editor && let Some(ep) = ed.dns_list.get_mut(i) { ep.enabled = v; } }
            Message::EditorDragStart(i) => { if let Some(ed) = &mut self.editor { ed.dragging_dns_idx = Some(i); } }
            Message::EditorDragHover(i) => { if let Some(ed) = &mut self.editor { ed.drag_hover(i); } }
            Message::EditorDragEnd => { if let Some(ed) = &mut self.editor { ed.dragging_dns_idx = None; } }
            Message::EditorRemoveDns(i) => { if let Some(ed) = &mut self.editor && i < ed.dns_list.len() { ed.dns_list.remove(i); if ed.editing_dns_idx == Some(i) { ed.cancel_dns_edit(); } } }
            Message::EditorLocalEngineToggled(v) => { if let Some(ed) = &mut self.editor { ed.use_local_engine = v; } }
            Message::EditorTriggerChanged(k) => { if let Some(ed) = &mut self.editor { ed.trigger_kind = k; } }
            Message::PickSuggestion(f, v) => { if let Some(ed) = &mut self.editor { ed.set_value(f, v); ed.focused_field = None; } }
            Message::ApplyPresetToEditor(id) => {
                if let (Some(ed), Some(p)) = (&mut self.editor, GLOBAL_DNS_PRESETS.iter().find(|x| x.id == id)) {
                    if ed.name.trim().is_empty() { ed.name = p.name.into(); }
                    if ed.new_dns_kind == DnsEndpointKind::DoH {
                        let boot = p.dns4.primary.map_or(String::new(), |v| v.to_string());
                        ed.dns_list.push(DnsEndpoint { enabled: true, kind: DnsEndpointKind::DoH, target: p.doh_url.into(), secondary: boot });
                    } else {
                        let (v4s, v6s) = (p.dns4.servers(), p.dns6.servers());
                        for i in 0..v4s.len().max(v6s.len()) {
                            let target = v4s.get(i).map_or_else(String::new, ToString::to_string);
                            let secondary = v6s.get(i).map_or_else(String::new, ToString::to_string);
                            ed.dns_list.push(DnsEndpoint { enabled: true, kind: DnsEndpointKind::Plain, target, secondary });
                        }
                    }
                }
            }
            Message::SaveEditor => {
                let Some(ed) = &self.editor else { return Task::none(); };
                let orig = ed.original_name.clone();
                let was_active = orig.as_deref().is_some_and(|o| {
                    self.store.active_local_profile.as_deref() == Some(o)
                        || self.resolved_inspected_name().is_some_and(|adp| self.active_names_for(adp).iter().any(|x| x == o))
                });
                match save_editor_to_store(&mut self.store, ed) {
                    Ok(n) => {
                        self.editor = None;
                        let save_t = self.persist_store();
                        if was_active {
                            return Task::batch([save_t, self.update(Message::ApplyProfile(n))]);
                        }
                        return Task::batch([save_t, self.show_toast(ToastKind::Success, format!("Saved '{n}'"))]);
                    }
                    Err(e) => return self.show_toast(ToastKind::Warning, e),
                }
            }
            Message::DeleteProfile(n) => { self.store.profiles.retain(|p| p.name != n); self.editor = None; return Task::batch([self.persist_store(), self.show_toast(ToastKind::Info, format!("Deleted '{n}'"))]); }
            Message::HostDraftChanged(f, v) => self.host_draft.set_value(f, v),
            Message::HostKindChanged(k) => self.host_draft.kind = k,
            Message::SaveHostRule => match self.host_draft.to_rule() {
                Ok(r) => { if let Some(i) = self.host_draft.editing_idx { self.store.host_rules[i] = r; } else { self.store.host_rules.push(r); } self.host_draft = HostRuleDraft::default(); sync_engine_rules(&self.store, &self.engine, self.has_ipv6_route()); return Task::batch([self.persist_store(), self.show_toast(ToastKind::Success, "Host rule saved")]); }
                Err(e) => return self.show_toast(ToastKind::Warning, e),
            },
            Message::EditHostRule(i) => { if let Some(r) = self.store.host_rules.get(i) { self.host_draft = HostRuleDraft::from_rule(i, r); } }
            Message::CancelHostEdit => self.host_draft = HostRuleDraft::default(),
            Message::ToggleHostRule(i, v) => { if let Some(r) = self.store.host_rules.get_mut(i) { r.enabled = v; sync_engine_rules(&self.store, &self.engine, self.has_ipv6_route()); return self.persist_store(); } }
            Message::DeleteHostRule(i) => { if i < self.store.host_rules.len() { self.store.host_rules.remove(i); sync_engine_rules(&self.store, &self.engine, self.has_ipv6_route()); return Task::batch([self.persist_store(), self.show_toast(ToastKind::Info, "Host rule removed")]); } }
            Message::ToggleHostImport => self.host_draft.show_import = !self.host_draft.show_import,
            Message::ApplyHostImport => { let n = apply_hosts_import(&mut self.store, &mut self.host_draft); sync_engine_rules(&self.store, &self.engine, self.has_ipv6_route()); return Task::batch([self.persist_store(), self.show_toast(ToastKind::Success, format!("Imported {n} host rules"))]); }
            Message::TestHostDomain => run_host_test(&self.store, &mut self.host_draft),
            Message::ToggleBulkHostEdit => { self.bulk_mode = !self.bulk_mode; if self.bulk_mode { self.bulk_content = text_editor::Content::with_text(&export_host_rules(&self.store.host_rules)); } }
            Message::HostBulkAction(act) => self.bulk_content.perform(act),
            Message::SaveBulkHosts => match parse_host_rules_bulk(&self.bulk_content.text()) {
                Ok(rules) => { let count = rules.len(); self.store.host_rules = rules; self.bulk_mode = false; sync_engine_rules(&self.store, &self.engine, self.has_ipv6_route()); return Task::batch([self.persist_store(), self.show_toast(ToastKind::Success, format!("Saved {count} host rules"))]); }
                Err(e) => return self.show_toast(ToastKind::Warning, e),
            },
            Message::ToggleLiveLog => { self.show_live_log = !self.show_live_log; self.bulk_mode = false; self.engine_telemetry = refresh_telemetry(&self.store, &self.engine, self.show_live_log); self.sync_log_editor(); }
            Message::ToggleLiveLogEnabled(on) => {
                if let Ok(g) = self.engine.lock() && let Some(s) = g.as_ref() { s.set_log_enabled(on); }
                self.engine_telemetry = refresh_telemetry(&self.store, &self.engine, self.show_live_log);
                self.sync_log_editor();
            }
            Message::ToggleLogPause => self.log_paused = !self.log_paused,
            Message::ClearLiveLogs => { if let Ok(g) = self.engine.lock() && let Some(s) = g.as_ref() { s.clear_logs(); } self.engine_telemetry.live_logs.clear(); self.sync_log_editor(); }
            Message::LogFilterChanged(f) => { self.log_filter = f; self.sync_log_editor(); }
            Message::LogSearchChanged(s) => { self.log_search = s; self.sync_log_editor(); }
            Message::LogEditorAction(act) => { if !act.is_edit() { self.log_content.perform(act); } }
            Message::CopyLiveLogs => {
                let txt = self.log_content.text();
                if !txt.trim().is_empty() { return Task::batch([iced::clipboard::write(txt), self.show_toast(ToastKind::Success, "Copied logs to clipboard")]); }
            }
            Message::AddAntiSanctionPreset => {
                let domains = ["**.docker.io", "**.docker.com", "**.pkg.go.dev", "**.developer.android.com", "**.epicgames.com"];
                let mut added = 0;
                for d in domains {
                    if !self.store.host_rules.iter().any(|r| r.pattern.eq_ignore_ascii_case(d)) {
                        self.store.host_rules.push(HostRule { pattern: d.into(), action: HostAction::ForwardDns { server: "178.22.122.100".into() }, enabled: true, note: "Anti-Sanction".into(), app: String::new() });
                        added += 1;
                    }
                }
                sync_engine_rules(&self.store, &self.engine, self.has_ipv6_route());
                return Task::batch([self.persist_store(), self.show_toast(ToastKind::Success, format!("Added {added} anti-sanction rules"))]);
            }
            Message::OpenServiceLog => {
                let p = service_log_path(&self.config_path);
                if p.exists() { let _ = extras::open_url(&p.to_string_lossy()); } else { return self.show_toast(ToastKind::Info, "No service errors logged yet"); }
            }
            Message::DismissToast => self.toast = None,
            Message::ToastExpired(id) => { if self.toast.as_ref().is_some_and(|(cur, _, _)| *cur == id) { self.toast = None; } }
            Message::RunBenchmark => { self.benching = true; return run_profiles_bench_task(&self.store.profiles); }
            Message::BenchmarkFinished(res) => { self.benching = false; self.latencies = res.into_iter().collect(); return self.show_toast(ToastKind::Info, "Benchmark finished"); }
            Message::ToggleSortByPing => self.sort_by_ping = !self.sort_by_ping,
            Message::ImportGlobalPresets => { let n = import_global_presets(&mut self.store); return Task::batch([self.persist_store(), self.show_toast(ToastKind::Info, if n > 0 { format!("Added {n} global DNS profiles") } else { "All presets already exist".into() })]); }
            Message::SetTheme(t) => { self.store.settings.theme = t; return self.persist_store(); }
            Message::SetUiScale(s) => { self.store.settings.ui_scale = s; let sz = window_size_for(s); return Task::batch([self.persist_store(), window::latest().then(move |opt| opt.map_or_else(Task::none, move |id| window::resize(id, sz)))]); }
            Message::ToggleAutoCheckUpdates(v) => { self.store.settings.auto_check_updates = v; return self.persist_store(); }
            Message::SetBackgroundMode(m) => {
                self.store.settings.background_mode = m;
                if self.store.settings.start_with_windows {
                    let _ = extras::set_gui_autostart(m == BackgroundMode::TrayWhenEngineActive);
                    let _ = service::set_service_autostart(m == BackgroundMode::WindowsService);
                }
                let save_t = self.persist_store();
                if m == BackgroundMode::TrayWhenEngineActive && self.engine_telemetry.service.running {
                    return Task::batch([save_t, handoff_service_to_in_app(self.store.clone(), self.config_path.clone(), &self.engine, self.has_ipv6_route())]);
                }
                if m == BackgroundMode::WindowsService && self.engine_telemetry.running_in_app {
                    return Task::batch([save_t, handoff_to_service(&self.engine,  self.store.settings.start_with_windows)]);
                }
                return save_t;
            }
            Message::SetLocalDnsIp(ip) => { self.store.settings.local_dns_ip = ip; return self.persist_store(); }
            Message::ToggleFastestIp(v) => { self.store.settings.optimize_fastest_ip = v; sync_engine_rules(&self.store, &self.engine, self.has_ipv6_route()); return self.persist_store(); }
            Message::ToggleFilterIpsEditor => {
                self.show_filter_editor = !self.show_filter_editor;
                if self.show_filter_editor { self.filter_content = text_editor::Content::with_text(&self.store.settings.poison_ips.join("\n")); }
            }
            Message::FilterIpsAction(act) => self.filter_content.perform(act),
            Message::SaveFilterIpsEditor => {
                self.store.settings.poison_ips = self.filter_content.text().split(['\n', '\r', ',', ';', ' ']).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
                self.show_filter_editor = false;
                sync_engine_rules(&self.store, &self.engine, self.has_ipv6_route());
                return Task::batch([self.persist_store(), self.show_toast(ToastKind::Success, format!("Saved {} filter IPs", self.store.settings.poison_ips.len()))]);
            }
            Message::AddFilterIpPreset => {
                for ip in ["10.10.34.34", "10.10.34.35", "10.10.34.36"] {
                    if !self.store.settings.poison_ips.iter().any(|x| x == ip) { self.store.settings.poison_ips.push(ip.into()); }
                }
                if self.show_filter_editor { self.filter_content = text_editor::Content::with_text(&self.store.settings.poison_ips.join("\n")); }
                sync_engine_rules(&self.store, &self.engine, self.has_ipv6_route());
                return Task::batch([self.persist_store(), self.show_toast(ToastKind::Info, "Added filter detection IPs")]);
            }
            Message::ToggleStartWithWindows(v) => {
                let res = match self.store.settings.background_mode {
                    BackgroundMode::TrayWhenEngineActive => { let _ = service::set_service_autostart(false); extras::set_gui_autostart(v) }
                    BackgroundMode::WindowsService => { let _ = extras::set_gui_autostart(false); service::set_service_autostart(v) }
                };
                match res {
                    Ok(()) => { self.store.settings.start_with_windows = v; return self.persist_store(); }
                    Err(e) => return self.show_toast(ToastKind::Error, e.to_string()),
                }
            }
            Message::ServiceInstallStart => {
                let auto = self.store.settings.start_with_windows && self.store.settings.background_mode == BackgroundMode::WindowsService;
                return handoff_to_service(&self.engine,  auto);
            }
            Message::ServiceStopRemove => return run_service_bg(|| service::stop_and_uninstall().map(|()| "Windows Service removed".into()).map_err(|e| e.to_string())),
            Message::ServiceActionDone(Ok(m)) => { self.engine_telemetry = refresh_telemetry(&self.store, &self.engine, self.show_live_log && !self.log_paused); return self.show_toast(ToastKind::Success, m); }
            Message::ServiceActionDone(Err(e)) => return self.show_toast(ToastKind::Error, e),
            Message::CheckForUpdates => { self.update_status = UpdateStatus::Checking; return check_update_task(); }
            Message::UpdateCheckFinished(Ok(Some(info))) => self.update_status = UpdateStatus::Available(info),
            Message::UpdateCheckFinished(Ok(None)) => self.update_status = UpdateStatus::UpToDate,
            Message::UpdateCheckFinished(Err(e)) => self.update_status = UpdateStatus::Error(e),
            Message::UpdateInstalled(Ok(())) => return iced::exit(),
            Message::UpdateInstalled(Err(e)) => { self.update_status = UpdateStatus::Error(e.clone()); return self.show_toast(ToastKind::Error, e); }
            Message::OpenRepoLink => { if let Err(e) = extras::open_url(REPO_URL) { return self.show_toast(ToastKind::Error, e.to_string()); } }
            Message::RelaunchAsAdmin => match extras::relaunch_as_admin() { Ok(()) => return iced::exit(), Err(e) => return self.show_toast(ToastKind::Error, e.to_string()) },
            Message::LeftClickAt(_) => {
                if let Some(ed) = &mut self.editor && ed.focused_field.is_some() {
                    let o = suggest_box_origin(self.suggest_anchor, self.store.settings.ui_scale);
                    let p = current_cursor();
                    if !(p.x >= o.x && p.x <= o.x + 260.0 && p.y >= o.y && p.y <= o.y + 210.0) { ed.focused_field = None; }
                }
            }
            Message::CloseSuggestions => { if let Some(ed) = &mut self.editor { ed.focused_field = None; } }
            Message::OpenContextMenu(tgt) => self.context_menu = Some((tgt, current_cursor())),
            Message::CloseContextMenu => self.context_menu = None,
            Message::ContextPaste => { if let Some((tgt, _)) = self.context_menu.take() { return iced::clipboard::read().map(move |opt| Message::ContextPasteReady(tgt, opt)); } }
            Message::ContextPasteReady(tgt, Some(txt)) => {
                set_target_text(tgt, txt, &mut self.editor, &mut self.host_draft, &mut self.search, &mut self.store.settings.local_dns_ip);
            }
            Message::ContextPasteReady(_, None) => {}
            Message::ContextCopy => { if let Some((tgt, _)) = self.context_menu.take() { let val = get_target_text(tgt, self.editor.as_ref(), &self.host_draft, &self.search, &self.store.settings.local_dns_ip); return iced::clipboard::write(val); } }
            Message::ContextClear => {
                if let Some((tgt, _)) = self.context_menu.take() {
                    set_target_text(tgt, String::new(), &mut self.editor, &mut self.host_draft, &mut self.search, &mut self.store.settings.local_dns_ip);
                }
            }
            Message::TrayEvent(TrayCommand::ShowWindow) => return window::latest().then(|id| id.map_or_else(Task::none, |w| Task::batch([window::set_mode(w, window::Mode::Windowed), window::gain_focus(w)]))),
            Message::TrayEvent(TrayCommand::ResetActive) => return self.update(Message::QuickResetDhcp),
            Message::TrayEvent(TrayCommand::Quit) => {
                cleanup_local_dns_on_exit(self.active_local_adapter.as_deref(), self.undo_snapshot.as_ref(), &self.engine);
                
                if self.engine_telemetry.running_in_app { self.store.active_local_profile = None; self.store.active_local_adapter = None; let _ = save_store(&self.config_path, &self.store); }
                return iced::exit();
            }
            Message::WindowCloseRequested(id) => {
                let tray = self.engine_telemetry.running_in_app && self.store.settings.background_mode == BackgroundMode::TrayWhenEngineActive;
                if tray { return window::set_mode(id, window::Mode::Hidden); }
                cleanup_local_dns_on_exit(self.active_local_adapter.as_deref(), self.undo_snapshot.as_ref(), &self.engine);
                
                if self.engine_telemetry.running_in_app { self.store.active_local_profile = None; self.store.active_local_adapter = None; let _ = save_store(&self.config_path, &self.store); }
                return iced::exit();
            }
        }
        Task::none()
    }

    fn view(&self) -> Element<'_, Message> {
        let preset = self.store.settings.theme;
        let t = tokens(preset);
        let inspected_name = self.resolved_inspected_name();
        let inspected_state: Option<&AdapterState> = inspected_name.and_then(|n| self.snapshot.adapters.iter().find(|a| a.name == n));
        let active_names = inspected_name.map(|n| self.active_names_for(n)).unwrap_or_default();
        let adapter_names: Vec<String> = self.snapshot.adapters.iter().map(|a| a.name.clone()).collect();
        let side = view_sidebar(SidebarProps { preset, ui_scale: self.store.settings.ui_scale, snap: &self.snapshot, inspected: &self.inspected, inspected_state, active_names: &active_names, engine: &self.engine_telemetry, can_undo: self.undo_snapshot.is_some(), busy: self.busy });
        let nav = row![
            button(text("Profiles").size(14)).padding([7, 16]).style(btn_style(preset, BtnTone::Chip(self.active_tab == ActiveTab::Profiles))).on_press(Message::SwitchTab(ActiveTab::Profiles)),
            button(text("Hosts & Rules").size(14)).padding([7, 16]).style(btn_style(preset, BtnTone::Chip(self.active_tab == ActiveTab::Hosts))).on_press(Message::SwitchTab(ActiveTab::Hosts)),
            button(text("Settings & About").size(14)).padding([7, 16]).style(btn_style(preset, BtnTone::Chip(self.active_tab == ActiveTab::Settings))).on_press(Message::SwitchTab(ActiveTab::Settings)),
        ].spacing(8);

        let mut content = column![nav].spacing(12).width(Length::Fill).height(Length::Fill);
        if let Some((_, secs)) = &self.pending_rollback {
            content = content.push(container(row![text(format!("Keep static IP changes? Reverting in {secs}s...")).size(13).color(t.warning), space().width(Length::Fill), button(text("Keep").size(12)).padding([5, 12]).style(btn_style(preset, BtnTone::Success)).on_press(Message::ConfirmRollback), button(text("Revert").size(12)).padding([5, 12]).style(btn_style(preset, BtnTone::Danger)).on_press(Message::CancelRollback)].spacing(8).align_y(Alignment::Center)).padding(10).width(Length::Fill).style(banner_style(t.warning)));
        }
        let body = match self.active_tab {
            ActiveTab::Profiles => view_profiles(ProfilesViewProps { preset, profiles: &self.store.profiles, active_names: &active_names, search: &self.search, filter: self.mode_filter, editor: self.editor.as_ref(), adapter_names: &adapter_names, default_active: self.snapshot.default_adapter.clone(), latencies: &self.latencies, benching: self.benching, sort_by_ping: self.sort_by_ping, busy: self.busy, is_win11: self.snapshot.is_win11 }),
            ActiveTab::Hosts => view_hosts(HostsViewProps { preset, rules: &self.store.host_rules, draft: &self.host_draft, engine: &self.engine_telemetry, bulk_mode: self.bulk_mode, bulk_content: &self.bulk_content, show_live_log: self.show_live_log, log_paused: self.log_paused, log_filter: self.log_filter, log_search: &self.log_search, log_content: &self.log_content }),
            ActiveTab::Settings => view_settings(SettingsViewProps { settings: &self.store.settings, show_filter_editor: self.show_filter_editor, filter_content: &self.filter_content, engine: &self.engine_telemetry, update_status: &self.update_status }),
        };

        let base: Element<'_, Message> = row![side, container(content.push(body)).padding(16).width(Length::Fill).height(Length::Fill)].into();
        let mut layers = vec![base];
        if let Some(ed) = &self.editor && let Some(sugg) = floating_suggestions_overlay(preset, ed, &self.store.learned, self.suggest_anchor, self.store.settings.ui_scale) {
            layers.push(sugg);
        }
        if let Some((_, kind, msg)) = &self.toast { layers.push(floating_toast(preset, *kind, msg)); }
        if let Some((_, pos)) = self.context_menu { layers.push(context_menu_overlay(preset, pos)); }
        if let Some(act) = &self.pending_confirm {
            let (title, body_txt, btn_lbl, danger) = match act {
                ConfirmAction::FlushDns => ("Flush DNS Cache", "Clear the Windows system DNS resolver cache now?".to_string(), "Flush DNS", false),
                ConfirmAction::QuickResetDhcp => ("Reset Adapter to DHCP", "Reset IPv4, IPv6, and DNS settings back to automatic DHCP?".to_string(), "Reset to DHCP", true),
                ConfirmAction::ResetProfile(n) => ("Reset Active Profile", format!("Reset network configuration applied by '{n}'?"), "Reset", true),
                ConfirmAction::DeleteProfile(n) => ("Delete Profile", format!("Permanently delete profile '{n}'? This cannot be undone."), "Delete", true),
                ConfirmAction::InstallUpdate => ("Install Update", "Download the latest release from GitHub and restart NetShift?".to_string(), "Download & Restart", false),
            };
            layers.push(confirm_dialog(preset, title, body_txt, btn_lbl, danger, Message::ExecuteConfirmed, Message::CancelConfirm));
        }
        Stack::with_children(layers).into()
    }
}