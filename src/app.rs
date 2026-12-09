use std::collections::HashMap;
use std::path::PathBuf;

use iced::widget::{button, column, container, row, space, stack, text};
use iced::{Alignment, Element, Length, Size, Subscription, Task, Theme, window};

use crate::app_actions::{apply_profile_task, flush_dns_task, import_global_presets, quick_reset_task, reset_profile_task, resolve_target, save_editor_to_store, undo_task};
use crate::app_ops::{check_update_task, install_update_task, load_network_snapshot, monitor_stream, rollback_tick_stream, run_profiles_bench_task, spawn_bg, toast_timeout_task};
use crate::domain::matcher::{AdapterState, matches_profile};
use crate::domain::presets::GLOBAL_DNS_PRESETS;
use crate::platform::{AdapterSnapshot, NetworkBackend};
use crate::platform::windows::{WindowsBackend, extras};
use crate::storage::{AutoSwitchRule, ProfileStore, default_config_path, load_store, save_store};
use crate::ui::components::{confirm_dialog, floating_toast};
use crate::ui::messages::{ActionFeedback, ActiveTab, AdapterChoice, ConfirmAction, Message, ModeFilter, NetworkSnapshotData, ProfileEditorState, ToastKind, UpdateStatus};
use crate::ui::profiles_view::{ProfilesViewProps, view_profiles};
use crate::ui::settings_view::{SettingsViewProps, view_settings};
use crate::ui::sidebar::{SidebarProps, view_sidebar};
use crate::ui::theme::{BtnTone, banner_style, btn_style, netshift_theme, tokens};
use crate::updater::REPO_URL;

pub struct NetShiftApp {
    config_path: PathBuf,
    store: ProfileStore,
    snapshot: NetworkSnapshotData,
    inspected: AdapterChoice,
    active_tab: ActiveTab,
    search: String,
    mode_filter: ModeFilter,
    editor: Option<ProfileEditorState>,
    undo_snapshot: Option<AdapterSnapshot>,
    pending_rollback: Option<(AdapterSnapshot, u64)>,
    pending_confirm: Option<ConfirmAction>,
    toast: Option<(u64, ToastKind, String)>,
    toast_seq: u64,
    latencies: HashMap<String, Option<u32>>,
    benching: bool,
    sort_by_ping: bool,
    update_status: UpdateStatus,
    rule_ssid: String,
    rule_profile: String,
    last_auto_ssid: Option<String>,
    trimmed_once: bool,
    busy: bool,
}

fn window_size_for(scale: f32) -> Size {
    Size::new((980.0 * scale).round(), (670.0 * scale).round())
}

pub fn run_gui() -> iced::Result {
    let init_scale = load_store(&default_config_path()).map_or(1.08, |s| s.settings.ui_scale);
    let init_size = window_size_for(init_scale);
    iced::application(NetShiftApp::boot, NetShiftApp::update, NetShiftApp::view)
        .title("NetShift")
        .theme(NetShiftApp::theme)
        .scale_factor(NetShiftApp::scale_factor)
        .subscription(NetShiftApp::subscription)
        .window(window::Settings { min_size: Some(Size::new(780.0, 520.0)), icon: window::icon::from_rgba(crate::ui::icon::render_rgba(32), 32, 32).ok(), ..Default::default() })
        .window_size(init_size)
        .centered()
        .run()
}

impl NetShiftApp {
    fn boot() -> (Self, Task<Message>) {
        let config_path = default_config_path();
        let (store, warn) = match load_store(&config_path) {
            Ok(s) => (s, None),
            Err(e) => (ProfileStore::default(), Some(format!("Config warning: {e}"))),
        };
        let auto_upd = store.settings.auto_check_updates;
        let mut app = Self {
            config_path, store, editor: None, undo_snapshot: None, pending_rollback: None, pending_confirm: None,
            snapshot: NetworkSnapshotData { elevated: false, default_adapter: None, adapters: Vec::new(), default_metric_adapter: None, current_ssid: None },
            inspected: AdapterChoice::Auto(None), active_tab: ActiveTab::Profiles, search: String::new(), mode_filter: ModeFilter::All,
            toast: None, toast_seq: 0, latencies: HashMap::new(), benching: false, sort_by_ping: false,
            update_status: if auto_upd { UpdateStatus::Checking } else { UpdateStatus::Idle },
            rule_ssid: String::new(), rule_profile: String::new(), last_auto_ssid: None, busy: false,
            trimmed_once: false,
        };
        let mut tasks = vec![Self::refresh_task()];
        if auto_upd { tasks.push(check_update_task()); }
        if let Some(w) = warn { tasks.push(app.show_toast(ToastKind::Warning, w)); }
        (app, Task::batch(tasks))
    }

    fn refresh_task() -> Task<Message> {
        Task::perform(async { load_network_snapshot() }, Message::NetworkLoaded)
    }

    fn theme(&self) -> Theme { netshift_theme(self.store.settings.theme) }
    fn scale_factor(&self) -> f32 { self.store.settings.ui_scale }

    fn subscription(&self) -> Subscription<Message> {
        let mon = Subscription::run(monitor_stream);
        if self.pending_rollback.is_some() {
            Subscription::batch([mon, Subscription::run(rollback_tick_stream)])
        } else {
            mon
        }
    }

    fn show_toast(&mut self, kind: ToastKind, msg: impl Into<String>) -> Task<Message> {
        self.toast_seq += 1;
        self.toast = Some((self.toast_seq, kind, msg.into()));
        toast_timeout_task(self.toast_seq)
    }

    fn resolved_inspected_name(&self) -> Option<&str> {
        match &self.inspected { AdapterChoice::Auto(_) => self.snapshot.default_adapter.as_deref(), AdapterChoice::Named(n) => Some(n.as_str()) }
    }

    fn active_names_for(&self, adapter: &str) -> Vec<String> {
        let Some(state) = self.snapshot.adapters.iter().find(|a| a.name == adapter) else { return Vec::new(); };
        self.store.profiles.iter().filter(|p| resolve_target(&p.target, self.snapshot.default_adapter.as_deref()).as_deref() == Some(adapter) && matches_profile(p, state)).map(|p| p.name.clone()).collect()
    }

    fn snapshot_for(&self, adapter: &str) -> Option<AdapterSnapshot> {
        self.snapshot.adapters.iter().find(|a| a.name == adapter).cloned().map(|s| AdapterSnapshot { adapter_name: adapter.into(), previous_state: s })
    }

    fn persist_store(&mut self) -> Task<Message> {
        match save_store(&self.config_path, &self.store) {
            Ok(()) => Task::none(),
            Err(e) => self.show_toast(ToastKind::Error, format!("Save error: {e}")),
        }
    }

    fn update(&mut self, msg: Message) -> Task<Message> {
        match msg {
            Message::SwitchTab(t) => self.active_tab = t,
            Message::RefreshNetwork | Message::NetworkEventTick => return Self::refresh_task(),
            Message::NetworkLoaded(Ok(data)) => {
                if let AdapterChoice::Auto(_) = self.inspected { self.inspected = AdapterChoice::Auto(data.default_adapter.clone()); }
                let ssid = data.current_ssid.clone();
                self.snapshot = data;
                if !self.trimmed_once {
                    self.trimmed_once = true;
                    extras::trim_working_set();
                }
                if ssid != self.last_auto_ssid {
                    self.last_auto_ssid = ssid.clone();
                    if let Some(s) = ssid && let Some(rule) = self.store.settings.auto_switch_rules.iter().find(|r| r.enabled && r.ssid.eq_ignore_ascii_case(&s)) {
                        return self.update(Message::ApplyProfile(rule.profile_name.clone()));
                    }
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
                let refs: Vec<_> = self.store.profiles.iter().filter(|c| active.contains(&c.name)).collect();
                let prev = self.snapshot_for(&target);
                self.busy = true;
                return apply_profile_task(p, target, refs, self.snapshot.default_adapter.as_deref(), prev, self.store.settings.rollback_confirm_secs);
            }
            Message::ResetProfile(name) => {
                let Some(p) = self.store.profiles.iter().find(|x| x.name == name).cloned() else { return Task::none(); };
                let Some(target) = resolve_target(&p.target, self.snapshot.default_adapter.as_deref()) else { return Task::none(); };
                let active = self.active_names_for(&target);
                let refs: Vec<_> = self.store.profiles.iter().filter(|c| active.contains(&c.name)).collect();
                self.undo_snapshot = self.snapshot_for(&target);
                self.busy = true;
                return reset_profile_task(&p, target, &refs, self.snapshot.default_adapter.as_deref());
            }
            Message::QuickResetDhcp => { let Some(t) = self.resolved_inspected_name().map(str::to_string) else { return Task::none(); }; self.undo_snapshot = self.snapshot_for(&t); self.busy = true; return quick_reset_task(t); }
            Message::FlushDns => { self.busy = true; return flush_dns_task(); }
            Message::UndoLastChange | Message::CancelRollback => { let Some(s) = self.pending_rollback.take().map(|(s, _)| s).or_else(|| self.undo_snapshot.take()) else { return Task::none(); }; self.busy = true; return undo_task(s); }
            Message::ConfirmRollback => { if let Some((s, _)) = self.pending_rollback.take() { self.undo_snapshot = Some(s); return self.show_toast(ToastKind::Success, "Configuration confirmed"); } }
            Message::RollbackTick => { if let Some((_, r)) = &mut self.pending_rollback { if *r <= 1 { return self.update(Message::CancelRollback); } *r -= 1; } }
            Message::RequestConfirm(act) => self.pending_confirm = Some(act),
            Message::CancelConfirm => self.pending_confirm = None,
            Message::ExecuteConfirmed => {
                let Some(act) = self.pending_confirm.take() else { return Task::none(); };
                return match act {
                    ConfirmAction::FlushDns => self.update(Message::FlushDns),
                    ConfirmAction::QuickResetDhcp => self.update(Message::QuickResetDhcp),
                    ConfirmAction::ResetProfile(n) => self.update(Message::ResetProfile(n)),
                    ConfirmAction::DeleteProfile(n) => self.update(Message::DeleteProfile(n)),
                    ConfirmAction::InstallUpdate => if let UpdateStatus::Available(info) = &self.update_status {
                        if let Some(url) = info.download_url.clone() { self.update_status = UpdateStatus::Downloading; install_update_task(url) } else { let _ = extras::open_url(&info.html_url); Task::none() }
                    } else { Task::none() },
                };
            }
            Message::ActionFinished(Ok(fb)) => { self.busy = false; if let Some(s) = fb.rollback_snapshot { self.pending_rollback = Some((s, self.store.settings.rollback_confirm_secs)); } let t = self.show_toast(ToastKind::Success, fb.message); return Task::batch([Self::refresh_task(), t]); }
            Message::ActionFinished(Err(e)) => { self.busy = false; return self.show_toast(ToastKind::Error, e); }
            Message::SearchChanged(s) => self.search = s,
            Message::SetModeFilter(f) => self.mode_filter = f,
            Message::OpenNewEditor => self.editor = Some(ProfileEditorState::empty(self.snapshot.default_adapter.clone())),
            Message::OpenEditEditor(n) => { if let Some(p) = self.store.profiles.iter().find(|x| x.name == n) { self.editor = Some(ProfileEditorState::from_profile(p, self.snapshot.default_adapter.clone())); } }
            Message::CloseEditor => self.editor = None,
            Message::EditorChanged(f, v) => { if let Some(ed) = &mut self.editor { ed.set_value(f, v); } }
            Message::EditorTargetChanged(t) => { if let Some(ed) = &mut self.editor { ed.target = t; } }
            Message::EditorModeChanged(m) => { if let Some(ed) = &mut self.editor { ed.mode = m; } }
            Message::ApplyPresetToEditor(id) => { if let (Some(ed), Some(p)) = (&mut self.editor, GLOBAL_DNS_PRESETS.iter().find(|x| x.id == id)) { if ed.name.trim().is_empty() { ed.name = p.name.into(); } ed.dns4_1 = p.dns4.primary.map_or(String::new(), |v| v.to_string()); ed.dns4_2 = p.dns4.secondary.map_or(String::new(), |v| v.to_string()); ed.dns6_1 = p.dns6.primary.map_or(String::new(), |v| v.to_string()); ed.dns6_2 = p.dns6.secondary.map_or(String::new(), |v| v.to_string()); } }
            Message::SaveEditor => {
                let Some(ed) = &self.editor else { return Task::none(); };
                match save_editor_to_store(&mut self.store, ed) {
                    Ok(name) => { self.editor = None; return Task::batch([self.persist_store(), self.show_toast(ToastKind::Success, format!("Saved '{name}'"))]); }
                    Err(e) => return self.show_toast(ToastKind::Warning, e),
                }
            }
            Message::DeleteProfile(n) => { self.store.profiles.retain(|p| p.name != n); self.editor = None; return Task::batch([self.persist_store(), self.show_toast(ToastKind::Info, format!("Deleted '{n}'"))]); }
            Message::DismissToast => self.toast = None,
            Message::ToastExpired(id) => { if self.toast.as_ref().is_some_and(|(cur, _, _)| *cur == id) { self.toast = None; } }
            Message::RunBenchmark => { self.benching = true; return run_profiles_bench_task(&self.store.profiles); }
            Message::BenchmarkFinished(res) => { self.benching = false; self.latencies = res.into_iter().collect(); return self.show_toast(ToastKind::Info, "Benchmark finished"); }
            Message::ToggleSortByPing => self.sort_by_ping = !self.sort_by_ping,
            Message::ImportGlobalPresets => {
                let added = import_global_presets(&mut self.store);
                let msg = if added > 0 { format!("Added {added} global DNS profiles") } else { "All global presets already exist".into() };
                return Task::batch([self.persist_store(), self.show_toast(ToastKind::Info, msg)]);
            }
            Message::SetTheme(t) => { self.store.settings.theme = t; return self.persist_store(); }
            Message::SetUiScale(s) => { self.store.settings.ui_scale = s; let sz = window_size_for(s); return Task::batch([self.persist_store(), window::latest().then(move |opt| opt.map_or_else(Task::none, move |id| window::resize(id, sz)))]); }
            Message::ToggleAutoCheckUpdates(v) => { self.store.settings.auto_check_updates = v; return self.persist_store(); }
            Message::RuleSsidChanged(s) => self.rule_ssid = s,
            Message::RuleProfileChanged(p) => self.rule_profile = p,
            Message::AddAutoRule => { if !self.rule_ssid.trim().is_empty() && !self.rule_profile.is_empty() { self.store.settings.auto_switch_rules.push(AutoSwitchRule { ssid: self.rule_ssid.trim().into(), profile_name: self.rule_profile.clone(), enabled: true }); self.rule_ssid.clear(); return self.persist_store(); } }
            Message::ToggleAutoRule(i, v) => { if let Some(r) = self.store.settings.auto_switch_rules.get_mut(i) { r.enabled = v; return self.persist_store(); } }
            Message::DeleteAutoRule(i) => { if i < self.store.settings.auto_switch_rules.len() { self.store.settings.auto_switch_rules.remove(i); return self.persist_store(); } }
            Message::CheckForUpdates => { self.update_status = UpdateStatus::Checking; return check_update_task(); }
            Message::UpdateCheckFinished(Ok(Some(info))) => self.update_status = UpdateStatus::Available(info),
            Message::UpdateCheckFinished(Ok(None)) => self.update_status = UpdateStatus::UpToDate,
            Message::UpdateCheckFinished(Err(e)) => self.update_status = UpdateStatus::Error(e),
            Message::UpdateInstalled(Ok(())) => return iced::exit(),
            Message::UpdateInstalled(Err(e)) => { self.update_status = UpdateStatus::Error(e.clone()); return self.show_toast(ToastKind::Error, e); }
            Message::OpenRepoLink => { if let Err(e) = extras::open_url(REPO_URL) { return self.show_toast(ToastKind::Error, e.to_string()); } }
            Message::RelaunchAsAdmin => match extras::relaunch_as_admin() {
                Ok(()) => return iced::exit(),
                Err(e) => return self.show_toast(ToastKind::Error, e.to_string()),
            },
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

        let side = view_sidebar(SidebarProps { preset, ui_scale: self.store.settings.ui_scale, snap: &self.snapshot, inspected: &self.inspected, inspected_state, active_names: &active_names, can_undo: self.undo_snapshot.is_some(), busy: self.busy });
        let nav = row![
            button(text("Profiles").size(14)).padding([7, 16]).style(btn_style(preset, BtnTone::Chip(self.active_tab == ActiveTab::Profiles))).on_press(Message::SwitchTab(ActiveTab::Profiles)),
            button(text("Settings & About").size(14)).padding([7, 16]).style(btn_style(preset, BtnTone::Chip(self.active_tab == ActiveTab::Settings))).on_press(Message::SwitchTab(ActiveTab::Settings)),
        ].spacing(8);

        let mut content = column![nav].spacing(12).width(Length::Fill).height(Length::Fill);
        if let Some((_, secs)) = &self.pending_rollback {
            content = content.push(container(row![
                text(format!("Keep static IP changes? Reverting in {secs}s...")).size(13).color(t.warning), space().width(Length::Fill),
                button(text("Keep").size(12)).padding([5, 12]).style(btn_style(preset, BtnTone::Success)).on_press(Message::ConfirmRollback),
                button(text("Revert").size(12)).padding([5, 12]).style(btn_style(preset, BtnTone::Danger)).on_press(Message::CancelRollback),
            ].spacing(8).align_y(Alignment::Center)).padding(10).width(Length::Fill).style(banner_style(t.warning)));
        }

        let body = match self.active_tab {
            ActiveTab::Profiles => view_profiles(ProfilesViewProps { preset, profiles: &self.store.profiles, active_names: &active_names, search: &self.search, filter: self.mode_filter, editor: self.editor.as_ref(), adapter_names: &adapter_names, default_active: self.snapshot.default_adapter.clone(), latencies: &self.latencies, benching: self.benching, sort_by_ping: self.sort_by_ping, busy: self.busy }),
            ActiveTab::Settings => view_settings(SettingsViewProps { settings: &self.store.settings, profiles: &self.store.profiles, current_ssid: self.snapshot.current_ssid.as_deref(), rule_ssid: &self.rule_ssid, rule_profile: &self.rule_profile, update_status: &self.update_status }),
        };

        let mut root: Element<'_, Message> = row![side, container(content.push(body)).padding(16).width(Length::Fill).height(Length::Fill)].into();
        if let Some((_, kind, msg)) = &self.toast {
            root = stack![root, floating_toast(preset, *kind, msg)].into();
        }
        if let Some(act) = &self.pending_confirm {
            let (title, body_txt, btn_lbl, danger) = match act {
                ConfirmAction::FlushDns => ("Flush DNS Cache", "Clear the Windows system DNS resolver cache now?".to_string(), "Flush DNS", false),
                ConfirmAction::QuickResetDhcp => ("Reset Adapter to DHCP", "Reset IPv4, IPv6, and DNS settings on the inspected adapter back to automatic DHCP?".to_string(), "Reset to DHCP", true),
                ConfirmAction::ResetProfile(n) => ("Reset Active Profile", format!("Reset network configuration applied by '{n}'?"), "Reset", true),
                ConfirmAction::DeleteProfile(n) => ("Delete Profile", format!("Permanently delete profile '{n}'? This cannot be undone."), "Delete", true),
                ConfirmAction::InstallUpdate => ("Install Update", "Download the latest release from GitHub and restart NetShift?".to_string(), "Download & Restart", false),
            };
            root = stack![root, confirm_dialog(preset, title, body_txt, btn_lbl, danger, Message::ExecuteConfirmed, Message::CancelConfirm)].into();
        }
        root
    }
}