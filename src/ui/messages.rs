use std::fmt;

use crate::domain::matcher::AdapterState;
use crate::dns_engine::log::DnsLogEntry;
use crate::domain::profile::{DnsEndpointKind, ProfileMode};
use crate::platform::AdapterSnapshot;
use crate::platform::windows::service::ServiceStatusInfo;
use crate::platform::windows::tray::TrayCommand;
use crate::storage::{BackgroundMode, ThemePreset};
use crate::updater::ReleaseInfo;

pub use super::editor_state::{DnsKindOption, EditorField, ProfileEditorState, TriggerKind};
pub use super::hosts_state::{HostDraftField, HostRuleDraft, HostRuleKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab { Profiles, Hosts, Settings }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeFilter { All, DnsOnly, StaticIp }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFilter { All, Errors, Hosts, Encrypted }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterChoice { Auto(Option<String>), Named(String) }

impl fmt::Display for AdapterChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto(Some(n)) => write!(f, "Auto ({n})"),
            Self::Auto(None) => write!(f, "Auto (Physical)"),
            Self::Named(n) => write!(f, "{n}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextMenuTarget {
    Editor(EditorField),
    Host(HostDraftField),
    Search,
    LocalDnsIp,
    PoisonIps,
}

#[derive(Debug, Clone, Default)]
pub struct EngineTelemetry {
    pub running_in_app: bool,
    pub bound_ip: String,
    pub active_profile: Option<String>,
    pub queries: u64,
    pub hosts_hits: u64,
    pub cache_hits: u64,
    pub service: ServiceStatusInfo,
    pub live_logs: Vec<DnsLogEntry>,
    pub log_enabled: bool,
}

#[derive(Debug, Clone)]
pub struct NetworkSnapshotData {
    pub elevated: bool,
    pub is_win11: bool,
    pub default_adapter: Option<String>,
    pub adapters: Vec<AdapterState>,
    pub default_metric_adapter: Option<String>,
    pub current_ssid: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ActionFeedback {
    pub message: String,
    pub rollback_snapshot: Option<AdapterSnapshot>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastKind { Info, Success, Warning, Error }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmAction { FlushDns, QuickResetDhcp, ResetProfile(String), DeleteProfile(String), InstallUpdate }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateStatus { Idle, Checking, UpToDate, Available(ReleaseInfo), Downloading, Error(String) }

#[derive(Debug, Clone)]
pub enum Message {
    SwitchTab(ActiveTab), RefreshNetwork, NetworkLoaded(Result<NetworkSnapshotData, String>),
    SelectInspectedAdapter(AdapterChoice), SetDefaultInternet(AdapterChoice),
    ApplyProfile(String), ResetProfile(String), QuickResetDhcp, FlushDns, UndoLastChange,
    ConfirmRollback, CancelRollback, RollbackTick, ActionFinished(Result<ActionFeedback, String>),
    SearchChanged(String), SetModeFilter(ModeFilter),
    OpenNewEditor, OpenEditEditor(String), CloseEditor,
    EditorChanged(EditorField, String), EditorFocus(EditorField),
    EditorTargetChanged(AdapterChoice), EditorModeChanged(ProfileMode),
    EditorNewDnsKind(DnsEndpointKind), EditorAddDns, EditorEditDns(usize), EditorCancelDnsEdit, EditorToggleDns(usize, bool), EditorDragStart(usize), EditorDragHover(usize), EditorDragEnd, EditorRemoveDns(usize),
    EditorLocalEngineToggled(bool), EditorTriggerChanged(TriggerKind),
    ApplyPresetToEditor(&'static str), PickSuggestion(EditorField, String), SaveEditor, DeleteProfile(String),
    HostDraftChanged(HostDraftField, String), HostKindChanged(HostRuleKind),
    SaveHostRule, EditHostRule(usize), CancelHostEdit, ToggleHostRule(usize, bool), DeleteHostRule(usize),
    ToggleHostImport, ApplyHostImport, TestHostDomain, ToggleBulkHostEdit, HostBulkAction(iced::widget::text_editor::Action), SaveBulkHosts, ToggleLiveLog, ToggleLiveLogEnabled(bool), ToggleLogPause, ClearLiveLogs, LogFilterChanged(LogFilter), LogSearchChanged(String), LogEditorAction(iced::widget::text_editor::Action), CopyLiveLogs, OpenServiceLog, AddAntiSanctionPreset,
    DismissToast, ToastExpired(u64), NetworkEventTick, EngineStatsTick,
    RequestConfirm(ConfirmAction), ExecuteConfirmed, CancelConfirm,
    RunBenchmark, BenchmarkFinished(Vec<(String, Option<u32>)>), ToggleSortByPing, ImportGlobalPresets,
    SetTheme(ThemePreset), SetUiScale(f32), ToggleAutoCheckUpdates(bool),
    SetBackgroundMode(BackgroundMode), SetLocalDnsIp(String),
    ToggleStartWithWindows(bool), ToggleFastestIp(bool), ToggleFilterIpsEditor, FilterIpsAction(iced::widget::text_editor::Action), SaveFilterIpsEditor, AddFilterIpPreset,
    ServiceInstallStart, ServiceStopRemove, ServiceActionDone(Result<String, String>),
    CheckForUpdates, UpdateCheckFinished(Result<Option<ReleaseInfo>, String>), UpdateInstalled(Result<(), String>),
    OpenRepoLink, RelaunchAsAdmin,
    LeftClickAt(iced::Point), CloseSuggestions, OpenContextMenu(ContextMenuTarget), CloseContextMenu,
    ContextPaste, ContextPasteReady(ContextMenuTarget, Option<String>), ContextCopy, ContextClear,
    TrayEvent(TrayCommand), WindowCloseRequested(iced::window::Id),
}