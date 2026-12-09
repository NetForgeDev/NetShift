use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::domain::matcher::AdapterState;
use crate::domain::profile::{
    AdapterTarget, DnsPair, IpV4Config, IpV6Config, NetworkProfile, ProfileMode, cidr_to_mask,
    mask_to_cidr,
};
use crate::platform::AdapterSnapshot;
use crate::storage::ThemePreset;
use crate::updater::ReleaseInfo;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Profiles,
    Settings,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmAction {
    FlushDns,
    QuickResetDhcp,
    ResetProfile(String),
    DeleteProfile(String),
    InstallUpdate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateStatus {
    Idle,
    Checking,
    UpToDate,
    Available(ReleaseInfo),
    Downloading,
    Error(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeFilter {
    All,
    DnsOnly,
    StaticIp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterChoice {
    Auto(Option<String>),
    Named(String),
}

impl fmt::Display for AdapterChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto(Some(name)) => write!(f, "Auto ({name})"),
            Self::Auto(None) => write!(f, "Auto (Physical)"),
            Self::Named(name) => write!(f, "{name}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditorField {
    Name,
    Ip4,
    Mask4,
    Gw4,
    Ip6,
    Prefix6,
    Gw6,
    Dns4Primary,
    Dns4Secondary,
    Dns6Primary,
    Dns6Secondary,
}

#[derive(Debug, Clone)]
pub struct ProfileEditorState {
    pub original_name: Option<String>,
    pub name: String,
    pub target: AdapterChoice,
    pub mode: ProfileMode,
    pub ip4: String,
    pub mask4: String,
    pub gw4: String,
    pub ip6: String,
    pub prefix6: String,
    pub gw6: String,
    pub dns4_1: String,
    pub dns4_2: String,
    pub dns6_1: String,
    pub dns6_2: String,
}

impl ProfileEditorState {
    pub fn empty(default_active: Option<String>) -> Self {
        Self {
            original_name: None,
            name: String::new(),
            target: AdapterChoice::Auto(default_active),
            mode: ProfileMode::DnsOnly,
            ip4: String::new(),
            mask4: String::new(),
            gw4: String::new(),
            ip6: String::new(),
            prefix6: String::new(),
            gw6: String::new(),
            dns4_1: String::new(),
            dns4_2: String::new(),
            dns6_1: String::new(),
            dns6_2: String::new(),
        }
    }

    pub fn from_profile(p: &NetworkProfile, default_active: Option<String>) -> Self {
        let opt = |s: Option<String>| s.unwrap_or_default();
        Self {
            original_name: Some(p.name.clone()),
            name: p.name.clone(),
            target: match &p.target {
                AdapterTarget::Auto => AdapterChoice::Auto(default_active),
                AdapterTarget::Named(n) => AdapterChoice::Named(n.clone()),
            },
            mode: p.mode,
            ip4: opt(p.ipv4.address.map(|v| v.to_string())),
            mask4: opt(p.ipv4.subnet_mask.map(|v| v.to_string())),
            gw4: opt(p.ipv4.gateway.map(|v| v.to_string())),
            ip6: opt(p.ipv6.address.map(|v| v.to_string())),
            prefix6: opt(p.ipv6.prefix_length.map(|v| v.to_string())),
            gw6: opt(p.ipv6.gateway.map(|v| v.to_string())),
            dns4_1: opt(p.dns4.primary.map(|v| v.to_string())),
            dns4_2: opt(p.dns4.secondary.map(|v| v.to_string())),
            dns6_1: opt(p.dns6.primary.map(|v| v.to_string())),
            dns6_2: opt(p.dns6.secondary.map(|v| v.to_string())),
        }
    }

    pub fn is_field_valid(&self, field: EditorField) -> bool {
        let check_v4 = |s: &str| s.trim().is_empty() || s.trim().parse::<Ipv4Addr>().is_ok();
        let check_v6 = |s: &str| s.trim().is_empty() || s.trim().parse::<Ipv6Addr>().is_ok();
        match field {
            EditorField::Name => !self.name.trim().is_empty(),
            EditorField::Ip4 | EditorField::Gw4 | EditorField::Dns4Primary | EditorField::Dns4Secondary => check_v4(self.value(field)),
            EditorField::Mask4 => self.mask4.trim().is_empty() || self.mask4.trim().parse::<Ipv4Addr>().ok().and_then(mask_to_cidr).is_some(),
            EditorField::Ip6 | EditorField::Gw6 | EditorField::Dns6Primary | EditorField::Dns6Secondary => check_v6(self.value(field)),
            EditorField::Prefix6 => self.prefix6.trim().is_empty() || self.prefix6.trim().parse::<u8>().is_ok_and(|n| n <= 128),
        }
    }

    pub fn value(&self, field: EditorField) -> &str {
        match field {
            EditorField::Name => &self.name,
            EditorField::Ip4 => &self.ip4,
            EditorField::Mask4 => &self.mask4,
            EditorField::Gw4 => &self.gw4,
            EditorField::Ip6 => &self.ip6,
            EditorField::Prefix6 => &self.prefix6,
            EditorField::Gw6 => &self.gw6,
            EditorField::Dns4Primary => &self.dns4_1,
            EditorField::Dns4Secondary => &self.dns4_2,
            EditorField::Dns6Primary => &self.dns6_1,
            EditorField::Dns6Secondary => &self.dns6_2,
        }
    }

    pub fn set_value(&mut self, field: EditorField, mut val: String) {
        if field == EditorField::Mask4
            && let Some(cidr) = val.trim().strip_prefix('/').and_then(|s| s.parse::<u8>().ok())
            && let Some(mask) = cidr_to_mask(cidr)
        {
            val = mask.to_string();
        }
        let slot = match field {
            EditorField::Name => &mut self.name,
            EditorField::Ip4 => &mut self.ip4,
            EditorField::Mask4 => &mut self.mask4,
            EditorField::Gw4 => &mut self.gw4,
            EditorField::Ip6 => &mut self.ip6,
            EditorField::Prefix6 => &mut self.prefix6,
            EditorField::Gw6 => &mut self.gw6,
            EditorField::Dns4Primary => &mut self.dns4_1,
            EditorField::Dns4Secondary => &mut self.dns4_2,
            EditorField::Dns6Primary => &mut self.dns6_1,
            EditorField::Dns6Secondary => &mut self.dns6_2,
        };
        *slot = val;
    }

    pub fn to_profile(&self) -> Result<NetworkProfile, String> {
        let parse_opt = |s: &str, label: &str| -> Result<Option<Ipv4Addr>, String> {
            let t = s.trim();
            if t.is_empty() { Ok(None) } else { t.parse().map(Some).map_err(|_| format!("Invalid {label}")) }
        };
        let parse_opt6 = |s: &str, label: &str| -> Result<Option<Ipv6Addr>, String> {
            let t = s.trim();
            if t.is_empty() { Ok(None) } else { t.parse().map(Some).map_err(|_| format!("Invalid {label}")) }
        };
        let prefix6 = if self.prefix6.trim().is_empty() {
            None
        } else {
            Some(self.prefix6.trim().parse::<u8>().map_err(|_| "Invalid IPv6 prefix".to_string())?)
        };
        let profile = NetworkProfile {
            name: self.name.trim().to_string(),
            target: match &self.target {
                AdapterChoice::Auto(_) => AdapterTarget::Auto,
                AdapterChoice::Named(n) => AdapterTarget::Named(n.clone()),
            },
            mode: self.mode,
            ipv4: IpV4Config { address: parse_opt(&self.ip4, "IPv4 address")?, subnet_mask: parse_opt(&self.mask4, "subnet mask")?, gateway: parse_opt(&self.gw4, "IPv4 gateway")? },
            ipv6: IpV6Config { address: parse_opt6(&self.ip6, "IPv6 address")?, prefix_length: prefix6, gateway: parse_opt6(&self.gw6, "IPv6 gateway")? },
            dns4: DnsPair { primary: parse_opt(&self.dns4_1, "Primary IPv4 DNS")?, secondary: parse_opt(&self.dns4_2, "Secondary IPv4 DNS")? },
            dns6: DnsPair { primary: parse_opt6(&self.dns6_1, "Primary IPv6 DNS")?, secondary: parse_opt6(&self.dns6_2, "Secondary IPv6 DNS")? },
        }
        .normalized();
        profile.validate().map_err(|e| e.to_string())?;
        Ok(profile)
    }
}

#[derive(Debug, Clone)]
pub struct NetworkSnapshotData {
    pub elevated: bool,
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
pub enum ToastKind {
    Info,
    Success,
    Warning,
    Error,
}


#[derive(Debug, Clone)]
pub enum Message {
    RequestConfirm(ConfirmAction),
    ExecuteConfirmed,
    CancelConfirm,
    SetTheme(ThemePreset),
    SetUiScale(f32),
    ToggleAutoCheckUpdates(bool),
    RuleSsidChanged(String),
    RuleProfileChanged(String),
    AddAutoRule,
    ToggleAutoRule(usize, bool),
    DeleteAutoRule(usize),
    CheckForUpdates,
    UpdateCheckFinished(Result<Option<ReleaseInfo>, String>),
    UpdateInstalled(Result<(), String>),
    OpenRepoLink,
    RelaunchAsAdmin,
    SwitchTab(ActiveTab),
    RefreshNetwork,
    NetworkLoaded(Result<NetworkSnapshotData, String>),
    SelectInspectedAdapter(AdapterChoice),
    SetDefaultInternet(AdapterChoice),
    ApplyProfile(String),
    ResetProfile(String),
    QuickResetDhcp,
    FlushDns,
    UndoLastChange,
    ConfirmRollback,
    CancelRollback,
    RollbackTick,
    ActionFinished(Result<ActionFeedback, String>),
    SearchChanged(String),
    SetModeFilter(ModeFilter),
    OpenNewEditor,
    OpenEditEditor(String),
    CloseEditor,
    EditorChanged(EditorField, String),
    EditorTargetChanged(AdapterChoice),
    EditorModeChanged(ProfileMode),
    ApplyPresetToEditor(&'static str),
    SaveEditor,
    DeleteProfile(String),
    DismissToast,
    ToastExpired(u64),
    NetworkEventTick,
    RunBenchmark,
    BenchmarkFinished(Vec<(String, Option<u32>)>),
    ToggleSortByPing,
    ImportGlobalPresets,
}