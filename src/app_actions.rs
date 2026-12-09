use iced::Task;

use crate::app_ops::spawn_bg;
use crate::domain::matcher::{ResetAction, plan_profile_reset, resolve_target_adapter, should_preserve_active_dns};
use crate::domain::presets::GLOBAL_DNS_PRESETS;
use crate::domain::profile::{AdapterTarget, NetworkProfile, ProfileMode};
use crate::storage::ProfileStore;
use crate::ui::messages::ProfileEditorState;
use crate::platform::{AdapterSnapshot, NetworkBackend};
use crate::platform::windows::WindowsBackend;
use crate::ui::messages::{ActionFeedback, Message};

pub fn apply_profile_task(
    p: NetworkProfile,
    target: String,
    active_refs: Vec<&NetworkProfile>,
    default_adapter: Option<&str>,
    prev: Option<AdapterSnapshot>,
    rollback_secs: u64,
) -> Task<Message> {
    let skip_dns = should_preserve_active_dns(&p, &target, &active_refs, default_adapter);
    let ask_rollback = p.mode == ProfileMode::StaticIpAndDns && rollback_secs > 0;
    spawn_bg(
        move || {
            WindowsBackend.apply_profile(&p, &target, skip_dns).map_err(|e| e.to_string())?;
            Ok(ActionFeedback {
                message: if skip_dns { format!("Applied '{}' IP (DNS preserved)", p.name) } else { format!("Applied '{}' to '{target}'", p.name) },
                rollback_snapshot: if ask_rollback { prev } else { None },
            })
        },
        Message::ActionFinished,
    )
}

pub fn reset_profile_task(
    p: &NetworkProfile,
    target: String,
    active_refs: &[&NetworkProfile],
    default_adapter: Option<&str>,
) -> Task<Message> {
    let action = plan_profile_reset(p, &target, active_refs, default_adapter);
    spawn_bg(
        move || {
            let msg = match action {
                ResetAction::RevertDnsToProfile { dns4, dns6, source_name } => {
                    WindowsBackend.apply_dns(&target, dns4, dns6).map_err(|e| e.to_string())?;
                    format!("Reverted DNS to '{source_name}'")
                }
                ResetAction::ResetDnsOnlyToDhcp => { WindowsBackend.reset_adapter(&target, false, true).map_err(|e| e.to_string())?; format!("Reset DNS on '{target}' to DHCP") }
                ResetAction::ResetIpOnlyKeepDns => { WindowsBackend.reset_adapter(&target, true, false).map_err(|e| e.to_string())?; format!("Reset IP on '{target}' (DNS kept)") }
                ResetAction::ResetAllToDhcp => { WindowsBackend.reset_adapter(&target, true, true).map_err(|e| e.to_string())?; format!("Reset '{target}' to DHCP") }
            };
            Ok(ActionFeedback { message: msg, rollback_snapshot: None })
        },
        Message::ActionFinished,
    )
}


pub fn quick_reset_task(target: String) -> Task<Message> {
    spawn_bg(
        move || {
            WindowsBackend.reset_adapter(&target, true, true).map_err(|e| e.to_string())?;
            Ok(ActionFeedback { message: format!("Reset '{target}' to DHCP"), rollback_snapshot: None })
        },
        Message::ActionFinished,
    )
}

pub fn flush_dns_task() -> Task<Message> {
    spawn_bg(
        || {
            WindowsBackend.flush_dns_cache().map_err(|e| e.to_string())?;
            Ok(ActionFeedback { message: "Windows DNS resolver cache flushed".into(), rollback_snapshot: None })
        },
        Message::ActionFinished,
    )
}

pub fn undo_task(snap: AdapterSnapshot) -> Task<Message> {
    spawn_bg(
        move || {
            WindowsBackend.restore_snapshot(&snap).map_err(|e| e.to_string())?;
            Ok(ActionFeedback { message: format!("Restored previous state on '{}'", snap.adapter_name), rollback_snapshot: None })
        },
        Message::ActionFinished,
    )
}

pub fn resolve_target(target: &crate::domain::profile::AdapterTarget, def: Option<&str>) -> Option<String> {
    resolve_target_adapter(target, def).map(str::to_string)
}

pub fn save_editor_to_store(store: &mut ProfileStore, ed: &ProfileEditorState) -> Result<String, String> {
    let p = ed.to_profile()?;
    let orig = ed.original_name.as_deref();
    if orig != Some(p.name.as_str()) && store.profiles.iter().any(|x| x.name.eq_ignore_ascii_case(&p.name)) {
        return Err(format!("'{}' already exists", p.name));
    }
    if let Some(i) = orig.and_then(|o| store.profiles.iter().position(|x| x.name == o)) {
        store.profiles[i] = p.clone();
    } else {
        store.profiles.push(p.clone());
    }
    Ok(p.name)
}

pub fn import_global_presets(store: &mut ProfileStore) -> usize {
    let mut added = 0;
    for preset in GLOBAL_DNS_PRESETS {
        if store.profiles.iter().any(|p| p.name.eq_ignore_ascii_case(preset.name)) {
            continue;
        }
        store.profiles.push(NetworkProfile {
            name: preset.name.to_string(),
            target: AdapterTarget::Auto,
            mode: ProfileMode::DnsOnly,
            dns4: preset.dns4,
            dns6: preset.dns6,
            ..Default::default()
        });
        added += 1;
    }
    added
}