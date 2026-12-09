use iced::widget::{button, checkbox, column, pick_list, row, scrollable, space, text, text_input};
use iced::{Alignment, Element, Length};

use crate::domain::profile::NetworkProfile;
use crate::storage::{AppSettings, ThemePreset};
use crate::updater::{CURRENT_VERSION, REPO_URL};
use super::components::section_card;
use super::messages::{ConfirmAction, Message, UpdateStatus};
use super::theme::{BtnTone, btn_style, input_style, pick_style, tokens};

pub struct SettingsViewProps<'a> {
    pub settings: &'a AppSettings,
    pub profiles: &'a [NetworkProfile],
    pub current_ssid: Option<&'a str>,
    pub rule_ssid: &'a str,
    pub rule_profile: &'a str,
    pub update_status: &'a UpdateStatus,
}

pub fn view_settings<'a>(props: SettingsViewProps<'a>) -> Element<'a, Message> {
    let preset = props.settings.theme;
    let t = tokens(preset);
    let themes = vec![ThemePreset::Obsidian, ThemePreset::Midnight, ThemePreset::Nord, ThemePreset::Daylight];
    let scales = [(0.95f32, "95%"), (1.0, "100%"), (1.08, "108%"), (1.18, "118%"), (1.28, "128%")];

    let scale_row = scales.into_iter().fold(row![text("UI Scale:").size(13).color(t.text_muted)].spacing(6).align_y(Alignment::Center), |r, (val, lbl)| {
        let active = (props.settings.ui_scale - val).abs() < 0.02;
        r.push(button(text(lbl).size(12)).padding([5, 10]).style(btn_style(preset, BtnTone::Chip(active))).on_press(Message::SetUiScale(val)))
    });

    let appearance = section_card(preset, column![
        text("Appearance").size(16).color(t.text_primary),
        row![
            text("Color Theme:").size(13).color(t.text_muted).width(Length::Fixed(110.0)),
            pick_list(themes, Some(preset), Message::SetTheme).padding([6, 12]).text_size(13).style(pick_style(preset)),
        ].spacing(10).align_y(Alignment::Center),
        scale_row,
    ].spacing(10));

    let (upd_text, upd_btn) = match props.update_status {
        UpdateStatus::Idle => ("Check GitHub for new releases.".into(), Some(button(text("Check for Updates").size(13)).padding([6, 12]).style(btn_style(preset, BtnTone::Primary)).on_press(Message::CheckForUpdates))),
        UpdateStatus::Checking => ("Checking for updates...".into(), None),
        UpdateStatus::UpToDate => (format!("You are on the latest version (v{CURRENT_VERSION})."), Some(button(text("Check Again").size(13)).padding([6, 12]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::CheckForUpdates))),
        UpdateStatus::Available(info) => (format!("New version v{} is available!", info.version), Some(button(text(format!("Install v{}", info.version)).size(13)).padding([6, 12]).style(btn_style(preset, BtnTone::Success)).on_press(Message::RequestConfirm(ConfirmAction::InstallUpdate)))),
        UpdateStatus::Downloading => ("Downloading and applying update...".into(), None),
        UpdateStatus::Error(err) => (err.clone(), Some(button(text("Retry Check").size(13)).padding([6, 12]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::CheckForUpdates))),
    };

    let mut upd_row = row![text(upd_text).size(13).color(t.text_muted), space().width(Length::Fill)].align_y(Alignment::Center);
    if let Some(btn) = upd_btn {
        upd_row = upd_row.push(btn);
    }

    let updates = section_card(preset, column![
        text("Updates").size(16).color(t.text_primary),
        checkbox(props.settings.auto_check_updates).label("Automatically check for updates on startup").on_toggle(Message::ToggleAutoCheckUpdates).text_size(13),
        upd_row,
    ].spacing(10));

    let profile_names: Vec<String> = props.profiles.iter().map(|p| p.name.clone()).collect();
    let sel_prof = (!props.rule_profile.is_empty()).then(|| props.rule_profile.to_string());
    let mut rules_col = column![
        row![
            text("Auto-Switch Wi-Fi Rules").size(16).color(t.text_primary),
            space().width(Length::Fill),
            text(props.current_ssid.map_or_else(|| "Wi-Fi: Disconnected".into(), |s| format!("Connected SSID: {s}"))).size(12).color(t.accent),
        ].align_y(Alignment::Center),
        row![
            text_input("Wi-Fi SSID...", props.rule_ssid).on_input(Message::RuleSsidChanged).size(13).padding([6, 10]).style(input_style(preset, true)).width(Length::Fill),
            pick_list(profile_names, sel_prof, Message::RuleProfileChanged).placeholder("Select profile...").padding([6, 10]).text_size(13).style(pick_style(preset)).width(Length::Fixed(180.0)),
            button(text("+ Add").size(13)).padding([6, 12]).style(btn_style(preset, BtnTone::Primary)).on_press(Message::AddAutoRule),
        ].spacing(8).align_y(Alignment::Center),
    ].spacing(8);

    for (idx, rule) in props.settings.auto_switch_rules.iter().enumerate() {
        rules_col = rules_col.push(row![
            checkbox(rule.enabled).label(format!("{} -> {}", rule.ssid, rule.profile_name)).on_toggle(move |v| Message::ToggleAutoRule(idx, v)).text_size(13).width(Length::Fill),
            button(text("Remove").size(12)).padding([4, 10]).style(btn_style(preset, BtnTone::Danger)).on_press(Message::DeleteAutoRule(idx)),
        ].align_y(Alignment::Center));
    }

    let about = section_card(preset, column![
        text("About NetShift").size(16).color(t.text_primary),
        text(format!("Version: v{CURRENT_VERSION}  ·  License: GPL-3.0  ·  Built with Rust + iced + Win32 API")).size(13).color(t.text_muted),
        row![
            text(format!("Author: NetForgeDev  ·  {REPO_URL}")).size(13).color(t.text_dim),
            space().width(Length::Fill),
            button(text("Open GitHub Repo").size(13)).padding([6, 14]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::OpenRepoLink),
        ].align_y(Alignment::Center),
    ].spacing(8));

    scrollable(column![appearance, updates, section_card(preset, rules_col), about].spacing(12)).height(Length::Fill).into()
}