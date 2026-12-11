use iced::widget::{button, checkbox, column, container, pick_list, row, scrollable, space, text, text_editor, text_input};
use iced::{Alignment, Element, Length, Padding};

use crate::storage::{AppSettings, BackgroundMode, ThemePreset, is_portable_mode};
use crate::updater::{CURRENT_VERSION, REPO_URL};
use super::components::{badge, ctx_input, section_card};
use super::messages::{ConfirmAction, ContextMenuTarget, EngineTelemetry, Message, UpdateStatus};
use super::theme::{BtnTone, btn_style, editor_box_style, input_style, pick_style, tokens};

pub struct SettingsViewProps<'a> {
    pub settings: &'a AppSettings,
    pub show_filter_editor: bool,
    pub filter_content: &'a text_editor::Content,
    pub engine: &'a EngineTelemetry,
    pub update_status: &'a UpdateStatus,
}

pub fn view_settings<'a>(props: SettingsViewProps<'a>) -> Element<'a, Message> {
    let preset = props.settings.theme;
    let t = tokens(preset);
    let themes = vec![ThemePreset::Obsidian, ThemePreset::Midnight, ThemePreset::Nord, ThemePreset::Daylight];
    let bg_modes = vec![BackgroundMode::TrayWhenEngineActive, BackgroundMode::WindowsService];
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

    let svc = props.engine.service;
    let (svc_lbl, svc_col) = if svc.running { ("Running", t.success) } else if svc.installed { ("Stopped", t.warning) } else { ("Not Installed", t.text_dim) };
    let ip_inp = text_input("127.53.53.1", &props.settings.local_dns_ip).on_input(Message::SetLocalDnsIp).size(13).padding([6, 10]).style(input_style(preset, props.settings.local_dns_ip.parse::<std::net::Ipv4Addr>().is_ok())).width(Length::Fixed(150.0));
    let mut svc_btns = row![
        text("Windows Service:").size(13).color(t.text_muted),
        badge(svc_lbl, svc_col),
        space().width(Length::Fill),
        button(text(if svc.running { "Reinstall / Restart" } else { "Install & Start" }).size(12)).padding([6, 12]).style(btn_style(preset, BtnTone::Primary)).on_press(Message::ServiceInstallStart),
    ].spacing(8).align_y(Alignment::Center);
    if svc.installed {
        svc_btns = svc_btns.push(button(text("Stop & Remove").size(12)).padding([6, 12]).style(btn_style(preset, BtnTone::Danger)).on_press(Message::ServiceStopRemove));
    }
    svc_btns = svc_btns.push(button(text("Service Log").size(12)).padding([6, 10]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::OpenServiceLog));

    let engine_card = section_card(preset, column![
        row![
            text("Local DNS Engine & Startup").size(16).color(t.text_primary),
            space().width(Length::Fill),
            badge(if is_portable_mode() { "PORTABLE MODE" } else { "INSTALLED MODE" }, t.accent),
        ].align_y(Alignment::Center),
        row![
            text("Background Mode:").size(13).color(t.text_muted).width(Length::Fixed(130.0)),
            pick_list(bg_modes, Some(props.settings.background_mode), Message::SetBackgroundMode).padding([6, 12]).text_size(13).style(pick_style(preset)).width(Length::Fill),
        ].spacing(8).align_y(Alignment::Center),
        row![
            text("Local Bind IP:").size(13).color(t.text_muted).width(Length::Fixed(130.0)),
            ctx_input(ip_inp, ContextMenuTarget::LocalDnsIp),
            text("(avoids 127.0.0.1 VPN conflicts)").size(12).color(t.text_dim),
        ].spacing(8).align_y(Alignment::Center),
        svc_btns,
        row![
            text("Poison / Filter IPs:").size(13).color(t.text_muted).width(Length::Fixed(130.0)),
            badge(format!("{} configured", props.settings.poison_ips.len()), t.warning),
            space().width(Length::Fill),
            button(text("+ Iran Filter Preset").size(12)).padding([5, 10]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::AddFilterIpPreset),
            button(text(if props.show_filter_editor { "Close List" } else { "Edit IPs List" }).size(12)).padding([5, 10]).style(btn_style(preset, BtnTone::Primary)).on_press(Message::ToggleFilterIpsEditor),
        ].spacing(8).align_y(Alignment::Center),
        if props.show_filter_editor {
            Element::from(column![
                text("Enter one IP or CIDR (e.g. 10.10.34.36 or 10.10.34.0/24) per line or comma-separated:").size(11).color(t.text_dim),
                text_editor(props.filter_content).on_action(Message::FilterIpsAction).height(Length::Fixed(120.0)).padding(8).style(editor_box_style(preset)),
                row![
                    button(text("Save Filter IPs").size(12)).padding([5, 14]).style(btn_style(preset, BtnTone::Success)).on_press(Message::SaveFilterIpsEditor),
                    button(text("Cancel").size(12)).padding([5, 12]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::ToggleFilterIpsEditor),
                ].spacing(8),
            ].spacing(6))
        } else {
            space().height(0).into()
        },
        checkbox(props.settings.optimize_fastest_ip).label("Optimize Multi-IP Responses (Select Fastest IP via TCP/ICMP)").on_toggle(Message::ToggleFastestIp).text_size(13),
        checkbox(props.settings.start_with_windows).label(match props.settings.background_mode {
            BackgroundMode::TrayWhenEngineActive => "Start NetShift with Windows (Task Scheduler)",
            BackgroundMode::WindowsService => "Start Local DNS Service automatically with Windows",
        }).on_toggle(Message::ToggleStartWithWindows).text_size(13),
    ].spacing(9));

    let (upd_text, upd_btn) = match props.update_status {
        UpdateStatus::Idle => ("Check GitHub for new releases.".into(), Some(button(text("Check for Updates").size(13)).padding([6, 12]).style(btn_style(preset, BtnTone::Primary)).on_press(Message::CheckForUpdates))),
        UpdateStatus::Checking => ("Checking for updates...".into(), None),
        UpdateStatus::UpToDate => (format!("You are on the latest version (v{CURRENT_VERSION})."), Some(button(text("Check Again").size(13)).padding([6, 12]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::CheckForUpdates))),
        UpdateStatus::Available(info) => (format!("New version v{} is available!", info.version), Some(button(text(format!("Install v{}", info.version)).size(13)).padding([6, 12]).style(btn_style(preset, BtnTone::Success)).on_press(Message::RequestConfirm(ConfirmAction::InstallUpdate)))),
        UpdateStatus::Downloading => ("Downloading and applying update...".into(), None),
        UpdateStatus::Error(err) => (err.clone(), Some(button(text("Retry Check").size(13)).padding([6, 12]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::CheckForUpdates))),
    };

    let mut upd_row = row![text(upd_text).size(13).color(t.text_muted), space().width(Length::Fill)].align_y(Alignment::Center);
    if let Some(btn) = upd_btn { upd_row = upd_row.push(btn); }
    let updates = section_card(preset, column![
        text("Updates").size(16).color(t.text_primary),
        checkbox(props.settings.auto_check_updates).label("Automatically check for updates on startup").on_toggle(Message::ToggleAutoCheckUpdates).text_size(13),
        upd_row,
    ].spacing(10));

    let about = section_card(preset, column![
        text("About NetShift").size(16).color(t.text_primary),
        text(format!("Version: v{CURRENT_VERSION}  ·  License: GPL-3.0  ·  Built with Rust + iced + Win32 API")).size(13).color(t.text_muted),
        row![
            text(format!("Author: NetForgeDev  ·  {REPO_URL}")).size(13).color(t.text_dim),
            space().width(Length::Fill),
            button(text("Open GitHub Repo").size(13)).padding([6, 14]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::OpenRepoLink),
        ].align_y(Alignment::Center),
    ].spacing(8));

    scrollable(container(column![appearance, engine_card, updates, about].spacing(12)).padding(Padding { top: 0.0, right: 10.0, bottom: 0.0, left: 0.0 })).height(Length::Fill).into()
}