use iced::widget::{button, checkbox, column, container, pick_list, row, scrollable, space, text, text_editor, text_input};
use iced::{Alignment, Element, Length, Padding};

use crate::domain::hosts::{HostAction, HostRule};
use crate::storage::ThemePreset;
use super::components::{badge, ctx_input, section_card};
use super::messages::{ContextMenuTarget, EngineTelemetry, HostDraftField, HostRuleDraft, HostRuleKind, LogFilter, Message};
use super::theme::{BtnTone, btn_style, card_style, editor_box_style, input_style, pick_style, tokens};

fn rule_summary(r: &HostRule) -> (&'static str, String) {
    match &r.action {
        HostAction::StaticIps { ipv4, ipv6 } => {
            let mut all: Vec<String> = ipv4.iter().map(ToString::to_string).collect();
            all.extend(ipv6.iter().map(ToString::to_string));
            ("IP", all.join(", "))
        }
        HostAction::ForwardDns { server } => ("DNS", server.clone()),
        HostAction::ForwardProxy { proxy_url, upstream } => ("PROXY-DNS", format!("{proxy_url} -> {upstream}")),
        HostAction::TunnelProxy { proxy_url } => ("SNI-TUNNEL", format!("Traffic via {proxy_url}")),
        HostAction::Bypass => ("BYPASS", "Direct System DNS (skips proxy/tunnel)".into()),
    }
}

pub struct HostsViewProps<'a> {
    pub preset: ThemePreset, pub rules: &'a [HostRule], pub draft: &'a HostRuleDraft,
    pub engine: &'a EngineTelemetry, pub bulk_mode: bool, pub bulk_content: &'a text_editor::Content,
    pub show_live_log: bool, pub log_paused: bool, pub log_filter: LogFilter, pub log_search: &'a str,
    pub log_content: &'a text_editor::Content,
}

pub fn view_hosts<'a>(props: HostsViewProps<'a>) -> Element<'a, Message> {
    let HostsViewProps { preset, rules, draft, engine, bulk_mode, bulk_content, show_live_log, log_paused, log_filter, log_search, log_content } = props;
    let t = tokens(preset);
    let kinds = vec![HostRuleKind::StaticIps, HostRuleKind::ForwardDns, HostRuleKind::ForwardProxy, HostRuleKind::TunnelProxy, HostRuleKind::Bypass];

    let engine_badge = if engine.running_in_app {
        badge(format!("Engine Active · {}:53", engine.bound_ip), t.success)
    } else if engine.service.running {
        badge("Service Engine Active", t.success)
    } else {
        badge("Local Engine Idle", t.warning)
    };

    if show_live_log {
        let filters = row![
            checkbox(engine.log_enabled).label("Enable Log").on_toggle(Message::ToggleLiveLogEnabled).text_size(12),
            text_input("Filter domain, IP, app, route...", log_search).on_input(Message::LogSearchChanged).size(12).padding([5, 8]).style(input_style(preset, true)).width(Length::Fill),
            button(text("All").size(11)).padding([4, 8]).style(btn_style(preset, BtnTone::Chip(log_filter == LogFilter::All))).on_press(Message::LogFilterChanged(LogFilter::All)),
            button(text("Errors").size(11)).padding([4, 8]).style(btn_style(preset, BtnTone::Chip(log_filter == LogFilter::Errors))).on_press(Message::LogFilterChanged(LogFilter::Errors)),
            button(text("Hosts").size(11)).padding([4, 8]).style(btn_style(preset, BtnTone::Chip(log_filter == LogFilter::Hosts))).on_press(Message::LogFilterChanged(LogFilter::Hosts)),
            button(text("Enc/Proxy").size(11)).padding([4, 8]).style(btn_style(preset, BtnTone::Chip(log_filter == LogFilter::Encrypted))).on_press(Message::LogFilterChanged(LogFilter::Encrypted)),
            button(text("Copy All").size(11)).padding([4, 8]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::CopyLiveLogs),
        ].spacing(6).align_y(Alignment::Center);

        return section_card(preset, column![
            row![
                text("Live DNS Log (Select any text to copy with Ctrl+C)").size(15).color(t.text_primary), space().width(Length::Fill), engine_badge,
                button(text(if log_paused { "Resume" } else { "Pause" }).size(12)).padding([4, 10]).style(btn_style(preset, BtnTone::Chip(log_paused))).on_press(Message::ToggleLogPause),
                button(text("Clear").size(12)).padding([4, 10]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::ClearLiveLogs),
                button(text("← Rules").size(12)).padding([4, 10]).style(btn_style(preset, BtnTone::Primary)).on_press(Message::ToggleLiveLog),
            ].spacing(6).align_y(Alignment::Center),
            filters,
            text_editor(log_content).on_action(Message::LogEditorAction).height(Length::Fill).padding(10).style(editor_box_style(preset)),
        ].spacing(6));
    }

    if bulk_mode {
        return section_card(preset, column![
            row![text("Bulk Hosts & Split-DNS Editor").size(16).color(t.text_primary), space().width(Length::Fill), engine_badge].align_y(Alignment::Center),
            text("Syntax: `IP1,IP2 domain [@app_or_folder]` | `dns://srv domain` | `proxy://url|up domain` | `tunnel://url domain` | `bypass * @C:\\Folder\\` | `#!` = disabled").size(11).color(t.text_dim),
            text_editor(bulk_content).on_action(Message::HostBulkAction).height(Length::Fill).padding(10).style(editor_box_style(preset)),
            row![
                button(text("Save All Rules").size(13)).padding([7, 16]).style(btn_style(preset, BtnTone::Success)).on_press(Message::SaveBulkHosts),
                button(text("Cancel").size(13)).padding([7, 14]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::ToggleBulkHostEdit),
            ].spacing(8),
        ].spacing(8));
    }

    let field = |lbl: &'a str, ph: &'a str, f: HostDraftField| -> Element<'a, Message> {
        let inp = text_input(ph, draft.value(f)).on_input(move |v| Message::HostDraftChanged(f, v)).size(13).padding([6, 10]).style(input_style(preset, true));
        column![text(lbl).size(12).color(t.text_muted), ctx_input(inp, ContextMenuTarget::Host(f))].spacing(3).width(Length::Fill).into()
    };

    let target_row: Element<'a, Message> = match draft.kind {
        HostRuleKind::StaticIps => field("Target IP(s) (comma-separated)", "127.0.0.1, 10.0.0.5", HostDraftField::Ips),
        HostRuleKind::ForwardDns => field("Target DNS (IP or https:// DoH)", "178.22.122.100 or https://free.shecan.ir/dns-query", HostDraftField::ForwardDns),
        HostRuleKind::ForwardProxy => row![field("Proxy URL", "socks5://127.0.0.1:2080", HostDraftField::ProxyUrl), field("Upstream DNS", "https://1.1.1.1/dns-query", HostDraftField::ProxyUpstream)].spacing(8).into(),
        HostRuleKind::TunnelProxy => field("SOCKS5 / HTTP Proxy URL (tunnels HTTPS/443 & HTTP/80 traffic via SNI)", "socks5://127.0.0.1:2080", HostDraftField::ProxyUrl),
        HostRuleKind::Bypass => text("Matches bypass proxy/tunnel rules and resolve directly via system/router DNS.").size(12).color(t.text_dim).into(),
    };

    let mut actions = row![
        button(text(if draft.editing_idx.is_some() { "Update Rule" } else { "+ Add Rule" }).size(13)).padding([6, 14]).style(btn_style(preset, BtnTone::Success)).on_press(Message::SaveHostRule),
        button(text("+ Anti-Sanction DNS").size(12)).padding([6, 11]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::AddAntiSanctionPreset),
        button(text(if draft.show_import { "Hide Import" } else { "Import /etc/hosts" }).size(12)).padding([6, 11]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::ToggleHostImport),
    ].spacing(6).align_y(Alignment::Center);
    if draft.editing_idx.is_some() { actions = actions.push(button(text("Cancel").size(12)).padding([6, 11]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::CancelHostEdit)); }

    let mut builder_col = column![
        row![text("Internal Hosts & Split-DNS Rules").size(16).color(t.text_primary), space().width(Length::Fill), engine_badge, button(text("Live Log").size(12)).padding([4, 10]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::ToggleLiveLog), button(text("Bulk Edit").size(12)).padding([4, 10]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::ToggleBulkHostEdit)].spacing(8).align_y(Alignment::Center),
        row![
            field("Domain (empty = * if App set)", "**.spotify.com or *", HostDraftField::Pattern),
            column![text("Rule Action").size(12).color(t.text_muted), pick_list(kinds, Some(draft.kind), Message::HostKindChanged).width(Length::Fill).padding([6, 10]).text_size(12).style(pick_style(preset))].spacing(3).width(Length::Fill),
            field("App / Folder Path (opt)", "spotify.exe or C:\\Games\\", HostDraftField::App),
            field("Note (opt)", "Anti-Filter / Work", HostDraftField::Note),
        ].spacing(8),
        target_row,
        actions,
    ].spacing(8);

    if draft.show_import {
        let imp_inp = text_input("Paste hosts lines (e.g. 127.0.0.1 ads.test)...", &draft.import_text).on_input(|v| Message::HostDraftChanged(HostDraftField::ImportText, v)).size(13).padding([6, 10]).style(input_style(preset, true));
        builder_col = builder_col.push(row![ctx_input(imp_inp, ContextMenuTarget::Host(HostDraftField::ImportText)), button(text("Apply Import").size(12)).padding([6, 12]).style(btn_style(preset, BtnTone::Primary)).on_press(Message::ApplyHostImport)].spacing(8).align_y(Alignment::Center));
    }

    let test_inp = text_input("Test domain matching...", &draft.test_domain).on_input(|v| Message::HostDraftChanged(HostDraftField::TestDomain, v)).size(13).padding([6, 10]).style(input_style(preset, true));
    let mut test_row = row![ctx_input(test_inp, ContextMenuTarget::Host(HostDraftField::TestDomain)), button(text("Test Match").size(12)).padding([6, 12]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::TestHostDomain)].spacing(8).align_y(Alignment::Center);
    if let Some(res) = &draft.test_result { test_row = test_row.push(badge(res.as_str(), t.accent)); }
    builder_col = builder_col.push(test_row);

    let list = if rules.is_empty() {
        column![container(text("No internal host rules yet. Add a rule above.").size(13).color(t.text_dim)).padding(20)]
    } else {
        rules.iter().enumerate().fold(column![].spacing(6), |col, (idx, r)| {
            let (kind_tag, summary) = rule_summary(r);
            let tag_col = match kind_tag { "IP" => t.success, "DNS" => t.accent, "SNI-TUNNEL" => t.primary_solid, _ => t.warning };
            let mut tags = row![text(&r.pattern).size(14).color(t.text_primary), badge(kind_tag, tag_col)].spacing(6).align_y(Alignment::Center);
            if !r.app.trim().is_empty() && r.app.trim() != "*" { tags = tags.push(badge(format!("@{}", r.app.trim()), t.warning)); }
            col.push(container(row![
                checkbox(r.enabled).on_toggle(move |v| Message::ToggleHostRule(idx, v)),
                column![tags, text(if r.note.is_empty() { summary } else { format!("{summary}  ·  {}", r.note) }).size(12).color(t.text_muted)].spacing(2).width(Length::Fill),
                button(text("Edit").size(12)).padding([4, 10]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::EditHostRule(idx)),
                button(text("Del").size(12)).padding([4, 10]).style(btn_style(preset, BtnTone::GhostDanger)).on_press(Message::DeleteHostRule(idx)),
            ].spacing(8).align_y(Alignment::Center)).padding([8, 12]).width(Length::Fill).style(card_style(preset, r.enabled)))
        })
    };

    column![section_card(preset, builder_col), scrollable(container(list).padding(Padding { top: 0.0, right: 10.0, bottom: 0.0, left: 0.0 })).height(Length::Fill)].spacing(10).into()
}