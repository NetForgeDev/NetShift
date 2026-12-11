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
        HostAction::ForwardProxy { proxy_url, upstream } => ("PROXY", format!("{proxy_url} -> {upstream}")),
    }
}

pub struct HostsViewProps<'a> {
    pub preset: ThemePreset, pub rules: &'a [HostRule], pub draft: &'a HostRuleDraft,
    pub engine: &'a EngineTelemetry, pub bulk_mode: bool, pub bulk_content: &'a text_editor::Content,
    pub show_live_log: bool, pub log_paused: bool, pub log_filter: LogFilter, pub log_search: &'a str,
}

pub fn view_hosts<'a>(props: HostsViewProps<'a>) -> Element<'a, Message> {
    let HostsViewProps { preset, rules, draft, engine, bulk_mode, bulk_content, show_live_log, log_paused, log_filter, log_search } = props;
    let t = tokens(preset);
    let kinds = vec![HostRuleKind::StaticIps, HostRuleKind::ForwardDns, HostRuleKind::ForwardProxy];

    let engine_badge = if engine.running_in_app {
        badge(format!("Engine Active · {}:53", engine.bound_ip), t.success)
    } else if engine.service.running {
        badge("Service Engine Active", t.success)
    } else {
        badge("Local Engine Idle (enable on a profile)", t.warning)
    };

    let field = |lbl: &'a str, ph: &'a str, f: HostDraftField| -> Element<'a, Message> {
        let inp = text_input(ph, draft.value(f)).on_input(move |v| Message::HostDraftChanged(f, v)).size(13).padding([6, 10]).style(input_style(preset, true));
        column![text(lbl).size(12).color(t.text_muted), ctx_input(inp, ContextMenuTarget::Host(f))].spacing(3).width(Length::Fill).into()
    };

    let target_row: Element<'a, Message> = match draft.kind {
        HostRuleKind::StaticIps => field("Target IP(s) (comma-separated)", "127.0.0.1, 10.0.0.5", HostDraftField::Ips),
        HostRuleKind::ForwardDns => field("Target DNS (IP or https:// DoH)", "10.10.0.2:53 or https://dns.google/dns-query", HostDraftField::ForwardDns),
        HostRuleKind::ForwardProxy => row![
            field("Proxy URL", "socks5://127.0.0.1:10808", HostDraftField::ProxyUrl),
            field("Upstream DNS", "https://cloudflare-dns.com/dns-query", HostDraftField::ProxyUpstream),
        ].spacing(8).into(),
    };

    let save_lbl = if draft.editing_idx.is_some() { "Update Rule" } else { "+ Add Rule" };
    let mut actions = row![
        button(text(save_lbl).size(13)).padding([6, 14]).style(btn_style(preset, BtnTone::Success)).on_press(Message::SaveHostRule),
        button(text(if draft.show_import { "Hide Import" } else { "Import /etc/hosts" }).size(12)).padding([6, 12]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::ToggleHostImport),
    ].spacing(8).align_y(Alignment::Center);
    if draft.editing_idx.is_some() {
        actions = actions.push(button(text("Cancel").size(12)).padding([6, 12]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::CancelHostEdit));
    }

    if show_live_log {
        let q = log_search.trim().to_ascii_lowercase();
        let filtered: Vec<_> = engine.live_logs.iter().enumerate().filter(|(_, e)| {
            let f_ok = match log_filter {
                LogFilter::All => true,
                LogFilter::Errors => !matches!(e.status, "OK" | "NXD"),
                LogFilter::Hosts => e.route.starts_with("HOST"),
                LogFilter::Encrypted => matches!(e.route, "DoH" | "DoT" | "DoQ" | "PROXY"),
            };
            f_ok && (q.is_empty() || e.domain.to_ascii_lowercase().contains(&q) || e.route.to_ascii_lowercase().contains(&q))
        }).collect();
        let log_rows = if filtered.is_empty() {
            column![text("No matching DNS log entries yet.").size(13).color(t.text_dim)]
        } else {
            filtered.into_iter().fold(column![].spacing(2), |col, (idx, e)| {
                let st_col = match e.status { "OK" => t.success, "NXD" => t.warning, _ => t.danger };
                col.push(row![
                    text(&e.time).size(11).color(t.text_dim).width(Length::Fixed(56.0)),
                    text(&e.domain).size(12).color(t.text_primary).width(Length::Fill).wrapping(text::Wrapping::None),
                    text(e.qtype).size(11).color(t.text_muted).width(Length::Fixed(42.0)),
                    text(e.route).size(11).color(t.accent).width(Length::Fixed(64.0)),
                    text(e.status).size(11).color(st_col).width(Length::Fixed(58.0)),
                    text(format!("{}ms", e.elapsed_ms)).size(11).color(t.text_dim).width(Length::Fixed(44.0)),
                    button(text("Copy").size(10)).padding([1, 6]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::CopyLogLine(idx)),
                ].spacing(6).align_y(Alignment::Center))
            })
        };
        let filters = row![
            text_input("Filter domain or route...", log_search).on_input(Message::LogSearchChanged).size(12).padding([5, 8]).style(input_style(preset, true)).width(Length::Fill),
            button(text("All").size(11)).padding([4, 8]).style(btn_style(preset, BtnTone::Chip(log_filter == LogFilter::All))).on_press(Message::LogFilterChanged(LogFilter::All)),
            button(text("Errors").size(11)).padding([4, 8]).style(btn_style(preset, BtnTone::Chip(log_filter == LogFilter::Errors))).on_press(Message::LogFilterChanged(LogFilter::Errors)),
            button(text("Hosts").size(11)).padding([4, 8]).style(btn_style(preset, BtnTone::Chip(log_filter == LogFilter::Hosts))).on_press(Message::LogFilterChanged(LogFilter::Hosts)),
            button(text("Enc/Proxy").size(11)).padding([4, 8]).style(btn_style(preset, BtnTone::Chip(log_filter == LogFilter::Encrypted))).on_press(Message::LogFilterChanged(LogFilter::Encrypted)),
            button(text("Copy All").size(11)).padding([4, 8]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::CopyLiveLogs),
        ].spacing(5).align_y(Alignment::Center);
        return section_card(preset, column![
            row![
                text("Live DNS Log").size(15).color(t.text_primary), space().width(Length::Fill), engine_badge,
                button(text(if log_paused { "Resume" } else { "Pause" }).size(12)).padding([4, 10]).style(btn_style(preset, BtnTone::Chip(log_paused))).on_press(Message::ToggleLogPause),
                button(text("Clear").size(12)).padding([4, 10]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::ClearLiveLogs),
                button(text("← Rules").size(12)).padding([4, 10]).style(btn_style(preset, BtnTone::Primary)).on_press(Message::ToggleLiveLog),
            ].spacing(6).align_y(Alignment::Center),
            filters,
            scrollable(container(log_rows).padding(Padding { top: 0.0, right: 10.0, bottom: 0.0, left: 0.0 })).height(Length::Fill),
        ].spacing(6));
    }

    if bulk_mode {
        return section_card(preset, column![
            row![text("Bulk Hosts & Split-DNS Editor").size(16).color(t.text_primary), space().width(Length::Fill), engine_badge].align_y(Alignment::Center),
            text("Syntax: `IP1,IP2 domain` | `dns://server domain` | `proxy://url|upstream domain` | prefix `#!` to disable").size(11).color(t.text_dim),
            text_editor(bulk_content).on_action(Message::HostBulkAction).height(Length::Fill).padding(10).style(editor_box_style(preset)),
            row![
                button(text("Save All Rules").size(13)).padding([7, 16]).style(btn_style(preset, BtnTone::Success)).on_press(Message::SaveBulkHosts),
                button(text("Cancel").size(13)).padding([7, 14]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::ToggleBulkHostEdit),
            ].spacing(8),
        ].spacing(8));
    }

    let mut builder_col = column![
        row![
            text("Internal Hosts & Split-DNS Rules").size(16).color(t.text_primary),
            space().width(Length::Fill),
            engine_badge,
            button(text("Live Log").size(12)).padding([4, 10]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::ToggleLiveLog),
            button(text("Bulk Edit").size(12)).padding([4, 10]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::ToggleBulkHostEdit),
        ].spacing(8).align_y(Alignment::Center),
        text("Wildcards: exact (api.site.com), subdomains only (*.site.com), domain + subdomains (**.site.com)").size(11).color(t.text_dim),
        row![
            field("Domain Pattern", "**.example.com", HostDraftField::Pattern),
            column![text("Rule Action").size(12).color(t.text_muted), pick_list(kinds, Some(draft.kind), Message::HostKindChanged).width(Length::Fill).padding([6, 10]).text_size(13).style(pick_style(preset))].spacing(3).width(Length::Fill),
            field("Note (optional)", "Adblock / Work", HostDraftField::Note),
        ].spacing(8),
        target_row,
        actions,
    ].spacing(8);

    if draft.show_import {
        let imp_inp = text_input("Paste hosts lines (e.g. 127.0.0.1 ads.test track.test)...", &draft.import_text)
            .on_input(|v| Message::HostDraftChanged(HostDraftField::ImportText, v))
            .size(13).padding([6, 10]).style(input_style(preset, true));
        builder_col = builder_col.push(row![
            ctx_input(imp_inp, ContextMenuTarget::Host(HostDraftField::ImportText)),
            button(text("Apply Import").size(12)).padding([6, 12]).style(btn_style(preset, BtnTone::Primary)).on_press(Message::ApplyHostImport),
        ].spacing(8).align_y(Alignment::Center));
    }

    let test_inp = text_input("Test domain matching (e.g. sub.example.com)...", &draft.test_domain)
        .on_input(|v| Message::HostDraftChanged(HostDraftField::TestDomain, v))
        .size(13).padding([6, 10]).style(input_style(preset, true));
    let mut test_row = row![
        ctx_input(test_inp, ContextMenuTarget::Host(HostDraftField::TestDomain)),
        button(text("Test Match").size(12)).padding([6, 12]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::TestHostDomain),
    ].spacing(8).align_y(Alignment::Center);
    if let Some(res) = &draft.test_result {
        test_row = test_row.push(badge(res.as_str(), t.accent));
    }
    builder_col = builder_col.push(test_row);

    let list = if rules.is_empty() {
        column![container(text("No internal host rules yet. Add a rule above.").size(13).color(t.text_dim)).padding(20)]
    } else {
        rules.iter().enumerate().fold(column![].spacing(6), |col, (idx, r)| {
            let (kind_tag, summary) = rule_summary(r);
            let tag_col = match kind_tag { "IP" => t.success, "DNS" => t.accent, _ => t.warning };
            col.push(container(row![
                checkbox(r.enabled).on_toggle(move |v| Message::ToggleHostRule(idx, v)),
                column![
                    row![text(&r.pattern).size(14).color(t.text_primary), badge(kind_tag, tag_col)].spacing(6).align_y(Alignment::Center),
                    text(if r.note.is_empty() { summary } else { format!("{summary}  ·  {}", r.note) }).size(12).color(t.text_muted),
                ].spacing(2).width(Length::Fill),
                button(text("Edit").size(12)).padding([4, 10]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::EditHostRule(idx)),
                button(text("Del").size(12)).padding([4, 10]).style(btn_style(preset, BtnTone::GhostDanger)).on_press(Message::DeleteHostRule(idx)),
            ].spacing(8).align_y(Alignment::Center)).padding([8, 12]).width(Length::Fill).style(card_style(preset, r.enabled)))
        })
    };

    column![
        section_card(preset, builder_col),
        scrollable(container(list).padding(Padding { top: 0.0, right: 10.0, bottom: 0.0, left: 0.0 })).height(Length::Fill),
    ].spacing(10).into()
}