use std::collections::HashMap;
use std::fmt;

use iced::widget::{button, checkbox, column, container, mouse_area, pick_list, row, scrollable, space, text, text_input};
use iced::{Alignment, Color, Element, Length, Padding};

use crate::domain::matcher::{AdapterKind, classify_adapter};
use crate::domain::presets::GLOBAL_DNS_PRESETS;
use crate::domain::profile::{AdapterTarget, AutoTrigger, DnsEndpointKind, NetworkProfile, ProfileMode, mask_to_cidr};
use crate::storage::ThemePreset;
use super::components::{badge, ctx_input, editor_input};
use super::messages::{AdapterChoice, ConfirmAction, ContextMenuTarget, DnsKindOption, EditorField, Message, ModeFilter, ProfileEditorState, TriggerKind};
use super::theme::{BtnTone, btn_style, card_style, input_style, pick_style, tokens};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ModeOption(ProfileMode);

impl fmt::Display for ModeOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 { ProfileMode::DnsOnly => write!(f, "DNS Only"), ProfileMode::StaticIpAndDns => write!(f, "Static IP + DNS") }
    }
}

pub struct ProfilesViewProps<'a, 'b> {
    pub preset: ThemePreset, pub profiles: &'a [NetworkProfile], pub active_names: &'b [String],
    pub search: &'a str, pub filter: ModeFilter, pub editor: Option<&'a ProfileEditorState>,
    pub adapter_names: &'b [String], pub default_active: Option<String>,
    pub latencies: &'a HashMap<String, Option<u32>>, pub benching: bool, pub sort_by_ping: bool, pub busy: bool,
    pub is_win11: bool,
}

fn kind_badge(target: &AdapterTarget, preset: ThemePreset) -> (&'static str, Color) {
    let t = tokens(preset);
    match target {
        AdapterTarget::Auto => ("AUTO", t.warning),
        AdapterTarget::Named(name) => match classify_adapter(name) {
            AdapterKind::Wifi => ("WIFI", t.accent), AdapterKind::Ethernet => ("ETH", t.success),
            AdapterKind::Vpn => ("VPN", Color::from_rgb8(0xf9, 0x73, 0x16)), AdapterKind::Usb => ("USB", Color::from_rgb8(0x06, 0xb6, 0xd4)),
            AdapterKind::Virtual => ("VM", Color::from_rgb8(0x8b, 0x5c, 0xf6)), AdapterKind::Bluetooth => ("BT", Color::from_rgb8(0x63, 0x66, 0xf1)),
            AdapterKind::Other => ("NET", t.text_dim),
        },
    }
}

fn profile_summary(p: &NetworkProfile) -> String {
    let mut parts = Vec::new();
    if p.mode == ProfileMode::StaticIpAndDns && let Some(ip4) = p.ipv4.address {
        let cidr = p.ipv4.subnet_mask.and_then(mask_to_cidr).map_or(String::new(), |c| format!("/{c}"));
        parts.push(format!("{ip4}{cidr}"));
    }
    let enabled: Vec<_> = p.enabled_dns().collect();
    for ep in enabled.iter().take(2) {
        if ep.secondary.is_empty() { parts.push(format!("[{}] {}", ep.kind.tag(), ep.target)); }
        else { parts.push(format!("[{}] {} ({})", ep.kind.tag(), ep.target, ep.secondary)); }
    }
    if enabled.len() > 2 { parts.push(format!("+{} more", enabled.len() - 2)); }
    if parts.is_empty() { "Local Hosts / System DNS".into() } else { parts.join("  ·  ") }
}

pub fn view_profiles<'a>(props: ProfilesViewProps<'a, '_>) -> Element<'a, Message> {
    if let Some(ed) = props.editor {
        return view_editor(props.preset, ed, props.adapter_names, props.default_active, props.is_win11);
    }
    let ProfilesViewProps { preset, profiles, active_names, search, filter, latencies, benching, sort_by_ping, busy, .. } = props;
    let t = tokens(preset);

    let search_inp = text_input("Search profiles...", search).on_input(Message::SearchChanged).size(14).padding([8, 12]).style(input_style(preset, true)).width(Length::Fill);
    let toolbar = row![
        ctx_input(search_inp, ContextMenuTarget::Search),
        button(text("All").size(13)).padding([8, 11]).style(btn_style(preset, BtnTone::Chip(filter == ModeFilter::All))).on_press(Message::SetModeFilter(ModeFilter::All)),
        button(text("DNS").size(13)).padding([8, 11]).style(btn_style(preset, BtnTone::Chip(filter == ModeFilter::DnsOnly))).on_press(Message::SetModeFilter(ModeFilter::DnsOnly)),
        button(text("Static").size(13)).padding([8, 11]).style(btn_style(preset, BtnTone::Chip(filter == ModeFilter::StaticIp))).on_press(Message::SetModeFilter(ModeFilter::StaticIp)),
        button(text("+ New").size(13)).padding([8, 13]).style(btn_style(preset, BtnTone::Primary)).on_press(Message::OpenNewEditor),
    ].spacing(6).align_y(Alignment::Center);

    let q = search.trim().to_ascii_lowercase();
    let mut visible: Vec<&NetworkProfile> = profiles.iter().filter(|p| {
        let mode_ok = match filter { ModeFilter::All => true, ModeFilter::DnsOnly => p.mode == ProfileMode::DnsOnly, ModeFilter::StaticIp => p.mode == ProfileMode::StaticIpAndDns };
        mode_ok && (q.is_empty() || p.name.to_ascii_lowercase().contains(&q))
    }).collect();
    if sort_by_ping {
        visible.sort_by_key(|p| match latencies.get(&p.name) { Some(Some(ms)) => (0u8, *ms), Some(None) => (1, u32::MAX), None => (2, u32::MAX) });
    }

    let action_bar = row![
        text(format!("Showing {} of {} profiles", visible.len(), profiles.len())).size(12).color(t.text_dim), space().width(Length::Fill),
        button(text("+ Global DNS").size(12)).padding([5, 10]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::ImportGlobalPresets),
        button(text(if benching { "Benchmarking..." } else { "Benchmark All" }).size(12)).padding([5, 10]).style(btn_style(preset, BtnTone::Primary)).on_press_maybe((!benching && !profiles.is_empty()).then_some(Message::RunBenchmark)),
        button(text(if sort_by_ping { "Sort: Ping ↑" } else { "Sort: Default" }).size(12)).padding([5, 10]).style(btn_style(preset, BtnTone::Chip(sort_by_ping))).on_press(Message::ToggleSortByPing),
    ].spacing(6).align_y(Alignment::Center);

    let list = if visible.is_empty() {
        column![container(text("No profiles found. Click '+ New' or '+ Global DNS' to add profiles.").size(14).color(t.text_dim)).padding(24)]
    } else {
        visible.into_iter().fold(column![].spacing(6), |col, p| {
            let is_active = active_names.iter().any(|n| n == &p.name);
            let (tag, tag_col) = kind_badge(&p.target, preset);
            let title = if is_active { format!("★ {}", p.name) } else { p.name.clone() };
            let mut tags = row![text(title).size(14).color(if is_active { t.success } else { t.text_primary }), badge(tag, tag_col), badge(if p.mode == ProfileMode::DnsOnly { "DNS" } else { "STATIC" }, t.text_muted)].spacing(6).align_y(Alignment::Center);
            if let Some(first) = p.enabled_dns().next() && first.kind != DnsEndpointKind::Plain { tags = tags.push(badge(first.kind.tag(), t.accent)); }
            if p.use_local_engine { tags = tags.push(badge("HOSTS", t.success)); }
            if !matches!(p.auto_trigger, AutoTrigger::Manual) { tags = tags.push(badge("AUTO-SWITCH", t.warning)); }
            if let Some(res) = latencies.get(&p.name) {
                let (lbl, col_b) = match res { Some(ms) => (format!("{ms} ms"), if *ms <= 65 { t.success } else if *ms <= 130 { t.warning } else { t.danger }), None => ("Timeout".into(), t.danger) };
                tags = tags.push(badge(lbl, col_b));
            }
            let action = if is_active {
                button(text("Reset").size(12)).padding([5, 12]).style(btn_style(preset, BtnTone::Danger)).on_press_maybe((!busy).then(|| Message::RequestConfirm(ConfirmAction::ResetProfile(p.name.clone()))))
            } else {
                button(text("Apply").size(12)).padding([5, 12]).style(btn_style(preset, BtnTone::Success)).on_press_maybe((!busy).then(|| Message::ApplyProfile(p.name.clone())))
            };
            col.push(container(row![
                column![tags, text(profile_summary(p)).size(12).color(t.text_muted)].spacing(3).width(Length::Fill),
                row![button(text("Edit").size(12)).padding([5, 10]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::OpenEditEditor(p.name.clone())), button(text("Del").size(12)).padding([5, 10]).style(btn_style(preset, BtnTone::GhostDanger)).on_press_maybe((!busy).then(|| Message::RequestConfirm(ConfirmAction::DeleteProfile(p.name.clone())))), action].spacing(6).align_y(Alignment::Center),
            ].align_y(Alignment::Center)).padding([10, 12]).width(Length::Fill).style(card_style(preset, is_active)))
        })
    };
    column![toolbar, action_bar, scrollable(container(list).padding(Padding { top: 0.0, right: 10.0, bottom: 0.0, left: 0.0 })).height(Length::Fill)].spacing(10).into()
}

fn view_editor<'a>(preset: ThemePreset, ed: &'a ProfileEditorState, adapter_names: &[String], default_active: Option<String>, is_win11: bool) -> Element<'a, Message> {
    let t = tokens(preset);
    let mut adapter_opts = vec![AdapterChoice::Auto(default_active)];
    adapter_opts.extend(adapter_names.iter().map(|n| AdapterChoice::Named(n.clone())));
    let modes = vec![ModeOption(ProfileMode::DnsOnly), ModeOption(ProfileMode::StaticIpAndDns)];
    let kinds = vec![DnsKindOption(DnsEndpointKind::Plain), DnsKindOption(DnsEndpointKind::DoH), DnsKindOption(DnsEndpointKind::DoT), DnsKindOption(DnsEndpointKind::DoQ), DnsKindOption(DnsEndpointKind::Proxy)];
    let triggers = vec![TriggerKind::Manual, TriggerKind::AdapterConnect, TriggerKind::WifiSsid];
    let is_static = ed.mode == ProfileMode::StaticIpAndDns;
    let heading = ed.original_name.as_ref().map_or_else(|| "New Profile".into(), |n| format!("Edit Profile: {n}"));

    let preset_chips = GLOBAL_DNS_PRESETS
        .iter()
        .fold(row![text("Quick Add:").size(12).color(t.text_dim)].spacing(6).align_y(Alignment::Center), |r, p| {
            let short = p.name.split_whitespace().next().unwrap_or(p.name);
            r.push(button(text(short).size(12)).padding([4, 9]).style(btn_style(preset, BtnTone::Chip(false))).on_press(Message::ApplyPresetToEditor(p.id)))
        })
        .wrap();

    let trig_target: Element<'a, Message> = match ed.trigger_kind {
        TriggerKind::Manual => space().width(Length::Fill).into(),
        TriggerKind::AdapterConnect => column![text("Trigger Adapter").size(12).color(t.text_muted), pick_list(adapter_names.to_vec(), (!ed.trigger_target.is_empty()).then(|| ed.trigger_target.clone()), |s| Message::EditorChanged(EditorField::TriggerTarget, s)).placeholder("Choose adapter...").width(Length::Fill).padding([6, 10]).text_size(13).style(pick_style(preset))].spacing(3).width(Length::Fill).into(),
        TriggerKind::WifiSsid => editor_input(ed, "Wi-Fi SSID", "My_Home_WiFi", EditorField::TriggerTarget, true, preset),
    };

    let (tgt_lbl, tgt_ph, sec_lbl, sec_ph, sec_en) = match ed.new_dns_kind {
        DnsEndpointKind::Plain => ("IPv4 DNS", "1.1.1.1", "IPv6 / Alt DNS (opt)", "2606:4700:4700::1111", true),
        DnsEndpointKind::DoH => ("DoH URL", "https://cloudflare-dns.com/dns-query", "Bootstrap IP (opt)", "1.1.1.1", true),
        DnsEndpointKind::DoT | DnsEndpointKind::DoQ => ("Host:Port", "one.one.one.one:853", "Bootstrap IP (opt)", "1.1.1.1", true),
        DnsEndpointKind::Proxy => ("Proxy URL", "socks5://127.0.0.1:2080", "Upstream DNS", "https://1.1.1.1/dns-query", true),
    };

    let mut dns_rows = ed.dns_list.iter().enumerate().fold(column![].spacing(4), |col, (i, ep)| {
        let lbl = if ep.secondary.is_empty() { ep.target.clone() } else { format!("{} ({})", ep.target, ep.secondary) };
        let active_drag = ed.dragging_dns_idx == Some(i) || ed.editing_dns_idx == Some(i);
        let item_row = container(row![
            button(text("☰").size(12)).padding([2, 6]).style(btn_style(preset, BtnTone::Chip(active_drag))).on_press(Message::EditorDragStart(i)),
            checkbox(ep.enabled).on_toggle(move |v| Message::EditorToggleDns(i, v)),
            badge(ep.kind.tag(), if ep.kind == DnsEndpointKind::Plain { t.text_muted } else { t.accent }),
            text(lbl).size(12).color(if ep.enabled { t.text_primary } else { t.text_dim }).width(Length::Fill),
            button(text("Edit").size(11)).padding([2, 8]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::EditorEditDns(i)),
            button(text("✕").size(11)).padding([2, 7]).style(btn_style(preset, BtnTone::GhostDanger)).on_press(Message::EditorRemoveDns(i)),
        ].spacing(6).align_y(Alignment::Center)).padding([3, 6]).style(card_style(preset, active_drag));
        col.push(
            mouse_area(item_row)
                .on_enter(Message::EditorDragHover(i))
                .on_release(Message::EditorDragEnd),
        )
    });
    if ed.dns_list.is_empty() { dns_rows = dns_rows.push(text("No DNS endpoints added yet. Add below or click a Quick Add preset.").size(12).color(t.text_dim)); }

    let temp_prof = ed.to_profile().unwrap_or_default();
    let must_local = temp_prof.must_use_local_engine(is_win11);
    let card = |c: iced::widget::Column<'a, Message>| container(c).padding(10).width(Length::Fill).style(card_style(preset, false));

    let ed_col = column![
        card(column![
            row![editor_input(ed, "Profile Name", "e.g., Failover DoH", EditorField::Name, true, preset), column![text("Target Adapter").size(12).color(t.text_muted), pick_list(adapter_opts, Some(ed.target.clone()), Message::EditorTargetChanged).width(Length::Fill).padding([6, 10]).text_size(13).style(pick_style(preset))].spacing(3).width(Length::Fill), column![text("Mode").size(12).color(t.text_muted), pick_list(modes, Some(ModeOption(ed.mode)), |m| Message::EditorModeChanged(m.0)).width(Length::Fill).padding([6, 10]).text_size(13).style(pick_style(preset))].spacing(3).width(Length::Fill)].spacing(8),
            row![column![text("Auto-Switch Trigger").size(12).color(t.text_muted), pick_list(triggers, Some(ed.trigger_kind), Message::EditorTriggerChanged).width(Length::Fill).padding([6, 10]).text_size(13).style(pick_style(preset))].spacing(3).width(Length::Fill), trig_target].spacing(8),
        ].spacing(6)),
        card(column![
            text("DNS Chain (Ordered Failover)").size(13).color(t.text_primary),
            preset_chips,
            dns_rows,
            {
                let mut add_row = row![
                    column![text("Type").size(12).color(t.text_muted), pick_list(kinds, Some(DnsKindOption(ed.new_dns_kind)), |k| Message::EditorNewDnsKind(k.0)).width(Length::Fixed(140.0)).padding([6, 8]).text_size(12).style(pick_style(preset))].spacing(3),
                    editor_input(ed, tgt_lbl, tgt_ph, EditorField::NewDnsTarget, true, preset),
                    editor_input(ed, sec_lbl, sec_ph, EditorField::NewDnsSecondary, sec_en, preset),
                    column![text(" ").size(12), button(text(if ed.editing_dns_idx.is_some() { "Update" } else { "+ Add" }).size(12)).padding([6, 12]).style(btn_style(preset, BtnTone::Primary)).on_press(Message::EditorAddDns)].spacing(3),
                ].spacing(6).align_y(Alignment::End);
                if ed.editing_dns_idx.is_some() {
                    add_row = add_row.push(column![text(" ").size(12), button(text("Cancel").size(12)).padding([6, 10]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::EditorCancelDnsEdit)].spacing(3));
                }
                add_row
            },
            checkbox(ed.use_local_engine || must_local).label(if must_local { "Local DNS & Hosts Engine required (mixed/encrypted/failover DNS)" } else { "Route through Local DNS & Hosts Engine (enables Hosts rules)" }).on_toggle_maybe((!must_local).then_some(Message::EditorLocalEngineToggled)).text_size(12),
        ].spacing(6)),
        card(column![
            text("Static IP Configuration").size(13).color(if is_static { t.text_primary } else { t.text_dim }),
            row![editor_input(ed, "IPv4 Address", "192.168.1.50", EditorField::Ip4, is_static, preset), editor_input(ed, "Subnet Mask (/24)", "255.255.255.0", EditorField::Mask4, is_static, preset), editor_input(ed, "IPv4 Gateway", "192.168.1.1", EditorField::Gw4, is_static, preset)].spacing(8),
            row![editor_input(ed, "IPv6 Address", "2001:db8::100", EditorField::Ip6, is_static, preset), editor_input(ed, "Prefix", "64", EditorField::Prefix6, is_static, preset), editor_input(ed, "IPv6 Gateway", "fe80::1", EditorField::Gw6, is_static, preset)].spacing(8),
        ].spacing(6)),
    ].spacing(8);

    let mut footer = row![button(text("Save Profile").size(13)).padding([8, 18]).style(btn_style(preset, BtnTone::Success)).on_press(Message::SaveEditor), button(text("Cancel").size(13)).padding([8, 16]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::CloseEditor), space().width(Length::Fill)].spacing(8);
    if let Some(orig) = &ed.original_name { footer = footer.push(button(text("Delete").size(13)).padding([8, 16]).style(btn_style(preset, BtnTone::Danger)).on_press(Message::RequestConfirm(ConfirmAction::DeleteProfile(orig.clone())))); }
    column![row![text(heading).size(17).color(t.text_primary), space().width(Length::Fill), button(text("← Back").size(13)).padding([5, 12]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::CloseEditor)].align_y(Alignment::Center), scrollable(container(ed_col).padding(Padding { top: 0.0, right: 10.0, bottom: 0.0, left: 0.0 })).height(Length::Fill), footer].spacing(8).into()
}