use iced::widget::{button, column, container, pick_list, row, scrollable, space, text};
use iced::{Alignment, Element, Length};
use iced::widget::text::Wrapping;

use crate::domain::matcher::{AdapterKind, AdapterState, classify_adapter};
use crate::domain::profile::mask_to_cidr;
use crate::storage::ThemePreset;
use super::components::{badge, kv_row, section_card};
use super::messages::{AdapterChoice, ConfirmAction, EngineTelemetry, Message, NetworkSnapshotData};
use super::theme::{BtnTone, btn_style, pick_style, sidebar_style, tokens};

pub struct SidebarProps<'a, 'b> {
    pub preset: ThemePreset,
    pub ui_scale: f32,
    pub snap: &'a NetworkSnapshotData,
    pub inspected: &'a AdapterChoice,
    pub inspected_state: Option<&'a AdapterState>,
    pub active_names: &'b [String],
    pub engine: &'a EngineTelemetry,
    pub can_undo: bool,
    pub busy: bool,
}

fn format_ip6_compact(ip: std::net::Ipv6Addr, prefix: u8) -> String {
    let full = format!("{ip}/{prefix}");
    if full.len() <= 21 {
        return full;
    }
    let s = ip.to_string();
    format!("{}..{}/{prefix}", &s[..9], &s[s.len() - 6..])
}

fn kind_tag(kind: AdapterKind) -> &'static str {

    match kind {
        AdapterKind::Wifi => "WIFI",
        AdapterKind::Ethernet => "ETH",
        AdapterKind::Vpn => "VPN",
        AdapterKind::Usb => "USB",
        AdapterKind::Virtual => "VM",
        AdapterKind::Bluetooth => "BT",
        AdapterKind::Other => "NET",
    }
}

pub fn view_sidebar<'a>(props: SidebarProps<'a, '_>) -> Element<'a, Message> {
    let SidebarProps { preset, ui_scale, snap, inspected, inspected_state, active_names, engine, can_undo, busy } = props;
    let t = tokens(preset);
    let mut adapter_opts = vec![AdapterChoice::Auto(snap.default_adapter.clone())];
    adapter_opts.extend(snap.adapters.iter().map(|a| AdapterChoice::Named(a.name.clone())));

    let mut gw_opts = vec![AdapterChoice::Auto(None)];
    gw_opts.extend(snap.adapters.iter().map(|a| AdapterChoice::Named(a.name.clone())));
    let gw_sel = snap.default_metric_adapter.clone().map_or(AdapterChoice::Auto(None), AdapterChoice::Named);

    let (status_txt, status_col) = if !active_names.is_empty() {
        (format!("● {}", active_names.join(" + ")), t.success)
    } else if inspected_state.is_some_and(|s| s.dhcp_enabled && !s.dns4_static && !s.dns6_static) {
        ("● Default (DHCP)".into(), t.accent)
    } else {
        ("● Custom / Static".into(), t.warning)
    };

    let telemetry = if let Some(s) = inspected_state {
        let cidr = s.subnet_mask.and_then(mask_to_cidr).map_or(String::new(), |c| format!(" /{c}"));
        let ip4 = s.ipv4.map_or_else(|| "None".into(), |ip| format!("{ip}{cidr}"));
        let gw4 = s.gateway.map_or_else(|| "None".into(), |g| g.to_string());
        let dns4 = if s.dns4.is_empty() { if s.dhcp_enabled { "DHCP".into() } else { "None".into() } } else { s.dns4.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ") };
        let ip6 = s.ipv6.map_or_else(|| "None".into(), |ip| format_ip6_compact(ip, s.prefix6.unwrap_or(64)));
        let speed = s.link_speed_mbps.map_or_else(|| if s.is_up { "Up".into() } else { "Down".into() }, |m| format!("{m} Mbps"));
        column![
            row![text(status_txt).size(13).color(status_col).width(Length::Fill).wrapping(Wrapping::WordOrGlyph), badge(kind_tag(classify_adapter(&s.name)), t.accent)].spacing(6).align_y(Alignment::Center),
            kv_row("IPv4", ip4, t.text_primary, t.text_dim),
            kv_row("GW", gw4, t.text_muted, t.text_dim),
            kv_row("DNS", dns4, t.text_primary, t.text_dim),
            kv_row("IPv6", ip6, t.text_muted, t.text_dim),
            kv_row("Link", speed, if s.is_up { t.success } else { t.text_dim }, t.text_dim),
            if engine.running_in_app {
                kv_row("Engine", format!("{}:53 ({}q/{}h)", engine.bound_ip, engine.queries, engine.hosts_hits), t.success, t.text_dim)
            } else if engine.service.running {
                kv_row("Engine", "Windows Service Active".into(), t.success, t.text_dim)
            } else {
                kv_row("Engine", "Idle".into(), t.text_dim, t.text_dim)
            },
        ].spacing(5)
    } else {
        column![text("No adapter detected").size(13).color(t.text_dim)]
    };

    let themes = vec![ThemePreset::Obsidian, ThemePreset::Midnight, ThemePreset::Nord, ThemePreset::Daylight];
    let scales = [(0.95f32, "95%"), (1.0, "100%"), (1.08, "108%"), (1.18, "118%")];
    let scale_row = scales.into_iter().fold(row![].spacing(5), |r, (val, lbl)| {
        let active = (ui_scale - val).abs() < 0.02;
        r.push(button(text(lbl).size(11)).padding([4, 8]).width(Length::Fill).style(btn_style(preset, BtnTone::Chip(active))).on_press(Message::SetUiScale(val)))
    });
    let appearance = section_card(preset, column![
        pick_list(themes, Some(preset), Message::SetTheme).width(Length::Fill).padding([6, 10]).text_size(12).style(pick_style(preset)),
        scale_row,
    ].spacing(8));

    let role_pill: Element<'a, Message> = if snap.elevated {
        badge("ADMIN", t.success)
    } else {
        button(text("USER ↗").size(11)).padding([3, 8]).style(btn_style(preset, BtnTone::Danger)).on_press(Message::RelaunchAsAdmin).into()
    };

    let mut actions = column![
        button(text("Flush DNS Cache").size(13)).width(Length::Fill).padding([8, 12]).style(btn_style(preset, BtnTone::Subtle)).on_press_maybe((!busy).then_some(Message::RequestConfirm(ConfirmAction::FlushDns))),
        button(text("Reset Adapter to DHCP").size(13)).width(Length::Fill).padding([8, 12]).style(btn_style(preset, BtnTone::Danger)).on_press_maybe((!busy).then_some(Message::RequestConfirm(ConfirmAction::QuickResetDhcp))),
    ].spacing(7);
    if can_undo {
        actions = actions.push(button(text("Undo Last Change").size(13)).width(Length::Fill).padding([8, 12]).style(btn_style(preset, BtnTone::Primary)).on_press_maybe((!busy).then_some(Message::UndoLastChange)));
    }

    let middle = scrollable(column![
        text("INSPECTED ADAPTER").size(11).color(t.text_dim),
        row![pick_list(adapter_opts, Some(inspected.clone()), Message::SelectInspectedAdapter).width(Length::Fill).padding([7, 10]).text_size(13).style(pick_style(preset)), button(text("↻").size(14)).padding([7, 11]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::RefreshNetwork)].spacing(6),
        section_card(preset, telemetry),
        text("DEFAULT INTERNET ROUTE").size(11).color(t.text_dim),
        pick_list(gw_opts, Some(gw_sel), Message::SetDefaultInternet).width(Length::Fill).padding([7, 10]).text_size(13).style(pick_style(preset)),
        text("QUICK APPEARANCE").size(11).color(t.text_dim),
        appearance,
    ].spacing(8)).height(Length::Fill);

    container(column![
        row![text("NetShift").size(20).color(t.text_primary), space().width(Length::Fill), role_pill].align_y(Alignment::Center),
        middle,
        text("QUICK ACTIONS").size(11).color(t.text_dim),
        actions,
    ].spacing(8)).width(Length::Fixed(295.0)).height(Length::Fill).padding(14).style(sidebar_style(preset)).into()
}