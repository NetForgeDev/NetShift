use iced::theme::Palette;
use iced::widget::{button, container, pick_list, text_input};
use iced::{Background, Border, Color, Theme};

use crate::storage::ThemePreset;

#[derive(Debug, Clone, Copy)]
pub struct ThemeTokens {
    pub bg_root: Color,
    pub bg_sidebar: Color,
    pub bg_card: Color,
    pub bg_active_card: Color,
    pub bg_elevated: Color,
    pub bg_input: Color,
    pub border: Color,
    pub accent: Color,
    pub success: Color,
    pub warning: Color,
    pub danger: Color,
    pub text_primary: Color,
    pub text_muted: Color,
    pub text_dim: Color,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtnTone {
    Primary,
    Success,
    Danger,
    Subtle,
    Chip(bool),
}

pub const fn tokens(preset: ThemePreset) -> ThemeTokens {
    match preset {
        ThemePreset::Obsidian => ThemeTokens {
            bg_root: Color::from_rgb8(0x09, 0x09, 0x0b), bg_sidebar: Color::from_rgb8(0x0e, 0x0e, 0x11),
            bg_card: Color::from_rgb8(0x13, 0x13, 0x17), bg_active_card: Color::from_rgb8(0x06, 0x23, 0x1c),
            bg_elevated: Color::from_rgb8(0x1b, 0x1b, 0x21), bg_input: Color::from_rgb8(0x18, 0x18, 0x1d),
            border: Color::from_rgb8(0x27, 0x27, 0x2f), accent: Color::from_rgb8(0x3b, 0x82, 0xf6),
            success: Color::from_rgb8(0x10, 0xb9, 0x81), warning: Color::from_rgb8(0xf5, 0x9e, 0x0b),
            danger: Color::from_rgb8(0xef, 0x44, 0x44), text_primary: Color::from_rgb8(0xf4, 0xf4, 0xf5),
            text_muted: Color::from_rgb8(0xb4, 0xb4, 0xbc), text_dim: Color::from_rgb8(0x88, 0x88, 0x94),
        },
        ThemePreset::Midnight => ThemeTokens {
            bg_root: Color::from_rgb8(0x0b, 0x11, 0x20), bg_sidebar: Color::from_rgb8(0x0f, 0x17, 0x2a),
            bg_card: Color::from_rgb8(0x15, 0x20, 0x36), bg_active_card: Color::from_rgb8(0x06, 0x2c, 0x2b),
            bg_elevated: Color::from_rgb8(0x1e, 0x29, 0x3b), bg_input: Color::from_rgb8(0x16, 0x21, 0x36),
            border: Color::from_rgb8(0x29, 0x35, 0x48), accent: Color::from_rgb8(0x02, 0x84, 0xc7),
            success: Color::from_rgb8(0x10, 0xb9, 0x81), warning: Color::from_rgb8(0xf5, 0x9e, 0x0b),
            danger: Color::from_rgb8(0xef, 0x44, 0x44), text_primary: Color::from_rgb8(0xf8, 0xfa, 0xfc),
            text_muted: Color::from_rgb8(0xa8, 0xb8, 0xcc), text_dim: Color::from_rgb8(0x7d, 0x90, 0xa8),
        },
        ThemePreset::Nord => ThemeTokens {
            bg_root: Color::from_rgb8(0x24, 0x29, 0x33), bg_sidebar: Color::from_rgb8(0x2e, 0x34, 0x40),
            bg_card: Color::from_rgb8(0x35, 0x3c, 0x4a), bg_active_card: Color::from_rgb8(0x23, 0x3b, 0x36),
            bg_elevated: Color::from_rgb8(0x3b, 0x42, 0x52), bg_input: Color::from_rgb8(0x2e, 0x34, 0x40),
            border: Color::from_rgb8(0x4c, 0x56, 0x6a), accent: Color::from_rgb8(0x5e, 0x81, 0xac),
            success: Color::from_rgb8(0x2e, 0x8b, 0x57), warning: Color::from_rgb8(0xd0, 0x87, 0x70),
            danger: Color::from_rgb8(0xbf, 0x61, 0x6a), text_primary: Color::from_rgb8(0xec, 0xef, 0xf4),
            text_muted: Color::from_rgb8(0xd8, 0xde, 0xe9), text_dim: Color::from_rgb8(0x9a, 0xa7, 0xbd),
        },
        ThemePreset::Daylight => ThemeTokens {
            bg_root: Color::from_rgb8(0xf1, 0xf5, 0xf9), bg_sidebar: Color::from_rgb8(0xe2, 0xe8, 0xf0),
            bg_card: Color::from_rgb8(0xff, 0xff, 0xff), bg_active_card: Color::from_rgb8(0xec, 0xfd, 0xf5),
            bg_elevated: Color::from_rgb8(0xe2, 0xe8, 0xf0), bg_input: Color::from_rgb8(0xff, 0xff, 0xff),
            border: Color::from_rgb8(0xcb, 0xd5, 0xe1), accent: Color::from_rgb8(0x25, 0x63, 0xeb),
            success: Color::from_rgb8(0x05, 0x96, 0x69), warning: Color::from_rgb8(0xd9, 0x77, 0x06),
            danger: Color::from_rgb8(0xdc, 0x26, 0x26), text_primary: Color::from_rgb8(0x0f, 0x17, 0x2a),
            text_muted: Color::from_rgb8(0x47, 0x55, 0x69), text_dim: Color::from_rgb8(0x64, 0x74, 0x8b),
        },
    }
}

pub fn netshift_theme(preset: ThemePreset) -> Theme {
    let t = tokens(preset);
    Theme::custom(
        "NetShift",
        Palette { background: t.bg_root, text: t.text_primary, primary: t.accent, success: t.success, warning: t.warning, danger: t.danger },
    )
}

pub fn sidebar_style(preset: ThemePreset) -> impl Fn(&Theme) -> container::Style {
    move |_| {
        let t = tokens(preset);
        container::Style::default().background(t.bg_sidebar).border(Border { color: t.border, width: 1.0, radius: 0.0.into() })
    }
}

pub fn card_style(preset: ThemePreset, active: bool) -> impl Fn(&Theme) -> container::Style {
    move |_| {
        let t = tokens(preset);
        let (bg, border) = if active { (t.bg_active_card, t.success) } else { (t.bg_card, t.border) };
        container::Style::default().background(bg).border(Border { color: border, width: 1.0, radius: 8.0.into() })
    }
}

pub fn banner_style(color: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style::default().background(Color::from_rgba(color.r, color.g, color.b, 0.16)).border(Border { color, width: 1.0, radius: 8.0.into() })
}

pub fn btn_style(preset: ThemePreset, tone: BtnTone) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |theme, status| {
        let t = tokens(preset);
        let (bg, text_color, border) = match tone {
            BtnTone::Primary => (t.accent, Color::WHITE, t.accent),
            BtnTone::Success => (t.success, Color::WHITE, t.success),
            BtnTone::Danger => (t.danger, Color::WHITE, t.danger),
            BtnTone::Subtle => (t.bg_elevated, t.text_primary, t.border),
            BtnTone::Chip(true) => (t.accent, Color::WHITE, t.accent),
            BtnTone::Chip(false) => (t.bg_input, t.text_muted, t.border),
        };
        let eff_bg = match status {
            button::Status::Hovered | button::Status::Pressed => Color::from_rgba(bg.r, bg.g, bg.b, 0.85),
            button::Status::Disabled => t.bg_input,
            button::Status::Active => bg,
        };
        let mut style = button::primary(theme, status);
        style.background = Some(Background::Color(eff_bg));
        style.text_color = if status == button::Status::Disabled { t.text_dim } else { text_color };
        style.border = Border { color: border, width: 1.0, radius: 6.0.into() };
        style
    }
}

pub fn input_style(preset: ThemePreset, valid: bool) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |theme, status| {
        let t = tokens(preset);
        let mut style = text_input::default(theme, status);
        style.background = Background::Color(t.bg_input);
        style.value = t.text_primary;
        style.placeholder = t.text_dim;
        let border = if !valid { t.danger } else if matches!(status, text_input::Status::Focused { .. }) { t.accent } else { t.border };
        style.border = Border { color: border, width: 1.0, radius: 6.0.into() };
        style
    }
}

pub fn pick_style(preset: ThemePreset) -> impl Fn(&Theme, pick_list::Status) -> pick_list::Style {
    move |theme, status| {
        let t = tokens(preset);
        let mut style = pick_list::default(theme, status);
        style.background = Background::Color(t.bg_input);
        style.text_color = t.text_primary;
        style.placeholder_color = t.text_dim;
        let border = if matches!(status, pick_list::Status::Opened { .. } | pick_list::Status::Hovered) { t.accent } else { t.border };
        style.border = Border { color: border, width: 1.0, radius: 6.0.into() };
        style
    }
}