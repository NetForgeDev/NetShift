use iced::theme::Palette;
use iced::widget::{button, container, pick_list, text_editor, text_input};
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
    pub primary_solid: Color,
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
    GhostDanger,
    Subtle,
    Chip(bool),
}

pub const fn tokens(preset: ThemePreset) -> ThemeTokens {
    match preset {
        ThemePreset::Obsidian => ThemeTokens {
            bg_root: Color::from_rgb8(0x09, 0x09, 0x0b), bg_sidebar: Color::from_rgb8(0x0d, 0x0d, 0x10),
            bg_card: Color::from_rgb8(0x13, 0x13, 0x17), bg_active_card: Color::from_rgb8(0x0a, 0x1f, 0x19),
            bg_elevated: Color::from_rgb8(0x1a, 0x1a, 0x20), bg_input: Color::from_rgb8(0x14, 0x14, 0x19),
            border: Color::from_rgb8(0x27, 0x27, 0x30), primary_solid: Color::from_rgb8(0x25, 0x63, 0xeb),
            accent: Color::from_rgb8(0x60, 0xa5, 0xfa), success: Color::from_rgb8(0x34, 0xd3, 0x99),
            warning: Color::from_rgb8(0xfb, 0xbf, 0x24), danger: Color::from_rgb8(0xf8, 0x71, 0x71),
            text_primary: Color::from_rgb8(0xf4, 0xf4, 0xf5), text_muted: Color::from_rgb8(0xa1, 0xa1, 0xaa),
            text_dim: Color::from_rgb8(0x78, 0x78, 0x85),
        },
        ThemePreset::Midnight => ThemeTokens {
            bg_root: Color::from_rgb8(0x0b, 0x11, 0x20), bg_sidebar: Color::from_rgb8(0x0f, 0x17, 0x2a),
            bg_card: Color::from_rgb8(0x15, 0x20, 0x36), bg_active_card: Color::from_rgb8(0x09, 0x28, 0x26),
            bg_elevated: Color::from_rgb8(0x1e, 0x29, 0x3b), bg_input: Color::from_rgb8(0x13, 0x1c, 0x30),
            border: Color::from_rgb8(0x29, 0x35, 0x48), primary_solid: Color::from_rgb8(0x02, 0x84, 0xc7),
            accent: Color::from_rgb8(0x38, 0xbd, 0xf8), success: Color::from_rgb8(0x34, 0xd3, 0x99),
            warning: Color::from_rgb8(0xfb, 0xbf, 0x24), danger: Color::from_rgb8(0xf8, 0x71, 0x71),
            text_primary: Color::from_rgb8(0xf8, 0xfa, 0xfc), text_muted: Color::from_rgb8(0x94, 0xa3, 0xb8),
            text_dim: Color::from_rgb8(0x73, 0x86, 0xa0),
        },
        ThemePreset::Nord => ThemeTokens {
            bg_root: Color::from_rgb8(0x24, 0x29, 0x33), bg_sidebar: Color::from_rgb8(0x2e, 0x34, 0x40),
            bg_card: Color::from_rgb8(0x35, 0x3c, 0x4a), bg_active_card: Color::from_rgb8(0x27, 0x3a, 0x35),
            bg_elevated: Color::from_rgb8(0x3b, 0x42, 0x52), bg_input: Color::from_rgb8(0x2e, 0x34, 0x40),
            border: Color::from_rgb8(0x4c, 0x56, 0x6a), primary_solid: Color::from_rgb8(0x5e, 0x81, 0xac),
            accent: Color::from_rgb8(0x88, 0xc0, 0xd0), success: Color::from_rgb8(0xa3, 0xbe, 0x8c),
            warning: Color::from_rgb8(0xeb, 0xcb, 0x8b), danger: Color::from_rgb8(0xd8, 0x7c, 0x82),
            text_primary: Color::from_rgb8(0xec, 0xef, 0xf4), text_muted: Color::from_rgb8(0xd8, 0xde, 0xe9),
            text_dim: Color::from_rgb8(0x9a, 0xa7, 0xbd),
        },
        ThemePreset::Daylight => ThemeTokens {
            bg_root: Color::from_rgb8(0xf1, 0xf5, 0xf9), bg_sidebar: Color::from_rgb8(0xe2, 0xe8, 0xf0),
            bg_card: Color::from_rgb8(0xff, 0xff, 0xff), bg_active_card: Color::from_rgb8(0xec, 0xfd, 0xf5),
            bg_elevated: Color::from_rgb8(0xe9, 0xef, 0xf6), bg_input: Color::from_rgb8(0xff, 0xff, 0xff),
            border: Color::from_rgb8(0xcb, 0xd5, 0xe1), primary_solid: Color::from_rgb8(0x25, 0x63, 0xeb),
            accent: Color::from_rgb8(0x1d, 0x4e, 0xd8), success: Color::from_rgb8(0x04, 0x78, 0x57),
            warning: Color::from_rgb8(0xb4, 0x53, 0x09), danger: Color::from_rgb8(0xb9, 0x1c, 0x1c),
            text_primary: Color::from_rgb8(0x0f, 0x17, 0x2a), text_muted: Color::from_rgb8(0x47, 0x55, 0x69),
            text_dim: Color::from_rgb8(0x64, 0x74, 0x8b),
        },
    }
}

pub fn netshift_theme(preset: ThemePreset) -> Theme {
    let t = tokens(preset);
    Theme::custom("NetShift", Palette { background: t.bg_root, text: t.text_primary, primary: t.primary_solid, success: t.success, warning: t.warning, danger: t.danger })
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
        let (bg, border) = if active { (t.bg_active_card, Color::from_rgba(t.success.r, t.success.g, t.success.b, 0.55)) } else { (t.bg_card, t.border) };
        container::Style::default().background(bg).border(Border { color: border, width: 1.0, radius: 8.0.into() })
    }
}

pub fn banner_style(color: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style::default().background(Color::from_rgba(color.r, color.g, color.b, 0.14)).border(Border { color: Color::from_rgba(color.r, color.g, color.b, 0.45), width: 1.0, radius: 8.0.into() })
}

pub fn btn_style(preset: ThemePreset, tone: BtnTone) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |theme, status| {
        let t = tokens(preset);
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        let (bg, fg, border) = match tone {
            BtnTone::Primary | BtnTone::Chip(true) => (
                if hovered { Color::from_rgba(t.primary_solid.r, t.primary_solid.g, t.primary_solid.b, 0.85) } else { t.primary_solid },
                Color::WHITE, t.primary_solid,
            ),
            BtnTone::Success => if hovered {
                (Color::from_rgb8(0x05, 0x96, 0x69), Color::WHITE, Color::from_rgb8(0x05, 0x96, 0x69))
            } else {
                (Color::from_rgba(t.success.r, t.success.g, t.success.b, 0.13), t.success, Color::from_rgba(t.success.r, t.success.g, t.success.b, 0.40))
            },
            BtnTone::Danger => if hovered {
                (Color::from_rgb8(0xdc, 0x26, 0x26), Color::WHITE, Color::from_rgb8(0xdc, 0x26, 0x26))
            } else {
                (Color::from_rgba(t.danger.r, t.danger.g, t.danger.b, 0.12), t.danger, Color::from_rgba(t.danger.r, t.danger.g, t.danger.b, 0.36))
            },
            BtnTone::GhostDanger => if hovered {
                (Color::from_rgba(t.danger.r, t.danger.g, t.danger.b, 0.16), t.danger, Color::from_rgba(t.danger.r, t.danger.g, t.danger.b, 0.50))
            } else {
                (t.bg_elevated, t.text_muted, t.border)
            },
            BtnTone::Subtle => (if hovered { t.border } else { t.bg_elevated }, t.text_primary, t.border),
            BtnTone::Chip(false) => (if hovered { t.bg_elevated } else { t.bg_input }, t.text_muted, t.border),
        };
        let mut style = button::primary(theme, status);
        style.background = Some(Background::Color(if status == button::Status::Disabled { t.bg_input } else { bg }));
        style.text_color = if status == button::Status::Disabled { t.text_dim } else { fg };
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
        let border = if !valid { t.danger } else if matches!(status, text_input::Status::Focused { .. }) { t.primary_solid } else { t.border };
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
        let border = if matches!(status, pick_list::Status::Opened { .. } | pick_list::Status::Hovered) { t.primary_solid } else { t.border };
        style.border = Border { color: border, width: 1.0, radius: 6.0.into() };
        style
    }
}

pub fn editor_box_style(preset: ThemePreset) -> impl Fn(&Theme, text_editor::Status) -> text_editor::Style {
    move |theme, status| {
        let t = tokens(preset);
        let mut style = text_editor::default(theme, status);
        style.background = Background::Color(t.bg_input);
        style.value = t.text_primary;
        style.placeholder = t.text_dim;
        let border = if matches!(status, text_editor::Status::Focused { .. }) { t.primary_solid } else { t.border };
        style.border = Border { color: border, width: 1.0, radius: 6.0.into() };
        style
    }
}