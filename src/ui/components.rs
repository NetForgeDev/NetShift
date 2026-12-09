use iced::widget::{button, center, column, container, opaque, row, space, text, text_input};
use iced::{Border, Color, Element, Length};

use crate::storage::ThemePreset;
use super::messages::{EditorField, Message, ProfileEditorState, ToastKind};
use super::theme::{BtnTone, btn_style, card_style, input_style, tokens};

pub fn badge<'a>(label: impl Into<String>, color: Color) -> Element<'a, Message> {
    container(text(label.into()).size(11).color(color))
        .padding([2, 8])
        .style(move |_| {
            container::Style::default()
                .background(Color::from_rgba(color.r, color.g, color.b, 0.14))
                .border(Border { color: Color::from_rgba(color.r, color.g, color.b, 0.35), width: 1.0, radius: 5.0.into() })
        })
        .into()
}

pub fn kv_row<'a>(label: &'a str, value: String, value_color: Color, label_color: Color) -> Element<'a, Message> {
    row![
        text(label).size(13).color(label_color).width(Length::Fixed(58.0)),
        text(value).size(13).color(value_color).width(Length::Fill).wrapping(text::Wrapping::WordOrGlyph),
    ]
    .spacing(8)
    .into()
}

pub fn editor_input<'a>(
    editor: &'a ProfileEditorState,
    label: &'a str,
    placeholder: &'a str,
    field: EditorField,
    enabled: bool,
    preset: ThemePreset,
) -> Element<'a, Message> {
    let t = tokens(preset);
    let valid = !enabled || editor.is_field_valid(field);
    let mut input = text_input(placeholder, editor.value(field)).size(13).padding([6, 10]).style(input_style(preset, valid));
    if enabled {
        input = input.on_input(move |v| Message::EditorChanged(field, v));
    }
    column![text(label).size(12).color(if enabled { t.text_muted } else { t.text_dim }), input].spacing(3).width(Length::Fill).into()
}

pub fn section_card<'a>(preset: ThemePreset, content: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    container(content).padding(14).width(Length::Fill).style(card_style(preset, false)).into()
}

pub fn confirm_dialog<'a>(
    preset: ThemePreset,
    title: &'a str,
    body: impl Into<String>,
    confirm_label: &'a str,
    danger: bool,
    on_confirm: Message,
    on_cancel: Message,
) -> Element<'a, Message> {
    let t = tokens(preset);
    let tone = if danger { BtnTone::Danger } else { BtnTone::Primary };
    let dialog = container(column![
        text(title).size(17).color(t.text_primary),
        text(body.into()).size(14).color(t.text_muted),
        row![
            space().width(Length::Fill),
            button(text("Cancel").size(13)).padding([8, 16]).style(btn_style(preset, BtnTone::Subtle)).on_press(on_cancel),
            button(text(confirm_label).size(13)).padding([8, 16]).style(btn_style(preset, tone)).on_press(on_confirm),
        ].spacing(10),
    ].spacing(14)).padding(20).width(Length::Fixed(420.0)).style(card_style(preset, false));

    opaque(container(center(dialog)).width(Length::Fill).height(Length::Fill).style(|_| {
        container::Style::default().background(Color::from_rgba(0.0, 0.0, 0.0, 0.65))
    }))
}

pub fn floating_toast<'a>(preset: ThemePreset, kind: ToastKind, msg: &'a str) -> Element<'a, Message> {
    let t = tokens(preset);
    let accent = match kind {
        ToastKind::Success => t.success,
        ToastKind::Warning => t.warning,
        ToastKind::Error => t.danger,
        ToastKind::Info => t.accent,
    };
    let pill = opaque(
        container(
            row![
                text("●").size(12).color(accent),
                text(msg).size(13).color(t.text_primary),
                button(text("×").size(13).color(t.text_muted)).padding([1, 6]).style(btn_style(preset, BtnTone::Subtle)).on_press(Message::DismissToast),
            ]
            .spacing(10)
            .align_y(iced::Alignment::Center),
        )
        .padding([9, 14])
        .style(move |_| {
            container::Style::default()
                .background(t.bg_elevated)
                .border(Border { color: accent, width: 1.2, radius: 20.0.into() })
        }),
    );

    container(pill)
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(iced::alignment::Horizontal::Center)
        .align_y(iced::alignment::Vertical::Bottom)
        .padding(18)
        .into()
}