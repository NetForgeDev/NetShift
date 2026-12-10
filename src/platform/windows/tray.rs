use iced::futures::channel::mpsc;
use tray_icon::menu::{Menu, MenuEvent, MenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use windows::Win32::UI::WindowsAndMessaging::{DispatchMessageW, GetMessageW, MSG, TranslateMessage};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    ShowWindow,
    ResetActive,
    Quit,
}

fn make_icon() -> Option<Icon> {
    let rgba = crate::ui::icon::render_rgba(16);
    Icon::from_rgba(rgba, 16, 16).ok()
}

pub fn spawn_tray_thread(tx: mpsc::Sender<TrayCommand>) {
    std::thread::spawn(move || {
        let menu = Menu::new();
        let show = MenuItem::with_id("show", "Show NetShift", true, None);
        let reset = MenuItem::with_id("reset", "Reset Active to DHCP", true, None);
        let quit = MenuItem::with_id("quit", "Exit NetShift", true, None);
        let _ = menu.append_items(&[&show, &reset, &quit]);

        let mut builder = TrayIconBuilder::new().with_menu(Box::new(menu)).with_tooltip("NetShift — Local DNS Active");
        if let Some(icon) = make_icon() { builder = builder.with_icon(icon); }
        let Ok(_tray) = builder.build() else { return; };

        let tx_menu = tx.clone();
        MenuEvent::set_event_handler(Some(move |ev: MenuEvent| {
            let cmd = match ev.id.0.as_str() {
                "show" => Some(TrayCommand::ShowWindow),
                "reset" => Some(TrayCommand::ResetActive),
                "quit" => Some(TrayCommand::Quit),
                _ => None,
            };
            if let Some(c) = cmd { let _ = tx_menu.clone().try_send(c); }
        }));

        TrayIconEvent::set_event_handler(Some(move |ev: TrayIconEvent| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                let _ = tx.clone().try_send(TrayCommand::ShowWindow);
            }
        }));

        let mut msg = MSG::default();
        unsafe {
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    });
}