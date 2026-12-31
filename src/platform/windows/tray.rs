use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use windows::Win32::Foundation::{LPARAM, WPARAM};
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, GetMessageW, MSG, PostQuitMessage, PostThreadMessageW, TranslateMessage,
    WM_ENDSESSION, WM_QUERYENDSESSION, WM_QUIT,
};

static TRAY_THREAD_ID: AtomicU32 = AtomicU32::new(0);

pub fn wake_and_quit_tray() {
    let tid = TRAY_THREAD_ID.load(Ordering::Relaxed);
    if tid != 0 {
        let _ = unsafe { PostThreadMessageW(tid, WM_QUIT, WPARAM(0), LPARAM(0)) };
    }
}

const WM_APP_SYNC: u32 = 0x8001;

pub fn notify_tray_sync() {
    let tid = TRAY_THREAD_ID.load(Ordering::Relaxed);
    if tid != 0 {
        let _ = unsafe { PostThreadMessageW(tid, WM_APP_SYNC, WPARAM(0), LPARAM(0)) };
    }
}

use super::{extras, ipc};
use crate::storage::{ProfileStore, default_config_path, load_store};

fn make_icon() -> Option<Icon> {
    let rgba = crate::ui::icon::render_rgba(16);
    Icon::from_rgba(rgba, 16, 16).ok()
}

fn build_tray_menu(store: &ProfileStore, active_name: &str) -> (Menu, Vec<(String, String)>) {
    let menu = Menu::new();
    let open = MenuItem::with_id("open", "Open NetShift", true, None);
    let _ = menu.append(&open);
    let _ = menu.append(&PredefinedMenuItem::separator());

    let switch_sub = Submenu::new("Quick Switch Profile", true);
    let mut profile_ids: Vec<(String, String)> = Vec::new();
    for (idx, prof) in store.profiles.iter().enumerate() {
        let id = format!("prof:{idx}");
        let is_active = prof.name == active_name;
        let item = CheckMenuItem::with_id(&id, &prof.name, true, is_active, None);
        let _ = switch_sub.append(&item);
        profile_ids.push((id, prof.name.clone()));
    }
    if !profile_ids.is_empty() {
        let _ = menu.append(&switch_sub);
        let _ = menu.append(&PredefinedMenuItem::separator());
    }

    let flush = MenuItem::with_id("flush", "Flush DNS Cache", true, None);
    let reset = MenuItem::with_id("reset", "Reset Active to DHCP", true, None);
    let win_adp = MenuItem::with_id("win_adp", "Adapter Settings (Windows)", true, None);
    let win_ncpa = MenuItem::with_id("win_ncpa", "Network Connections (ncpa.cpl)", true, None);
    let quit = MenuItem::with_id("quit", "Exit NetShift", true, None);
    let _ = menu.append_items(&[
        &flush,
        &reset,
        &PredefinedMenuItem::separator(),
        &win_adp,
        &win_ncpa,
        &PredefinedMenuItem::separator(),
        &quit,
    ]);
    (menu, profile_ids)
}

pub fn run_tray_ui_loop(stop: Arc<AtomicBool>) {
    TRAY_THREAD_ID.store(unsafe { GetCurrentThreadId() }, Ordering::Relaxed);
    let store = load_store(&default_config_path()).unwrap_or_default();
    let active_name = store.active_local_profile.clone().unwrap_or_default();
    let (menu, init_ids) = build_tray_menu(&store, &active_name);
    let profile_ids = Arc::new(Mutex::new(init_ids));

    let format_tooltip = |name: &str| {
        if name.is_empty() {
            "NetShift — Local DNS Engine Active".to_string()
        } else {
            format!("NetShift — {name}")
        }
    };
    let mut builder = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .with_tooltip(format_tooltip(&active_name));
    if let Some(icon) = make_icon() {
        builder = builder.with_icon(icon);
    }
    let Ok(tray) = builder.build() else {
        return;
    };

    let stop_menu = stop.clone();
    let profile_ids_menu = profile_ids.clone();
    MenuEvent::set_event_handler(Some(move |ev: MenuEvent| {
        let id = ev.id.0.as_str();
        match id {
            "open" => {
                let _ = extras::spawn_self(&[]);
            }
            "flush" => {
                let _ = ipc::send_request(&ipc::IpcRequest::FlushDns);
            }
            "win_adp" => {
                let cfg = load_store(&default_config_path()).unwrap_or_default();
                let adp = cfg
                    .active_local_adapter
                    .or_else(|| super::inspect::default_active_adapter().ok().flatten())
                    .unwrap_or_default();
                let _ = extras::open_adapter_settings(&adp);
            }
            "win_ncpa" => {
                let _ = extras::open_network_connections();
            }
            "reset" => {
                let cfg = load_store(&default_config_path()).unwrap_or_default();
                if let Some(adp) = cfg
                    .active_local_adapter
                    .or_else(|| super::inspect::default_active_adapter().ok().flatten())
                {
                    let _ = ipc::send_request(&ipc::IpcRequest::ResetAdapter {
                        adapter: adp,
                        reset_ip: true,
                        reset_dns: true,
                    });
                }
            }
            "quit" => {
                stop_menu.store(true, Ordering::Relaxed);
                let _ = ipc::send_request(&ipc::IpcRequest::Shutdown);
                unsafe { PostQuitMessage(0) };
            }
            other => {
                let target = profile_ids_menu.lock().ok().and_then(|list| {
                    list.iter()
                        .find(|(k, _)| k == other)
                        .map(|(_, n)| n.clone())
                });
                if let Some(name) = target {
                    let _ = ipc::send_request(&ipc::IpcRequest::ApplyProfile { name });
                }
            }
        }
    }));

    TrayIconEvent::set_event_handler(Some(move |ev: TrayIconEvent| {
        if let TrayIconEvent::Click {
            button: MouseButton::Left,
            button_state: MouseButtonState::Up,
            ..
        } = ev
        {
            let _ = extras::spawn_self(&[]);
        }
    }));

    let mut msg = MSG::default();
    unsafe {
        while !stop.load(Ordering::Relaxed) && GetMessageW(&mut msg, None, 0, 0).as_bool() {
            if msg.message == WM_QUERYENDSESSION || msg.message == WM_ENDSESSION {
                stop.store(true, Ordering::Relaxed);
                let _ = ipc::send_request(&ipc::IpcRequest::Shutdown);
                break;
            }
            if msg.message == WM_APP_SYNC {
                let fresh = load_store(&default_config_path()).unwrap_or_default();
                let latest_active = fresh.active_local_profile.clone().unwrap_or_default();
                let (new_menu, new_ids) = build_tray_menu(&fresh, &latest_active);
                if let Ok(mut guard) = profile_ids.lock() {
                    *guard = new_ids;
                }
                tray.set_menu(Some(Box::new(new_menu)));
                let _ = tray.set_tooltip(Some(format_tooltip(&latest_active)));
                continue;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    TRAY_THREAD_ID.store(0, Ordering::Relaxed);
}
