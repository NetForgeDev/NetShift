use std::fs;
use std::path::PathBuf;
use std::process::Command;

use crate::platform::PlatformError;

pub fn current_wifi_ssid() -> Option<String> {
    if let Ok(out) = Command::new("iwgetid").arg("-r").output()
        && out.status.success()
    {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            return Some(s);
        }
    }
    let out = Command::new("nmcli")
        .args(["-t", "-f", "ACTIVE,SSID", "dev", "wifi"])
        .output()
        .ok()?;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(ssid) = line.strip_prefix("yes:")
            && !ssid.trim().is_empty()
        {
            return Some(ssid.trim().to_string());
        }
    }
    None
}

pub fn open_url(url: &str) -> Result<(), PlatformError> {
    Command::new("xdg-open").arg(url).spawn()?;
    Ok(())
}

pub fn open_network_connections() -> Result<(), PlatformError> {
    if Command::new("nm-connection-editor").spawn().is_ok() {
        return Ok(());
    }
    Command::new("gnome-control-center")
        .arg("network")
        .spawn()?;
    Ok(())
}

pub fn open_adapter_settings(_adapter_name: &str) -> Result<(), PlatformError> {
    open_network_connections()
}

pub fn relaunch_as_admin() -> Result<(), PlatformError> {
    let exe = std::env::current_exe()?;
    Command::new("pkexec").arg(exe).spawn()?;
    Ok(())
}

pub fn spawn_self(args: &[&str]) -> Result<(), PlatformError> {
    let exe = std::env::current_exe()?;
    Command::new(exe).args(args).spawn()?;
    Ok(())
}

pub fn trim_working_set() {}

pub fn supports_native_doh() -> bool {
    false
}

pub fn apply_window_icon(_window_title: &str) -> bool {
    true
}

pub fn centered_window_pos(_logical_w: f32, _logical_h: f32) -> (i32, i32) {
    (120, 80)
}

pub fn is_window_minimized(_window_title: &str) -> bool {
    false
}

pub fn is_window_foreground(_window_title: &str) -> bool {
    true
}

pub fn force_win32_repaint(_window_title: &str) {}

pub fn active_ctrl_shortcut_key() -> &'static str {
    ""
}

pub fn set_gui_autostart(enabled: bool) -> Result<(), PlatformError> {
    let Some(home) = std::env::var_os("HOME") else {
        return Ok(());
    };
    let dir = PathBuf::from(home).join(".config/autostart");
    let desktop = dir.join("netshift.desktop");
    if enabled {
        fs::create_dir_all(&dir)?;
        let exe = std::env::current_exe()?;
        let body = format!(
            "[Desktop Entry]\nType=Application\nName=NetShift\nExec=\"{}\" --autostart\nX-GNOME-Autostart-enabled=true\n",
            exe.display()
        );
        fs::write(desktop, body)?;
    } else if desktop.exists() {
        let _ = fs::remove_file(desktop);
    }
    Ok(())
}

pub fn pick_save_json_file(default_name: &str) -> Option<PathBuf> {
    if let Ok(out) = Command::new("zenity")
        .args([
            "--file-selection",
            "--save",
            "--confirm-overwrite",
            "--filename",
            default_name,
        ])
        .output()
        && out.status.success()
    {
        let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(default_name))
}

pub fn pick_open_json_file() -> Option<PathBuf> {
    if let Ok(out) = Command::new("zenity")
        .args(["--file-selection", "--file-filter=*.json"])
        .output()
        && out.status.success()
    {
        let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    None
}
