use std::fs;
use std::path::PathBuf;
use std::process::Command;

use crate::platform::PlatformError;

fn sh_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

fn applescript_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn wifi_device_name() -> Option<String> {
    let out = Command::new("networksetup")
        .args(["-listallhardwareports"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut is_wifi = false;
    for line in text.lines() {
        let t = line.trim();
        if let Some(port) = t.strip_prefix("Hardware Port:") {
            let low = port.trim().to_ascii_lowercase();
            is_wifi = low.contains("wi-fi") || low.contains("airport");
        } else if is_wifi && let Some(dev) = t.strip_prefix("Device:") {
            let d = dev.trim();
            if !d.is_empty() {
                return Some(d.to_string());
            }
            is_wifi = false;
        }
    }
    None
}

pub fn current_wifi_ssid() -> Option<String> {
    let dev = wifi_device_name().unwrap_or_else(|| "en0".into());
    let out = Command::new("networksetup")
        .args(["-getairportnetwork", &dev])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.split_once("Current Wi-Fi Network:")
        .map(|(_, s)| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn open_url(url: &str) -> Result<(), PlatformError> {
    Command::new("open").arg(url).spawn()?;
    Ok(())
}

pub fn open_network_connections() -> Result<(), PlatformError> {
    open_url("x-apple.systempreferences:com.apple.Network-Settings.extension")
}

pub fn open_adapter_settings(_adapter_name: &str) -> Result<(), PlatformError> {
    open_network_connections()
}

pub fn relaunch_as_admin() -> Result<(), PlatformError> {
    let exe = std::env::current_exe()?;
    let cmd = format!(
        "{} >/dev/null 2>&1 &",
        sh_single_quote(&exe.to_string_lossy())
    );
    let script = format!(
        "do shell script \"{}\" with administrator privileges",
        applescript_escape(&cmd)
    );
    Command::new("osascript").args(["-e", &script]).spawn()?;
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
    let dir = PathBuf::from(home).join("Library/LaunchAgents");
    let plist = dir.join("dev.netforge.netshift.gui.plist");
    if enabled {
        fs::create_dir_all(&dir)?;
        let exe = std::env::current_exe()?;
        let body = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.netforge.netshift.gui</string>
  <key>ProgramArguments</key>
  <array>
    <string>{}</string>
    <string>--autostart</string>
  </array>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
"#,
            exe.display()
        );
        fs::write(plist, body)?;
    } else if plist.exists() {
        let _ = fs::remove_file(plist);
    }
    Ok(())
}

pub fn pick_save_json_file(default_name: &str) -> Option<PathBuf> {
    let script = format!(
        "POSIX path of (choose file name with prompt \"Export NetShift Backup\" default name \"{}\")",
        applescript_escape(default_name)
    );
    let out = Command::new("osascript")
        .args(["-e", &script])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!p.is_empty()).then(|| PathBuf::from(p))
}

pub fn pick_open_json_file() -> Option<PathBuf> {
    let script =
        "POSIX path of (choose file with prompt \"Restore NetShift Backup\" of type {\"json\"})";
    let out = Command::new("osascript")
        .args(["-e", script])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!p.is_empty()).then(|| PathBuf::from(p))
}
