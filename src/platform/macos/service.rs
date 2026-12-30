use std::fs;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use crate::platform::PlatformError;
pub use crate::platform::ServiceStatusInfo;

pub const SERVICE_LABEL: &str = "dev.netforge.netshift";
const PLIST_PATH: &str = "/Library/LaunchDaemons/dev.netforge.netshift.plist";

pub fn query_service_status() -> ServiceStatusInfo {
    let installed = std::path::Path::new(PLIST_PATH).exists();
    let running = Command::new("launchctl")
        .args(["list", SERVICE_LABEL])
        .output()
        .is_ok_and(|o| o.status.success());
    ServiceStatusInfo { installed, running }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn install_and_start(autostart: bool) -> Result<(), PlatformError> {
    let exe = std::env::current_exe()?;
    let run_at_load = if autostart { "<true/>" } else { "<false/>" };
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{SERVICE_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{}</string>
    <string>--service</string>
  </array>
  <key>RunAtLoad</key>{run_at_load}
  <key>KeepAlive</key><true/>
</dict>
</plist>
"#,
        xml_escape(&exe.to_string_lossy())
    );
    fs::write(PLIST_PATH, plist).map_err(|_| PlatformError::ElevationRequired)?;
    let _ = Command::new("launchctl")
        .args(["bootout", "system", PLIST_PATH])
        .status();
    let st = Command::new("launchctl")
        .args(["bootstrap", "system", PLIST_PATH])
        .status()?;
    if !st.success() {
        return Err(PlatformError::CommandFailed {
            command: "launchctl bootstrap".into(),
            details: "Failed to start NetShift LaunchDaemon".into(),
        });
    }
    Ok(())
}

pub fn set_service_autostart(autostart: bool) -> Result<(), PlatformError> {
    if !std::path::Path::new(PLIST_PATH).exists() {
        return Ok(());
    }
    install_and_start(autostart)
}

pub fn stop_and_uninstall() -> Result<(), PlatformError> {
    let _ = Command::new("launchctl")
        .args(["bootout", "system", PLIST_PATH])
        .status();
    let _ = fs::remove_file(PLIST_PATH);
    Ok(())
}

pub fn run_service_dispatcher() -> Result<(), String> {
    let stop = Arc::new(AtomicBool::new(false));
    let clear = Arc::new(AtomicBool::new(false));
    crate::engine_host::run_headless_engine("service", stop, clear);
    Ok(())
}
