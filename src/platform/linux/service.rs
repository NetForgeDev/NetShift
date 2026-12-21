use std::fs;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use crate::platform::PlatformError;
pub use crate::platform::ServiceStatusInfo;

pub const SERVICE_NAME: &str = "netshift-dns.service";
const UNIT_PATH: &str = "/etc/systemd/system/netshift-dns.service";

pub fn query_service_status() -> ServiceStatusInfo {
    let installed = std::path::Path::new(UNIT_PATH).exists();
    let running = Command::new("systemctl")
        .args(["is-active", "--quiet", SERVICE_NAME])
        .status()
        .is_ok_and(|s| s.success());
    ServiceStatusInfo { installed, running }
}

pub fn install_and_start(autostart: bool) -> Result<(), PlatformError> {
    let exe = std::env::current_exe()?;
    let unit = format!(
        "[Unit]\nDescription=NetShift Local Encrypted DNS & Split-DNS Engine\nAfter=network-online.target\n\n[Service]\nType=simple\nExecStart=\"{}\" --service\nRestart=on-failure\nRestartSec=2\n\n[Install]\nWantedBy=multi-user.target\n",
        exe.display()
    );
    fs::write(UNIT_PATH, unit).map_err(|_| PlatformError::ElevationRequired)?;
    let _ = Command::new("systemctl").args(["daemon-reload"]).status();
    if autostart {
        let _ = Command::new("systemctl")
            .args(["enable", SERVICE_NAME])
            .status();
    }
    let st = Command::new("systemctl")
        .args(["restart", SERVICE_NAME])
        .status()?;
    if !st.success() {
        return Err(PlatformError::CommandFailed {
            command: "systemctl restart".into(),
            details: "Failed to start netshift-dns.service".into(),
        });
    }
    Ok(())
}

pub fn set_service_autostart(autostart: bool) -> Result<(), PlatformError> {
    if !std::path::Path::new(UNIT_PATH).exists() {
        return Ok(());
    }
    let cmd = if autostart { "enable" } else { "disable" };
    let _ = Command::new("systemctl").args([cmd, SERVICE_NAME]).status();
    Ok(())
}

pub fn stop_and_uninstall() -> Result<(), PlatformError> {
    let _ = Command::new("systemctl")
        .args(["disable", "--now", SERVICE_NAME])
        .status();
    let _ = fs::remove_file(UNIT_PATH);
    let _ = Command::new("systemctl").args(["daemon-reload"]).status();
    Ok(())
}

pub fn run_service_dispatcher() -> Result<(), String> {
    let stop = Arc::new(AtomicBool::new(false));
    let clear = Arc::new(AtomicBool::new(false));
    crate::engine_host::run_headless_engine("service", stop, clear);
    Ok(())
}
