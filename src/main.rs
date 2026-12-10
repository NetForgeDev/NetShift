#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::ExitCode;

#[cfg(windows)]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    if let Ok(exe) = std::env::current_exe() {
        let old = exe.with_extension("exe.old");
        if old.exists() {
            let _ = std::fs::remove_file(old);
        }
    }
    use netshift::domain::matcher::resolve_target_adapter;
    use netshift::platform::NetworkBackend;
    use netshift::platform::windows::WindowsBackend;
    use netshift::storage::{default_config_path, load_store};

    let args: Vec<String> = std::env::args().skip(1).collect();
    let backend = WindowsBackend;
    match args.first().map(String::as_str) {
        None => {
            netshift::app::run_gui()?;
        }
        Some("--autostart") => {
            netshift::app::run_gui_autostart()?;
        }
        Some("--service") => {
            netshift::platform::windows::service::run_service_dispatcher()?;
        }
        Some("status") => {
            let def = backend.default_active_adapter()?.unwrap_or_else(|| "None".into());
            println!("Elevated: {} | Default adapter: {def}", backend.is_elevated());
            for a in backend.list_adapters()? {
                println!(
                    "- {} [{}] up={} dhcp={} ip4={:?} gw={:?} dns4={:?} metric={:?}(auto={})",
                    a.name,
                    if a.is_up { "UP" } else { "DOWN" },
                    a.is_up, a.dhcp_enabled, a.ipv4, a.gateway, a.dns4, a.metric, a.automatic_metric
                );
            }
        }
        Some("apply") => {
            let name = args.get(1).ok_or("Usage: netshift apply <profile-name>")?;
            let store = load_store(&default_config_path())?;
            let profile = store.profiles.iter().find(|p| p.name.eq_ignore_ascii_case(name))
                .ok_or_else(|| format!("Profile '{name}' not found"))?;
            let def = backend.default_active_adapter()?;
            let target = resolve_target_adapter(&profile.target, def.as_deref())
                .ok_or("No active adapter resolved")?;
            backend.apply_profile(profile, target, false)?;
            println!("Applied '{}' to '{target}'.", profile.name);
        }
        Some("reset") => {
            let adp = args.get(1).ok_or("Usage: netshift reset <adapter-name>")?;
            backend.reset_adapter(adp, true, true)?;
            println!("Reset '{adp}' to DHCP.");
        }
        Some("flush-dns") => {
            backend.flush_dns_cache()?;
            println!("Windows DNS resolver cache flushed.");
        }
        Some(other) => return Err(format!("Unknown command '{other}'. Try: status | apply <name> | reset <adapter> | flush-dns").into()),
    }
    Ok(())
}

fn main() -> ExitCode {
    #[cfg(windows)]
    if let Err(err) = run() {
        eprintln!("Error: {err}");
        return ExitCode::FAILURE;
    }
    #[cfg(not(windows))]
    eprintln!("NetShift requires Windows.");
    ExitCode::SUCCESS
}