use std::fs;
use std::io::Read;
use std::process::Command;

use serde::Deserialize;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REPO_URL: &str = "https://github.com/NetForgeDev/NetShift";
const REPO_API: &str = "https://api.github.com/repos/NetForgeDev/NetShift/releases/latest";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub version: String,
    pub download_url: Option<String>,
    pub html_url: String,
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
}

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

fn parse_semver(raw: &str) -> (u64, u64, u64) {
    let clean = raw.trim().trim_start_matches(['v', 'V']);
    let mut parts = clean.split('.').filter_map(|p| p.split('-').next()?.parse::<u64>().ok());
    (parts.next().unwrap_or(0), parts.next().unwrap_or(0), parts.next().unwrap_or(0))
}

pub fn check_latest_release() -> Result<Option<ReleaseInfo>, String> {
    let res = ureq::get(REPO_API)
        .header("User-Agent", "NetShift-Updater")
        .header("Accept", "application/vnd.github+json")
        .call();

    let mut response = match res {
        Ok(r) => r,
        Err(ureq::Error::StatusCode(404)) => return Err("No published releases found on GitHub yet.".into()),
        Err(e) => return Err(format!("Update check failed: {e}")),
    };

    let gh: GhRelease = response.body_mut().read_json().map_err(|e| format!("Invalid release JSON: {e}"))?;
    if parse_semver(&gh.tag_name) <= parse_semver(CURRENT_VERSION) {
        return Ok(None);
    }
    let portable = crate::storage::is_portable_mode();
    let exe_assets: Vec<_> = gh.assets.into_iter().filter(|a| a.name.to_ascii_lowercase().ends_with(".exe")).collect();
    let preferred = if portable {
        exe_assets.iter().find(|a| !a.name.to_ascii_lowercase().contains("setup"))
    } else {
        exe_assets.iter().find(|a| a.name.to_ascii_lowercase().contains("setup")).or_else(|| exe_assets.first())
    };
    let download_url = preferred.map(|a| a.browser_download_url.clone());

    Ok(Some(ReleaseInfo {
        version: gh.tag_name.trim_start_matches(['v', 'V']).to_string(),
        download_url,
        html_url: gh.html_url,
    }))
}

pub fn download_and_apply_update(download_url: &str) -> Result<(), String> {
    let mut res = ureq::get(download_url)
        .header("User-Agent", "NetShift-Updater")
        .call()
        .map_err(|e| format!("Download failed: {e}"))?;

    let mut bytes = Vec::new();
    res.body_mut().as_reader().take(64 * 1024 * 1024).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() < 2 || &bytes[0..2] != b"MZ" {
        return Err("Downloaded file is not a valid Windows executable.".into());
    }

    if download_url.to_ascii_lowercase().contains("setup") {
        let installer = std::env::temp_dir().join("NetShift-Setup.exe");
        fs::write(&installer, &bytes).map_err(|e| e.to_string())?;
        Command::new(&installer).arg("/S").spawn().map_err(|e| e.to_string())?;
        return Ok(());
    }

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let new_path = exe.with_extension("exe.new");
    let old_path = exe.with_extension("exe.old");
    fs::write(&new_path, &bytes).map_err(|e| e.to_string())?;
    let _ = fs::remove_file(&old_path);
    fs::rename(&exe, &old_path).map_err(|e| e.to_string())?;
    if let Err(err) = fs::rename(&new_path, &exe) {
        let _ = fs::rename(&old_path, &exe);
        return Err(err.to_string());
    }
    Command::new(&exe).spawn().map_err(|e| e.to_string())?;
    Ok(())
}