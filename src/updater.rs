use std::fs;
use std::io::Read;
use std::process::Command;
use std::time::Duration;

use netshift_core::ureq;
use serde::Deserialize;
use sha2::{Digest, Sha256};

pub use crate::storage::{build_http_agent, parse_semver};

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REPO_URL: &str = "https://github.com/NetForgeDev/NetShift";
const REPO_API: &str = "https://api.github.com/repos/NetForgeDev/NetShift/releases/latest";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub version: String,
    pub asset_name: String,
    pub download_url: Option<String>,
    pub checksums_url: Option<String>,
    pub html_url: String,
    pub notes: String,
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
    body: String,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn find_expected_sha256(sums_text: &str, asset_name: &str) -> Option<String> {
    for line in sums_text.lines() {
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else { continue };
        let Some(file) = parts.next() else { continue };
        let clean_file = file.trim_start_matches('*');
        if clean_file.eq_ignore_ascii_case(asset_name) && hash.len() == 64 {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

pub fn check_latest_release(proxy_url: Option<&str>) -> Result<Option<ReleaseInfo>, String> {
    let agent = build_http_agent(proxy_url, 15)?;
    let res = agent
        .get(REPO_API)
        .header("User-Agent", "NetShift-Updater")
        .header("Accept", "application/vnd.github+json")
        .call();

    let mut response = match res {
        Ok(r) => r,
        Err(ureq::Error::StatusCode(404)) => {
            return Err("No published releases found on GitHub yet.".into());
        }
        Err(e) => return Err(format!("Update check failed: {e}")),
    };

    let gh: GhRelease = response
        .body_mut()
        .read_json()
        .map_err(|e| format!("Invalid release JSON: {e}"))?;
    if parse_semver(&gh.tag_name) <= parse_semver(CURRENT_VERSION) {
        return Ok(None);
    }

    let portable = crate::storage::is_portable_mode();
    let checksums_url = gh
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
        .map(|a| a.browser_download_url.clone());

    let preferred = if cfg!(windows) {
        if portable {
            gh.assets
                .iter()
                .find(|a| {
                    let n = a.name.to_ascii_lowercase();
                    n.contains("portable") && n.ends_with(".zip")
                })
                .or_else(|| {
                    gh.assets.iter().find(|a| {
                        let n = a.name.to_ascii_lowercase();
                        n.ends_with(".exe") && !n.contains("setup")
                    })
                })
        } else {
            gh.assets.iter().find(|a| {
                let n = a.name.to_ascii_lowercase();
                n.contains("setup") && n.ends_with(".exe")
            })
        }
    } else if cfg!(target_os = "linux") {
        let arch = if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "x86_64"
        };
        gh.assets.iter().find(|a| {
            let n = a.name.to_ascii_lowercase();
            n.contains("linux") && n.contains(arch) && n.ends_with(".tar.gz")
        })
    } else if cfg!(target_os = "macos") {
        let arch = if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "x86_64"
        };
        gh.assets.iter().find(|a| {
            let n = a.name.to_ascii_lowercase();
            n.contains("macos")
                && (n.contains(arch) || n.contains("universal"))
                && n.ends_with(".tar.gz")
        })
    } else {
        None
    };

    Ok(Some(ReleaseInfo {
        version: gh.tag_name.trim_start_matches(['v', 'V']).to_string(),
        asset_name: preferred.map_or_else(String::new, |a| a.name.clone()),
        download_url: preferred.map(|a| a.browser_download_url.clone()),
        checksums_url,
        html_url: gh.html_url,
        notes: gh.body,
    }))
}

pub fn download_and_apply_update(
    info: &ReleaseInfo,
    proxy_url: Option<&str>,
) -> Result<(), String> {
    let download_url = info
        .download_url
        .as_deref()
        .ok_or("No downloadable release package found for this platform.")?;

    let agent = build_http_agent(proxy_url, 120)?;
    let mut res = agent
        .get(download_url)
        .header("User-Agent", "NetShift-Updater")
        .call()
        .map_err(|e| format!("Download failed: {e}"))?;

    let mut bytes = Vec::new();
    res.body_mut()
        .as_reader()
        .take(64 * 1024 * 1024)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;

    // Fail-closed SHA-256 verification BEFORE touching or executing anything
    let sums_url = info
        .checksums_url
        .as_deref()
        .ok_or("Release is missing SHA256SUMS.txt — update aborted for safety.")?;
    if info.asset_name.is_empty() {
        return Err("Missing release asset name — cannot verify SHA-256 checksum.".into());
    }
    let mut sres = agent
        .get(sums_url)
        .header("User-Agent", "NetShift-Updater")
        .call()
        .map_err(|e| format!("Failed to fetch SHA256SUMS.txt: {e}"))?;
    let sums_text = sres
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("Invalid SHA256SUMS.txt: {e}"))?;
    let expected = find_expected_sha256(&sums_text, &info.asset_name).ok_or_else(|| {
        format!(
            "SHA-256 entry for '{}' not found in SHA256SUMS.txt.",
            info.asset_name
        )
    })?;
    let actual = sha256_hex(&bytes);
    if actual != expected {
        return Err(format!(
            "SHA-256 verification failed! Expected {expected}, got {actual}"
        ));
    }

    let low_url = download_url.to_ascii_lowercase();
    if cfg!(windows) && low_url.contains("setup") {
        if bytes.len() < 2 || &bytes[0..2] != b"MZ" {
            return Err("Downloaded installer is not a valid Windows executable.".into());
        }
        let tmp_dir = std::env::temp_dir().join(format!("netshift-setup-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;
        let installer = tmp_dir.join("NetShift-Setup.exe");
        fs::write(&installer, &bytes).map_err(|e| e.to_string())?;
        Command::new(&installer)
            .arg("/S")
            .spawn()
            .map_err(|e| e.to_string())?;
        return Ok(());
    }

    let bin_name = if cfg!(windows) {
        "NetShift.exe"
    } else {
        "NetShift"
    };
    let tar_cmd = if cfg!(windows) { "tar.exe" } else { "tar" };
    let is_archive = low_url.ends_with(".zip") || low_url.ends_with(".tar.gz");
    let exe_bytes = if is_archive {
        let tmp_dir = std::env::temp_dir().join(format!("netshift-upd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;
        let arc_path = tmp_dir.join(if low_url.ends_with(".zip") {
            "update.zip"
        } else {
            "update.tar.gz"
        });
        fs::write(&arc_path, &bytes).map_err(|e| e.to_string())?;
        let status = Command::new(tar_cmd)
            .args([
                "-xf",
                &arc_path.to_string_lossy(),
                "-C",
                &tmp_dir.to_string_lossy(),
                bin_name,
            ])
            .status()
            .map_err(|e| format!("Failed to extract update archive: {e}"))?;
        if !status.success() {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(format!("Failed to extract {bin_name} from update archive."));
        }
        let extracted = fs::read(tmp_dir.join(bin_name)).map_err(|e| e.to_string())?;
        let _ = fs::remove_dir_all(&tmp_dir);
        extracted
    } else {
        bytes
    };

    if cfg!(windows) && (exe_bytes.len() < 2 || &exe_bytes[0..2] != b"MZ") {
        return Err("Extracted binary is not a valid Windows executable.".into());
    }

    // Release any running background worker cleanly before swapping the executable
    let _ = crate::platform::os::ipc::send_request(
        &crate::platform::ipc_proto::IpcRequest::HandoffStop,
    );
    std::thread::sleep(Duration::from_millis(250));

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let new_path = exe.with_extension("new");
    let old_path = exe.with_extension("old");
    fs::write(&new_path, &exe_bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&new_path, fs::Permissions::from_mode(0o755));
    }
    let _ = fs::remove_file(&old_path);
    fs::rename(&exe, &old_path).map_err(|e| e.to_string())?;
    if let Err(err) = fs::rename(&new_path, &exe) {
        let _ = fs::rename(&old_path, &exe);
        return Err(err.to_string());
    }
    Command::new(&exe).spawn().map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_manifest_lookup_handles_binary_prefix_and_case() {
        let hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sums = format!(
            "deadbeef  short.exe\n{hash}  *NetShift-Windows-Setup.exe\n{hash}  NetShift-Linux-x86_64.tar.gz\n"
        );
        assert_eq!(
            find_expected_sha256(&sums, "netshift-windows-setup.exe").as_deref(),
            Some(hash)
        );
        assert_eq!(
            find_expected_sha256(&sums, "NetShift-Linux-x86_64.tar.gz").as_deref(),
            Some(hash)
        );
        assert!(find_expected_sha256(&sums, "short.exe").is_none());
        assert!(find_expected_sha256(&sums, "missing.zip").is_none());
    }

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
