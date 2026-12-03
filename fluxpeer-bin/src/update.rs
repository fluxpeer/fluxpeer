//! Self-update (`fluxpeer update`) and 24h-cached non-blocking update check.
//!
//! Fetches release metadata from `meta/releases.json` on GitHub raw (avoiding
//! GitHub API rate limits), verifies SHA256 before touching disk, and atomically
//! replaces the running executable.

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DEFAULT_MANIFEST_URL: &str =
    "https://raw.githubusercontent.com/fluxpeer/fluxpeer/next/releases.json";

const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const CACHE_TTL_SECS: u64 = 24 * 3600;

#[derive(Debug, Deserialize)]
struct Manifest {
    channels: HashMap<String, ChannelReleases>,
}

#[derive(Debug, Deserialize)]
struct ChannelReleases {
    cli: Option<ComponentRelease>,
}

#[derive(Debug, Deserialize)]
struct ComponentRelease {
    version: String,
    tag: String,
    release_url: Option<String>,
    assets: HashMap<String, Asset>,
}

#[derive(Debug, Deserialize)]
struct Asset {
    url: String,
    sha256: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct UpdateCache {
    checked_at: u64,
    channel: String,
    latest_version: String,
    release_url: Option<String>,
}

fn default_channel() -> &'static str {
    if CURRENT_VERSION.contains('-') {
        "beta"
    } else {
        "stable"
    }
}

fn manifest_url(override_url: Option<&str>) -> String {
    if let Some(u) = override_url {
        return u.to_string();
    }
    std::env::var("FLUXPEER_MANIFEST_URL").unwrap_or_else(|_| DEFAULT_MANIFEST_URL.to_string())
}

fn current_target() -> Option<&'static str> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        Some("x86_64-unknown-linux-musl")
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        Some("aarch64-unknown-linux-musl")
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        Some("aarch64-apple-darwin")
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        Some("x86_64-apple-darwin")
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        Some("x86_64-pc-windows-msvc")
    }
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "x86_64"),
    )))]
    {
        None
    }
}

/// Compare two SemVer strings (`MAJOR.MINOR.PATCH[-pre]`).
/// Returns `true` iff `candidate` is strictly newer than `current`.
pub fn is_newer(current: &str, candidate: &str) -> bool {
    parse_semver(candidate) > parse_semver(current)
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    /// `true` for stable releases (no `-pre`), `false` for prereleases, so `0.9.0 > 0.9.0-beta.2`.
    is_stable: bool,
    pre_segments: Vec<PreSeg>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PreSeg {
    Num(u64),
    Text(String),
}

fn parse_semver(raw: &str) -> Option<SemVer> {
    let s = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    let pre_segments = pre
        .map(|p| {
            p.split('.')
                .map(|seg| match seg.parse::<u64>() {
                    Ok(n) => PreSeg::Num(n),
                    Err(_) => PreSeg::Text(seg.to_string()),
                })
                .collect()
        })
        .unwrap_or_default();
    Some(SemVer {
        major,
        minor,
        patch,
        is_stable: pre.is_none(),
        pre_segments,
    })
}

async fn fetch_cli_release(url: &str, channel: &str, timeout: Duration) -> anyhow::Result<ComponentRelease> {
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .user_agent(format!("fluxpeer/{CURRENT_VERSION}"))
        .build()?;
    let manifest: Manifest = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("fetch release manifest {url}"))?
        .error_for_status()?
        .json()
        .await
        .context("parse release manifest JSON")?;
    let entry = manifest
        .channels
        .into_iter()
        .find(|(k, _)| k == channel)
        .map(|(_, v)| v)
        .with_context(|| format!("channel '{channel}' not found in release manifest"))?;
    entry.cli.context("manifest missing 'cli' entry")
}

/// Run `fluxpeer update [--check] [--channel ...] [--force]`.
pub async fn run_update(
    check_only: bool,
    channel: Option<String>,
    force: bool,
    manifest_override: Option<String>,
) -> anyhow::Result<()> {
    let channel = channel.unwrap_or_else(|| default_channel().to_string());
    let url = manifest_url(manifest_override.as_deref());
    let rel = fetch_cli_release(&url, &channel, Duration::from_secs(15)).await?;

    write_cache(&channel, &rel.version, rel.release_url.clone());

    let newer = is_newer(CURRENT_VERSION, &rel.version);
    if !newer && !force {
        println!("fluxpeer v{CURRENT_VERSION} is already up to date (channel: {channel}).");
        return Ok(());
    }

    if check_only {
        println!(
            "Update available: v{CURRENT_VERSION} -> {} (channel: {channel})",
            rel.tag
        );
        if let Some(u) = &rel.release_url {
            println!("Release notes: {u}");
        }
        println!("Run 'fluxpeer update' to upgrade.");
        return Ok(());
    }

    let target = current_target()
        .context("self-update is not supported on this platform; download from GitHub Releases")?;
    let asset = rel
        .assets
        .get(target)
        .with_context(|| format!("no release asset for target '{target}' in {}", rel.tag))?;

    println!("Downloading fluxpeer {} ({target})...", rel.tag);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .user_agent(format!("fluxpeer/{CURRENT_VERSION}"))
        .build()?;
    let bytes = client
        .get(&asset.url)
        .send()
        .await
        .with_context(|| format!("download {}", asset.url))?
        .error_for_status()?
        .bytes()
        .await?;

    let actual_sha = hex::encode(Sha256::digest(&bytes));
    let expected_sha = asset.sha256.trim().to_ascii_lowercase();
    if actual_sha != expected_sha {
        bail!("SHA256 mismatch! expected={expected_sha} actual={actual_sha}");
    }
    println!("SHA256 verified ({actual_sha}).");

    let exe_path = std::env::current_exe().context("resolve current executable path")?;
    let exe_dir = exe_path
        .parent()
        .context("current executable has no parent directory")?;
    let work_dir = std::env::temp_dir().join(format!("fluxpeer-update-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work_dir);
    std::fs::create_dir_all(&work_dir)?;

    let result = extract_and_replace(&work_dir, &bytes, &exe_path, exe_dir);
    let _ = std::fs::remove_dir_all(&work_dir);
    result?;

    println!("Updated fluxpeer: v{CURRENT_VERSION} -> {} ({})", rel.tag, exe_path.display());
    try_restart_service();
    Ok(())
}

fn extract_and_replace(
    work_dir: &Path,
    archive_bytes: &[u8],
    exe_path: &Path,
    exe_dir: &Path,
) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let archive_path = work_dir.join("fluxpeer.tar.gz");
        std::fs::write(&archive_path, archive_bytes)?;
        let status = std::process::Command::new("tar")
            .args(["-xzf"])
            .arg(&archive_path)
            .arg("-C")
            .arg(work_dir)
            .status()
            .context("invoke tar to extract update")?;
        if !status.success() {
            bail!("tar extraction failed with {status}");
        }
        let new_bin = find_binary(work_dir, "fluxpeer")
            .context("extracted archive did not contain 'fluxpeer' binary")?;
        let staged = exe_dir.join(format!(".fluxpeer.update.{}", std::process::id()));
        std::fs::copy(&new_bin, &staged)
            .with_context(|| format!("stage updated binary into {} (try running with sudo)", exe_dir.display()))?;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))?;
        if let Err(e) = std::fs::rename(&staged, exe_path) {
            let _ = std::fs::remove_file(&staged);
            return Err(e).with_context(|| format!("replace {} (try running with sudo)", exe_path.display()));
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        let archive_path = work_dir.join("fluxpeer.zip");
        std::fs::write(&archive_path, archive_bytes)?;
        let status = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                &format!(
                    "Expand-Archive -Path '{}' -DestinationPath '{}' -Force",
                    archive_path.display(),
                    work_dir.display()
                ),
            ])
            .status()
            .context("invoke PowerShell Expand-Archive")?;
        if !status.success() {
            bail!("Expand-Archive failed with {status}");
        }
        let new_bin = find_binary(work_dir, "fluxpeer.exe")
            .context("extracted archive did not contain 'fluxpeer.exe'")?;
        let backup = exe_dir.join("fluxpeer.exe.old");
        let _ = std::fs::remove_file(&backup);
        std::fs::rename(exe_path, &backup)
            .with_context(|| format!("move running binary {} aside", exe_path.display()))?;
        if let Err(e) = std::fs::copy(&new_bin, exe_path) {
            let _ = std::fs::rename(&backup, exe_path);
            return Err(e).context("copy updated fluxpeer.exe into place");
        }
        Ok(())
    }
}

fn find_binary(root: &Path, name: &str) -> Option<PathBuf> {
    for entry in std::fs::read_dir(root).ok()?.flatten() {
        let path = entry.path();
        if path.is_file() && path.file_name().and_then(|n| n.to_str()) == Some(name) {
            return Some(path);
        }
        if path.is_dir()
            && let Some(found) = find_binary(&path, name)
        {
            return Some(found);
        }
    }
    None
}

fn try_restart_service() {
    #[cfg(target_os = "linux")]
    {
        if std::process::Command::new("systemctl")
            .args(["is-active", "--quiet", "fluxpeer.service"])
            .status()
            .is_ok_and(|s| s.success())
        {
            let _ = std::process::Command::new("systemctl")
                .args(["try-restart", "fluxpeer.service"])
                .status();
            println!("Restarted systemd service fluxpeer.service.");
        }
    }
    #[cfg(target_os = "macos")]
    {
        if std::path::Path::new("/Library/LaunchDaemons/org.fluxpeer.daemon.plist").exists()
            && std::process::Command::new("launchctl")
                .args(["print", "system/org.fluxpeer.daemon"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        {
            let _ = std::process::Command::new("launchctl")
                .args(["kickstart", "-k", "system/org.fluxpeer.daemon"])
                .status();
            println!("Restarted launchd service org.fluxpeer.daemon.");
        }
    }
}

fn cache_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("fluxpeer/update-check.json"));
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("LOCALAPPDATA"))
        .ok()?;
    Some(PathBuf::from(home).join(".cache/fluxpeer/update-check.json"))
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_cache(channel: &str, latest_version: &str, release_url: Option<String>) {
    let Some(path) = cache_path() else { return };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let cache = UpdateCache {
        checked_at: now_epoch(),
        channel: channel.to_string(),
        latest_version: latest_version.to_string(),
        release_url,
    };
    if let Ok(json) = serde_json::to_string(&cache) {
        let _ = std::fs::write(path, json);
    }
}

/// Non-blocking, 24h-cached update hint printed to stderr for interactive human commands.
/// Never fails or delays normal CLI output beyond 1.5s on cache miss.
pub async fn maybe_print_update_hint() {
    use std::io::IsTerminal;
    if !std::io::stderr().is_terminal() || std::env::var("FLUXPEER_NO_UPDATE_CHECK").as_deref() == Ok("1") {
        return;
    }
    let channel = default_channel();
    let now = now_epoch();

    if let Some(path) = cache_path()
        && let Ok(text) = std::fs::read_to_string(&path)
        && let Ok(cache) = serde_json::from_str::<UpdateCache>(&text)
        && cache.channel == channel
        && now.saturating_sub(cache.checked_at) < CACHE_TTL_SECS
    {
        if is_newer(CURRENT_VERSION, &cache.latest_version) {
            eprintln!(
                "\nUpdate available: v{CURRENT_VERSION} -> v{} (run 'fluxpeer update' to upgrade)",
                cache.latest_version
            );
        }
        return;
    }

    let url = manifest_url(None);
    if let Ok(rel) = fetch_cli_release(&url, channel, Duration::from_millis(1500)).await {
        write_cache(channel, &rel.version, rel.release_url);
        if is_newer(CURRENT_VERSION, &rel.version) {
            eprintln!(
                "\nUpdate available: v{CURRENT_VERSION} -> {} (run 'fluxpeer update' to upgrade)",
                rel.tag
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_ordering_handles_prereleases_and_stable() {
        assert!(is_newer("0.9.0-beta.2", "0.9.0-beta.3"));
        assert!(is_newer("0.9.0-beta.2", "0.9.0-beta.10"));
        assert!(is_newer("0.9.0-beta.2", "0.9.0"));
        assert!(is_newer("0.9.0", "0.9.1"));
        assert!(is_newer("0.9.0", "1.0.0-beta.1"));
        assert!(!is_newer("0.9.0-beta.2", "0.9.0-beta.2"));
        assert!(!is_newer("0.9.0-beta.3", "0.9.0-beta.2"));
        assert!(!is_newer("0.9.0", "0.9.0-beta.9"));
    }
}
