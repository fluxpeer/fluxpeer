//! Clean self-uninstall (`fluxpeer uninstall [--purge] [--dry-run]`).
//!
//! Stops and removes the managed system service (systemd on Linux, launchd on
//! macOS), deletes the `fluxpeer` binary, and optionally purges config/cache
//! directories when `--purge` is passed.

use anyhow::Context;
use std::path::{Path, PathBuf};

pub fn run_uninstall(purge: bool, dry_run: bool, config_dir: Option<String>) -> anyhow::Result<()> {
    let exe = std::env::current_exe().context("resolve current executable path")?;
    let cfg_dir = PathBuf::from(config_dir.unwrap_or_else(fluxpeer_node::config_dir));

    if dry_run {
        println!("[dry-run] Would perform the following uninstall steps:");
    }

    // 1. Stop and remove system service (if installed)
    remove_system_service(dry_run);

    // 2. Optionally purge config, runtime sockets, and update cache
    if purge {
        remove_path(&cfg_dir, dry_run, "config directory");
        #[cfg(unix)]
        remove_path(Path::new("/tmp/fluxpeer"), dry_run, "runtime socket directory");
        if let Some(cache) = cache_dir() {
            remove_path(&cache, dry_run, "cache directory");
        }
    } else if cfg_dir.exists() {
        println!(
            "Preserving config directory {} (pass --purge to remove configs and keys).",
            cfg_dir.display()
        );
    }

    // 3. Remove the binary itself
    remove_self_binary(&exe, dry_run)?;

    if dry_run {
        println!("[dry-run] No changes were made.");
    } else {
        println!("Fluxpeer has been uninstalled.");
    }
    Ok(())
}

fn remove_system_service(dry_run: bool) {
    #[cfg(target_os = "linux")]
    {
        let unit = Path::new("/etc/systemd/system/fluxpeer.service");
        let pkg_unit = Path::new("/lib/systemd/system/fluxpeer.service");
        if unit.exists() || pkg_unit.exists() {
            if dry_run {
                println!("  - stop & disable systemd fluxpeer.service");
                if unit.exists() {
                    println!("  - remove {}", unit.display());
                }
                return;
            }
            let _ = std::process::Command::new("systemctl")
                .args(["disable", "--now", "fluxpeer.service"])
                .status();
            if unit.exists() {
                if let Err(e) = std::fs::remove_file(unit) {
                    eprintln!("WARN: could not remove {}: {e} (try running with sudo)", unit.display());
                } else {
                    println!("Removed {}", unit.display());
                }
            }
            let _ = std::process::Command::new("systemctl")
                .args(["daemon-reload"])
                .status();
        }
    }

    #[cfg(target_os = "macos")]
    {
        let plist = Path::new("/Library/LaunchDaemons/org.fluxpeer.daemon.plist");
        if plist.exists() {
            if dry_run {
                println!("  - bootout launchd system/org.fluxpeer.daemon");
                println!("  - remove {}", plist.display());
                return;
            }
            let _ = std::process::Command::new("launchctl")
                .args(["bootout", "system/org.fluxpeer.daemon"])
                .status();
            if let Err(e) = std::fs::remove_file(plist) {
                eprintln!("WARN: could not remove {}: {e} (try running with sudo)", plist.display());
            } else {
                println!("Removed {}", plist.display());
            }
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = dry_run;
    }
}

fn remove_path(path: &Path, dry_run: bool, label: &str) {
    if !path.exists() {
        return;
    }
    if dry_run {
        println!("  - remove {label}: {}", path.display());
        return;
    }
    let res = if path.is_dir() {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    };
    match res {
        Ok(()) => println!("Removed {label}: {}", path.display()),
        Err(e) => eprintln!("WARN: could not remove {} ({label}): {e}", path.display()),
    }
}

fn remove_self_binary(exe: &Path, dry_run: bool) -> anyhow::Result<()> {
    if dry_run {
        println!("  - remove binary: {}", exe.display());
        return Ok(());
    }
    #[cfg(unix)]
    {
        std::fs::remove_file(exe)
            .with_context(|| format!("remove {} (try running with sudo)", exe.display()))?;
        println!("Removed binary: {}", exe.display());
        Ok(())
    }
    #[cfg(windows)]
    {
        // On Windows a running executable cannot unlink itself directly; schedule
        // a detached cmd.exe delete immediately after this process exits.
        let cmd = format!(
            "ping 127.0.0.1 -n 2 > nul & del /f /q \"{}\"",
            exe.display()
        );
        std::process::Command::new("cmd")
            .args(["/C", &cmd])
            .spawn()
            .with_context(|| format!("schedule removal of {}", exe.display()))?;
        println!("Scheduled binary removal: {}", exe.display());
        Ok(())
    }
}

fn cache_dir() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("fluxpeer"));
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("LOCALAPPDATA"))
        .ok()?;
    Some(PathBuf::from(home).join(".cache/fluxpeer"))
}
