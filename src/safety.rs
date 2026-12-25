use std::env;
use std::fs;
use std::path::Path;

use crate::ui;

pub const LOCK_PATH: &str = "/run/pgclocktb.lock";
pub const STATE_DIR: &str = "/var/lib/pgclocktb";
pub const BACKUP_DIR: &str = "/var/backups/pgclocktb";

pub fn detect_admin_ip() -> Option<String> {
    for var in ["SSH_CONNECTION", "SSH_CLIENT"] {
        if let Ok(val) = env::var(var) {
            if let Some(ip) = val.split_whitespace().next() {
                if !ip.is_empty() {
                    return Some(ip.to_string());
                }
            }
        }
    }
    None
}

pub fn acquire_lock(dry_run: bool) -> Result<(), String> {
    if dry_run || !cfg!(unix) {
        return Ok(());
    }
    let path = Path::new(LOCK_PATH);
    if path.exists() {
        return Err(format!(
            "Another PGClockTB instance appears to be running ({LOCK_PATH} exists)"
        ));
    }
    fs::write(path, format!("{}\n", std::process::id()))
        .map_err(|e| format!("Could not create lock file {LOCK_PATH}: {e}"))
}

pub fn release_lock(dry_run: bool) {
    if dry_run || !cfg!(unix) {
        return;
    }
    let _ = fs::remove_file(LOCK_PATH);
}

pub fn rollback_banner(seconds: u64) {
    if seconds == 0 {
        ui::warn("Timed auto-rollback is disabled (--no-rollback).");
    } else {
        ui::info(&format!(
            "Safety guard: timed auto-rollback window configured to {seconds}s."
        ));
    }
}

pub fn arm_rollback(seconds: u64, unit_name: &str, undo_cmd: &str, dry_run: bool) {
    if seconds == 0 {
        return;
    }
    if dry_run {
        ui::dry(&format!(
            "systemd-run --unit={unit_name} --on-active={seconds}s sh -c \"{undo_cmd}\""
        ));
        return;
    }
    if cfg!(unix) {
        let _ = crate::sys::run_cmd(
            "systemd-run",
            &[
                &format!("--unit={unit_name}"),
                &format!("--on-active={seconds}s"),
                "sh",
                "-c",
                undo_cmd,
            ],
            false,
        );
    }
}

pub fn disarm_rollback(unit_name: &str, dry_run: bool) {
    if dry_run {
        ui::dry(&format!("systemctl stop {unit_name}.timer {unit_name}.service"));
        return;
    }
    if cfg!(unix) {
        let _ = crate::sys::run_cmd(
            "systemctl",
            &["stop", &format!("{unit_name}.timer"), &format!("{unit_name}.service")],
            false,
        );
    }
}
