use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use crate::ui;

#[derive(Debug, Clone)]
pub struct OsInfo {
    pub id: String,
    pub version_id: String,
    pub pretty_name: String,
    pub is_supported: bool,
}

pub fn detect_os() -> OsInfo {
    let content = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let mut id = String::from("unknown");
    let mut version_id = String::from("unknown");
    let mut pretty_name = String::from(std::env::consts::OS);

    for line in content.lines() {
        if let Some(v) = line.strip_prefix("ID=") {
            id = v.trim_matches('"').to_ascii_lowercase();
        } else if let Some(v) = line.strip_prefix("VERSION_ID=") {
            version_id = v.trim_matches('"').to_string();
        } else if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
            pretty_name = v.trim_matches('"').to_string();
        }
    }

    let major: u32 = version_id
        .split('.')
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let is_supported = match id.as_str() {
        "ubuntu" => (22..=26).contains(&major),
        "debian" => (12..=13).contains(&major),
        _ => false,
    };

    OsInfo {
        id,
        version_id,
        pretty_name,
        is_supported,
    }
}

pub fn run_cmd(program: &str, args: &[&str], dry_run: bool) -> Result<Output, String> {
    if dry_run {
        ui::dry(&format!("{} {}", program, args.join(" ")));
        return Err("dry-run".to_string());
    }
    Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run `{program}`: {e}"))
}

pub fn run_cmd_capture(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(args).output().ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        None
    }
}

pub fn command_exists(name: &str) -> bool {
    let checker = if cfg!(windows) { "where" } else { "which" };
    Command::new(checker)
        .arg(name)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn write_file_atomic(path: &Path, contents: &str, dry_run: bool) -> Result<(), String> {
    if dry_run {
        ui::dry(&format!("write {} ({} bytes)", path.display(), contents.len()));
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("mkdir {} failed: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("pgctb.tmp");
    fs::write(&tmp, contents)
        .map_err(|e| format!("write {} failed: {e}", tmp.display()))?;
    fs::rename(&tmp, path)
        .map_err(|e| format!("rename {} -> {} failed: {e}", tmp.display(), path.display()))?;
    Ok(())
}

pub fn backup_file(path: &Path, backup_dir: &Path, dry_run: bool) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("backup");
    let dest = backup_dir.join(format!("{file_name}.bak"));
    if dry_run {
        ui::dry(&format!("backup {} -> {}", path.display(), dest.display()));
        return Ok(());
    }
    fs::create_dir_all(backup_dir)
        .map_err(|e| format!("mkdir {} failed: {e}", backup_dir.display()))?;
    fs::copy(path, &dest)
        .map_err(|e| format!("backup {} -> {} failed: {e}", path.display(), dest.display()))?;
    Ok(())
}

pub fn is_root() -> bool {
    #[cfg(unix)]
    {
        run_cmd_capture("id", &["-u"])
            .map(|u| u.trim() == "0")
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        false
    }
}
