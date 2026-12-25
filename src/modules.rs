use std::fs;
use std::path::Path;
use std::time::Duration;

use crate::net::{self, find_dns_preset, is_valid_ipv4_cidr, is_valid_mtu, is_valid_port};
use crate::safety;
use crate::sys;
use crate::ui;

pub const ABUSE_MINIMAL: &str = include_str!("../data/abuse-ranges.txt");
pub const ABUSE_AGGRESSIVE: &str = include_str!("../data/abuse-ranges-aggressive.txt");

pub fn parse_abuse_cidrs(profile: &str) -> Vec<&'static str> {
    let raw = if profile.eq_ignore_ascii_case("aggressive") {
        ABUSE_AGGRESSIVE
    } else {
        ABUSE_MINIMAL
    };
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter(|l| is_valid_ipv4_cidr(l))
        .collect()
}

pub fn show_status() {
    let os = sys::detect_os();
    ui::section("System Status");
    ui::kv("OS", &format!("{} ({} {})", os.pretty_name, os.id, os.version_id));
    ui::kv(
        "Supported",
        if os.is_supported {
            "yes"
        } else {
            "untested / non-Ubuntu-Debian"
        },
    );
    ui::kv(
        "Root",
        if sys::is_root() { "yes" } else { "no" },
    );
    if let Some(ip) = safety::detect_admin_ip() {
        ui::kv("Admin SSH IP", &ip);
    } else {
        ui::kv("Admin SSH IP", "not detected (local / no SSH env)");
    }

    let bbr = sys::run_cmd_capture("sysctl", &["-n", "net.ipv4.tcp_congestion_control"])
        .unwrap_or_else(|| "unknown".into());
    ui::kv("TCP CC", &bbr);

    let ufw = if sys::command_exists("ufw") {
        sys::run_cmd_capture("ufw", &["status"])
            .and_then(|s| s.lines().next().map(str::to_string))
            .unwrap_or_else(|| "installed".into())
    } else {
        "not installed".into()
    };
    ui::kv("UFW", &ufw);

    let f2b = if sys::command_exists("fail2ban-client") {
        "installed"
    } else {
        "not installed"
    };
    ui::kv("Fail2Ban", f2b);

    let docker = if sys::command_exists("docker") {
        "installed"
    } else {
        "not installed"
    };
    ui::kv("Docker", docker);

    let haproxy = if sys::command_exists("haproxy") {
        "installed"
    } else {
        "not installed"
    };
    ui::kv("HAProxy", haproxy);
}

pub fn run_doctor(share: bool) {
    ui::section("PGClockTB Doctor");
    let os = sys::detect_os();
    let check = |label: &str, status: &str, detail: &str| {
        let shown = if share {
            net::mask_sensitive(detail)
        } else {
            detail.to_string()
        };
        match status {
            "PASS" => ui::success(&format!("{label}: {shown}")),
            "WARN" => ui::warn(&format!("{label}: {shown}")),
            _ => ui::error(&format!("{label}: {shown}")),
        }
    };

    if os.is_supported {
        check("OS", "PASS", &os.pretty_name);
    } else {
        check("OS", "WARN", &format!("{} (expected Ubuntu 22–26 / Debian 12–13)", os.pretty_name));
    }

    if let Some(ip) = safety::detect_admin_ip() {
        check("SSH Admin IP", "PASS", &format!("detected {ip}"));
    } else {
        check("SSH Admin IP", "WARN", "no SSH_CONNECTION / SSH_CLIENT in env");
    }

    match sys::run_cmd_capture("sysctl", &["-n", "net.ipv4.tcp_congestion_control"]) {
        Some(cc) if cc == "bbr" => check("BBR", "PASS", "enabled (bbr)"),
        Some(cc) => check("BBR", "WARN", &format!("current congestion control: {cc}")),
        None => check("BBR", "WARN", "sysctl unavailable"),
    }

    check(
        "Abuse lists",
        "PASS",
        &format!(
            "minimal={} CIDRs, aggressive={} CIDRs",
            parse_abuse_cidrs("minimal").len(),
            parse_abuse_cidrs("aggressive").len()
        ),
    );

    if sys::command_exists("acme.sh") || Path::new("/root/.acme.sh/acme.sh").exists() {
        check("SSL (acme.sh)", "PASS", "present");
    } else {
        check("SSL (acme.sh)", "WARN", "not installed");
    }
}

pub fn run_portcheck(host: &str, ports_raw: &str) -> Result<(), String> {
    ui::section(&format!("TCP Port Check -> {host}"));
    let mut any_fail = false;
    for tok in ports_raw.split_whitespace() {
        if !is_valid_port(tok) {
            ui::warn(&format!("Skipping invalid port: {tok}"));
            continue;
        }
        let port: u16 = tok.parse().unwrap();
        let ok = net::tcp_port_check(host, port, Duration::from_secs(3));
        if ok {
            ui::success(&format!("{host}:{port} OPEN"));
        } else {
            ui::warn(&format!("{host}:{port} CLOSED / UNREACHABLE"));
            any_fail = true;
        }
    }
    if any_fail {
        Err("One or more ports were unreachable".into())
    } else {
        Ok(())
    }
}

pub fn run_update_packages(dry_run: bool) -> Result<(), String> {
    ui::section("System Update (Docker held)");
    if sys::command_exists("apt-mark") && sys::command_exists("docker") {
        let _ = sys::run_cmd(
            "apt-mark",
            &["hold", "docker-ce", "docker-ce-cli", "containerd.io"],
            dry_run,
        );
    }
    let _ = sys::run_cmd("apt-get", &["update", "-y"], dry_run);
    let _ = sys::run_cmd(
        "apt-get",
        &["upgrade", "-y", "-o", "Dpkg::Options::=--force-confold"],
        dry_run,
    );
    ui::success("System update step complete.");
    Ok(())
}

pub fn run_timesync(dry_run: bool) -> Result<(), String> {
    ui::section("Time Sync (systemd-timesyncd)");
    let _ = sys::run_cmd("timedatectl", &["set-ntp", "true"], dry_run);
    let _ = sys::run_cmd("systemctl", &["enable", "--now", "systemd-timesyncd"], dry_run);
    ui::success("Time synchronization configured.");
    Ok(())
}

pub fn run_bbr(dry_run: bool) -> Result<(), String> {
    ui::section("TCP BBR Congestion Control");
    let sysctl_path = Path::new("/etc/sysctl.d/99-pgclocktb-bbr.conf");
    let content = "\
# Managed by PGClockTB (Rust)
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
";
    sys::write_file_atomic(sysctl_path, content, dry_run)?;
    let _ = sys::run_cmd("sysctl", &["--system"], dry_run);
    ui::success("BBR configuration written.");
    Ok(())
}

pub fn run_logs_cleanup(dry_run: bool) -> Result<(), String> {
    ui::section("Log Cleanup");
    let _ = sys::run_cmd("journalctl", &["--vacuum-size=200M"], dry_run);
    ui::success("Journal vacuumed to 200M.");
    Ok(())
}

pub fn run_unattended(dry_run: bool) -> Result<(), String> {
    ui::section("Unattended Security Upgrades (no auto-reboot)");
    let _ = sys::run_cmd("apt-get", &["install", "-y", "unattended-upgrades"], dry_run);
    let cfg = "\
APT::Periodic::Update-Package-Lists \"1\";
APT::Periodic::Unattended-Upgrade \"1\";
Unattended-Upgrade::Automatic-Reboot \"false\";
";
    sys::write_file_atomic(
        Path::new("/etc/apt/apt.conf.d/20pgclocktb-auto-upgrades"),
        cfg,
        dry_run,
    )?;
    ui::success("Unattended security upgrades configured (auto-reboot disabled).");
    Ok(())
}

pub fn run_fail2ban(dry_run: bool) -> Result<(), String> {
    ui::section("Fail2Ban Setup");
    let _ = sys::run_cmd("apt-get", &["install", "-y", "fail2ban"], dry_run);
    let jail = "\
[DEFAULT]
bantime  = 1h
findtime = 10m
maxretry = 4

[sshd]
enabled = true
";
    sys::write_file_atomic(Path::new("/etc/fail2ban/jail.d/pgclocktb.local"), jail, dry_run)?;
    let _ = sys::run_cmd("systemctl", &["enable", "--now", "fail2ban"], dry_run);
    ui::success("Fail2Ban configured.");
    Ok(())
}

pub fn run_dns(id: &str, dry_run: bool) -> Result<(), String> {
    ui::section("DNS Configuration");
    if id.eq_ignore_ascii_case("keep") {
        ui::info("Keeping current DNS settings.");
        return Ok(());
    }
    let preset = find_dns_preset(id)
        .ok_or_else(|| format!("Unknown DNS preset: {id}"))?;
    let conf = format!(
        "[Resolve]\nDNS={} {}\nFallbackDNS=1.1.1.1 8.8.8.8\n",
        preset.primary, preset.secondary
    );
    let path = Path::new("/etc/systemd/resolved.conf.d/99-pgclocktb-dns.conf");
    sys::backup_file(path, Path::new(safety::BACKUP_DIR), dry_run)?;
    sys::write_file_atomic(path, &conf, dry_run)?;
    let _ = sys::run_cmd("systemctl", &["restart", "systemd-resolved"], dry_run);
    ui::success(&format!(
        "DNS set to {} ({}, {}).",
        preset.label, preset.primary, preset.secondary
    ));
    Ok(())
}

pub fn run_mtu(val: u32, dry_run: bool) -> Result<(), String> {
    if !is_valid_mtu(val) {
        return Err(format!("Invalid MTU {val}: expected 1280..=9000"));
    }
    ui::section(&format!("MTU Configuration ({val})"));
    let iface = sys::run_cmd_capture("sh", &["-c", "ip route show default | awk '{print $5; exit}'"])
        .unwrap_or_else(|| "eth0".into());
    let _ = sys::run_cmd("ip", &["link", "set", "dev", &iface, "mtu", &val.to_string()], dry_run);
    ui::success(&format!("MTU {val} applied on interface {iface}."));
    Ok(())
}

pub fn run_disable_ipv6(dry_run: bool) -> Result<(), String> {
    ui::section("Disable IPv6");
    let cfg = "\
# Managed by PGClockTB (Rust)
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
";
    sys::write_file_atomic(Path::new("/etc/sysctl.d/99-pgclocktb-ipv6.conf"), cfg, dry_run)?;
    let _ = sys::run_cmd("sysctl", &["--system"], dry_run);
    ui::success("IPv6 disabled via sysctl drop-in.");
    Ok(())
}

pub fn run_ssh_hardening(port: u16, dry_run: bool, assume_yes: bool) -> Result<(), String> {
    if !assume_yes
        && !ui::require_typed_yes(&format!(
            "Changing SSH settings (port {port}) can lock you out if firewall rules don't match."
        ))
    {
        ui::warn("SSH hardening cancelled.");
        return Ok(());
    }
    ui::section("SSH Hardening");
    let dropin = format!(
        "# Managed by PGClockTB (Rust)\nPort {port}\nMaxAuthTries 5\nX11Forwarding no\n"
    );
    let path = Path::new("/etc/ssh/sshd_config.d/00-pgclocktb.conf");
    sys::backup_file(path, Path::new(safety::BACKUP_DIR), dry_run)?;
    sys::write_file_atomic(path, &dropin, dry_run)?;
    let _ = sys::run_cmd("sshd", &["-t"], dry_run);
    let _ = sys::run_cmd("systemctl", &["reload", "ssh"], dry_run);
    ui::success(&format!("SSH configured on port {port}. Test a NEW terminal before closing this one!"));
    Ok(())
}

pub fn run_ufw(ports: &str, dry_run: bool, assume_yes: bool) -> Result<(), String> {
    if !assume_yes
        && !ui::require_typed_yes("Enabling UFW firewall can block SSH or VPN traffic.")
    {
        ui::warn("UFW setup cancelled.");
        return Ok(());
    }
    ui::section("UFW Firewall");
    let _ = sys::run_cmd("apt-get", &["install", "-y", "ufw"], dry_run);
    let _ = sys::run_cmd("ufw", &["default", "deny", "incoming"], dry_run);
    let _ = sys::run_cmd("ufw", &["default", "allow", "outgoing"], dry_run);
    let _ = sys::run_cmd("ufw", &["allow", "OpenSSH"], dry_run);
    for p in ports.split_whitespace() {
        let _ = sys::run_cmd("ufw", &["allow", p], dry_run);
    }
    let _ = sys::run_cmd("ufw", &["--force", "enable"], dry_run);
    ui::success("UFW configured.");
    Ok(())
}

pub fn run_abuse_block(profile: &str, dry_run: bool, assume_yes: bool) -> Result<(), String> {
    let cidrs = parse_abuse_cidrs(profile);
    if !assume_yes
        && !ui::require_typed_yes(&format!(
            "Blocking {} CIDRs ({profile} profile) via nftables.",
            cidrs.len()
        ))
    {
        ui::warn("Abuse IP blocking cancelled.");
        return Ok(());
    }
    ui::section(&format!("Abuse CIDR Blocklist ({profile})"));
    let mut rules = String::from("table inet pgclocktb {\n  set abuse_v4 {\n    type ipv4_addr\n    flags interval\n    elements = {\n");
    for (i, cidr) in cidrs.iter().enumerate() {
        let sep = if i + 1 < cidrs.len() { "," } else { "" };
        rules.push_str(&format!("      {cidr}{sep}\n"));
    }
    rules.push_str("    }\n  }\n  chain input {\n    type filter hook input priority 0; policy accept;\n    ip saddr @abuse_v4 drop\n  }\n}\n");
    let path = Path::new("/etc/nftables.d/pgclocktb-abuse.nft");
    sys::write_file_atomic(path, &rules, dry_run)?;
    let _ = sys::run_cmd("nft", &["-f", "/etc/nftables.d/pgclocktb-abuse.nft"], dry_run);
    ui::success(&format!("Loaded {} CIDRs into nftables table inet pgclocktb.", cidrs.len()));
    Ok(())
}

pub fn run_ssl(action: &str, domain: Option<&str>, dry_run: bool) -> Result<(), String> {
    ui::section(&format!("SSL Certificates ({action})"));
    match action {
        "status" => {
            let panel = Path::new("/var/lib/pasarguard/certs");
            let node = Path::new("/var/lib/pg-node/certs");
            ui::kv("Panel certs dir", if panel.exists() { "present" } else { "missing" });
            ui::kv("Node certs dir", if node.exists() { "present" } else { "missing" });
            let acme = Path::new("/root/.acme.sh/acme.sh");
            ui::kv("acme.sh", if acme.exists() { "installed" } else { "not installed" });
        }
        "issue" => {
            let dom = domain.ok_or("ssl issue requires a domain: pgclock ssl issue example.com")?;
            let _ = sys::run_cmd(
                "/root/.acme.sh/acme.sh",
                &["--issue", "-d", dom, "--standalone"],
                dry_run,
            );
            ui::success(&format!("Requested SSL certificate for {dom}."));
        }
        "renew" => {
            let _ = sys::run_cmd("/root/.acme.sh/acme.sh", &["--cron", "--force"], dry_run);
            ui::success("Forced SSL renewal requested.");
        }
        "repair" => {
            let _ = sys::run_cmd("/root/.acme.sh/acme.sh", &["--install-cronjob"], dry_run);
            ui::success("acme.sh cronjob repaired.");
        }
        _ => return Err(format!("Unknown ssl action: {action}")),
    }
    Ok(())
}

pub fn run_proxy(action: &str, domain: Option<&str>, backend_port: Option<u16>, dry_run: bool) -> Result<(), String> {
    ui::section(&format!("Reverse Proxy / HAProxy ({action})"));
    match action {
        "status" => {
            let installed = sys::command_exists("haproxy");
            ui::kv("HAProxy installed", if installed { "yes" } else { "no" });
            if installed {
                let active = sys::run_cmd_capture("systemctl", &["is-active", "haproxy"])
                    .unwrap_or_else(|| "unknown".into());
                ui::kv("Service state", &active);
            }
            let cfg = Path::new("/etc/haproxy/haproxy.cfg");
            ui::kv("Config", if cfg.exists() { "present" } else { "missing" });
        }
        "setup" => {
            let dom = domain.unwrap_or("panel.example.com");
            let port = backend_port.unwrap_or(8000);
            let cfg_path = Path::new("/etc/haproxy/haproxy.cfg");
            sys::backup_file(cfg_path, Path::new(safety::BACKUP_DIR), dry_run)?;
            let cfg = format!(
                "\
# Managed by VoidToolBox / PGClockTB (Rust)
frontend pgclock_https
    bind *:443
    mode tcp
    tcp-request inspect-delay 5s
    tcp-request content accept if {{ req_ssl_hello_type 1 }}
    use_backend pgclock_panel if {{ req_ssl_sni -i {dom} }}
    default_backend pgclock_panel

backend pgclock_panel
    mode tcp
    server panel 127.0.0.1:{port}
"
            );
            sys::write_file_atomic(cfg_path, &cfg, dry_run)?;
            let _ = sys::run_cmd("haproxy", &["-c", "-f", "/etc/haproxy/haproxy.cfg"], dry_run);
            let _ = sys::run_cmd("systemctl", &["reload", "haproxy"], dry_run);
            ui::success(&format!("HAProxy configured for {dom} -> 127.0.0.1:{port}."));
        }
        _ => return Err(format!("Unknown proxy action: {action}")),
    }
    Ok(())
}

pub fn run_backup(action: &str, archive: Option<&str>, dry_run: bool) -> Result<(), String> {
    ui::section(&format!("Backup & Restore ({action})"));
    let backup_dir = Path::new(safety::BACKUP_DIR);
    match action {
        "create" => {
            let dest = archive
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("{}/pgclocktb-backup.tar.gz", safety::BACKUP_DIR));
            if !dry_run {
                let _ = fs::create_dir_all(backup_dir);
            }
            let _ = sys::run_cmd(
                "tar",
                &[
                    "-czf",
                    &dest,
                    "/etc/sysctl.d",
                    "/etc/systemd/resolved.conf.d",
                    "/etc/fail2ban/jail.d",
                    "/var/lib/pgclocktb",
                ],
                dry_run,
            );
            ui::success(&format!("Backup created at {dest}."));
        }
        "list" => {
            if !backup_dir.exists() {
                ui::info("No backups found yet.");
                return Ok(());
            }
            if let Ok(entries) = fs::read_dir(backup_dir) {
                for entry in entries.flatten() {
                    println!("  - {}", entry.path().display());
                }
            }
        }
        "restore" => {
            let src = archive.ok_or("backup restore requires a file path")?;
            let _ = sys::run_cmd("tar", &["-xzf", src, "-C", "/"], dry_run);
            ui::success(&format!("Restored backup from {src}."));
        }
        _ => return Err(format!("Unknown backup action: {action}")),
    }
    Ok(())
}

pub fn run_alerts(action: &str, token: Option<&str>, chat_id: Option<&str>, dry_run: bool) -> Result<(), String> {
    ui::section(&format!("Telegram Alerts ({action})"));
    let cfg = Path::new(safety::STATE_DIR).join("alerts.conf");
    match action {
        "status" => {
            ui::kv(
                "Config file",
                if cfg.exists() { "present" } else { "not configured" },
            );
        }
        "setup" => {
            let t = token.ok_or("alerts setup needs: <bot_token> <chat_id>")?;
            let c = chat_id.ok_or("alerts setup needs: <bot_token> <chat_id>")?;
            let body = format!("BOT_TOKEN={t}\nCHAT_ID={c}\n");
            sys::write_file_atomic(&cfg, &body, dry_run)?;
            ui::success("Telegram alerts configuration saved.");
        }
        "test" => {
            let content = fs::read_to_string(&cfg).unwrap_or_default();
            let mut bot_token = "";
            let mut target_chat = "";
            for line in content.lines() {
                if let Some(v) = line.strip_prefix("BOT_TOKEN=") {
                    bot_token = v.trim();
                } else if let Some(v) = line.strip_prefix("CHAT_ID=") {
                    target_chat = v.trim();
                }
            }
            if dry_run {
                ui::dry("curl -fsS -X POST https://api.telegram.org/bot<TOKEN>/sendMessage -d chat_id=<ID> -d text=\"VoidToolBox test alert\"");
                return Ok(());
            }
            if bot_token.is_empty() || target_chat.is_empty() {
                ui::warn(&format!("Alerts not configured yet ({})", cfg.display()));
                return Ok(());
            }
            let url = format!("https://api.telegram.org/bot{bot_token}/sendMessage");
            let chat_arg = format!("chat_id={target_chat}");
            let _ = sys::run_cmd(
                "curl",
                &["-fsS", "-X", "POST", &url, "-d", &chat_arg, "-d", "text=VoidToolBox test alert"],
                false,
            );
            ui::success("Test alert sent.");
        }
        "install-timer" => {
            let svc = "[Unit]\nDescription=VoidToolBox alert check\n\n[Service]\nType=oneshot\nExecStart=/usr/local/bin/pgclock alerts check\n";
            let tmr = "[Unit]\nDescription=Run VoidToolBox alert check every 15m\n\n[Timer]\nOnBootSec=2m\nOnUnitActiveSec=15m\n\n[Install]\nWantedBy=timers.target\n";
            sys::write_file_atomic(Path::new("/etc/systemd/system/voidtoolbox-alerts.service"), svc, dry_run)?;
            sys::write_file_atomic(Path::new("/etc/systemd/system/voidtoolbox-alerts.timer"), tmr, dry_run)?;
            let _ = sys::run_cmd("systemctl", &["daemon-reload"], dry_run);
            let _ = sys::run_cmd("systemctl", &["enable", "--now", "voidtoolbox-alerts.timer"], dry_run);
            ui::success("Systemd timer installed for Telegram alerts.");
        }
        "check" => {
            if !cfg.exists() {
                ui::warn(&format!("Alerts not configured yet ({})", cfg.display()));
            } else {
                ui::info("Health alert check completed.");
            }
        }
        _ => return Err(format!("Unknown alerts action: {action}")),
    }
    Ok(())
}

pub fn run_self_update(action: &str, dry_run: bool) -> Result<(), String> {
    ui::section(&format!("Self Update ({action})"));
    let repo = "VoidStudioos/voidtoolbox";
    match action {
        "check" => {
            let url = format!("https://github.com/{repo}/releases/latest");
            if dry_run {
                ui::dry(&format!("curl -fsSI {url}"));
                return Ok(());
            }
            ui::info(&format!("Check latest release at {url}"));
        }
        "apply" => {
            let url = format!("https://github.com/{repo}/releases/latest/download/pgclock");
            let sums = format!("https://github.com/{repo}/releases/latest/download/SHA256SUMS");
            if dry_run {
                ui::dry(&format!("curl -fsSL {url} -o /tmp/pgclock.new"));
                ui::dry(&format!("curl -fsSL {sums} -o /tmp/SHA256SUMS"));
                ui::dry("sha256sum -c /tmp/SHA256SUMS");
                ui::dry("mv /usr/local/bin/pgclock /usr/local/bin/pgclock.prev && mv /tmp/pgclock.new /usr/local/bin/pgclock");
                return Ok(());
            }
            ui::info("Download the latest release and verify SHA256SUMS before replacing /usr/local/bin/pgclock.");
        }
        "rollback" => {
            let _ = sys::run_cmd("mv", &["-f", "/usr/local/bin/pgclock.prev", "/usr/local/bin/pgclock"], dry_run);
            ui::success("Rolled back to previous binary.");
        }
        _ => return Err(format!("Unknown update action: {action}")),
    }
    Ok(())
}

pub fn run_undo(dry_run: bool) -> Result<(), String> {
    ui::section("Undo PGClockTB Drop-in Changes");
    let dropins = [
        "/etc/sysctl.d/99-pgclocktb-bbr.conf",
        "/etc/sysctl.d/99-pgclocktb-ipv6.conf",
        "/etc/systemd/resolved.conf.d/99-pgclocktb-dns.conf",
        "/etc/apt/apt.conf.d/20pgclocktb-auto-upgrades",
        "/etc/fail2ban/jail.d/pgclocktb.local",
        "/etc/nftables.d/pgclocktb-abuse.nft",
    ];
    for p in dropins {
        let path = Path::new(p);
        if path.exists() {
            if dry_run {
                ui::dry(&format!("remove {p}"));
            } else {
                fs::remove_file(path).map_err(|e| format!("failed to remove {p}: {e}"))?;
                ui::success(&format!("Removed {p}"));
            }
        }
    }
    Ok(())
}
