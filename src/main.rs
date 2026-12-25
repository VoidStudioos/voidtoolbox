mod levels;
mod modules;
mod net;
mod safety;
mod sys;
mod ui;

use std::env;
use std::process::ExitCode;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Default)]
struct CliOptions {
    dry_run: bool,
    assume_yes: bool,
    rollback_seconds: u64,
    share: bool,
    ssh_port: Option<u16>,
    mtu: Option<u32>,
    dns: Option<String>,
    ufw_ports: String,
    abuse_profile: String,
    command: Vec<String>,
}

fn print_help() {
    println!("PGClockTB (Rust) v{VERSION}");
    println!();
    println!("Usage: sudo pgclock [command] [options]");
    println!();
    println!("Commands:");
    println!("  (none)                     Interactive menu");
    println!("  status                     Status report + verify");
    println!("  doctor [--share]           Health check PASS/WARN/FAIL (--share masks IPs)");
    println!("  portcheck <host> \"<ports>\" TCP port test from this server");
    println!("  optimize low|mid           Apply Safe (low) or Balanced (mid) level");
    println!("  ssl status|issue|renew|repair  SSL certificates (acme.sh)");
    println!("  proxy status|setup <dom> [p]   HAProxy single-port reverse proxy");
    println!("  dns <preset|keep>              Set DNS (cloudflare|google|quad9|opendns|adguard)");
    println!("  mtu <1280-9000>                Set MTU on default interface");
    println!("  backup create|list|restore     Backup & restore configs");
    println!("  alerts setup|test|check|status|install-timer  Telegram alerts");
    println!("  update --check|apply|rollback  Self-update with SHA256SUMS");
    println!("  undo                           Remove PGClockTB drop-in configs");
    println!("  --version                  Print version");
    println!();
    println!("Options:");
    println!("  --dry-run                  Plan only — do not modify the system");
    println!("  --yes, -y                  Skip confirmation prompts");
    println!("  --rollback-seconds <N>     Timed rollback window (default 120)");
    println!("  --no-rollback              Disable timed auto-rollback");
    println!("  --dns <id>                 cloudflare|google|quad9|opendns|adguard|keep");
    println!("  --mtu <1280-9000>          Set MTU value");
    println!("  --ssh-port <1-65535>       SSH port for hardening");
    println!("  --ufw-ports \"<list>\"       Extra UFW ports to allow");
    println!("  --abuse-profile <p>        minimal|aggressive");
    println!("  --help, -h                 Show this help");
}

fn parse_args(args: &[String]) -> Result<CliOptions, String> {
    let mut opts = CliOptions {
        rollback_seconds: 120,
        abuse_profile: "minimal".into(),
        ..Default::default()
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dry-run" => opts.dry_run = true,
            "--yes" | "-y" => opts.assume_yes = true,
            "--share" => opts.share = true,
            "--no-rollback" => opts.rollback_seconds = 0,
            "--rollback-seconds" => {
                let v = args.get(i + 1).ok_or("--rollback-seconds requires a number")?;
                opts.rollback_seconds = v
                    .parse()
                    .map_err(|_| format!("invalid --rollback-seconds: {v}"))?;
                i += 1;
            }
            "--dns" => {
                let v = args.get(i + 1).ok_or("--dns requires a value")?;
                opts.dns = Some(v.clone());
                i += 1;
            }
            "--mtu" => {
                let v = args.get(i + 1).ok_or("--mtu requires a value")?;
                let n: u32 = v.parse().map_err(|_| format!("invalid --mtu: {v}"))?;
                if !net::is_valid_mtu(n) {
                    return Err(format!("invalid --mtu: {n} (need 1280..=9000)"));
                }
                opts.mtu = Some(n);
                i += 1;
            }
            "--ssh-port" => {
                let v = args.get(i + 1).ok_or("--ssh-port requires a value")?;
                if !net::is_valid_port(v) {
                    return Err(format!("invalid --ssh-port: {v} (need 1..=65535)"));
                }
                opts.ssh_port = Some(v.parse().unwrap());
                i += 1;
            }
            "--ufw-ports" => {
                let v = args.get(i + 1).ok_or("--ufw-ports requires a value")?;
                opts.ufw_ports = v.clone();
                i += 1;
            }
            "--abuse-profile" => {
                let v = args.get(i + 1).ok_or("--abuse-profile requires minimal|aggressive")?;
                opts.abuse_profile = v.clone();
                i += 1;
            }
            "--version" | "version" => {
                opts.command.push("--version".into());
            }
            "--help" | "-h" => {
                opts.command.push("--help".into());
            }
            other => {
                if other.starts_with('-') {
                    return Err(format!("Unknown option: {other}"));
                }
                opts.command.push(other.to_string());
            }
        }
        i += 1;
    }

    Ok(opts)
}

fn interactive_menu(opts: &CliOptions) -> Result<(), String> {
    loop {
        ui::banner("PGClockTB (Rust)", VERSION);
        println!("  1) Status & Doctor");
        println!("  2) SSL Certificates (status / renew / repair)");
        println!("  3) Reverse Proxy (HAProxy status)");
        println!("  4) Optimization (🟢 Safe / 🟡 Balanced)");
        println!("  5) Security (🔴 SSH / UFW / Abuse Block / 🟡 Fail2Ban)");
        println!("  6) Alerts (Telegram status)");
        println!("  7) Undo PGClockTB drop-in changes");
        println!("  0) Exit");
        println!();

        let choice = ui::read_line_prompt("Select option [0-7]: ");
        match choice.as_str() {
            "1" => {
                modules::show_status();
                modules::run_doctor(false);
            }
            "2" => {
                let sub = ui::read_line_prompt("SSL action [status/issue/renew/repair]: ");
                let action = if sub.is_empty() { "status" } else { sub.as_str() };
                let dom = if action == "issue" {
                    Some(ui::read_line_prompt("Domain: "))
                } else {
                    None
                };
                modules::run_ssl(action, dom.as_deref(), opts.dry_run)?;
            }
            "3" => modules::run_proxy("status", None, None, opts.dry_run)?,
            "4" => {
                let lvl = ui::read_line_prompt("Level [low/mid]: ");
                match lvl.as_str() {
                    "low" => levels::apply_low(opts.dry_run)?,
                    "mid" => levels::apply_mid(opts.dry_run, opts.assume_yes)?,
                    _ => ui::warn("Invalid level."),
                }
            }
            "5" => {
                println!("  a) Fail2Ban (🟡)");
                println!("  b) SSH hardening (🔴)");
                println!("  c) UFW firewall (🔴)");
                println!("  d) Abuse IP block (🔴)");
                let s = ui::read_line_prompt("Select [a-d]: ");
                match s.as_str() {
                    "a" => modules::run_fail2ban(opts.dry_run)?,
                    "b" => {
                        let p = opts.ssh_port.unwrap_or(22);
                        modules::run_ssh_hardening(p, opts.dry_run, opts.assume_yes)?;
                    }
                    "c" => modules::run_ufw(&opts.ufw_ports, opts.dry_run, opts.assume_yes)?,
                    "d" => modules::run_abuse_block(&opts.abuse_profile, opts.dry_run, opts.assume_yes)?,
                    _ => ui::warn("Cancelled."),
                }
            }
            "6" => modules::run_alerts("status", None, None, opts.dry_run)?,
            "7" => modules::run_undo(opts.dry_run)?,
            "0" | "q" | "exit" => break,
            _ => ui::warn("Unknown selection."),
        }
    }
    Ok(())
}

fn dispatch(opts: &CliOptions) -> Result<(), String> {
    let Some(first) = opts.command.first().map(String::as_str) else {
        return interactive_menu(opts);
    };

    match first {
        "--help" => {
            print_help();
            Ok(())
        }
        "--version" => {
            println!("{VERSION}");
            Ok(())
        }
        "status" => {
            modules::show_status();
            Ok(())
        }
        "doctor" => {
            modules::run_doctor(opts.share);
            Ok(())
        }
        "portcheck" => {
            let host = opts
                .command
                .get(1)
                .ok_or("portcheck needs: <host> \"<ports>\"")?;
            let ports = opts
                .command
                .get(2)
                .ok_or("portcheck needs: <host> \"<ports>\"")?;
            modules::run_portcheck(host, ports)
        }
        "optimize" | "optimise" => {
            safety::rollback_banner(opts.rollback_seconds);
            safety::acquire_lock(opts.dry_run)?;
            safety::arm_rollback(
                opts.rollback_seconds,
                "pgclocktb-rollback",
                "/usr/local/bin/pgclock undo",
                opts.dry_run,
            );
            let res = match opts.command.get(1).map(String::as_str) {
                Some("low") => levels::apply_low(opts.dry_run),
                Some("mid") => levels::apply_mid(opts.dry_run, opts.assume_yes),
                _ => Err("optimize needs: low | mid".into()),
            };
            if res.is_ok() {
                safety::disarm_rollback("pgclocktb-rollback", opts.dry_run);
            }
            safety::release_lock(opts.dry_run);
            res
        }
        "dns" => {
            let id = opts
                .command
                .get(1)
                .map(String::as_str)
                .or(opts.dns.as_deref())
                .ok_or("dns needs: cloudflare|google|quad9|opendns|adguard|keep")?;
            modules::run_dns(id, opts.dry_run)
        }
        "mtu" => {
            let val: u32 = if let Some(s) = opts.command.get(1) {
                s.parse().map_err(|_| format!("invalid mtu: {s}"))?
            } else if let Some(m) = opts.mtu {
                m
            } else {
                return Err("mtu needs: <1280-9000>".into());
            };
            modules::run_mtu(val, opts.dry_run)
        }
        "ssl" => {
            let action = opts.command.get(1).map(String::as_str).unwrap_or("status");
            let domain = opts.command.get(2).map(String::as_str);
            modules::run_ssl(action, domain, opts.dry_run)
        }
        "proxy" => {
            let action = opts.command.get(1).map(String::as_str).unwrap_or("status");
            let domain = opts.command.get(2).map(String::as_str);
            let port = opts.command.get(3).and_then(|s| s.parse::<u16>().ok());
            modules::run_proxy(action, domain, port, opts.dry_run)
        }
        "backup" => {
            let action = opts.command.get(1).map(String::as_str).unwrap_or("list");
            let archive = opts.command.get(2).map(String::as_str);
            modules::run_backup(action, archive, opts.dry_run)
        }
        "alerts" => {
            let action = opts.command.get(1).map(String::as_str).unwrap_or("status");
            let token = opts.command.get(2).map(String::as_str);
            let chat = opts.command.get(3).map(String::as_str);
            modules::run_alerts(action, token, chat, opts.dry_run)
        }
        "update" => {
            let action = match opts.command.get(1).map(String::as_str) {
                Some("check") | Some("--check") => "check",
                Some("rollback") => "rollback",
                _ => "apply",
            };
            modules::run_self_update(action, opts.dry_run)
        }
        "undo" => modules::run_undo(opts.dry_run),
        other => Err(format!("Unknown command: {other}")),
    }
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let opts = match parse_args(&raw_args) {
        Ok(o) => o,
        Err(e) => {
            ui::error(&e);
            return ExitCode::FAILURE;
        }
    };

    if let Err(e) = dispatch(&opts) {
        ui::error(&e);
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ports_and_mtu() {
        assert!(net::is_valid_port("22"));
        assert!(net::is_valid_port("65535"));
        assert!(!net::is_valid_port("0"));
        assert!(!net::is_valid_port("70000"));
        assert!(net::is_valid_mtu(1500));
        assert!(!net::is_valid_mtu(1200));
    }

    #[test]
    fn validates_and_loads_embedded_cidrs() {
        let minimal = modules::parse_abuse_cidrs("minimal");
        let aggressive = modules::parse_abuse_cidrs("aggressive");
        assert!(!minimal.is_empty());
        assert!(aggressive.len() > minimal.len());
        assert!(net::is_valid_ipv4_cidr("5.188.0.0/16"));
        assert!(!net::is_valid_ipv4_cidr("999.0.0.0/16"));
    }

    #[test]
    fn masks_ipv4_for_share_mode() {
        assert_eq!(net::mask_sensitive("detected 203.0.113.42"), "detected 203.0.x.x");
    }

    #[test]
    fn parses_cli_flags() {
        let args = vec![
            "optimize".to_string(),
            "low".to_string(),
            "--dry-run".to_string(),
            "--yes".to_string(),
            "--rollback-seconds".to_string(),
            "60".to_string(),
        ];
        let opts = parse_args(&args).unwrap();
        assert!(opts.dry_run);
        assert!(opts.assume_yes);
        assert_eq!(opts.rollback_seconds, 60);
        assert_eq!(opts.command, vec!["optimize", "low"]);
    }
}
