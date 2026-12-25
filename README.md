# VoidToolBox (PGClockTB in Rust)

Ubuntu 22–26 and Debian 12–13 hardening, SSL, reverse proxy, backup/restore, and ops toolbox rewritten in pure Rust (`std` only, zero external crates).

## Commands

```bash
sudo pgclock                                    # interactive menu
sudo pgclock status                             # system status
sudo pgclock doctor [--share]                   # health check (--share masks IPs)
sudo pgclock portcheck HOST "443 80"            # TCP port check
sudo pgclock optimize low|mid [--dry-run --yes] # Safe / Balanced optimization
sudo pgclock dns cloudflare|google|quad9|opendns|adguard|keep
sudo pgclock mtu 1420
sudo pgclock ssl status|issue <domain>|renew|repair
sudo pgclock proxy status|setup <domain> [port]
sudo pgclock backup create|list|restore [file]
sudo pgclock alerts setup <token> <chat_id>|test|check|status|install-timer
sudo pgclock update --check|apply|rollback
sudo pgclock undo
```

## Build

```bash
cargo build --release
cargo test
```

## Credits

Based on [PGClockTB](https://github.com/Mrclocks/PGClockTB) (MIT).
