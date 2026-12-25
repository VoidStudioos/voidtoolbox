use crate::modules;
use crate::ui;

pub fn apply_low(dry_run: bool) -> Result<(), String> {
    ui::section("🟢 Risk Level: Safe (low)");
    modules::run_update_packages(dry_run)?;
    modules::run_timesync(dry_run)?;
    modules::run_bbr(dry_run)?;
    modules::run_logs_cleanup(dry_run)?;
    modules::run_unattended(dry_run)?;
    ui::success("Safe (low) optimization level finished.");
    Ok(())
}

pub fn apply_mid(dry_run: bool, assume_yes: bool) -> Result<(), String> {
    ui::section("🟡 Risk Level: Balanced (mid)");
    apply_low(dry_run)?;
    modules::run_fail2ban(dry_run)?;

    if !assume_yes && ui::confirm("Configure DNS preset (Cloudflare 1.1.1.1)?", false) {
        modules::run_dns("cloudflare", dry_run)?;
    } else {
        ui::info("Keeping current DNS settings.");
    }

    if !assume_yes && ui::confirm("Disable IPv6?", false) {
        modules::run_disable_ipv6(dry_run)?;
    } else {
        ui::info("Keeping current IPv6 settings.");
    }

    ui::success("Balanced (mid) optimization level finished.");
    Ok(())
}
