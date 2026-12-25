use std::io::{self, BufRead, Write};

pub const RESET: &str = "\x1b[0m";
pub const BOLD: &str = "\x1b[1m";
pub const RED: &str = "\x1b[31m";
pub const GREEN: &str = "\x1b[32m";
pub const YELLOW: &str = "\x1b[33m";
pub const BLUE: &str = "\x1b[34m";
pub const CYAN: &str = "\x1b[36m";
pub const DIM: &str = "\x1b[2m";

pub fn color_enabled() -> bool {
    std::env::var_os("NO_COLOR").is_none()
}

fn paint(code: &str, text: &str) -> String {
    if color_enabled() {
        format!("{code}{text}{RESET}")
    } else {
        text.to_string()
    }
}

pub fn banner(title: &str, version: &str) {
    println!();
    println!("{}", paint(CYAN, "════════════════════════════════════════════════════════════"));
    println!("  {} {}", paint(BOLD, title), paint(DIM, &format!("v{version}")));
    println!("  {}", paint(DIM, "Ubuntu 22–26 · Debian 12–13 · Hardening & Ops Toolbox"));
    println!("{}", paint(CYAN, "════════════════════════════════════════════════════════════"));
    println!();
}

pub fn section(title: &str) {
    println!();
    println!("{} {}", paint(BLUE, "▶"), paint(BOLD, title));
    println!("{}", paint(DIM, "────────────────────────────────────────────────────────────"));
}

pub fn info(msg: &str) {
    println!("{} {}", paint(BLUE, "[INFO]"), msg);
}

pub fn success(msg: &str) {
    println!("{} {}", paint(GREEN, "[OK]"), msg);
}

pub fn warn(msg: &str) {
    println!("{} {}", paint(YELLOW, "[WARN]"), msg);
}

pub fn error(msg: &str) {
    eprintln!("{} {}", paint(RED, "[ERROR]"), msg);
}

pub fn dry(msg: &str) {
    println!("{} {}", paint(CYAN, "[DRY-RUN]"), msg);
}

pub fn kv(key: &str, val: &str) {
    println!("  {:<22} {}", paint(DIM, key), val);
}

pub fn confirm(prompt: &str, default_yes: bool) -> bool {
    let hint = if default_yes { "[Y/n]" } else { "[y/N]" };
    print!("{prompt} {hint}: ");
    let _ = io::stdout().flush();
    let stdin = io::stdin();
    let mut line = String::new();
    if stdin.lock().read_line(&mut line).is_err() {
        return false;
    }
    let ans = line.trim().to_ascii_lowercase();
    if ans.is_empty() {
        default_yes
    } else {
        matches!(ans.as_str(), "y" | "yes")
    }
}

pub fn read_line_prompt(prompt: &str) -> String {
    print!("{prompt}");
    let _ = io::stdout().flush();
    let stdin = io::stdin();
    let mut line = String::new();
    let _ = stdin.lock().read_line(&mut line);
    line.trim().to_string()
}

pub fn require_typed_yes(warning: &str) -> bool {
    println!();
    println!("{} {}", paint(RED, "⚠ HIGH RISK:"), warning);
    let ans = read_line_prompt("Type YES (all caps) to proceed: ");
    ans == "YES"
}
