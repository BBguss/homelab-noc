//! Pending apt updates: `apt-check` (Ubuntu update-notifier), else the MOTD file it
//! writes; plus `/var/run/reboot-required`.
use super::Outcome;
use noc_domain::inv::Updates;
use std::path::Path;
use std::time::Duration;

const APT_CHECK: &str = "/usr/lib/update-notifier/apt-check";
const UPDATES_FILE: &str = "/var/lib/update-notifier/updates-available";
const REBOOT: &str = "/var/run/reboot-required";
const REBOOT_PKGS: &str = "/var/run/reboot-required.pkgs";
const MAX_PKGS: usize = 20;

/// `apt-check` stderr: `pending;security`.
pub fn parse_apt_check(s: &str) -> Option<(u32, u32)> {
    let l = s.lines().map(str::trim).find(|l| l.contains(';'))?;
    let (a, b) = l.split_once(';')?;
    Some((a.trim().parse().ok()?, b.trim().parse().ok()?))
}

fn lead_num(l: &str) -> Option<u32> {
    l.split_whitespace().next()?.parse().ok()
}

/// `/var/lib/update-notifier/updates-available` text (both the current
/// "N updates can be applied immediately." and the older "N packages can be updated."
/// wording). ESM lines are ignored; a file with no count means 0.
pub fn parse_updates_file(s: &str) -> (u32, u32) {
    let (mut pending, mut security) = (0, 0);
    for l in s.lines().map(str::trim) {
        if l.contains("ESM") || l.contains("additional") {
            continue;
        }
        let Some(n) = lead_num(l) else { continue };
        if l.contains("can be applied immediately") || l.contains("can be updated") {
            pending = n;
        } else if l.contains("security update") {
            security = n;
        }
    }
    (pending, security)
}

/// `/var/run/reboot-required.pkgs`: one package per line, deduplicated, at most 20.
pub fn parse_reboot_pkgs(s: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for l in s.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if !out.iter().any(|p| p == l) {
            out.push(l.to_string());
            if out.len() >= MAX_PKGS {
                break;
            }
        }
    }
    out
}

async fn apt_check() -> Option<(u32, u32)> {
    if !Path::new(APT_CHECK).is_file() {
        return None;
    }
    let child = tokio::process::Command::new(APT_CHECK)
        .stdin(std::process::Stdio::null())
        .env("LC_ALL", "C")
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(Duration::from_secs(60), child)
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_apt_check(&String::from_utf8_lossy(&out.stderr))
}

pub async fn sample() -> Outcome<Updates> {
    let counts = match apt_check().await {
        Some(c) => c,
        None => match std::fs::read_to_string(UPDATES_FILE) {
            Ok(s) => parse_updates_file(&s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Outcome::Absent(if super::on_path("apt-get") {
                    "update-notifier not installed".into()
                } else {
                    "not supported: this system does not use apt".into()
                });
            }
            Err(e) => return super::io_outcome(UPDATES_FILE, &e),
        },
    };
    let reboot = Path::new(REBOOT).exists();
    let reboot_pkgs = if reboot {
        std::fs::read_to_string(REBOOT_PKGS)
            .map(|s| parse_reboot_pkgs(&s))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    Outcome::Ok(Updates {
        pending: counts.0,
        security: counts.1,
        reboot,
        reboot_pkgs,
    })
}
