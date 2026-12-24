//! macOS pending updates from `softwareupdate -l`. It contacts Apple and can take a
//! minute or more, so the runtime calls it rarely (every 6 h) on its own task.
//!
//! `security` counts updates that are security fixes in practice: titles that say
//! "Security" (Background Security Improvements, Rapid Security Responses) and macOS
//! updates within the running major version (point releases). Upgrades to a new major
//! version are pending but not counted as security.
use super::{Outcome, exec};
use noc_domain::inv::Updates;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(600);

/// `softwareupdate -l` output (stdout and stderr together) and the running macOS major
/// version (`26` for 26.5).
pub fn parse_softwareupdate(s: &str, running_major: u32) -> Updates {
    let mut u = Updates::default();
    for l in s.lines().map(str::trim) {
        let Some(rest) = l.strip_prefix("Title:") else {
            continue;
        };
        u.pending += 1;
        let title = rest.split(',').next().unwrap_or("").trim();
        let version = rest
            .split(',')
            .find_map(|f| f.trim().strip_prefix("Version:"))
            .unwrap_or("")
            .trim();
        let major: Option<u32> = version.split('.').next().and_then(|m| m.parse().ok());
        if title.contains("Security")
            || (title.starts_with("macOS") && major == Some(running_major))
        {
            u.security += 1;
        }
    }
    u
}

/// `26.5` → 26.
pub fn major_of(product_version: &str) -> u32 {
    product_version
        .split('.')
        .next()
        .and_then(|m| m.trim().parse().ok())
        .unwrap_or(0)
}

pub async fn sample(product_version: String) -> Outcome<Updates> {
    match exec(TIMEOUT, "/usr/sbin/softwareupdate", &["-l"], &[]).await {
        // "No new software available." goes to stderr: no Title lines → zero pending.
        Outcome::Ok(s) => Outcome::Ok(parse_softwareupdate(&s, major_of(&product_version))),
        o => o.map(|_| unreachable!()),
    }
}
