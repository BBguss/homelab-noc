//! Alert rules for backup freshness (`backup-<name>`) and TLS certificate expiry
//! (`cert-<target>`). Both are computed from the agent's inventory at evaluation time, so
//! a quiet agent still alerts as the clock advances.
use super::rules::Want;
use crate::inv::Inventory;
use crate::severity::Severity;

const DAY_MS: i64 = 86_400_000;
/// Certificates alert this many days before they expire (warn), then crit.
pub const CERT_WARN_DAYS: i64 = 21;
pub const CERT_CRIT_DAYS: i64 = 7;

/// Compact age, e.g. `3h`, `2d`.
pub(super) fn age_text(ms: i64) -> String {
    let h = ms / 3_600_000;
    if h < 48 {
        format!("{h}h")
    } else {
        format!("{}d", h / 24)
    }
}

pub(super) fn check(w: &mut Want, host: &str, v: &Inventory, now: i64) {
    for b in &v.backups {
        let key = format!("backup-{}", b.name);
        if b.last <= 0 {
            w.put(
                host,
                &key,
                Severity::Crit,
                format!("Backup {} missing", b.name),
                format!("no file matches {}", b.path),
                "none",
            )
            .code("backup.missing", [("name", b.name.clone())]);
            continue;
        }
        let max = (b.max_age.max(1) as i64).saturating_mul(1000);
        let age = (now - b.last).max(0);
        let sev = if age > max.saturating_mul(2) {
            Severity::Crit
        } else if age > max {
            Severity::Warn
        } else {
            continue;
        };
        w.put(
            host,
            &key,
            sev,
            format!("Backup {} stale", b.name),
            format!("last {} ago (limit {})", age_text(age), age_text(max)),
            "stale",
        )
        .code(
            "backup.stale",
            [
                ("name", b.name.clone()),
                ("age", age_text(age)),
                ("limit", age_text(max)),
                ("last", b.last.to_string()),
            ],
        );
    }
    for c in &v.certs {
        if c.not_after <= 0 {
            continue;
        }
        let left = c.not_after - now;
        let key = format!("cert-{}", c.target);
        let (sev, title, sig) = if left <= 0 {
            (
                Severity::Crit,
                format!("Certificate {} expired", c.target),
                "expired",
            )
        } else if left < CERT_CRIT_DAYS * DAY_MS {
            (
                Severity::Crit,
                format!("Certificate {} expiring soon", c.target),
                "soon",
            )
        } else if left < CERT_WARN_DAYS * DAY_MS {
            (
                Severity::Warn,
                format!("Certificate {} nearing expiry", c.target),
                "soon",
            )
        } else {
            continue;
        };
        let detail = if left <= 0 {
            format!("expired {} ago · {}", age_text(-left), c.issuer)
        } else {
            format!(
                "{} days left (limit {CERT_WARN_DAYS}) · {}",
                left / DAY_MS,
                c.issuer
            )
        };
        w.put(host, &key, sev, title, detail, sig).code(
            "cert.expiring",
            [
                ("target", c.target.clone()),
                ("days", left.div_euclid(DAY_MS).to_string()),
                ("until", c.not_after.to_string()),
            ],
        );
    }
}
