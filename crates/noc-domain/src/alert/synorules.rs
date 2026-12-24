//! Synology DSM: `syno-volume-<path>`, `syno-package-<id>`, `syno-backup-<task>`.
use super::backups::age_text;
use super::rules::Want;
use crate::inv::Inventory;
use crate::severity::Severity;

const DAY_MS: i64 = 86_400_000;
const BACKUP_MAX_MS: i64 = 8 * DAY_MS;

/// None: healthy, or DSM did not say.
fn volume_level(status: &str) -> Option<Severity> {
    let s = status.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| s.contains(w));
    match s.as_str() {
        "" | "unknown" | "normal" => None,
        // Work DSM does on a healthy volume.
        _ if has(&["scrub", "expand", "optimi", "checking"]) => Some(Severity::Notice),
        _ if has(&["crash", "read_only", "read-only", "readonly", "error"]) => Some(Severity::Crit),
        _ => Some(Severity::Warn),
    }
}

pub(super) fn check(w: &mut Want, host: &str, v: &Inventory, now: i64) {
    let Some(s) = &v.syno else { return };
    for x in &s.volumes {
        let Some(sev) = volume_level(&x.status) else {
            continue;
        };
        w.put(
            host,
            &format!("syno-volume-{}", x.path),
            sev,
            format!("Volume {} is {}", x.path, x.status),
            if sev == Severity::Notice {
                "maintenance run by DSM".into()
            } else {
                "expected normal; check Storage Manager".into()
            },
            &x.status,
        )
        .code(
            "syno.volume",
            [("name", x.path.clone()), ("status", x.status.clone())],
        );
    }
    for p in &s.packages {
        let status = p.status.to_ascii_lowercase();
        if !(p.enabled && matches!(status.as_str(), "stopped" | "broken")) {
            continue;
        }
        let name = if p.name.is_empty() { &p.id } else { &p.name };
        w.put(
            host,
            &format!("syno-package-{}", p.id),
            // "broken" is DSM's own check failing, which also happens while the service runs.
            if status == "broken" {
                Severity::Notice
            } else {
                Severity::Warn
            },
            format!("Package {name} is {status}"),
            if status == "broken" {
                "DSM's own check of it fails, the service may still run; check Package Center"
                    .into()
            } else {
                "it is set to start with DSM; check Package Center".into()
            },
            &status,
        )
        .code(
            "syno.package",
            [("name", name.clone()), ("status", status.clone())],
        );
    }
    for b in &s.backups {
        let failed = b.result == "failed";
        let age = (now - b.last_ok).max(0);
        if !failed && !(b.last_ok > 0 && age > BACKUP_MAX_MS) {
            continue;
        }
        let shown = if b.last_ok > 0 {
            age_text(age)
        } else {
            String::new()
        };
        let mut parts = Vec::new();
        if !b.err.is_empty() {
            parts.push(b.err.clone());
        }
        parts.push(if shown.is_empty() {
            "last good run unknown".into()
        } else {
            format!("last good run {shown} ago (limit 8d)")
        });
        w.put(
            host,
            &format!("syno-backup-{}", b.name),
            Severity::Warn,
            if failed {
                format!("Backup task {} failed", b.name)
            } else {
                format!("Backup task {} is old", b.name)
            },
            parts.join(" · "),
            if failed { "failed" } else { "old" },
        )
        .code(
            "syno.backup",
            [
                ("name", b.name.clone()),
                ("result", b.result.clone()),
                ("err", b.err.clone()),
                ("age", shown),
                ("last", b.last_ok.to_string()),
            ],
        );
    }
}
