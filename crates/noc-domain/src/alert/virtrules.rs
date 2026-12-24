//! Hypervisor guests: `vm-<id>` (a guest that starts with the host is not running) and
//! `vmbackup-<id>` (its last backup failed, or a backup job covers it but the backup is old);
//! `vmnobackup`, one per host: guests nobody backs up.
use super::backups::age_text;
use super::rules::Want;
use crate::inv::{CollectorState, Guest, Inventory};
use crate::severity::Severity;

const DAY_MS: i64 = 86_400_000;
const BACKUP_MAX_MS: i64 = 7 * DAY_MS;

/// Backups, jobs or storages that could not be listed look the same as none at all.
fn backups_read(v: &Inventory) -> bool {
    v.collectors
        .iter()
        .all(|s| s.name != "virt" || s.state == CollectorState::Ok)
}

/// A standing risk, not a fault: guests that start with the host but have no backup and no job
/// that would make one.
fn no_backup(w: &mut Want, host: &str, v: &Inventory, guests: &[Guest]) {
    if !backups_read(v) {
        w.keep_active(host, "vmnobackup");
        return;
    }
    let bare: Vec<&Guest> = guests
        .iter()
        .filter(|g| g.onboot && !g.template && !g.backup_job)
        .filter(|g| g.last_backup == 0 && g.backup_err.is_empty())
        .collect();
    if bare.is_empty() {
        return;
    }
    let names: Vec<String> = bare.iter().map(|g| name(g)).collect();
    let ids: Vec<String> = bare.iter().map(|g| g.id.to_string()).collect();
    let n = bare.len();
    w.put(
        host,
        "vmnobackup",
        Severity::Notice,
        format!("{n} guest(s) have no backup"),
        format!("{}: no backup found and no backup job", names.join(", ")),
        &ids.join(","),
    )
    .code(
        "vm.nobackup",
        [("n", n.to_string()), ("names", names.join(", "))],
    );
}

fn name(g: &Guest) -> String {
    if g.name.is_empty() {
        g.id.to_string()
    } else {
        g.name.clone()
    }
}

pub(super) fn check(w: &mut Want, host: &str, v: &Inventory, now: i64) {
    let Some(virt) = &v.virt else { return };
    no_backup(w, host, v, &virt.guests);
    for g in virt.guests.iter().filter(|g| !g.template) {
        let name = name(g);
        // An empty or unknown status is "not read", not "stopped".
        if g.onboot && !matches!(g.status.as_str(), "" | "unknown" | "running") {
            w.put(
                host,
                &format!("vm-{}", g.id),
                Severity::Warn,
                format!("Guest {name} is not running"),
                format!("{} {} is set to start with the host", g.id, g.status),
                &g.status,
            )
            .code(
                "vm.stopped",
                [
                    ("id", g.id.to_string()),
                    ("name", name.clone()),
                    ("status", g.status.clone()),
                ],
            );
        }
        let age = (now - g.last_backup).max(0);
        if g.backup_job && g.last_backup == 0 && g.backup_err.is_empty() {
            never_ran(w, host, v, g, name, now);
            continue;
        }
        let old = g.backup_job && age > BACKUP_MAX_MS;
        if g.backup_err.is_empty() && !old {
            continue;
        }
        let shown = if g.last_backup > 0 {
            age_text(age)
        } else {
            String::new()
        };
        let last = if shown.is_empty() {
            "no backup found".to_string()
        } else {
            format!("last backup {shown} ago")
        };
        w.put(
            host,
            &format!("vmbackup-{}", g.id),
            Severity::Warn,
            if g.backup_err.is_empty() {
                format!("Backup of guest {name} is old")
            } else {
                format!("Backup of guest {name} failed")
            },
            if g.backup_err.is_empty() {
                format!("{last} (limit 7d)")
            } else {
                format!("{} · {last}", g.backup_err)
            },
            if g.backup_err.is_empty() {
                "old"
            } else {
                "failed"
            },
        )
        .code(
            "vm.backup",
            [
                ("id", g.id.to_string()),
                ("name", name),
                ("age", shown),
                ("last", g.last_backup.to_string()),
                ("err", g.backup_err.clone()),
            ],
        );
    }
}

/// A job covers the guest but never made a backup: a notice at once (it may just be new), a
/// warning once the job had a week to run. How long that is, is known from the guest's uptime
/// or, as guests restart, from how long the notice has been up.
fn never_ran(w: &mut Want, host: &str, v: &Inventory, g: &Guest, name: String, now: i64) {
    let key = format!("vmbackup-{}", g.id);
    if !backups_read(v) {
        w.keep_active(host, &key);
        return;
    }
    let waited = w
        .active(host, &key)
        .filter(|a| a.code == "vm.neverbackup")
        .map_or(0, |a| now - a.since)
        .max(g.uptime as i64 * 1000);
    let late = waited > BACKUP_MAX_MS + DAY_MS;
    w.put(
        host,
        &key,
        if late {
            Severity::Warn
        } else {
            Severity::Notice
        },
        format!("Guest {name} has never been backed up"),
        "a backup job covers it, but no backup was found".into(),
        "never",
    )
    .code("vm.neverbackup", [("id", g.id.to_string()), ("name", name)]);
}
