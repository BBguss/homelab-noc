//! Storage alert rules: `raid-<name>` for degraded / rebuilding md arrays and
//! `raidrisk-<name>` for storage that one disk failure destroys, and `capacity-<mount>` for volumes projected to fill up (see [`crate::capacity`]).
use super::rules::{Want, num};
use crate::capacity::CapacityAlert;
use crate::hw::HwArray;
use crate::inv::Inventory;
use crate::severity::Severity;

/// Alert keys owned by these rules (carried while a host's inventory is unknown).
pub(super) fn key(k: &str) -> bool {
    k.starts_with("raid-") || k.starts_with("raidrisk-") || k.starts_with("capacity-")
}

fn synology(v: &Inventory) -> bool {
    v.hardware.as_ref().is_some_and(|h| {
        [&h.system.vendor, &h.system.product, &h.system.board]
            .iter()
            .any(|s| s.to_ascii_lowercase().contains("synology"))
    })
}

/// A Synology system / swap array (`md0`, `md1`) spans every bay, so an empty bay
/// shows as a missing member forever: not a fault.
fn expected_gap(a: &HwArray, syno: bool) -> bool {
    syno && matches!(a.name.as_str(), "md0" | "md1") && !a.disks.iter().any(|d| d.ends_with("(F)"))
}

pub(super) fn raid(w: &mut Want, host: &str, v: &Inventory) {
    let Some(hw) = &v.hardware else { return };
    let syno = synology(v);
    for a in hw.arrays.iter().filter(|a| a.kind == "md") {
        let key = format!("raid-{}", a.name);
        let failed = a.disks.iter().filter(|d| d.ends_with("(F)")).count();
        let missing = a.slots().saturating_sub(a.up());
        if a.state == "inactive" {
            w.put(
                host,
                &key,
                Severity::Crit,
                format!("Array {} inactive", a.name),
                a.level.clone(),
                "inactive",
            )
            .code("raid.degraded", raid_params(a, "inactive"));
        } else if (failed > 0 || missing > 0) && !expected_gap(a, syno) {
            let sev = if failed > 0 && a.up() == 0 {
                Severity::Crit
            } else {
                Severity::Warn
            };
            w.put(
                host,
                &key,
                sev,
                format!(
                    "Array {} {}",
                    a.name,
                    if a.redundant() {
                        "degraded"
                    } else {
                        "missing members"
                    }
                ),
                format!(
                    "{} {} · {} failed, {} missing",
                    a.level, a.status, failed, missing
                ),
                &format!("degraded-{failed}-{missing}"),
            )
            .code("raid.degraded", raid_params(a, "degraded"));
        } else if !a.sync.is_empty() {
            let pct = a.sync_pct.map_or(String::new(), |p| format!(" {p:.1}%"));
            w.put(
                host,
                &key,
                Severity::Notice,
                format!("Array {} {}", a.name, a.sync),
                format!("{}{}", a.level, pct),
                &a.sync,
            )
            .code("raid.degraded", raid_params(a, &a.sync));
        }
    }
}

fn raid_params(a: &HwArray, state: &str) -> [(&'static str, String); 4] {
    [
        ("name", a.name.clone()),
        ("state", state.to_string()),
        ("level", a.level.clone()),
        ("status", a.status.clone()),
    ]
}

/// Levels that spread data over disks without a copy.
fn no_copy(level: &str) -> bool {
    matches!(
        level.to_ascii_lowercase().as_str(),
        "raid0" | "raid_0" | "linear" | "raid_linear" | "jbod" | "single"
    )
}

/// `raid.none`: a standing risk, not a fault. RAID0 anywhere; a data volume on a single disk
/// only on a NAS, where people expect the box to survive a dead disk.
pub(super) fn risk(w: &mut Want, host: &str, v: &Inventory) {
    let nas = v.syno.is_some() || synology(v);
    let mut put = |name: &str, level: &str, disks: usize| {
        w.put(
            host,
            &format!("raidrisk-{name}"),
            Severity::Notice,
            format!("{name} has no spare copy"),
            if disks == 0 {
                format!("{level}: one failed disk loses all data; keep a backup elsewhere")
            } else {
                format!("{level} on {disks} disk(s): one failed disk loses all data; keep a backup elsewhere")
            },
            "",
        )
        .code(
            "raid.none",
            [
                ("name", name.to_string()),
                ("level", level.to_string()),
                (
                    "disks",
                    if disks == 0 {
                        String::new()
                    } else {
                        disks.to_string()
                    },
                ),
            ],
        );
    };
    // DSM names the volume people know; prefer it over the md array under it.
    let vols: Vec<_> = v
        .syno
        .iter()
        .flat_map(|s| &s.volumes)
        .filter(|x| !x.raid.is_empty())
        .collect();
    for x in &vols {
        if no_copy(&x.raid) || x.raid.eq_ignore_ascii_case("basic") {
            put(&x.path, &x.raid, 0);
        }
    }
    if !vols.is_empty() {
        return;
    }
    let Some(hw) = &v.hardware else { return };
    for a in hw.arrays.iter().filter(|a| a.kind == "md") {
        let system = nas && matches!(a.name.as_str(), "md0" | "md1");
        let single = nas && a.disks.len() == 1 && a.slots() == 1;
        if a.state != "inactive" && !system && (no_copy(&a.level) || single) {
            put(&a.name, &a.level, a.disks.len());
        }
    }
}

pub(super) fn capacity(w: &mut Want, host: &str, list: &[CapacityAlert]) {
    for c in list.iter().filter(|c| c.host == host) {
        let days = c.days;
        let (sev, shown) = (
            if c.crit {
                Severity::Crit
            } else {
                Severity::Warn
            },
            if days < 1.0 {
                "<1".to_string()
            } else {
                format!("{days:.0}")
            },
        );
        w.put(
            host,
            &format!("capacity-{}", c.mount),
            sev,
            format!("Disk {} expected full in ~{shown} days", c.mount),
            "7-14 day usage trend".into(),
            "",
        )
        .code(
            "capacity.soon",
            [("path", c.mount.clone()), ("days", num(days.max(0.0)))],
        );
    }
}
