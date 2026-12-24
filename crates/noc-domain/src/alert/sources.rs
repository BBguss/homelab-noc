//! Which collector an alert rests on. An empty list means "nothing wrong" only once the
//! collector has said so: right after an agent starts (every update) it has not looked yet.
use super::{AlertInput, rules::LATE_AFTER_MS};
use crate::inv::{CollectorState, Inventory};
use crate::model::State;
use std::collections::{BTreeMap, BTreeSet};

/// An older agent never says whether a collector ran: wait this long for its data.
pub const UNSAID_GRACE_MS: i64 = 3 * 60_000;
/// An agent that reports its collectors, but not this one yet. Not forever: the host may have
/// moved to an agent or system that does not have this collector at all.
const UNRUN_GRACE_MS: i64 = 24 * 60 * 60_000;

const ALL: [&str; 15] = [
    "backups", "certs", "docker", "firewall", "hardware", "mounts", "pm2", "ports", "reach",
    "smart", "syno", "updates", "ups", "virt", "zfs",
];

/// (host, collector) pairs whose alerts can be neither raised nor cleared right now.
pub(super) type Blind = BTreeSet<(String, &'static str)>;

fn collectors_of(key: &str) -> &'static [&'static str] {
    let has = |p: &str| key.starts_with(p);
    match key {
        "fw" => &["firewall"],
        "exposed" => &["firewall", "ports"],
        "updates" | "reboot" => &["updates"],
        "vmnobackup" => &["virt"],
        _ if has("exposed-") || has("open-") => &["firewall", "ports"],
        _ if has("vm-") || has("vmbackup-") => &["virt"],
        _ if has("syno-") => &["syno"],
        // DSM's volumes, else the md arrays.
        _ if has("raidrisk-") => &["hardware", "syno"],
        _ if has("raid-") || has("temp-") => &["hardware"],
        _ if has("smart-") => &["smart"],
        _ if has("ctr-") => &["docker"],
        _ if has("reach-") => &["reach"],
        _ if has("zpool-") => &["zfs"],
        _ if has("mount-") => &["mounts"],
        _ if has("ups-") => &["ups"],
        _ if has("backup-") => &["backups"],
        _ if has("cert-") => &["certs"],
        _ if has("pm2-") => &["pm2"],
        _ => &[],
    }
}

/// The collector has delivered something, whatever its status says.
fn has_data(name: &str, v: &Inventory, st: Option<&State>) -> bool {
    match name {
        "backups" => !v.backups.is_empty(),
        "certs" => !v.certs.is_empty(),
        "docker" => v.containers.is_some(),
        "firewall" => v.firewall.is_some(),
        "hardware" => v.hardware.is_some(),
        "mounts" => !v.mounts.is_empty(),
        "pm2" => st.is_some_and(|s| !s.pm2.is_empty()),
        "ports" => !v.ports.is_empty(),
        "reach" => !v.reach.is_empty(),
        "smart" => !v.smart.is_empty(),
        "syno" => v.syno.is_some(),
        "updates" => v.updates.is_some(),
        "ups" => !v.ups.is_empty(),
        "virt" => v.virt.is_some(),
        _ => !v.pools.is_empty(),
    }
}

/// What cannot be judged now. `unsaid` remembers since when a collector has said nothing;
/// without it (a single stateless evaluation) saying nothing counts as "nothing there".
pub(super) fn blind(
    input: &AlertInput,
    mut unsaid: Option<&mut BTreeMap<(String, &'static str), i64>>,
) -> Blind {
    let now = input.now_ms;
    let mut out = Blind::new();
    for h in &input.hosts {
        let Some(v) = h.inv.filter(|_| now - h.last_seen_ms < LATE_AFTER_MS) else {
            continue;
        };
        for name in ALL {
            let said = v.collectors.iter().find(|c| c.name == name);
            let id = (h.name.to_string(), name);
            let data = has_data(name, v, h.state);
            if (data || said.is_some())
                && let Some(u) = &mut unsaid
            {
                u.remove(&id);
            }
            let cannot_tell = !data
                && match said.map(|c| &c.state) {
                    Some(CollectorState::Ok | CollectorState::Absent) => false,
                    Some(_) => true,
                    // pm2 is read together with the state it is in, so it has run.
                    None if name == "pm2" => false,
                    None => unsaid.as_mut().is_some_and(|u| {
                        let grace = if v.collectors.is_empty() {
                            UNSAID_GRACE_MS
                        } else {
                            UNRUN_GRACE_MS
                        };
                        now - *u.entry(id.clone()).or_insert(now) < grace
                    }),
                };
            if cannot_tell {
                out.insert(id);
            }
        }
    }
    out
}

pub(super) fn is_blind(b: &Blind, host: &str, key: &str) -> bool {
    !b.is_empty()
        && collectors_of(key)
            .iter()
            .any(|c| b.contains(&(host.to_string(), *c)))
}
