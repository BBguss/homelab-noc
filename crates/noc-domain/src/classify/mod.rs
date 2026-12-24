//! Journald entry classifier (port of Go `journal.go`). Pure: zone is injected.
mod apparmor;
pub mod codes;
mod kernel;
mod net;
mod outage;
mod ssh;
mod systemd;
mod web;

use crate::event::Event;
use crate::severity::{Category, Severity};
use crate::timefmt::trunc;
use jiff::tz::TimeZone;
pub use kernel::{OomVictim, oom_victim};
use outage::Outages;
pub use systemd::parse_systemd_time;

#[derive(Clone, Debug, PartialEq)]
pub struct JournalEntry {
    pub ts: i64,
    pub priority: i32,
    pub ident: String,
    pub transport: String,
    pub unit: String,
    pub msg: String,
}

pub fn sev_from_priority(p: i32) -> Severity {
    match p {
        ..=2 => Severity::Crit,
        3..=4 => Severity::Warn,
        5 => Severity::Notice,
        _ => Severity::Info,
    }
}

/// Turns journal entries into events, remembering open outages so recoveries can report durations.
pub struct Classifier {
    tz: TimeZone,
    extra_idents: Vec<String>,
    outages: Outages,
    /// journald delivers audit records itself; kernel printk copies are then duplicates.
    audit_seen: bool,
}

impl Classifier {
    pub fn new(tz: TimeZone, extra_idents: Vec<String>) -> Self {
        Self {
            tz,
            extra_idents,
            outages: Outages::default(),
            audit_seen: false,
        }
    }

    /// A unit that was already failed before the journal was followed (agent start).
    pub fn unit_failed(&mut self, unit: &str, since_ms: i64) {
        self.outages.unit_failed(unit, since_ms);
    }

    /// A service seen failing (or running again) by a poller rather than in a log
    /// (launchd, the Windows service manager): `unit.failed` / `unit.recovered`, shaped
    /// like the systemd ones. A recovery is only reported when the failure was seen.
    pub fn service_change(
        &mut self,
        ts: i64,
        unit: &str,
        failed: bool,
        detail: &str,
    ) -> Option<Event> {
        let mut ev = Event {
            ts,
            last: ts,
            count: 1,
            cat: Category::Svc,
            ..Event::default()
        };
        ev.set_field("unit", unit);
        let key = format!("unit|{unit}");
        if failed {
            ev.sev = Severity::Warn;
            ev.msg = trunc(&format!("{unit}: {detail}"), 400);
            ev.code = Some(codes::UNIT_FAILED.into());
            self.outages.down(&mut ev, &key);
            ev.set_field("state", "failed");
            return Some(ev);
        }
        ev.sev = Severity::Notice;
        ev.msg = trunc(&format!("{unit} recovered: {detail}"), 400);
        ev.code = Some(codes::UNIT_RECOVERED.into());
        let tz = self.tz.clone();
        self.outages.up(&mut ev, &key, "failed", &tz).then_some(ev)
    }

    pub fn open_outages(&self) -> usize {
        self.outages.len()
    }

    /// Classifies an entry, or returns `None` to drop it.
    pub fn classify(&mut self, e: &JournalEntry) -> Option<Event> {
        let ev = Event {
            ts: e.ts,
            last: e.ts,
            count: 1,
            msg: trunc(&e.msg, 400),
            ..Event::default()
        };
        if e.transport == "audit" {
            self.audit_seen = true;
            return apparmor::apparmor_event(ev, &e.msg);
        }
        match e.ident.as_str() {
            "sshd" | "sshd-session" => return ssh::classify_ssh(e, ev),
            "sudo" => return ssh::classify_sudo(e, ev),
            _ => {}
        }
        if e.transport == "kernel" {
            return kernel::classify(self, e, ev);
        }
        match e.ident.as_str() {
            "NetworkManager" => return net::classify_nm(self, e, ev),
            "wpa_supplicant" => return net::classify_wpa(self, e, ev),
            id if self.extra_idents.iter().any(|x| x == id) => {
                return Some(net::classify_extra(e, ev));
            }
            "systemd" => return systemd::classify(self, e, ev),
            _ => {}
        }
        if let Some(r) = web::classify(e, ev.clone()) {
            return r;
        }
        self.sys_fallback(e, ev)
    }

    fn sys_fallback(&self, e: &JournalEntry, mut ev: Event) -> Option<Event> {
        // Some daemons (Synology DSM's syno-cloud-syncd and friends) send every line at
        // err priority and put the real level in the text: trust the text when it says so.
        let priority = msg_level(&e.msg).map_or(e.priority, |p| p.max(e.priority));
        if priority > 3 {
            return None;
        }
        ev.cat = Category::Sys;
        ev.sev = sev_from_priority(priority);
        if !e.ident.is_empty() {
            ev.msg = format!("{}: {}", e.ident, ev.msg);
            ev.params.insert("ident".into(), e.ident.clone());
        }
        ev.code = Some(codes::SYS_LOG.into());
        Some(ev)
    }
}

/// A level tag such as `[INFO]` or `[debug]` near the start of a message, as a syslog priority.
pub fn msg_level(msg: &str) -> Option<i32> {
    let head: String = msg
        .chars()
        .take(64)
        .collect::<String>()
        .to_ascii_uppercase();
    const TAGS: [(&str, i32); 9] = [
        ("[TRACE]", 7),
        ("[DEBUG]", 7),
        ("[INFO]", 6),
        ("[NOTICE]", 5),
        ("[WARN]", 4),
        ("[WARNING]", 4),
        ("[ERR]", 3),
        ("[ERROR]", 3),
        ("[CRIT]", 2),
    ];
    TAGS.iter()
        .filter_map(|(t, p)| head.find(t).map(|i| (i, *p)))
        .min_by_key(|(i, _)| *i)
        .map(|(_, p)| p)
}
