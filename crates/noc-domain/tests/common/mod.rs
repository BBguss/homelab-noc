#![allow(dead_code)]
use jiff::tz::TimeZone;
use noc_domain::classify::{Classifier, JournalEntry};
use noc_domain::event::Event;

pub const T0: i64 = 1794600522000; // 2026-11-14 03:08:42 WIB

pub fn jkt() -> TimeZone {
    TimeZone::get("Asia/Jakarta").unwrap()
}

pub fn classifier() -> Classifier {
    Classifier::new(jkt(), vec![])
}

pub fn kern(ts: i64, msg: &str) -> JournalEntry {
    JournalEntry {
        ts,
        priority: 4,
        ident: String::new(),
        transport: "kernel".into(),
        unit: String::new(),
        msg: msg.into(),
    }
}

pub fn sysd(ts: i64, unit: &str, msg: &str) -> JournalEntry {
    JournalEntry {
        ts,
        priority: 6,
        ident: "systemd".into(),
        transport: "journal".into(),
        unit: unit.into(),
        msg: msg.into(),
    }
}

pub fn must_keep(c: &mut Classifier, e: JournalEntry) -> Event {
    let msg = e.msg.clone();
    c.classify(&e)
        .unwrap_or_else(|| panic!("event dropped, want kept: {msg:?}"))
}

pub fn must_drop(c: &mut Classifier, e: JournalEntry) {
    if let Some(ev) = c.classify(&e) {
        panic!("event kept, want dropped: {:?} -> {ev:?}", e.msg);
    }
}
