//! Open-outage tracker: pairs a failure with its recovery so the latter can report the duration.
use crate::event::Event;
use crate::timefmt::{clock, fmt_dur, rfc3339};
use jiff::tz::TimeZone;
use std::collections::HashMap;

const MAX_OUTAGES: usize = 1000;

#[derive(Default)]
pub(super) struct Outages {
    since: HashMap<String, i64>,
}

impl Outages {
    /// Records the start of an outage; repeats keep the first timestamp.
    pub(super) fn down(&mut self, ev: &mut Event, key: &str) {
        ev.set_field("state", "down");
        if self.since.contains_key(key) {
            return;
        }
        if self.since.len() >= MAX_OUTAGES {
            self.since.clear();
        }
        self.since.insert(key.to_string(), ev.ts);
    }

    /// Marks `ev` as a recovery and, when the outage start is known, appends how long it lasted.
    /// Returns whether an open outage was closed.
    pub(super) fn up(&mut self, ev: &mut Event, key: &str, what: &str, tz: &TimeZone) -> bool {
        ev.set_field("state", "recovered");
        let Some(since) = self.since.remove(key) else {
            return false;
        };
        let d = (ev.ts - since).max(0);
        ev.msg.push_str(&format!(
            " · {what} {} (since {})",
            fmt_dur(d),
            clock(since, tz)
        ));
        ev.set_field("down_ms", d.to_string());
        ev.set_field("since", rfc3339(since, tz));
        true
    }

    /// A unit already failed before the journal was followed.
    pub(super) fn unit_failed(&mut self, unit: &str, since_ms: i64) {
        self.since.entry(format!("unit|{unit}")).or_insert(since_ms);
    }

    pub(super) fn len(&self) -> usize {
        self.since.len()
    }
}
