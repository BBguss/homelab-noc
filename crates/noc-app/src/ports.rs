use noc_domain::alert::SavedAlert;
use noc_domain::event::Event;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Durable per-day event journal (last line per id wins on read).
pub trait EventLog: Send {
    fn append(&mut self, ev: &Event, day: &str) -> anyhow::Result<()>;
    fn load_days(&self, days: &[String]) -> anyhow::Result<Vec<Event>>;
    fn read_day(&self, day: &str) -> anyhow::Result<Vec<Event>>;
    fn prune_before(&self, cut_day: &str) -> anyhow::Result<usize>;
    /// A cloneable read-only handle that reads days without the hub lock.
    fn day_reader(&self) -> Arc<dyn DayReader>;
}

/// Read-only per-day access to the journal (Go `handleEvents` reads the file
/// without the hub lock; so does the web layer through this handle).
pub trait DayReader: Send + Sync {
    fn read_day(&self, day: &str) -> anyhow::Result<Vec<Event>>;

    /// Call `each` for every line of the day that passes `filter`, in file order (an id can
    /// come more than once: the last one wins). False when the day has no file. This default
    /// loads the whole day; an adapter over large files should stream.
    fn scan_day(
        &self,
        day: &str,
        filter: &LineFilter,
        each: &mut dyn FnMut(Event),
    ) -> anyhow::Result<bool> {
        let evs = self.read_day(day)?;
        let exists = !evs.is_empty();
        for ev in evs {
            if filter.ts.is_none_or(|(a, b)| ev.ts >= a && ev.ts <= b)
                && serde_json::to_string(&ev)?.contains(filter.contains)
            {
                each(ev);
            }
        }
        Ok(exists)
    }
}

/// Which lines `DayReader::scan_day` parses.
pub struct LineFilter<'a> {
    /// Text of the serialized event.
    pub contains: &'a str,
    /// First and last event time (unix ms, inclusive).
    pub ts: Option<(i64, i64)>,
}

/// Persistence of maintenance windows (`maintenance.json`).
pub trait MaintStore: Send {
    fn save(&self, w: &noc_domain::maintenance::Windows) -> anyhow::Result<()>;
    fn load(&self) -> anyhow::Result<noc_domain::maintenance::Windows>;
}

/// What a new hub process must know about the time before it (unix ms).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Known {
    /// When each host was last heard.
    pub hosts: BTreeMap<String, i64>,
    /// When each alert was raised in the last 24 hours.
    pub raises: BTreeMap<String, Vec<i64>>,
}

/// Persistence of [`Known`] (`hosts.json`).
pub trait HostStore: Send {
    fn save(&self, known: &Known) -> anyhow::Result<()>;
    fn load(&self) -> anyhow::Result<Known>;
}

/// Persistence of the active alert set.
pub trait AlertStore: Send {
    fn save(&self, alerts: &[SavedAlert]) -> anyhow::Result<()>;
    fn load(&self) -> anyhow::Result<Vec<SavedAlert>>;
}

/// Persistence of alert acknowledgements (`alert-acks.json`).
pub trait AckStore: Send {
    fn save(&self, acks: &noc_domain::alert::Acks) -> anyhow::Result<()>;
    fn load(&self) -> anyhow::Result<noc_domain::alert::Acks>;
}

/// Persistence of the per-mount usage history (`capacity.json`).
pub trait CapacityStore: Send {
    fn save(&self, h: &noc_domain::capacity::History) -> anyhow::Result<()>;
    fn load(&self) -> anyhow::Result<noc_domain::capacity::History>;
}

/// Live fan-out; `kind` is `event | host | alerts | ping`, `json` is already serialized.
pub trait Bus: Send + Sync {
    fn publish(&self, kind: &'static str, json: String);
}
