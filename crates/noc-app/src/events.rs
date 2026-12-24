use noc_domain::event::Event;
use std::collections::HashMap;

pub(crate) const EVENT_RING: usize = 3000;
const TRIM_AT: usize = EVENT_RING + EVENT_RING / 4;

pub(crate) enum Upsert {
    New,
    /// Replaced an existing event whose count was `prev_count`.
    Updated {
        prev_count: u32,
    },
}

/// Insertion-ordered event ring with an id index (Go `h.events` + `h.evIdx`).
#[derive(Default)]
pub(crate) struct EventRing {
    events: Vec<Event>,
    idx: HashMap<String, usize>,
}

impl EventRing {
    pub(crate) fn get(&self, id: &str) -> Option<&Event> {
        self.idx.get(id).map(|&i| &self.events[i])
    }

    pub(crate) fn as_slice(&self) -> &[Event] {
        &self.events
    }

    /// Insert or replace by id; trims to the last `EVENT_RING` once above 1.25x that.
    pub(crate) fn upsert(&mut self, ev: Event) -> Upsert {
        if let Some(&i) = self.idx.get(&ev.id) {
            let prev_count = self.events[i].count;
            self.events[i] = ev;
            return Upsert::Updated { prev_count };
        }
        self.idx.insert(ev.id.clone(), self.events.len());
        self.events.push(ev);
        if self.events.len() > TRIM_AT {
            self.events.drain(..self.events.len() - EVENT_RING);
            self.idx = self
                .events
                .iter()
                .enumerate()
                .map(|(i, e)| (e.id.clone(), i))
                .collect();
        }
        Upsert::New
    }

    /// Replace the ring with `evs` (later duplicates of an id win), keeping the last `EVENT_RING`.
    pub(crate) fn load(&mut self, evs: Vec<Event>) {
        *self = EventRing::default();
        let mut out: Vec<Event> = Vec::new();
        let mut idx: HashMap<String, usize> = HashMap::new();
        for e in evs.into_iter().filter(|e| !e.id.is_empty()) {
            match idx.get(&e.id) {
                Some(&i) => out[i] = e,
                None => {
                    idx.insert(e.id.clone(), out.len());
                    out.push(e);
                }
            }
        }
        if out.len() > EVENT_RING {
            out.drain(..out.len() - EVENT_RING);
        }
        self.idx = out
            .iter()
            .enumerate()
            .map(|(i, e)| (e.id.clone(), i))
            .collect();
        self.events = out;
    }
}
