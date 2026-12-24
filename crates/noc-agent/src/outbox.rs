//! Agent outbox: queue collapse, quiet batching and ack, plus the state gate.
//! Ports `agent.go` enqueue/quiet/push without the HTTP part.
use noc_domain::event::Event;
use noc_domain::fold::FOLD_WINDOW_MS;
use noc_domain::model::State;
use noc_domain::severity::Severity;
use std::collections::HashMap;

pub const MAX_QUEUE: usize = 2000;
pub const QUIET_EVERY_MS: i64 = 30_000;
const STATE_EVERY_MS: i64 = 60_000;

/// Repeats of ev may be batched: info/notice events that are not an outage or
/// recovery (no `state` field). They go out at most every `QUIET_EVERY_MS`.
pub fn quiet(ev: &Event) -> bool {
    ev.count > 1
        && matches!(ev.sev, Severity::Info | Severity::Notice)
        && ev.fields.get("state").is_none_or(|s| s.is_empty())
}

#[derive(Default)]
pub struct Outbox {
    queue: Vec<Event>,
    sent_at: HashMap<String, i64>,
}

impl Outbox {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn queue(&self) -> &[Event] {
        &self.queue
    }

    pub fn enqueue(&mut self, ev: Event) {
        if let Some(slot) = self.queue.iter_mut().find(|e| e.id == ev.id) {
            *slot = ev;
            return;
        }
        self.queue.push(ev);
        if self.queue.len() > MAX_QUEUE {
            let drop = self.queue.len() - MAX_QUEUE;
            self.queue.drain(..drop);
        }
    }

    /// Events to send now; held quiet repeats stay queued.
    pub fn pending(&self, now_ms: i64) -> Vec<Event> {
        self.queue
            .iter()
            .filter(|e| {
                !(quiet(e)
                    && self
                        .sent_at
                        .get(&e.id)
                        .is_some_and(|&t| now_ms - t < QUIET_EVERY_MS))
            })
            .cloned()
            .collect()
    }

    /// The hub accepted `sent`: drop exactly those (same id and count).
    pub fn ack(&mut self, sent: &[Event], now_ms: i64) {
        let counts: HashMap<&str, u32> = sent.iter().map(|e| (e.id.as_str(), e.count)).collect();
        for id in counts.keys() {
            self.sent_at.insert((*id).to_string(), now_ms);
        }
        self.sent_at
            .retain(|_, t| now_ms - *t <= FOLD_WINDOW_MS + QUIET_EVERY_MS);
        self.queue
            .retain(|e| counts.get(e.id.as_str()) != Some(&e.count));
    }
}

/// Sends a value (state, inventory) when it changed, and at least every minute.
pub struct Gate<T> {
    last: Option<(T, i64)>,
}

pub type StateGate = Gate<State>;

impl<T> Default for Gate<T> {
    fn default() -> Self {
        Self { last: None }
    }
}

impl<T: PartialEq> Gate<T> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn should_send(&self, v: &T, now_ms: i64) -> bool {
        match &self.last {
            None => true,
            Some((s, at)) => s != v || now_ms - at > STATE_EVERY_MS,
        }
    }

    pub fn mark_sent(&mut self, v: T, now_ms: i64) {
        self.last = Some((v, now_ms));
    }
}
