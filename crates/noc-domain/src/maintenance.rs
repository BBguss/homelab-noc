//! Maintenance windows: while a host is in one, its alerts are recorded but not raised or
//! sent. This is the state only; the alert engine is given the set of host names.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MIN_MINUTES: i64 = 5;
/// 7 days.
pub const MAX_MINUTES: i64 = 7 * 24 * 60;
/// Longest reason, in characters.
pub const MAX_REASON: usize = 200;
const MAX_BY: usize = 80;
const MAX_HOST: usize = 256;

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
pub struct Window {
    pub since: i64,
    pub until: i64,
    #[serde(default)]
    pub by: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaintError {
    Minutes,
    Reason,
}

fn clean(s: &str, max: usize) -> bool {
    s.chars().count() <= max && !s.chars().any(char::is_control)
}

/// Windows by host name.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Windows(pub BTreeMap<String, Window>);

impl Windows {
    /// Start a window, or change the end and reason of a running one (it keeps its start).
    pub fn start(
        &mut self,
        host: &str,
        minutes: i64,
        reason: &str,
        by: &str,
        now: i64,
    ) -> Result<&Window, MaintError> {
        if !(MIN_MINUTES..=MAX_MINUTES).contains(&minutes) {
            return Err(MaintError::Minutes);
        }
        let reason = reason.trim();
        if !clean(reason, MAX_REASON) {
            return Err(MaintError::Reason);
        }
        let since = self
            .0
            .get(host)
            .filter(|w| w.until > now)
            .map_or(now, |w| w.since);
        let w = Window {
            since,
            until: now + minutes * 60_000,
            by: by.to_string(),
            reason: reason.to_string(),
        };
        self.0.insert(host.to_string(), w);
        Ok(&self.0[host])
    }

    pub fn end(&mut self, host: &str) -> Option<Window> {
        self.0.remove(host)
    }

    /// Remove and return the windows that ran out.
    pub fn expire(&mut self, now: i64) -> Vec<(String, Window)> {
        let gone: Vec<String> = self
            .0
            .iter()
            .filter(|(_, w)| w.until <= now)
            .map(|(h, _)| h.clone())
            .collect();
        gone.into_iter()
            .filter_map(|h| self.0.remove(&h).map(|w| (h, w)))
            .collect()
    }

    /// The window `host` is in at `now`.
    pub fn active(&self, host: &str, now: i64) -> Option<&Window> {
        self.0.get(host).filter(|w| w.until > now)
    }

    /// Hosts in maintenance at `now`.
    pub fn hosts(&self, now: i64) -> BTreeSet<String> {
        self.0
            .iter()
            .filter(|(_, w)| w.until > now)
            .map(|(h, _)| h.clone())
            .collect()
    }

    /// Drop malformed records of a loaded file; returns how many.
    pub fn sanitize(&mut self) -> usize {
        let n = self.0.len();
        self.0.retain(|h, w| {
            !h.is_empty()
                && clean(h, MAX_HOST)
                && clean(&w.by, MAX_BY)
                && clean(&w.reason, MAX_REASON)
                && w.until > w.since
        });
        n - self.0.len()
    }
}
