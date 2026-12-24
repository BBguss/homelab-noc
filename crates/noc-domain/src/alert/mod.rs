//! Alert engine (port of Go `hub.go` alerts): pure evaluation, no I/O.
use crate::model::{Metrics, State};
use crate::severity::Severity;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub mod ack;
mod backups;
mod gpurules;
mod invrules;
mod memrules;
mod rules;
mod sources;
mod sshfail;
mod storagerules;
mod suppress;
mod synorules;
mod tracker;
mod transition;
mod upsrules;
mod virtrules;

pub use ack::{AckMode, AckRec, AckView, Acks, AlertOut, Lift, MuteView};
pub use gpurules::SUSTAIN_GPU_LOST_MS;
pub use invrules::{REACH_FAILS, public_ip};
pub use memrules::{
    DISK_CRIT, DISK_HYST, DISK_WARN, LOAD_CLEAR, LOAD_WARN, MEM_CLEAR, MEM_WARN, MIN_HOLD_MS,
    MLOCK_CLEAR, MLOCK_WARN, top_procs_text,
};
pub use rules::{
    DOWN_AFTER_MS, LATE_AFTER_MS, SUSTAIN_GUEST_MS, SUSTAIN_LOAD_MS, SUSTAIN_TEMP_MS, evaluate,
    evaluate_with, inv_alert_key, state_alert_key, sustain_ms,
};
pub use sources::UNSAID_GRACE_MS;
pub use sshfail::{SshFailTracker, WEB_ACCESS_ALERT, WebAccessTracker};
pub use tracker::{
    Outcome, PERSIST_MS, RECUR_QUIET_MS, RECUR_RETURNS, RECUR_WINDOW_MS, RETELL_MS,
    SHARED_SETTLE_MS, SHARED_WINDOW_MS, SILENCE_MIN_MS, START_GRACE_MS, TEMP_CLEAR_MS, Tracker,
    often, share_window_ms,
};
pub use transition::{Transition, TransitionKind, alert_order, transition_event};

/// An active alert; JSON matches Go's `Alert` (`sig` is not part of it).
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
pub struct Alert {
    pub id: String,
    pub sev: Severity,
    pub host: String,
    pub title: String,
    pub detail: String,
    pub since: i64,
    /// Stable dotted code of what is wrong (`reach.internet`, `temp.cpu`): the UI and the
    /// notifier translate it with `params`; `title`/`detail` are the English fallback.
    /// Empty on alerts saved by an older hub.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub code: String,
    #[serde(default, skip_serializing_if = "crate::event::Fields::is_empty")]
    pub params: crate::event::Fields,
    /// Identity of what is wrong; a change is logged as UPDATED.
    #[serde(skip)]
    pub sig: String,
}

/// Element of `alerts.json`: an alert plus its `sig`.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
pub struct SavedAlert {
    #[serde(flatten)]
    pub alert: Alert,
    #[serde(default)]
    pub sig: String,
}

/// What the evaluator needs to know about one host.
pub struct HostView<'a> {
    pub name: &'a str,
    pub last_seen_ms: i64,
    pub metrics: Option<&'a Metrics>,
    pub state: Option<&'a State>,
    pub inv: Option<&'a crate::inv::Inventory>,
}

/// Everything one evaluation needs. Build it with `..Default::default()`: fields get added.
pub struct AlertInput<'a> {
    pub hosts: Vec<HostView<'a>>,
    pub ignore_units: &'a BTreeSet<String>,
    /// (host, ip, failures within the last 5 minutes); see `SshFailTracker::counts`.
    pub ssh_brute: Vec<(String, String, usize)>,
    /// (host, user, ip, web panel accesses within the last hour); see `WebAccessTracker`.
    pub web_access: Vec<(String, String, String, usize)>,
    /// Flapping services; see `flap::FlapTracker::alerts`.
    pub flaps: Vec<crate::flap::FlapAlert>,
    /// Volumes projected to fill up soon; see `capacity::History::alerting`.
    pub capacity: Vec<crate::capacity::CapacityAlert>,
    /// Hosts in a planned maintenance window: nothing new is raised for them (see `Tracker`).
    pub maintenance: &'a BTreeSet<String>,
    /// Ids of snoozed alerts: what is to be told about them waits until the snooze ends.
    pub snoozed: &'a BTreeSet<String>,
    /// The host the hub runs on: it carries the `outage` alert and is not a remote host.
    pub hub_host: &'a str,
    /// The hub's own commit and commit time (unix ms, 0 unknown), for `agent.old`.
    pub hub_build: &'a str,
    pub hub_built: i64,
    pub now_ms: i64,
}

static NO_NAMES: BTreeSet<String> = BTreeSet::new();

impl Default for AlertInput<'_> {
    fn default() -> Self {
        AlertInput {
            hosts: Vec::new(),
            ignore_units: &NO_NAMES,
            ssh_brute: Vec::new(),
            web_access: Vec::new(),
            flaps: Vec::new(),
            capacity: Vec::new(),
            maintenance: &NO_NAMES,
            snoozed: &NO_NAMES,
            hub_host: "",
            hub_build: "",
            hub_built: 0,
            now_ms: 0,
        }
    }
}
