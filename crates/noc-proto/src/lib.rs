//! Wire envelope shared by agent, hub and web (field names match Go's JSON tags).
pub mod actions;
pub mod release;

use noc_domain::event::Event;
use noc_domain::inv::Inventory;
use noc_domain::model::{Metrics, State};
use serde::{Deserialize, Serialize};

/// Body of `POST /api/ingest`.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
pub struct Ingest {
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<Metrics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<State>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<Event>,
    /// Phase 3 inventory; sent when it changed (or once a minute).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inv: Option<Inventory>,
}

/// A planned maintenance window of one host.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Maintenance {
    pub host: String,
    pub since: i64,
    /// End (unix ms); always set, at most 7 days ahead.
    pub until: i64,
    pub by: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HostOut {
    pub name: String,
    pub metrics: Option<Metrics>,
    pub state: Option<State>,
    pub last_seen: i64,
    pub online: bool,
    /// `live`, `late` (nothing for 15 s, not alarming yet) or `down`; `online` stays true
    /// until `down`.
    pub link: String,
    /// Set while the host is in maintenance: its alerts are recorded but not raised or sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maintenance: Option<Maintenance>,
    /// Present in snapshots, and in live `host` updates only when a new inventory arrived
    /// (the browser keeps the previous one otherwise).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inv: Option<Inventory>,
    /// Restarts in the last hour per `"u|<unit>"`, `"c|<container>"`, `"pm|<app>"` (hub-computed,
    /// only services that restarted).
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub flaps: std::collections::BTreeMap<String, u32>,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HistOut {
    pub ts: Vec<i64>,
    pub cpu: Vec<f64>,
    pub mem: Vec<f64>,
    pub load1: Vec<f64>,
    pub rx: Vec<f64>,
    pub tx: Vec<f64>,
    pub gutil: Vec<Vec<f64>>,
    pub gtemp: Vec<Vec<f64>>,
    pub gmem: Vec<Vec<f64>>,
    /// CPU and hottest-disk temperature, °C (0 = unknown).
    pub ctemp: Vec<f64>,
    pub dtemp: Vec<f64>,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
pub struct HostSnap {
    #[serde(flatten)]
    pub host: HostOut,
    pub hist: HistOut,
}

/// Body of `GET /api/snapshot`.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
pub struct Snapshot {
    pub version: String,
    /// Git commit of the hub and its commit time (unix ms), like `State::agent_build`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub build: String,
    #[serde(default)]
    pub built: i64,
    pub now: i64,
    pub hosts: Vec<HostSnap>,
    pub events: Vec<Event>,
    /// Active alerts, each with its `ack` (if acked, snoozed or muted).
    pub alerts: Vec<noc_domain::alert::AlertOut>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingest_skips_empty_parts() {
        let i = Ingest {
            host: "h".into(),
            ..Default::default()
        };
        assert_eq!(serde_json::to_string(&i).unwrap(), r#"{"host":"h"}"#);
    }

    #[test]
    fn host_snap_flattens_and_uses_camel_last_seen() {
        let s = HostSnap {
            host: HostOut {
                name: "h".into(),
                last_seen: 5,
                online: true,
                ..Default::default()
            },
            hist: HistOut::default(),
        };
        let v: serde_json::Value = serde_json::to_value(&s).unwrap();
        assert_eq!(v["name"], "h");
        assert_eq!(v["lastSeen"], 5);
        assert!(v["metrics"].is_null());
        assert!(v["hist"]["gutil"].is_array());
        let back: HostSnap = serde_json::from_value(v).unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn snapshot_field_names_match_go() {
        let v = serde_json::to_value(Snapshot::default()).unwrap();
        for k in ["version", "now", "hosts", "events", "alerts"] {
            assert!(v.get(k).is_some(), "missing {k}");
        }
        assert_eq!(v.as_object().unwrap().len(), 6);
    }
}
