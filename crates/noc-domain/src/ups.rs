//! UPS / power status reported by the agent (NUT `upsc` or apcupsd `apcaccess`), plus the
//! derived flags the alert rules use. Pure; the parsers live in `noc-agent`.
use serde::{Deserialize, Serialize};

/// One UPS. Numbers are negative when the UPS does not report them.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Ups {
    /// NUT device name or apcupsd `UPSNAME`.
    pub name: String,
    pub model: String,
    /// `nut` or `apcupsd`.
    pub source: String,
    /// NUT status tokens, space separated: `OL`, `OB`, `LB`, `CHRG`, `DISCHRG`, `RB`, `OVER`...
    pub status: String,
    /// Battery charge, percent.
    pub battery: f64,
    /// Estimated runtime on battery, seconds.
    pub runtime: i64,
    /// Load, percent.
    pub load: f64,
    /// Input (mains) voltage.
    pub input_v: f64,
}

impl Ups {
    pub fn has(&self, tok: &str) -> bool {
        self.status.split_whitespace().any(|t| t == tok)
    }
    pub fn on_battery(&self) -> bool {
        self.has("OB")
    }
    pub fn low_battery(&self) -> bool {
        self.has("LB")
    }
    pub fn replace_battery(&self) -> bool {
        self.has("RB")
    }
}
