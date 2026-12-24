//! Port for the SMART trend history (`smart-trends.json` in the hub data dir).
use noc_domain::smarttrend::SmartTrends;

pub trait SmartStore: Send {
    fn load(&self) -> anyhow::Result<SmartTrends>;
    fn save(&self, t: &SmartTrends) -> anyhow::Result<()>;
}

/// Minimum time between two writes of the history file while it keeps changing.
pub const SAVE_EVERY_MS: i64 = 10 * 60_000;
