use anyhow::Context;
use noc_app::SmartStore;
use noc_domain::smarttrend::SmartTrends;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

/// `smart-trends.json`: the SMART history, written atomically (tmp + rename). A missing or
/// unreadable file loads as an empty history (logged), so it can never stop the hub.
pub struct JsonSmartStore {
    path: PathBuf,
    tmp: PathBuf,
}

impl JsonSmartStore {
    pub fn new(dir: PathBuf) -> Self {
        JsonSmartStore {
            path: dir.join("smart-trends.json"),
            tmp: dir.join("smart-trends.json.tmp"),
        }
    }
}

impl SmartStore for JsonSmartStore {
    fn save(&self, t: &SmartTrends) -> anyhow::Result<()> {
        let b = serde_json::to_vec(t)?;
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o640)
            .open(&self.tmp)
            .with_context(|| format!("write {}", self.tmp.display()))?;
        f.write_all(&b)
            .with_context(|| format!("write {}", self.tmp.display()))?;
        drop(f);
        std::fs::rename(&self.tmp, &self.path)
            .with_context(|| format!("rename to {}", self.path.display()))
    }

    fn load(&self) -> anyhow::Result<SmartTrends> {
        let b = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(SmartTrends::default()),
            Err(e) => {
                tracing::warn!("{}: {e}", self.path.display());
                return Ok(SmartTrends::default());
            }
        };
        Ok(serde_json::from_slice(&b).unwrap_or_else(|e| {
            tracing::warn!("{}: {e}", self.path.display());
            SmartTrends::default()
        }))
    }
}
