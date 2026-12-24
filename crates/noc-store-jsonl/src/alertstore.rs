use anyhow::Context;
use noc_app::AlertStore;
use noc_domain::alert::SavedAlert;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

/// `alerts.json`: an array of alert + `sig`, written atomically (tmp + rename).
pub struct JsonAlertStore {
    path: PathBuf,
    tmp: PathBuf,
}

impl JsonAlertStore {
    pub fn new(dir: PathBuf) -> Self {
        JsonAlertStore {
            path: dir.join("alerts.json"),
            tmp: dir.join("alerts.json.tmp"),
        }
    }
}

impl AlertStore for JsonAlertStore {
    fn save(&self, alerts: &[SavedAlert]) -> anyhow::Result<()> {
        let b = serde_json::to_vec(alerts)?;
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

    fn load(&self) -> anyhow::Result<Vec<SavedAlert>> {
        let b = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                tracing::warn!("{}: {e}", self.path.display());
                return Ok(Vec::new());
            }
        };
        match serde_json::from_slice(&b) {
            Ok(list) => Ok(list),
            Err(e) => {
                tracing::warn!("{}: {e}", self.path.display());
                Ok(Vec::new())
            }
        }
    }
}
