use anyhow::Context;
use noc_app::CapacityStore;
use noc_domain::capacity::History;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

/// `capacity.json`: per host, per mount `[ts_ms, used, total]` samples, written atomically
/// (tmp + rename) like `alerts.json`.
pub struct JsonCapacityStore {
    path: PathBuf,
    tmp: PathBuf,
}

impl JsonCapacityStore {
    pub fn new(dir: PathBuf) -> Self {
        JsonCapacityStore {
            path: dir.join("capacity.json"),
            tmp: dir.join("capacity.json.tmp"),
        }
    }
}

impl CapacityStore for JsonCapacityStore {
    fn save(&self, h: &History) -> anyhow::Result<()> {
        let b = serde_json::to_vec(h)?;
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

    fn load(&self) -> anyhow::Result<History> {
        let b = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(History::default()),
            Err(e) => {
                tracing::warn!("{}: {e}", self.path.display());
                return Ok(History::default());
            }
        };
        Ok(serde_json::from_slice(&b).unwrap_or_else(|e| {
            tracing::warn!("{}: {e}", self.path.display());
            History::default()
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_missing_file() {
        let dir = std::env::temp_dir().join(format!("noc-cap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = JsonCapacityStore::new(dir.clone());
        assert_eq!(s.load().unwrap(), History::default());
        let mut h = History::default();
        h.record("a", "/data", 1_800_000_000_000, 5, 10);
        s.save(&h).unwrap();
        assert_eq!(s.load().unwrap(), h);
        std::fs::write(dir.join("capacity.json"), b"{bad").unwrap();
        assert_eq!(s.load().unwrap(), History::default());
        std::fs::remove_dir_all(dir).ok();
    }
}
