use anyhow::Context;
use noc_app::AckStore;
use noc_domain::alert::Acks;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

pub const ACKS_FILE: &str = "alert-acks.json";

#[derive(Serialize, Deserialize)]
struct Doc {
    version: u32,
    #[serde(default)]
    acks: Acks,
}

/// `alert-acks.json`: `{"version":1,"acks":{"<alert id>":{mode,until?,by,at,sig,sev,host,title}}}`,
/// written atomically (tmp + fsync + rename, mode 0600). A broken or unknown-version file is
/// logged and ignored (replaced on the next save); malformed records are dropped on load.
pub struct JsonAckStore {
    path: PathBuf,
    tmp: PathBuf,
}

impl JsonAckStore {
    pub fn new(dir: PathBuf) -> Self {
        JsonAckStore {
            path: dir.join(ACKS_FILE),
            tmp: dir.join(format!("{ACKS_FILE}.tmp")),
        }
    }
}

impl AckStore for JsonAckStore {
    fn save(&self, acks: &Acks) -> anyhow::Result<()> {
        let mut b = serde_json::to_vec_pretty(&Doc {
            version: 1,
            acks: acks.clone(),
        })?;
        b.push(b'\n');
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&self.tmp)
            .with_context(|| format!("write {}", self.tmp.display()))?;
        f.write_all(&b)
            .and_then(|()| f.sync_all())
            .with_context(|| format!("write {}", self.tmp.display()))?;
        drop(f);
        std::fs::rename(&self.tmp, &self.path)
            .with_context(|| format!("rename to {}", self.path.display()))
    }

    fn load(&self) -> anyhow::Result<Acks> {
        let b = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Acks::default()),
            Err(e) => {
                tracing::warn!("{}: {}", self.path.display(), e.kind());
                return Ok(Acks::default());
            }
        };
        let mut acks = match serde_json::from_slice::<Doc>(&b) {
            Ok(d) if d.version == 1 => d.acks,
            Ok(d) => {
                tracing::warn!("{}: unknown version {}", self.path.display(), d.version);
                return Ok(Acks::default());
            }
            Err(e) => {
                tracing::warn!("{}: {e}", self.path.display());
                return Ok(Acks::default());
            }
        };
        let dropped = acks.sanitize();
        if dropped > 0 {
            tracing::warn!("{}: dropped {dropped} bad records", self.path.display());
        }
        Ok(acks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use noc_domain::alert::{AckMode, Alert};
    use noc_domain::severity::Severity;

    #[test]
    fn round_trip_private_and_bad_file_ignored() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let s = JsonAckStore::new(d.path().to_path_buf());
        assert!(s.load().unwrap().0.is_empty());
        let mut k = Acks::default();
        let a = Alert {
            id: "nas/units".into(),
            sev: Severity::Warn,
            host: "nas".into(),
            title: "Unit failed".into(),
            sig: "synoindex.service".into(),
            ..Default::default()
        };
        k.set(&a, AckMode::Mute, None, "Firefox · 10.0.0.1", 5)
            .unwrap();
        s.save(&k).unwrap();
        let p = d.path().join(ACKS_FILE);
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(s.load().unwrap(), k);
        std::fs::write(&p, b"{nope").unwrap();
        assert!(s.load().unwrap().0.is_empty());
        std::fs::write(&p, br#"{"version":2,"acks":{}}"#).unwrap();
        assert!(s.load().unwrap().0.is_empty());
    }
}
