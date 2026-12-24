use anyhow::Context;
use noc_app::MaintStore;
use noc_domain::maintenance::Windows;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

pub const MAINT_FILE: &str = "maintenance.json";

#[derive(Serialize, Deserialize)]
struct Doc {
    version: u32,
    #[serde(default)]
    hosts: Windows,
}

/// `maintenance.json`: `{"version":1,"hosts":{"<host>":{since,until,by,reason}}}`,
/// written atomically (tmp + fsync + rename, mode 0600). A broken or unknown-version file is
/// logged and ignored (replaced on the next save); malformed records are dropped on load.
pub struct JsonMaintStore {
    path: PathBuf,
    tmp: PathBuf,
}

impl JsonMaintStore {
    pub fn new(dir: PathBuf) -> Self {
        JsonMaintStore {
            path: dir.join(MAINT_FILE),
            tmp: dir.join(format!("{MAINT_FILE}.tmp")),
        }
    }
}

impl MaintStore for JsonMaintStore {
    fn save(&self, hosts: &Windows) -> anyhow::Result<()> {
        let mut b = serde_json::to_vec_pretty(&Doc {
            version: 1,
            hosts: hosts.clone(),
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

    fn load(&self) -> anyhow::Result<Windows> {
        let b = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Windows::default()),
            Err(e) => {
                tracing::warn!("{}: {}", self.path.display(), e.kind());
                return Ok(Windows::default());
            }
        };
        let mut hosts = match serde_json::from_slice::<Doc>(&b) {
            Ok(d) if d.version == 1 => d.hosts,
            Ok(d) => {
                tracing::warn!("{}: unknown version {}", self.path.display(), d.version);
                return Ok(Windows::default());
            }
            Err(e) => {
                tracing::warn!("{}: {e}", self.path.display());
                return Ok(Windows::default());
            }
        };
        let dropped = hosts.sanitize();
        if dropped > 0 {
            tracing::warn!("{}: dropped {dropped} bad records", self.path.display());
        }
        Ok(hosts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_private_and_bad_file_ignored() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let s = JsonMaintStore::new(d.path().to_path_buf());
        assert!(s.load().unwrap().0.is_empty());
        let mut w = Windows::default();
        w.start("nas", 60, "disk swap", "me", 5).unwrap();
        s.save(&w).unwrap();
        let p = d.path().join(MAINT_FILE);
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!d.path().join(format!("{MAINT_FILE}.tmp")).exists());
        assert_eq!(s.load().unwrap(), w);
        // One bad record does not cost the others.
        std::fs::write(
            &p,
            br#"{"version":1,"hosts":{"nas":{"since":5,"until":9},"pi":{"since":9,"until":5}}}"#,
        )
        .unwrap();
        assert_eq!(s.load().unwrap().0.len(), 1);
        for bad in ["{nope", r#"{"version":2,"hosts":{}}"#] {
            std::fs::write(&p, bad).unwrap();
            assert!(s.load().unwrap().0.is_empty());
        }
    }
}
