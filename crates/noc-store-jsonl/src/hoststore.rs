use anyhow::Context;
use noc_app::{HostStore, Known};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

pub const HOSTS_FILE: &str = "hosts.json";

#[derive(Serialize, Deserialize)]
struct Doc {
    version: u32,
    #[serde(default)]
    hosts: BTreeMap<String, i64>,
    #[serde(default)]
    raises: BTreeMap<String, Vec<i64>>,
}

/// `hosts.json`: `{"version":1,"hosts":{"<host>":<last seen, unix ms>},"raises":{"<alert>":
/// [<unix ms>, ...]}}`, written atomically (tmp + fsync + rename, mode 0600). A broken or unknown-version file is
/// logged and ignored (replaced on the next save); malformed records are dropped on load.
pub struct JsonHostStore {
    path: PathBuf,
    tmp: PathBuf,
}

impl JsonHostStore {
    pub fn new(dir: PathBuf) -> Self {
        JsonHostStore {
            path: dir.join(HOSTS_FILE),
            tmp: dir.join(format!("{HOSTS_FILE}.tmp")),
        }
    }
}

impl HostStore for JsonHostStore {
    fn save(&self, known: &Known) -> anyhow::Result<()> {
        let mut b = serde_json::to_vec_pretty(&Doc {
            version: 1,
            hosts: known.hosts.clone(),
            raises: known.raises.clone(),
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

    fn load(&self) -> anyhow::Result<Known> {
        let b = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Known::default()),
            Err(e) => {
                tracing::warn!("{}: {}", self.path.display(), e.kind());
                return Ok(Known::default());
            }
        };
        let mut known = match serde_json::from_slice::<Doc>(&b) {
            Ok(d) if d.version == 1 => Known {
                hosts: d.hosts,
                raises: d.raises,
            },
            Ok(d) => {
                tracing::warn!("{}: unknown version {}", self.path.display(), d.version);
                return Ok(Known::default());
            }
            Err(e) => {
                tracing::warn!("{}: {e}", self.path.display());
                return Ok(Known::default());
            }
        };
        known.hosts.retain(|h, seen| !h.is_empty() && *seen > 0);
        Ok(known)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_private_and_bad_file_ignored() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let s = JsonHostStore::new(d.path().to_path_buf());
        assert_eq!(s.load().unwrap(), Known::default());
        let seen = Known {
            hosts: [("nas".to_string(), 5), ("pi".to_string(), 9)].into(),
            raises: [("nas/load".to_string(), vec![3, 4])].into(),
        };
        s.save(&seen).unwrap();
        let p = d.path().join(HOSTS_FILE);
        let mode = std::fs::metadata(&p).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(!d.path().join(format!("{HOSTS_FILE}.tmp")).exists());
        assert_eq!(s.load().unwrap(), seen);
        for bad in ["{nope", r#"{"version":2,"hosts":{"nas":5}}"#] {
            std::fs::write(&p, bad).unwrap();
            assert_eq!(s.load().unwrap(), Known::default());
        }
    }
}
