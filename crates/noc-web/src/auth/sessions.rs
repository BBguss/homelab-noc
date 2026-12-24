//! Server-side dashboard sessions (`sessions.json`, mode 0600). The cookie carries a random
//! 32-byte token; only its SHA-256 is stored, next to a short device label, the client IP and
//! timestamps. A session ends 30 days after it was last used, when revoked, or at logout.
use crate::files;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

pub const SESSION_TTL_MS: i64 = 30 * 24 * 3600 * 1000;
pub const MAX_SESSIONS: usize = 50;
/// `last_seen` is written at most once per this interval per session.
const TOUCH_MS: i64 = 60_000;
/// Length of the public session id (hex prefix of the token hash).
pub const ID_LEN: usize = 12;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
struct Rec {
    hash: String,
    device: String,
    ip: String,
    created_ms: i64,
    last_seen_ms: i64,
}

impl Rec {
    fn id(&self) -> &str {
        &self.hash[..ID_LEN.min(self.hash.len())]
    }
}

#[derive(Serialize, Deserialize, Default)]
struct Data {
    #[serde(default)]
    sessions: Vec<Rec>,
}

/// What the Access page shows (no hashes).
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SessionView {
    pub id: String,
    pub device: String,
    pub ip: String,
    pub created_ms: i64,
    pub last_seen_ms: i64,
    pub current: bool,
}

pub struct SessionStore {
    path: Option<PathBuf>,
    data: Mutex<Data>,
}

fn sha_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

impl SessionStore {
    pub fn memory() -> SessionStore {
        SessionStore {
            path: None,
            data: Mutex::new(Data::default()),
        }
    }

    /// Load `path` if it exists; later changes are written back to it.
    pub fn open(path: &Path) -> anyhow::Result<SessionStore> {
        let data = match files::read_optional(path)? {
            Some(b) => serde_json::from_slice(&b)
                .map_err(|e| anyhow::anyhow!("parse {}: {e}", path.display()))?,
            None => Data::default(),
        };
        Ok(SessionStore {
            path: Some(path.to_path_buf()),
            data: Mutex::new(data),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Data> {
        self.data.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn save(&self, d: &Data) -> anyhow::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let body = serde_json::to_vec_pretty(d)?;
        files::write_private(path, &body)
            .map_err(|e| anyhow::anyhow!("write {}: {}", path.display(), e.kind()))
    }

    /// Drop expired sessions. Returns whether any went.
    fn prune(d: &mut Data, now_ms: i64) -> bool {
        let n = d.sessions.len();
        d.sessions
            .retain(|s| s.last_seen_ms + SESSION_TTL_MS > now_ms);
        d.sessions.len() != n
    }

    /// Start a session; returns the cookie token. Beyond `MAX_SESSIONS` the least recently
    /// used ones are dropped.
    pub fn create(&self, device: &str, ip: &str, now_ms: i64) -> anyhow::Result<String> {
        let token = format!("nocs_{}", hex::encode(files::random_bytes(32)?));
        let mut d = self.lock();
        Self::prune(&mut d, now_ms);
        d.sessions.push(Rec {
            hash: sha_hex(&token),
            device: device.to_string(),
            ip: ip.to_string(),
            created_ms: now_ms,
            last_seen_ms: now_ms,
        });
        if d.sessions.len() > MAX_SESSIONS {
            d.sessions
                .sort_by_key(|s| std::cmp::Reverse(s.last_seen_ms));
            d.sessions.truncate(MAX_SESSIONS);
        }
        self.save(&d)?;
        Ok(token)
    }

    /// The session id for a live `token` (touching its last use), else `None`.
    pub fn check(&self, token: &str, now_ms: i64) -> Option<String> {
        if !token.starts_with("nocs_") {
            return None;
        }
        let h = sha_hex(token);
        let mut d = self.lock();
        let i = d
            .sessions
            .iter()
            .position(|s| super::creds::ct_eq(&s.hash, &h))?;
        let s = &mut d.sessions[i];
        if s.last_seen_ms + SESSION_TTL_MS <= now_ms {
            Self::prune(&mut d, now_ms);
            self.save_logged(&d);
            return None;
        }
        let id = s.id().to_string();
        if now_ms - s.last_seen_ms >= TOUCH_MS {
            s.last_seen_ms = now_ms;
            self.save_logged(&d);
        }
        Some(id)
    }

    fn save_logged(&self, d: &Data) {
        if let Err(e) = self.save(d) {
            tracing::warn!("save sessions: {e:#}");
        }
    }

    /// Remove the session with this id. Returns its device label when it existed.
    pub fn revoke(&self, id: &str) -> anyhow::Result<Option<String>> {
        if id.len() != ID_LEN {
            return Ok(None);
        }
        let mut d = self.lock();
        let Some(i) = d.sessions.iter().position(|s| s.id() == id) else {
            return Ok(None);
        };
        let s = d.sessions.remove(i);
        self.save(&d)?;
        Ok(Some(s.device))
    }

    /// Remove the session behind `token` (logout). Returns whether it existed.
    pub fn revoke_token(&self, token: &str) -> anyhow::Result<bool> {
        let h = sha_hex(token);
        let mut d = self.lock();
        let n = d.sessions.len();
        d.sessions.retain(|s| !super::creds::ct_eq(&s.hash, &h));
        let hit = d.sessions.len() != n;
        if hit {
            self.save(&d)?;
        }
        Ok(hit)
    }

    /// Remove every session except `keep` (an id). Returns how many went.
    pub fn revoke_others(&self, keep: &str) -> anyhow::Result<usize> {
        let mut d = self.lock();
        let n = d.sessions.len();
        d.sessions.retain(|s| s.id() == keep);
        let gone = n - d.sessions.len();
        if gone > 0 {
            self.save(&d)?;
        }
        Ok(gone)
    }

    /// Live sessions, most recently used first; `current` marks the caller's.
    pub fn list(&self, now_ms: i64, current: Option<&str>) -> Vec<SessionView> {
        let d = self.lock();
        let mut v: Vec<SessionView> = d
            .sessions
            .iter()
            .filter(|s| s.last_seen_ms + SESSION_TTL_MS > now_ms)
            .map(|s| SessionView {
                id: s.id().to_string(),
                device: s.device.clone(),
                ip: s.ip.clone(),
                created_ms: s.created_ms,
                last_seen_ms: s.last_seen_ms,
                current: current == Some(s.id()),
            })
            .collect();
        v.sort_by_key(|s| std::cmp::Reverse(s.last_seen_ms));
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_check_and_expiry() {
        let s = SessionStore::memory();
        let t = s.create("Firefox · Linux", "10.0.0.2", 1000).unwrap();
        assert!(t.starts_with("nocs_") && t.len() == 5 + 64);
        let id = s.check(&t, 2000).expect("live");
        assert_eq!(id.len(), ID_LEN);
        assert!(s.check("nocs_nope", 2000).is_none());
        assert!(s.check("garbage", 2000).is_none());
        // sliding expiry: used at 2 min, so alive until 2 min + TTL
        assert!(s.check(&t, 120_000).is_some());
        assert!(s.check(&t, 120_000 + SESSION_TTL_MS - 1).is_some());
        let last = s.list(0, None)[0].last_seen_ms;
        assert!(s.check(&t, last + SESSION_TTL_MS).is_none());
        assert!(s.list(0, None).is_empty(), "expired session pruned");
    }

    #[test]
    fn touch_is_throttled() {
        let s = SessionStore::memory();
        let t = s.create("d", "ip", 0).unwrap();
        s.check(&t, 30_000);
        assert_eq!(s.list(30_000, None)[0].last_seen_ms, 0);
        s.check(&t, 60_000);
        assert_eq!(s.list(60_000, None)[0].last_seen_ms, 60_000);
    }

    #[test]
    fn cap_drops_least_recently_used() {
        let s = SessionStore::memory();
        let first = s.create("first", "ip", 0).unwrap();
        for i in 1..=MAX_SESSIONS as i64 {
            s.create("d", "ip", i).unwrap();
        }
        let l = s.list(100, None);
        assert_eq!(l.len(), MAX_SESSIONS);
        assert!(l.iter().all(|v| v.device != "first"));
        assert!(s.check(&first, 100).is_none());
    }

    #[test]
    fn revoke_by_id_token_and_others() {
        let s = SessionStore::memory();
        let a = s.create("A", "ip", 0).unwrap();
        let b = s.create("B", "ip", 0).unwrap();
        let c = s.create("C", "ip", 0).unwrap();
        let ia = s.check(&a, 0).unwrap();
        let ib = s.check(&b, 0).unwrap();
        let l = s.list(0, Some(&ia));
        assert!(l.iter().find(|v| v.id == ia).unwrap().current);
        assert_eq!(l.iter().filter(|v| v.current).count(), 1);
        assert_eq!(s.revoke(&ib).unwrap().as_deref(), Some("B"));
        assert!(s.revoke(&ib).unwrap().is_none());
        assert!(s.revoke("short").unwrap().is_none());
        assert!(s.check(&b, 0).is_none());
        assert!(s.revoke_token(&c).unwrap());
        assert!(!s.revoke_token(&c).unwrap());
        s.create("D", "ip", 0).unwrap();
        assert_eq!(s.revoke_others(&ia).unwrap(), 1);
        assert_eq!(s.list(0, None).len(), 1);
        assert!(s.check(&a, 0).is_some());
    }

    #[test]
    fn persists_hashes_only_0600() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("sessions.json");
        let s = SessionStore::open(&p).unwrap();
        let t = s.create("Firefox · Linux", "10.0.0.2", 5).unwrap();
        let raw = std::fs::read_to_string(&p).unwrap();
        assert!(!raw.contains(&t) && raw.contains("Firefox"));
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let s2 = SessionStore::open(&p).unwrap();
        assert!(s2.check(&t, 10).is_some());
    }
}
