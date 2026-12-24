//! Agent registry: one-time enroll tokens (TTL 30 min) exchanged for per-host agent tokens.
//! Only SHA-256 hashes of tokens are kept (memory and `agents.json`, mode 0600). Tokens are
//! secrets: never log them.
use crate::files;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use subtle::ConstantTimeEq;

pub const ENROLL_TTL_MS: i64 = 30 * 60 * 1000;
const MAX_PENDING: usize = 10;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AgentRec {
    pub host: String,
    hash: String,
    pub created_ms: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct EnrollRec {
    pub id: String,
    hash: String,
    pub created_ms: i64,
    pub expires_ms: i64,
}

#[derive(Serialize, Deserialize, Default)]
struct Data {
    #[serde(default)]
    agents: Vec<AgentRec>,
    #[serde(default)]
    enroll: Vec<EnrollRec>,
}

/// What the Access page shows (no hashes).
#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct View {
    pub agents: Vec<AgentView>,
    pub pending: Vec<PendingView>,
}
#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AgentView {
    pub host: String,
    pub created_ms: i64,
    #[serde(flatten)]
    pub build: BuildStatus,
}
/// Which build a host's agent runs, and whether the dashboard can update it.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BuildStatus {
    pub build: String,
    pub built: i64,
    /// `current`, `old` or `unknown`, compared with the hub's own build.
    pub status: &'static str,
    pub can_update: bool,
    /// Why not (stable `code`, English `msg`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_reason: Option<noc_domain::action::Msg>,
    /// The build an update would install.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_to: Option<String>,
}
impl Default for BuildStatus {
    fn default() -> Self {
        BuildStatus {
            build: String::new(),
            built: 0,
            status: "unknown",
            can_update: false,
            update_reason: None,
            update_to: None,
        }
    }
}
#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PendingView {
    pub id: String,
    pub created_ms: i64,
    pub expires_ms: i64,
}

pub struct Registry {
    path: Option<PathBuf>,
    data: Mutex<Data>,
}

fn sha_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

fn eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn random_hex(n: usize) -> std::io::Result<String> {
    Ok(hex::encode(files::random_bytes(n)?))
}

/// Host names agents may enroll under: 1-64 of `[A-Za-z0-9._-]`, not starting with `.` or `-`.
pub fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 64
        && !h.starts_with(['.', '-'])
        && h.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

impl Registry {
    /// In-memory registry (tests, or a hub without a data dir).
    pub fn memory() -> Registry {
        Registry {
            path: None,
            data: Mutex::new(Data::default()),
        }
    }

    /// Load `path` if it exists; later changes are written back to it.
    pub fn open(path: &Path) -> anyhow::Result<Registry> {
        let data = match files::read_optional(path)? {
            Some(b) => serde_json::from_slice(&b)
                .map_err(|e| anyhow::anyhow!("parse {}: {e}", path.display()))?,
            None => Data::default(),
        };
        Ok(Registry {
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
        files::write_private(path, &body)?;
        Ok(())
    }

    fn prune(d: &mut Data, now_ms: i64) {
        d.enroll.retain(|e| e.expires_ms > now_ms);
    }

    /// New one-time enroll token. Returns (token, expires_ms).
    pub fn create_enroll(&self, now_ms: i64) -> anyhow::Result<(String, i64)> {
        let token = format!("nocj_{}", random_hex(20)?);
        let mut d = self.lock();
        Self::prune(&mut d, now_ms);
        if d.enroll.len() >= MAX_PENDING {
            d.enroll.remove(0);
        }
        let exp = now_ms + ENROLL_TTL_MS;
        d.enroll.push(EnrollRec {
            id: sha_hex(&token)[..8].to_string(),
            hash: sha_hex(&token),
            created_ms: now_ms,
            expires_ms: exp,
        });
        self.save(&d)?;
        Ok((token, exp))
    }

    /// Cancel a pending enroll token by id.
    pub fn cancel_enroll(&self, id: &str) -> anyhow::Result<bool> {
        let mut d = self.lock();
        let n = d.enroll.len();
        d.enroll.retain(|e| e.id != id);
        let hit = d.enroll.len() != n;
        if hit {
            self.save(&d)?;
        }
        Ok(hit)
    }

    /// Exchange a valid, unexpired enroll token for a new agent token bound to `host`
    /// (replacing that host's previous token). `None` when the enroll token is not valid.
    pub fn enroll(&self, token: &str, host: &str, now_ms: i64) -> anyhow::Result<Option<String>> {
        if !valid_host(host) {
            return Ok(None);
        }
        let h = sha_hex(token);
        let mut d = self.lock();
        Self::prune(&mut d, now_ms);
        let Some(i) = d.enroll.iter().position(|e| eq(&e.hash, &h)) else {
            return Ok(None);
        };
        d.enroll.remove(i);
        let agent = format!("noca_{}", random_hex(24)?);
        d.agents.retain(|a| a.host != host);
        d.agents.push(AgentRec {
            host: host.to_string(),
            hash: sha_hex(&agent),
            created_ms: now_ms,
        });
        d.agents.sort_by(|a, b| a.host.cmp(&b.host));
        self.save(&d)?;
        Ok(Some(agent))
    }

    /// True when `token` is the agent token of `host`.
    pub fn check(&self, token: &str, host: &str) -> bool {
        if !token.starts_with("noca_") {
            return false;
        }
        let h = sha_hex(token);
        self.lock()
            .agents
            .iter()
            .any(|a| a.host == host && eq(&a.hash, &h))
    }

    pub fn has(&self, host: &str) -> bool {
        self.lock().agents.iter().any(|a| a.host == host)
    }

    /// Remove `host`'s agent token. Returns whether it had one.
    pub fn revoke(&self, host: &str) -> anyhow::Result<bool> {
        let mut d = self.lock();
        let n = d.agents.len();
        d.agents.retain(|a| a.host != host);
        let hit = d.agents.len() != n;
        if hit {
            self.save(&d)?;
        }
        Ok(hit)
    }

    pub fn view(&self, now_ms: i64) -> View {
        let d = self.lock();
        View {
            agents: d
                .agents
                .iter()
                .map(|a| AgentView {
                    host: a.host.clone(),
                    created_ms: a.created_ms,
                    build: BuildStatus::default(),
                })
                .collect(),
            pending: d
                .enroll
                .iter()
                .filter(|e| e.expires_ms > now_ms)
                .map(|e| PendingView {
                    id: e.id.clone(),
                    created_ms: e.created_ms,
                    expires_ms: e.expires_ms,
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enroll_once_then_check_bound_to_host() {
        let r = Registry::memory();
        let (j, exp) = r.create_enroll(1000).unwrap();
        assert_eq!(exp, 1000 + ENROLL_TTL_MS);
        assert!(j.starts_with("nocj_"));
        let a = r.enroll(&j, "pi", 2000).unwrap().expect("valid");
        assert!(r.check(&a, "pi"));
        assert!(!r.check(&a, "other"));
        assert!(!r.check("noca_wrong", "pi"));
        // one-time
        assert!(r.enroll(&j, "pi2", 2000).unwrap().is_none());
        assert!(r.view(2000).pending.is_empty());
    }

    #[test]
    fn expired_bad_host_and_revoke() {
        let r = Registry::memory();
        let (j, _) = r.create_enroll(0).unwrap();
        assert!(r.enroll(&j, "pi", ENROLL_TTL_MS + 1).unwrap().is_none());
        let (j, _) = r.create_enroll(0).unwrap();
        assert!(r.enroll(&j, "../x", 1).unwrap().is_none());
        assert!(
            r.enroll(&j, "pi", 1).unwrap().is_some(),
            "bad host does not consume the token"
        );
        assert!(r.has("pi"));
        assert!(r.revoke("pi").unwrap());
        assert!(!r.has("pi"));
        assert!(!r.revoke("pi").unwrap());
    }

    #[test]
    fn re_enroll_replaces_token_and_persists_hashes_only() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("agents.json");
        let r = Registry::open(&p).unwrap();
        let (j1, _) = r.create_enroll(0).unwrap();
        let a1 = r.enroll(&j1, "pi", 1).unwrap().unwrap();
        let (j2, _) = r.create_enroll(0).unwrap();
        let a2 = r.enroll(&j2, "pi", 2).unwrap().unwrap();
        assert!(!r.check(&a1, "pi") && r.check(&a2, "pi"));
        let raw = std::fs::read_to_string(&p).unwrap();
        assert!(!raw.contains(&a2) && !raw.contains(&j2));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let r2 = Registry::open(&p).unwrap();
        assert!(r2.check(&a2, "pi"));
        assert_eq!(r2.view(3).agents.len(), 1);
    }

    #[test]
    fn host_names() {
        for ok in ["pi", "nas-1", "media.lan", "a_b"] {
            assert!(valid_host(ok), "{ok}");
        }
        for bad in ["", "-x", ".x", "a b", "a/b", "a;b", &"x".repeat(65)] {
            assert!(!valid_host(bad), "{bad}");
        }
    }
}
