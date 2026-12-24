//! Dashboard sign-in: admin password (+ optional PIN for nearby clients), first-run setup with a
//! one-time setup code, server-side sessions and lockout. Files in the data dir (all 0600):
//! `auth.json` (credential hashes), `sessions.json` (session hashes), `setup-code` (only while
//! unconfigured). Passwords, PINs, tokens and the setup code are secrets: never log them
//! (the setup code is logged once at hub start, by design, so the owner can read it).
pub mod client;
pub mod creds;
pub mod lockout;
pub mod sessions;

use crate::files;
use creds::Creds;
use lockout::Lockout;
use sessions::SessionStore;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

pub const COOKIE_NAME: &str = "noc_session";
pub const AUTH_FILE: &str = "auth.json";
pub const SESSIONS_FILE: &str = "sessions.json";
pub const SETUP_CODE_FILE: &str = "setup-code";

/// Why setup was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum SetupError {
    /// Already configured.
    Configured,
    /// Neither the setup code nor the old login key.
    BadCode,
    WeakPassword,
    BadPin,
    Io(String),
}

struct State {
    creds: Option<Creds>,
    /// Present only while unconfigured.
    setup_code: Option<String>,
}

pub struct Auth {
    auth_path: Option<PathBuf>,
    code_path: Option<PathBuf>,
    /// Old shared login key, accepted as a setup code during migration (never for login).
    login_key: Option<String>,
    state: Mutex<State>,
    sessions: SessionStore,
    lockout: Mutex<Lockout>,
}

/// Read a setup-code file: `Some(code)` when it holds a well-formed code.
fn read_code(path: &Path) -> anyhow::Result<Option<String>> {
    Ok(files::read_optional(path)?
        .map(|b| String::from_utf8_lossy(&b).trim().to_string())
        .filter(|c| creds::valid_code(c)))
}

fn write_code(path: &Path, code: &str) -> anyhow::Result<()> {
    files::write_private(path, format!("{code}\n").as_bytes())
        .map_err(|e| anyhow::anyhow!("write {}: {}", path.display(), e.kind()))
}

/// What `noc setup-code` reports.
#[derive(Debug, PartialEq, Eq)]
pub enum SetupStatus {
    Configured,
    Code(String),
    /// Unconfigured, but the hub has not written a code yet.
    NoCode,
}

/// Setup state of a data dir (for the CLI; does not need the hub).
pub fn setup_status(dir: &Path) -> anyhow::Result<SetupStatus> {
    if creds::load(&dir.join(AUTH_FILE))?.is_some() {
        return Ok(SetupStatus::Configured);
    }
    Ok(match read_code(&dir.join(SETUP_CODE_FILE))? {
        Some(c) => SetupStatus::Code(c),
        None => SetupStatus::NoCode,
    })
}

/// Forget the admin credentials and every session, and write a fresh setup code (returned).
/// The running hub keeps its in-memory state until it restarts.
pub fn reset(dir: &Path) -> anyhow::Result<String> {
    for f in [AUTH_FILE, SESSIONS_FILE] {
        let p = dir.join(f);
        files::remove_if_exists(&p)
            .map_err(|e| anyhow::anyhow!("remove {}: {}", p.display(), e.kind()))?;
    }
    let code = creds::new_setup_code()?;
    write_code(&dir.join(SETUP_CODE_FILE), &code)?;
    Ok(code)
}

impl Auth {
    /// In-memory, unconfigured, with the given setup code (tests).
    pub fn memory(setup_code: &str, login_key: Option<String>) -> Auth {
        Auth {
            auth_path: None,
            code_path: None,
            login_key,
            state: Mutex::new(State {
                creds: None,
                setup_code: Some(setup_code.to_string()),
            }),
            sessions: SessionStore::memory(),
            lockout: Mutex::default(),
        }
    }

    /// Load the auth state from `dir`. When unconfigured, reuse the setup code on disk or write a
    /// new one; when configured, remove a leftover setup-code file.
    pub fn open(dir: &Path, login_key: Option<String>) -> anyhow::Result<Auth> {
        let auth_path = dir.join(AUTH_FILE);
        let code_path = dir.join(SETUP_CODE_FILE);
        let creds = creds::load(&auth_path)?;
        let setup_code = if creds.is_some() {
            files::remove_if_exists(&code_path)
                .map_err(|e| anyhow::anyhow!("remove {}: {}", code_path.display(), e.kind()))?;
            None
        } else {
            Some(match read_code(&code_path)? {
                Some(c) => c,
                None => {
                    let c = creds::new_setup_code()?;
                    write_code(&code_path, &c)?;
                    c
                }
            })
        };
        Ok(Auth {
            auth_path: Some(auth_path),
            code_path: Some(code_path),
            login_key: login_key.filter(|k| !k.is_empty()),
            state: Mutex::new(State { creds, setup_code }),
            sessions: SessionStore::open(&dir.join(SESSIONS_FILE))?,
            lockout: Mutex::default(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn configured(&self) -> bool {
        self.lock().creds.is_some()
    }

    pub fn pin_enabled(&self) -> bool {
        self.lock()
            .creds
            .as_ref()
            .is_some_and(|c| c.pin_hash.is_some())
    }

    /// The setup code while unconfigured.
    pub fn setup_code(&self) -> Option<String> {
        self.lock().setup_code.clone()
    }

    /// Whether the old login key may be used as the setup code.
    pub fn accepts_login_key(&self) -> bool {
        self.login_key.is_some() && !self.configured()
    }

    pub fn password_hash(&self) -> Option<String> {
        self.lock().creds.as_ref().map(|c| c.password_hash.clone())
    }

    pub fn pin_hash(&self) -> Option<String> {
        self.lock().creds.as_ref().and_then(|c| c.pin_hash.clone())
    }

    pub fn sessions(&self) -> &SessionStore {
        &self.sessions
    }

    pub fn lockout(&self) -> MutexGuard<'_, Lockout> {
        self.lockout.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// True when `code` is the setup code (case/spacing-insensitive) or the old login key.
    pub fn code_ok(&self, code: &str) -> bool {
        let st = self.lock();
        let Some(setup) = &st.setup_code else {
            return false;
        };
        let by_code = creds::ct_eq(&creds::normalize_code(code), setup);
        let by_key = self
            .login_key
            .as_deref()
            .is_some_and(|k| creds::ct_eq(code.trim(), k));
        by_code | by_key
    }

    /// First-run setup. Slow (argon2): call from a blocking thread. On success the setup code
    /// stops working and its file is removed.
    pub fn setup(
        &self,
        code: &str,
        password: &str,
        pin: Option<&str>,
        now_ms: i64,
    ) -> Result<(), SetupError> {
        if self.configured() {
            return Err(SetupError::Configured);
        }
        if !self.code_ok(code) {
            return Err(SetupError::BadCode);
        }
        let setup = self.setup_code().unwrap_or_default();
        let key = self.login_key.clone().unwrap_or_default();
        if !creds::password_ok(password, &[&setup, &key]) {
            return Err(SetupError::WeakPassword);
        }
        if pin.is_some_and(|p| !creds::pin_ok(p)) {
            return Err(SetupError::BadPin);
        }
        let io = |e: anyhow::Error| SetupError::Io(format!("{e:#}"));
        let c = Creds {
            password_hash: creds::hash(password).map_err(io)?,
            pin_hash: pin.map(creds::hash).transpose().map_err(io)?,
            created_ms: now_ms,
            updated_ms: now_ms,
        };
        let mut st = self.lock();
        if st.creds.is_some() {
            return Err(SetupError::Configured);
        }
        if let Some(p) = &self.auth_path {
            creds::save(p, &c).map_err(io)?;
        }
        st.creds = Some(c);
        st.setup_code = None;
        drop(st);
        if let Some(p) = &self.code_path
            && let Err(e) = files::remove_if_exists(p)
        {
            tracing::warn!("remove {}: {}", p.display(), e.kind());
        }
        Ok(())
    }

    /// The password rule for a new password (also refuses the old login key).
    pub fn password_acceptable(&self, password: &str) -> bool {
        creds::password_ok(password, &[self.login_key.as_deref().unwrap_or("")])
    }

    fn update(&self, f: impl FnOnce(&mut Creds), now_ms: i64) -> anyhow::Result<()> {
        let mut st = self.lock();
        let Some(cur) = &st.creds else {
            anyhow::bail!("not configured");
        };
        let mut c = cur.clone();
        f(&mut c);
        c.updated_ms = now_ms;
        if let Some(p) = &self.auth_path {
            creds::save(p, &c)?;
        }
        st.creds = Some(c);
        Ok(())
    }

    /// Replace the password (already checked against the rule). Slow: blocking thread.
    pub fn set_password(&self, password: &str, now_ms: i64) -> anyhow::Result<()> {
        let h = creds::hash(password)?;
        self.update(|c| c.password_hash = h, now_ms)
    }

    /// Set (`Some`, already validated) or clear (`None`) the PIN. Slow: blocking thread.
    pub fn set_pin(&self, pin: Option<&str>, now_ms: i64) -> anyhow::Result<()> {
        let h = pin.map(creds::hash).transpose()?;
        self.update(|c| c.pin_hash = h, now_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_writes_and_reuses_setup_code() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(setup_status(d.path()).unwrap(), SetupStatus::NoCode);
        let a = Auth::open(d.path(), None).unwrap();
        let code = a.setup_code().unwrap();
        assert!(!a.configured());
        assert_eq!(
            setup_status(d.path()).unwrap(),
            SetupStatus::Code(code.clone())
        );
        let b = Auth::open(d.path(), None).unwrap();
        assert_eq!(b.setup_code().unwrap(), code, "same code after a restart");
    }

    #[test]
    fn setup_with_code_then_configured() {
        let d = tempfile::tempdir().unwrap();
        let a = Auth::open(d.path(), None).unwrap();
        let code = a.setup_code().unwrap();
        assert_eq!(
            a.setup("WRONG1", "long enough pw", None, 1),
            Err(SetupError::BadCode)
        );
        assert_eq!(
            a.setup(&code, "short", None, 1),
            Err(SetupError::WeakPassword)
        );
        assert_eq!(
            a.setup(&code, &format!("{code}    "), None, 1),
            Err(SetupError::WeakPassword),
            "the setup code is not a password"
        );
        assert_eq!(
            a.setup(&code, "long enough pw", Some("12ab56"), 1),
            Err(SetupError::BadPin)
        );
        a.setup(&code.to_lowercase(), "long enough pw", Some("123456"), 1)
            .unwrap();
        assert!(a.configured() && a.pin_enabled());
        assert!(a.setup_code().is_none());
        assert!(!d.path().join(SETUP_CODE_FILE).exists());
        assert!(creds::verify("long enough pw", &a.password_hash().unwrap()));
        assert_eq!(
            a.setup(&code, "another password", None, 2),
            Err(SetupError::Configured)
        );
        // survives a restart
        let b = Auth::open(d.path(), None).unwrap();
        assert!(b.configured() && b.pin_enabled() && b.setup_code().is_none());
        assert_eq!(setup_status(d.path()).unwrap(), SetupStatus::Configured);
    }

    #[test]
    fn login_key_is_a_setup_code_until_configured() {
        let key = "key-0123456789abcdef".to_string();
        let a = Auth::memory("ABCDEF", Some(key.clone()));
        assert!(a.accepts_login_key());
        assert!(a.code_ok(&key) && a.code_ok("abc-def") && !a.code_ok("key-"));
        assert_eq!(
            a.setup(&key, &key, None, 1),
            Err(SetupError::WeakPassword),
            "the old key is not a new password"
        );
        a.setup(&key, "a brand new password", None, 1).unwrap();
        assert!(!a.code_ok(&key) && !a.accepts_login_key());
    }

    #[test]
    fn change_password_and_pin() {
        let a = Auth::memory("ABCDEF", None);
        a.setup("ABCDEF", "first password", None, 1).unwrap();
        a.set_password("second password", 2).unwrap();
        assert!(creds::verify(
            "second password",
            &a.password_hash().unwrap()
        ));
        a.set_pin(Some("654321"), 3).unwrap();
        assert!(creds::verify("654321", &a.pin_hash().unwrap()));
        a.set_pin(None, 4).unwrap();
        assert!(!a.pin_enabled());
    }

    #[test]
    fn reset_forgets_everything() {
        let d = tempfile::tempdir().unwrap();
        let a = Auth::open(d.path(), None).unwrap();
        a.setup(&a.setup_code().unwrap(), "first password", None, 1)
            .unwrap();
        a.sessions().create("d", "10.0.0.1", 1).unwrap();
        assert!(d.path().join(SESSIONS_FILE).exists());
        let code = reset(d.path()).unwrap();
        assert!(!d.path().join(AUTH_FILE).exists());
        assert!(!d.path().join(SESSIONS_FILE).exists());
        assert_eq!(
            setup_status(d.path()).unwrap(),
            SetupStatus::Code(code.clone())
        );
        let b = Auth::open(d.path(), None).unwrap();
        assert_eq!(b.setup_code().unwrap(), code);
        assert!(b.sessions().list(1, None).is_empty());
    }
}
