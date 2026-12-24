//! Phase 3 inventory sources. Each module exposes pure parsers (tested with fixtures in
//! `tests/fixtures/inv/<name>/`) plus a thin async `sample` that reads the live system.
//!
//! A source never panics or returns `Err`: it reports an [`Outcome`], so a host without
//! Docker shows "absent", a refused read shows "denied", and a broken run shows "error"
//! on the Access page instead of stopping the agent. All sources only read.
//!
//! macOS and Windows have their own sources for the same collectors (`launchd`, `alf`,
//! `lsof`, `softwareupdate`; `winsvc`, `winfw`, `winupdate`); the runtime picks per OS.
//!
//! The message of an [`Outcome`] also carries the machine-readable reason and tool: see
//! [`super::coverage`] for the forms to use.
pub mod alf;
pub mod backups;
pub mod certs;
pub mod docker;
pub mod docker_events;
pub mod firewall;
pub mod hardware;
pub mod launchd;
pub mod lsof;
pub mod mounts;
pub mod ports;
pub mod reach;
pub mod sect;
pub mod smart;
pub mod softwareupdate;
pub mod syno;
pub mod units;
pub mod updates;
pub mod updates_watch;
pub mod ups;
pub mod virt;
pub mod winfw;
pub mod winsvc;
pub mod winupdate;
pub mod zfs;

use noc_domain::inv::CollectorState;

#[derive(Clone, Debug, PartialEq)]
pub enum Outcome<T> {
    Ok(T),
    /// Not applicable on this host (tool or socket missing).
    Absent(String),
    /// Present but access was refused.
    Denied(String),
    /// Present but the run failed.
    Error(String),
}

impl<T> Outcome<T> {
    pub fn state(&self) -> (CollectorState, String) {
        match self {
            Outcome::Ok(_) => (CollectorState::Ok, String::new()),
            Outcome::Absent(m) => (CollectorState::Absent, m.clone()),
            Outcome::Denied(m) => (CollectorState::Denied, m.clone()),
            Outcome::Error(m) => (CollectorState::Error, m.clone()),
        }
    }

    pub fn ok(self) -> Option<T> {
        match self {
            Outcome::Ok(v) => Some(v),
            _ => None,
        }
    }

    /// The same outcome without its data.
    pub fn status(&self) -> Outcome<()> {
        match self {
            Outcome::Ok(_) => Outcome::Ok(()),
            Outcome::Absent(m) => Outcome::Absent(m.clone()),
            Outcome::Denied(m) => Outcome::Denied(m.clone()),
            Outcome::Error(m) => Outcome::Error(m.clone()),
        }
    }

    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Outcome<U> {
        match self {
            Outcome::Ok(v) => Outcome::Ok(f(v)),
            Outcome::Absent(m) => Outcome::Absent(m),
            Outcome::Denied(m) => Outcome::Denied(m),
            Outcome::Error(m) => Outcome::Error(m),
        }
    }
}

/// Classify an I/O error from reading a source that should exist.
pub fn io_outcome<T>(what: &str, e: &std::io::Error) -> Outcome<T> {
    match e.kind() {
        std::io::ErrorKind::NotFound => Outcome::Absent(format!("{what}: not found")),
        std::io::ErrorKind::PermissionDenied => {
            Outcome::Denied(format!("{what}: permission denied"))
        }
        _ => Outcome::Error(format!("{what}: {e}")),
    }
}

/// Whether `prog` is an executable on `PATH`.
pub fn on_path(prog: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|p| {
        std::env::split_paths(&p).any(|d| {
            d.join(prog).is_file() || (cfg!(windows) && d.join(format!("{prog}.exe")).is_file())
        })
    })
}

/// A local stream socket (the Docker Engine API).
#[cfg(unix)]
pub(crate) type LocalStream = tokio::net::UnixStream;
#[cfg(not(unix))]
pub(crate) type LocalStream = tokio::io::DuplexStream;

#[cfg(unix)]
pub(crate) async fn connect_local(p: &std::path::Path) -> std::io::Result<LocalStream> {
    tokio::net::UnixStream::connect(p).await
}

/// Docker Desktop on Windows uses a named pipe, which is not supported: no socket.
#[cfg(not(unix))]
pub(crate) async fn connect_local(_p: &std::path::Path) -> std::io::Result<LocalStream> {
    Err(std::io::ErrorKind::NotFound.into())
}

/// Unix ms now.
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// Run `prog args` with a timeout (child killed on drop) and classify the result:
/// not on PATH → Absent; timeout or non-zero exit → Error (first stderr line), or Denied
/// when stderr says so. Exit codes listed in `ok_codes` also count as success
/// (e.g. `zpool status -x` and some smartctl bit masks).
pub async fn exec(
    timeout: std::time::Duration,
    prog: &str,
    args: &[&str],
    ok_codes: &[i32],
) -> Outcome<String> {
    match output(timeout, prog, args).await {
        Err(o) => o,
        Ok(o) if o.status.success() || ok_codes.contains(&o.status.code().unwrap_or(-1)) => {
            Outcome::Ok(String::from_utf8_lossy(&o.stdout).into_owned())
        }
        Ok(o) => failure(prog, &o),
    }
}

/// Run `prog args` with a timeout; `Err` when it could not be run or did not finish.
pub async fn output(
    timeout: std::time::Duration,
    prog: &str,
    args: &[&str],
) -> Result<std::process::Output, Outcome<String>> {
    if !prog.starts_with('/') && !on_path(prog) {
        return Err(Outcome::Absent(format!("{prog} not installed")));
    }
    let child = tokio::process::Command::new(prog)
        .args(args)
        .stdin(std::process::Stdio::null())
        .env("LC_ALL", "C")
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(timeout, child).await {
        Err(_) => Err(Outcome::Error(format!(
            "{prog}: timed out after {}s",
            timeout.as_secs()
        ))),
        Ok(Err(e)) => Err(io_outcome(prog, &e)),
        Ok(Ok(o)) => Ok(o),
    }
}

/// The outcome of a run that exited with an error.
pub fn failure(prog: &str, out: &std::process::Output) -> Outcome<String> {
    let code = out.status.code().unwrap_or(-1);
    let err = String::from_utf8_lossy(&out.stderr);
    let line = err
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim();
    let line: String = line.chars().take(160).collect();
    let low = line.to_ascii_lowercase();
    if low.contains("permission denied")
        || low.contains("must be root")
        || low.contains("need to be root")
        || low.contains("operation not permitted")
    {
        Outcome::Denied(format!("{prog}: {line}"))
    } else {
        Outcome::Error(format!("{prog}: exit {code}: {line}"))
    }
}
