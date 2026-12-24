//! Updating the agent from the dashboard.
//!
//! The agent often runs as root and may reach its hub over plain HTTP, so neither the hub nor
//! the network is trusted. A job only says "install the build you offer". What may run is
//! decided here:
//!
//! 1. The host opted in (`update` in the actions allow file) and has a release key pinned on
//!    its own disk (`/etc/noc/update.pub`).
//! 2. The signature file covers version, build, build time, platform, size and SHA-256, and
//!    is signed with a pinned key ([`verify`]). Only a newer build for this platform passes.
//! 3. The download lands next to the binary, must match size and hash, and must run.
//! 4. The new build runs on trial as a child ([`trial`]) while the running agent is quiet.
//!    Only when the hub accepted a report from it is the binary replaced ([`files`]) and
//!    this process turned into it (`exec`: same pid, so any service manager is fine).
//! 5. If the new build then does not reach the hub within the same time, or keeps dying
//!    before that, it puts the previous binary back itself.
//!
//! Going back to an older build is only possible on the host: `noc update-rollback`.
pub mod files;
pub mod trial;
pub mod verify;

use crate::actions::{Client, Settings};
use files::{Files, Pending};
use noc_domain::action::{Action, Msg, UpdateCtx};
use noc_domain::classify::codes;
use noc_domain::event::Event;
use noc_domain::severity::{Category, Severity};
use noc_proto::Ingest;
use noc_proto::actions::{Job, JobState, Report};
use noc_proto::release::{self, Manifest};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

pub const DEFAULT_KEY_FILE: &str = "/etc/noc/update.pub";
/// The new build must reach the hub within this time. The host is silent for as long when the
/// build fails, so together with stopping it this stays below the hub's limit for a host that
/// is down (75 s): a failed trial must not raise that alert.
pub const TRIAL_TIMEOUT: Duration = Duration::from_secs(45);
/// Set for the process that takes over after a trial: unix seconds from which it reads the
/// system log, so nothing logged during the trial is lost.
pub const ENV_LOG_SINCE: &str = "NOC_LOG_SINCE";
const SETTLE: Duration = Duration::from_secs(5);
/// Stay below the hub's limit for a job without news (5 min).
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(240);
/// Starts of an unconfirmed new build before the previous one comes back.
const MAX_STARTS: u32 = 3;

/// What this binary was built from.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct BuildInfo {
    pub version: String,
    /// Commit (12 hex, `-dirty` when the tree had changes); empty when unknown.
    pub build: String,
    /// Commit time, unix ms; 0 when unknown.
    pub built: i64,
}

#[derive(Clone, Debug)]
pub struct UpdateSettings {
    pub build: BuildInfo,
    /// The installed binary (where this process was started from) and its arguments; empty
    /// turns updates off.
    pub exe: PathBuf,
    pub args: Vec<OsString>,
    pub key_file: PathBuf,
    pub trial_timeout: Duration,
    pub settle: Duration,
    /// Where a prepared update goes; set by the runtime, which has to go quiet first.
    pub switch: Option<mpsc::Sender<Switch>>,
}

impl Default for UpdateSettings {
    fn default() -> Self {
        UpdateSettings {
            build: BuildInfo::default(),
            exe: PathBuf::new(),
            args: Vec::new(),
            key_file: DEFAULT_KEY_FILE.into(),
            trial_timeout: TRIAL_TIMEOUT,
            settle: SETTLE,
            switch: None,
        }
    }
}

/// A verified, downloaded build, ready for its trial.
#[derive(Debug)]
pub struct Switch {
    pub job: String,
    pub manifest: Manifest,
    /// Dropped unanswered when the switch goes ahead; a message means it was called off.
    pub resume: oneshot::Sender<Msg>,
}

/// The hub's own unit; `install.sh` refuses such a machine too.
const HUB_UNIT: &str = "/etc/systemd/system/noc-hub.service";

/// Whether the hub's `unit` runs the program `exe`.
fn runs_exe(unit: &str, exe: &Path) -> bool {
    let exe = exe.to_string_lossy();
    unit.lines()
        .filter_map(|l| l.trim().strip_prefix("ExecStart="))
        .any(|c| {
            c.trim_start_matches(['-', '+', '!', '@', ':'])
                .split_whitespace()
                .next()
                == Some(&*exe)
        })
}

const SUPPORTED: bool = cfg!(any(target_os = "linux", target_os = "macos"));

/// Local requirements, worst first. `Err` says what to do.
fn local_check(s: &UpdateSettings, enabled: bool, allow_file: &str) -> Result<(), Msg> {
    if !SUPPORTED || s.exe.as_os_str().is_empty() {
        return Err(Msg::new(
            "unsupported",
            "This agent cannot replace itself on this system: run the installer from the Access page again",
        ));
    }
    if std::fs::read_to_string(HUB_UNIT).is_ok_and(|u| runs_exe(&u, &s.exe)) {
        return Err(Msg::new(
            "with_hub",
            "This agent shares its program with the hub and is updated together with it",
        ));
    }
    if !enabled {
        return Err(Msg::new(
            "not_enabled",
            format!("Updates from the dashboard are off on this host: add a line `update` to {allow_file}"),
        )
        .with("path", allow_file));
    }
    verify::read_keys(&s.key_file)?;
    if s.build.built <= 0 {
        return Err(verify::unknown_build());
    }
    #[cfg(unix)]
    {
        let dir = Files::new(&s.exe).dir().to_path_buf();
        if let Err(e) = rustix::fs::access(&dir, rustix::fs::Access::WRITE_OK) {
            let shown = dir.display();
            return Err(Msg::new(
                "not_writable",
                format!(
                    "The agent cannot write to {shown} ({e}): it must run as root, and its systemd unit needs ReadWritePaths={shown}"
                ),
            )
            .with("path", shown));
        }
    }
    Ok(())
}

/// What the agent tells the hub about updates with every poll (no commands, no writes).
pub fn context(s: &UpdateSettings, enabled: bool, allow_file: &str) -> UpdateCtx {
    let reason = local_check(s, enabled, allow_file).err();
    UpdateCtx {
        enabled,
        ready: reason.is_none(),
        reason,
        os: crate::platform::OS.into(),
        arch: crate::platform::ARCH.into(),
        build: s.build.build.clone(),
        built: s.build.built,
        keys: verify::read_keys(&s.key_file)
            .map(|k| k.iter().map(|k| k.id()).collect())
            .unwrap_or_default(),
    }
}

type Fail = (JobState, Msg);

fn refused(m: Msg) -> Fail {
    (JobState::Refused, m)
}
fn failed(code: &str, m: impl Into<String>) -> Fail {
    (JobState::Failed, Msg::new(code, m))
}

fn http() -> Result<reqwest::Client, Fail> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| failed("download", e.to_string()))
}

/// GET with a size limit; chunks go to `sink`.
async fn get(
    url: &str,
    limit: u64,
    mut sink: impl FnMut(&[u8]) -> std::io::Result<()>,
) -> Result<u64, Fail> {
    let dl =
        |e: reqwest::Error| failed("download", format!("Download failed: {}", e.without_url()));
    let mut r = http()?.get(url).send().await.map_err(dl)?;
    if r.status() == reqwest::StatusCode::NOT_FOUND {
        return Err(refused(Msg::new(
            "no_release",
            "The hub has no signed release for this platform: put the binary and its .sig file in the hub's download folder",
        )));
    }
    if r.status() != reqwest::StatusCode::OK {
        return Err(failed(
            "download",
            format!("Download failed: the hub answered {}", r.status()),
        ));
    }
    let mut n = 0u64;
    while let Some(c) = r.chunk().await.map_err(dl)? {
        n += c.len() as u64;
        if n > limit {
            return Err(failed(
                "bad_download",
                "The download is larger than the release",
            ));
        }
        sink(&c).map_err(|e| failed("write", format!("Cannot save the download: {e}")))?;
    }
    Ok(n)
}

/// Download the binary of `m` to `to` and check size and hash.
async fn fetch(hub: &str, m: &Manifest, to: &Path) -> Result<(), Fail> {
    use std::io::Write;
    let wr = |e: std::io::Error| failed("write", format!("Cannot write {}: {e}", to.display()));
    let mut f = files::create_private(to).map_err(wr)?;
    let mut h = ring::digest::Context::new(&ring::digest::SHA256);
    let url = format!("{hub}/dl/{}", release::binary_name(&m.os, &m.arch));
    let got = tokio::time::timeout(
        DOWNLOAD_TIMEOUT,
        get(&url, m.size, |c| {
            h.update(c);
            f.write_all(c)
        }),
    )
    .await
    .map_err(|_| failed("download", "The download took too long"))??;
    if got != m.size || verify::hex(h.finish().as_ref()) != m.sha256 {
        return Err(failed(
            "bad_download",
            "The downloaded binary is not the signed one: copy the binary and its .sig file to the hub again",
        ));
    }
    f.sync_all().map_err(wr)?;
    #[cfg(unix)]
    f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .map_err(wr)?;
    Ok(())
}

/// The binary must start here and call itself what its signature says.
async fn runs(bin: &Path, m: &Manifest) -> Result<(), Fail> {
    let mut cmd = tokio::process::Command::new(bin);
    cmd.arg("version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let out = async {
        trial::when_free(|| cmd.spawn())
            .await?
            .wait_with_output()
            .await
    };
    let out = match tokio::time::timeout(Duration::from_secs(15), out).await {
        Ok(Ok(o)) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        Ok(Ok(o)) => {
            return Err(failed(
                "no_run",
                format!("The new build does not run on this host ({})", o.status),
            ));
        }
        Ok(Err(e)) => {
            return Err(failed(
                "no_run",
                format!("The new build does not run on this host: {e}"),
            ));
        }
        Err(_) => return Err(failed("no_run", "The new build hangs on this host")),
    };
    if !out.starts_with(&format!("{} ({},", m.version, m.build)) {
        return Err(failed(
            "no_run",
            "The new build reports another version than its signature",
        ));
    }
    Ok(())
}

fn report(s: &Settings, job: &str, state: JobState, msg: Option<Msg>) -> Report {
    Report {
        host: s.host.clone(),
        id: job.into(),
        state,
        output: String::new(),
        msg,
    }
}

async fn progress(c: &Client, s: &Settings, job: &str, m: Msg) {
    tracing::info!("update: {m}");
    let r = report(s, job, JobState::Running, Some(m));
    if let Err(e) = c.report(&r, Duration::from_secs(5)).await {
        tracing::warn!("update: report progress: {e:#}");
    }
}

/// Everything up to the trial: verify the signature, download, check, run `version`.
async fn prepare(c: &Client, s: &Settings, id: &str, want: &str) -> Result<Manifest, Fail> {
    let u = &s.update;
    // Read afresh: the opt-in or the key may have been removed since the last poll.
    let enabled = s
        .read_groups()
        .is_ok_and(|g| g.contains(&noc_domain::action::Group::Update));
    local_check(u, enabled, &s.allow_file).map_err(refused)?;
    let keys = verify::read_keys(&u.key_file).map_err(refused)?;
    let (os, arch) = (crate::platform::OS, crate::platform::ARCH);
    let mut sig = Vec::new();
    get(
        &format!("{}/dl/{}", s.hub, release::sig_name(os, arch)),
        release::MAX_SIG_FILE as u64,
        |c| {
            sig.extend_from_slice(c);
            Ok(())
        },
    )
    .await?;
    let m = verify::open(&String::from_utf8_lossy(&sig), &keys).map_err(refused)?;
    verify::acceptable(&m, &u.build, os, arch).map_err(refused)?;
    if m.build != want {
        return Err(refused(Msg::new(
            "changed",
            "The hub now offers another build than the one you confirmed; start the update again",
        )));
    }
    progress(
        c,
        s,
        id,
        Msg::new(
            "downloading",
            format!("Signature is valid, downloading build {}", m.build),
        )
        .with("build", &m.build),
    )
    .await;
    let files = Files::new(&u.exe);
    fetch(&s.hub, &m, &files.staged).await?;
    runs(&files.staged, &m).await?;
    Ok(m)
}

/// Handle an `agent_update` job. Returns only when the update did not happen.
pub async fn handle(c: &Client, s: &Settings, job: &Job) {
    let Action::AgentUpdate { build, .. } = &job.action else {
        return;
    };
    let (state, msg) = match prepare(c, s, &job.id, build).await {
        Err(f) => f,
        Ok(manifest) => {
            progress(
                c,
                s,
                &job.id,
                Msg::new(
                    "trying",
                    format!("Build {build} is downloaded and checked, trying it"),
                )
                .with("build", build),
            )
            .await;
            let (resume, called_off) = oneshot::channel();
            let sw = Switch {
                job: job.id.clone(),
                manifest,
                resume,
            };
            let sent = match &s.update.switch {
                Some(tx) => tx.send(sw).await.is_ok(),
                None => false,
            };
            if !sent {
                (
                    JobState::Failed,
                    Msg::new("internal", "The agent cannot switch builds now"),
                )
            } else {
                match called_off.await {
                    Ok(m) => (JobState::Failed, m),
                    // The switch goes ahead: this task is about to be stopped.
                    Err(_) => std::future::pending().await,
                }
            }
        }
    };
    tracing::warn!("update: job {} {}: {msg}", job.id, state.as_str());
    Files::new(&s.update.exe).clear();
    finish(
        c,
        s,
        &report(s, &job.id, state, Some(msg)),
        Duration::from_secs(600),
    )
    .await;
}

/// Send a final report, retrying for `max`. A hub that no longer knows the job (it restarted)
/// gets the result as a plain event, so it is on record either way.
async fn finish(c: &Client, s: &Settings, r: &Report, max: Duration) {
    let end = Instant::now() + max;
    loop {
        match c.report_status(r, Duration::from_secs(8)).await {
            Ok(200..=299) => return,
            Ok(404 | 409) => match push_event(s, r).await {
                Ok(()) => return,
                Err(e) => tracing::warn!("update: event: {e:#}"),
            },
            Ok(code) => tracing::warn!("update: report: the hub answered {code}"),
            Err(e) => tracing::warn!("update: report: {e:#}"),
        }
        if Instant::now() >= end {
            tracing::error!("update: giving up reporting {}", r.id);
            return;
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

async fn push_event(s: &Settings, r: &Report) -> anyhow::Result<()> {
    let (code, sev) = match r.state {
        JobState::Done => (codes::ACTION_DONE, Severity::Notice),
        JobState::Refused => (codes::ACTION_REFUSED, Severity::Notice),
        JobState::RolledBack => (codes::ACTION_ROLLED_BACK, Severity::Warn),
        _ => (codes::ACTION_FAILED, Severity::Warn),
    };
    let why = r.msg.as_ref().map(|m| m.msg.clone()).unwrap_or_default();
    let ts = crate::runtime::now_ms();
    let mut ev = Event {
        id: format!("update-{}", r.id),
        ts,
        last: ts,
        count: 1,
        host: s.host.clone(),
        cat: Category::Sys,
        sev,
        msg: format!("Agent update {}: {why}", r.state.as_str().replace('_', " ")),
        code: Some(code.into()),
        ..Default::default()
    };
    for (k, v) in [
        ("summary", "Update the agent"),
        ("kind", "agent_update"),
        ("job", r.id.as_str()),
        ("state", r.state.as_str()),
        ("reason", why.as_str()),
    ] {
        ev.params.insert(k.into(), v.into());
    }
    crate::sender::Sender::new(&s.hub, &s.token)?
        .push(&Ingest {
            host: s.host.clone(),
            events: vec![ev],
            ..Default::default()
        })
        .await
}

/// Become `exe`: same pid, arguments and environment. Exits when that is impossible, and the
/// service manager starts the installed binary. `quiet_since`: when this process stopped
/// reading the system log (unix seconds).
#[cfg_attr(not(unix), allow(unused_variables))]
pub fn become_installed(u: &UpdateSettings, quiet_since: Option<i64>) -> ! {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let mut c = std::process::Command::new(&u.exe);
        c.args(&u.args);
        if let Some(t) = quiet_since {
            c.env(ENV_LOG_SINCE, t.to_string());
        }
        let e = c.exec();
        tracing::error!("update: exec {}: {e}", u.exe.display());
    }
    std::process::exit(1)
}

/// Trial, then switch. The runtime calls it with its own loops stopped since `quiet_since`
/// (unix seconds).
pub async fn switch(s: &Settings, job: &str, m: &Manifest, quiet_since: i64) -> ! {
    let u = &s.update;
    let files = Files::new(&u.exe);
    #[cfg(unix)]
    let tried = trial::run(
        &files.staged,
        &u.args,
        &files.ready,
        &m.build,
        u.trial_timeout,
        u.settle,
    )
    .await;
    #[cfg(not(unix))]
    let tried: Result<(), Msg> = Err(Msg::new("unsupported", "not supported here"));
    let r = match tried {
        Err(why) => Some((JobState::RolledBack, why)),
        Ok(()) => {
            let p = Pending {
                job: job.into(),
                from: u.build.build.clone(),
                to: m.build.clone(),
                ..Default::default()
            };
            match files.commit(&p) {
                Ok(()) => {
                    tracing::info!("update: switching to build {}", m.build);
                    None
                }
                Err(e) => Some((
                    JobState::Failed,
                    Msg::new("write", format!("Cannot replace {}: {e}", u.exe.display())),
                )),
            }
        }
    };
    if let Some((state, mut why)) = r {
        why.msg
            .push_str(&format!("; still running build {}", u.build.build));
        tracing::error!("update: {}: {why}", state.as_str());
        files.clear();
        if let Ok(c) = Client::new(&s.hub, &s.token) {
            finish(
                &c,
                s,
                &report(s, job, state, Some(why)),
                Duration::from_secs(30),
            )
            .await;
        }
    }
    become_installed(u, Some(quiet_since))
}

/// After a start: an earlier switch whose outcome the hub does not know yet.
pub struct Unconfirmed {
    p: Pending,
    since: Instant,
}

/// Look for an unconfirmed switch. Puts the previous binary back (and does not return) when
/// this new build keeps dying before it reaches the hub.
pub fn resume(u: &UpdateSettings) -> Option<Unconfirmed> {
    if u.exe.as_os_str().is_empty() {
        return None;
    }
    let files = Files::new(&u.exe);
    let mut p = files.load()?;
    if p.rolled_back.is_none() {
        if p.to == u.build.build {
            p.starts += 1;
            if p.starts > MAX_STARTS
                && restore(
                    u,
                    &p,
                    "The new build kept stopping before it reached the hub",
                )
            {
                become_installed(u, None);
            }
            if let Err(e) = files.save(&p) {
                tracing::warn!("update: {}: {e}", files.state.display());
            }
        } else {
            p.rolled_back = Some("The previous build was put back on the host".into());
        }
    }
    Some(Unconfirmed {
        p,
        since: Instant::now(),
    })
}

/// Put `.prev` back in place. `false` when there is nothing to go back to.
fn restore(u: &UpdateSettings, p: &Pending, why: &str) -> bool {
    tracing::error!("update: {why}; going back to build {}", p.from);
    match Files::new(&u.exe).restore(p, why) {
        Ok(()) => true,
        Err(e) => {
            tracing::error!("update: cannot put the previous build back: {e}");
            false
        }
    }
}

impl Unconfirmed {
    /// The hub has not accepted a report and the time is up: [`Unconfirmed::go_back`] is due.
    pub fn overdue(&self, u: &UpdateSettings) -> bool {
        self.p.rolled_back.is_none() && self.since.elapsed() > u.trial_timeout
    }

    /// Put the previous binary back on disk; the caller then stops its tasks and calls
    /// [`become_installed`]. `false` when that is impossible: this build carries on.
    pub fn restore(&mut self, u: &UpdateSettings) -> bool {
        let secs = u.trial_timeout.as_secs();
        let why = format!("The new build did not reach the hub within {secs} s");
        let ok = restore(u, &self.p, &why);
        if !ok {
            // Try again later, not with every report.
            self.since = Instant::now();
        }
        ok
    }

    /// The hub accepted a report: tell it how the update ended.
    pub async fn confirm(self, s: Settings) {
        // From here on this build stays, whatever happens to the report.
        Files::new(&s.update.exe).clear();
        let p = self.p;
        let (state, msg) = match &p.rolled_back {
            None => (
                JobState::Done,
                Msg::new("updated", format!("Now running build {}", p.to))
                    .with("build", &p.to)
                    .with("from", &p.from),
            ),
            Some(why) => (
                JobState::RolledBack,
                Msg::new(
                    "rolled_back",
                    format!("{why}; running build {} again", s.update.build.build),
                )
                .with("build", &p.to),
            ),
        };
        tracing::info!("update: {msg}");
        if let Ok(c) = Client::new(&s.hub, &s.token) {
            let r = report(&s, &p.job, state, Some(msg));
            finish(&c, &s, &r, Duration::from_secs(600)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hubs_own_program_is_recognised() {
        let unit = "[Service]\nExecStart=/usr/local/bin/noc hub --listen :5195\n";
        assert!(runs_exe(unit, Path::new("/usr/local/bin/noc")));
        assert!(!runs_exe(unit, Path::new("/usr/local/bin/noc2")));
        assert!(!runs_exe(
            "# /usr/local/bin/noc\n",
            Path::new("/usr/local/bin/noc")
        ));
    }

    #[test]
    fn a_failed_trial_is_shorter_than_the_host_down_limit() {
        // Timeout, stopping the build (5 s), the last report before it and the first after.
        assert!(TRIAL_TIMEOUT.as_secs() + 5 + 15 <= 75);
    }
}
