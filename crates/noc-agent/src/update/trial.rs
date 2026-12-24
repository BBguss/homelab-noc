//! The trial: the downloaded build runs as a child of the running agent, with the same
//! arguments, user and sandbox, and has to get a report accepted by the hub. Nothing on disk
//! has changed at that point, so a build that crashes, hangs or cannot reach the hub costs
//! nothing: the running agent kills it and carries on. That also holds after a power cut.
#[cfg(unix)]
use noc_domain::action::Msg;
#[cfg(unix)]
use std::ffi::OsString;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;

/// Set for a build on trial: the file to write its build id to once the hub accepted a report.
pub const ENV_READY: &str = "NOC_UPDATE_TRIAL";
/// Set for a build on trial: pid of the agent running it; it exits when that agent is gone.
pub const ENV_PARENT: &str = "NOC_UPDATE_PARENT";

/// This process is a build on trial.
#[derive(Clone, Debug)]
pub struct Trial {
    ready: PathBuf,
    parent: i32,
}

impl Trial {
    pub fn from_env() -> Option<Trial> {
        Some(Trial {
            ready: std::env::var_os(ENV_READY)?.into(),
            parent: std::env::var(ENV_PARENT).ok()?.parse().ok()?,
        })
    }

    /// The hub accepted a report.
    pub fn succeeded(&self, build: &str) {
        if let Err(e) = std::fs::write(&self.ready, build) {
            tracing::error!("update trial: write {}: {e}", self.ready.display());
        }
    }

    /// Exits the process when the agent that started the trial is gone, so two agents never
    /// keep reporting for one host.
    pub async fn watch_parent(self) {
        loop {
            #[cfg(unix)]
            if rustix::process::getppid().map(|p| p.as_raw_nonzero().get()) != Some(self.parent) {
                tracing::error!("update trial: the agent that started it is gone, exiting");
                std::process::exit(1);
            }
            #[cfg(not(unix))]
            let _ = self.parent;
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

/// Start a program that was just written. While another task starts a helper, that child holds
/// a copy of the file's write handle for a moment and the kernel answers "text file busy".
pub async fn when_free<T>(mut start: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    let mut left = 40;
    loop {
        match start() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && left > 0 => {
                left -= 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            r => return r,
        }
    }
}

/// Run `bin args` until it proves itself: it must write `build` to `ready` within `timeout`
/// and still be running `settle` later. It is stopped again in every case.
#[cfg(unix)]
pub async fn run(
    bin: &Path,
    args: &[OsString],
    ready: &Path,
    build: &str,
    timeout: Duration,
    settle: Duration,
) -> Result<(), Msg> {
    let _ = std::fs::remove_file(ready);
    let mut cmd = tokio::process::Command::new(bin);
    cmd.args(args)
        .env(ENV_READY, ready)
        .env(ENV_PARENT, std::process::id().to_string())
        .stdin(std::process::Stdio::null())
        // Its own process group, so its helpers (journalctl) stop with it.
        .process_group(0)
        .kill_on_drop(true);
    let mut child = when_free(|| cmd.spawn())
        .await
        .map_err(|e| Msg::new("trial_start", format!("The new build does not start: {e}")))?;
    let pid = child.id();
    let died = |st: std::io::Result<std::process::ExitStatus>| {
        let how = st.map_or_else(|e| e.to_string(), |s| s.to_string());
        Msg::new(
            "trial_crashed",
            format!("The new build stopped by itself ({how}); see the agent's log on the host"),
        )
        .with("status", how)
    };
    let proven = async {
        loop {
            if std::fs::read_to_string(ready).is_ok_and(|s| s.trim() == build) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let r = tokio::select! {
        st = child.wait() => Err(died(st)),
        r = tokio::time::timeout(timeout, proven) => match r {
            Ok(()) => match tokio::time::timeout(settle, child.wait()).await {
                Ok(st) => Err(died(st)),
                Err(_) => Ok(()),
            },
            Err(_) => Err(Msg::new(
                "trial_timeout",
                format!("The new build did not reach the hub within {} s", timeout.as_secs()),
            )
            .with("secs", timeout.as_secs())),
        },
    };
    stop(&mut child, pid).await;
    let _ = std::fs::remove_file(ready);
    r
}

#[cfg(unix)]
async fn stop(child: &mut tokio::process::Child, pid: Option<u32>) {
    use rustix::process::{Pid, Signal, kill_process_group};
    // The group outlives its leader while a helper runs, so signal it even after a crash.
    let group = pid.and_then(|p| Pid::from_raw(p as i32));
    if let Some(g) = group {
        let _ = kill_process_group(g, Signal::TERM);
    }
    let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    if let Some(g) = group {
        let _ = kill_process_group(g, Signal::KILL);
    }
    let _ = child.wait().await;
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Instant;

    async fn fake(body: &str, timeout_ms: u64) -> (Result<(), String>, PathBuf, tempfile::TempDir) {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("fake");
        std::fs::write(&bin, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let out = d.path().join("out");
        let r = run(
            &bin,
            &["agent".into(), out.clone().into_os_string()],
            &d.path().join("ready"),
            "b2",
            Duration::from_millis(timeout_ms),
            Duration::from_millis(400),
        )
        .await
        .map_err(|m| m.code);
        assert!(!d.path().join("ready").exists());
        (r, out, d)
    }

    fn alive(pidfile: &Path) -> bool {
        let pid = std::fs::read_to_string(pidfile).unwrap();
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid.trim()));
        stat.is_ok_and(|s| !s.contains(") Z "))
    }

    #[tokio::test]
    async fn a_good_build_passes_and_is_stopped_with_its_helpers() {
        let (r, out, _d) = fake(
            "sleep 60 & echo $! > $2; printf b2 > \"$NOC_UPDATE_TRIAL\"; wait",
            5000,
        )
        .await;
        assert_eq!(r, Ok(()));
        tokio::time::sleep(Duration::from_millis(100)).await;
        if cfg!(target_os = "linux") {
            assert!(!alive(&out), "helper left behind");
        }
    }

    #[tokio::test]
    async fn crash_at_start_fails_at_once() {
        let t = Instant::now();
        let (r, _, _d) = fake("exit 3", 30_000).await;
        assert_eq!(r.unwrap_err(), "trial_crashed");
        assert!(t.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn crash_after_the_first_report_fails() {
        let (r, _, _d) = fake(
            "printf b2 > \"$NOC_UPDATE_TRIAL\"; sleep 0.1; exit 139",
            5000,
        )
        .await;
        assert_eq!(r.unwrap_err(), "trial_crashed");
    }

    #[tokio::test]
    async fn silence_and_a_wrong_build_time_out_even_when_term_is_ignored() {
        let (r, _, _d) = fake("exec sleep 60", 300).await;
        assert_eq!(r.unwrap_err(), "trial_timeout");
        let (r, _, _d) = fake("printf b1 > \"$NOC_UPDATE_TRIAL\"; exec sleep 60", 300).await;
        assert_eq!(r.unwrap_err(), "trial_timeout");
    }

    #[tokio::test]
    async fn a_file_that_is_no_program_fails() {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("x");
        std::fs::write(&bin, [0u8; 64]).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let s = Duration::from_secs(1);
        let r = run(&bin, &[], &d.path().join("r"), "b", s, s).await;
        assert_eq!(r.unwrap_err().code, "trial_start");
    }
}
