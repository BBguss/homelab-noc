//! macOS services from `launchctl list` (run as root: the system domain, i.e. launch
//! daemons; as a user: that login session). Reported as inventory units under the same
//! `units` collector as systemd.
//!
//! Most launchd jobs run now and then (`StartInterval`, `StartCalendarInterval`,
//! `WatchPaths`, `RunAtLoad` alone), so "not running, last exit 78" says nothing about a
//! fault. A job is *failed* only when launchd is told to keep it running (`KeepAlive`, or a
//! condition of it that holds) and it is down in more than one sample. Everything else that
//! is not running is `inactive`, with its last exit as `sub`. What launchd was told comes
//! from `launchctl print`; when that cannot be read the job is not called failed. That
//! output also holds the job's environment, so only the few lines below are ever kept.
//!
//! Apple's own jobs (`com.apple.*`) are left out: there are hundreds and some exit non-zero
//! by design.
#[cfg(target_os = "macos")]
use super::{Outcome, exec};
use noc_domain::inv::Unit;
use std::collections::BTreeMap;
#[cfg(target_os = "macos")]
use std::time::Duration;

#[cfg(target_os = "macos")]
const TIMEOUT: Duration = Duration::from_secs(10);
/// The first sample looks twice, this far apart: longer than launchd's 10 s restart
/// throttle, so services that were down before the agent started are known at once.
#[cfg(target_os = "macos")]
const RECHECK: Duration = Duration::from_secs(15);
/// Samples in which a job must be down before it counts as failed.
const DOWN_SAMPLES: u32 = 2;

/// Signals (as launchd's negative status) that mean the program crashed.
const CRASH_SIGNALS: &[i64] = &[4, 5, 6, 7, 8, 10, 11, 12];

/// `com.openssh.sshd.<UUID>`-style per-connection instances.
fn is_instance(label: &str) -> bool {
    label.rsplit_once('.').is_some_and(|(_, tail)| {
        tail.len() == 36
            && tail.bytes().filter(|&b| b == b'-').count() == 4
            && tail.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
    })
}

/// One row of `launchctl list`. `status` is the last exit code, or a negative signal.
#[derive(Clone, Debug, PartialEq)]
pub struct Job {
    pub label: String,
    pub pid: Option<u32>,
    pub status: i64,
}

/// `launchctl list`: `PID<TAB>Status<TAB>Label` rows after a header. Apple jobs and
/// per-connection instances are skipped.
pub fn parse_list(text: &str) -> Vec<Job> {
    text.lines()
        .skip_while(|l| !l.starts_with("PID"))
        .skip(1)
        .filter_map(|l| {
            let mut f = l.split('\t');
            let (pid, status, label) = (f.next()?.trim(), f.next()?.trim(), f.next()?.trim());
            if label.is_empty() || label.starts_with("com.apple.") || is_instance(label) {
                return None;
            }
            Some(Job {
                label: label.to_string(),
                pid: pid.parse().ok(),
                status: status.parse().unwrap_or(0),
            })
        })
        .collect()
}

/// When launchd restarts a job by itself.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct KeepAlive {
    /// `KeepAlive: true`.
    pub always: bool,
    /// `SuccessfulExit`: restart after a clean exit (`true`) or after a bad one (`false`).
    pub successful_exit: Option<bool>,
    /// `Crashed`: restart after a crash signal (`true`).
    pub crashed: Option<bool>,
    /// launchd is about to start it again because of a `KeepAlive` condition, whichever.
    pub pended: bool,
}

/// The `KeepAlive` part of `launchctl print <domain>/<label>`: the job's own lines have one
/// tab, those of its `semaphores` section two.
pub fn parse_print(text: &str) -> KeepAlive {
    let mut k = KeepAlive::default();
    let mut section = "";
    for l in text.lines() {
        let Some(l) = l.strip_prefix('\t') else {
            continue;
        };
        if let Some(inner) = l.strip_prefix('\t') {
            if section == "semaphores"
                && let Some((name, v)) = inner.split_once(" => ")
            {
                let on = v.trim() == "1";
                match name.trim() {
                    "successful exit" => k.successful_exit = Some(on),
                    "crashed" | "after crash" => k.crashed = Some(on),
                    _ => {}
                }
            }
        } else if let Some(name) = l.strip_suffix(" = {") {
            section = name;
        } else if l == "}" {
            section = "";
        } else if let Some(v) = l.strip_prefix("properties = ") {
            k.always = v.split('|').any(|p| p.trim() == "keepalive");
        } else if l == "pended nondemand spawn = semaphore" {
            k.pended = true;
        }
    }
    k
}

impl KeepAlive {
    /// Whether launchd should have a job running that last ended with `status`.
    pub fn wants_running(&self, status: i64) -> bool {
        self.always
            || self.pended
            || self.successful_exit == Some(false) && status != 0
            || self.crashed == Some(true) && CRASH_SIGNALS.contains(&-status)
    }
}

fn exit_text(status: i64) -> String {
    match status {
        0 => "exited".into(),
        s if s > 0 => format!("exit-code {s}"),
        s => format!("signal {}", -s),
    }
}

#[derive(Default)]
struct Seen {
    pid: Option<u32>,
    /// Samples in which it was down although it should run, since it last ran steadily.
    down: u32,
}

/// Decides over several samples which jobs failed.
#[derive(Default)]
pub struct Tracker(BTreeMap<String, Seen>);

impl Tracker {
    /// Units for one sample. `keep` holds what launchd was told about the jobs that are not
    /// running; a job missing there is not called failed. A failed job is fine again once
    /// the same process is there in two samples: one in a crash loop has a new one each time.
    pub fn units(
        &mut self,
        jobs: &[Job],
        keep: &BTreeMap<String, KeepAlive>,
        domain: &str,
    ) -> Vec<Unit> {
        let mut next = BTreeMap::new();
        let mut v = Vec::with_capacity(jobs.len());
        for j in jobs {
            let prev = self.0.remove(&j.label).unwrap_or_default();
            let down = match j.pid {
                Some(_) if prev.pid == j.pid => 0,
                Some(_) => prev.down,
                None if keep
                    .get(&j.label)
                    .is_some_and(|k| k.wants_running(j.status)) =>
                {
                    prev.down.saturating_add(1)
                }
                None => 0,
            };
            let (active, sub) = match (j.pid, down >= DOWN_SAMPLES) {
                (Some(_), false) => ("active", "running".to_string()),
                (Some(_), true) => ("failed", "restarting".to_string()),
                (None, true) if j.status == 0 => ("failed", "not running".to_string()),
                (None, true) => ("failed", exit_text(j.status)),
                (None, false) => ("inactive", exit_text(j.status)),
            };
            v.push(Unit {
                name: j.label.clone(),
                desc: format!("launchd {domain}"),
                active: active.to_string(),
                sub,
                since: 0,
                restarts: 0,
            });
            next.insert(j.label.clone(), Seen { pid: j.pid, down });
        }
        self.0 = next;
        super::units::sort_units(&mut v);
        v
    }
}

/// The launchd domain `launchctl list` shows, for `launchctl print`.
#[cfg(target_os = "macos")]
fn domain() -> String {
    match rustix::process::geteuid().as_raw() {
        0 => "system".into(),
        uid => format!("gui/{uid}"),
    }
}

#[cfg(target_os = "macos")]
async fn look(t: &mut Tracker) -> Outcome<Vec<Unit>> {
    let jobs = match exec(TIMEOUT, "/bin/launchctl", &["list"], &[]).await {
        Outcome::Ok(s) => parse_list(&s),
        o => return o.map(|_| Vec::new()),
    };
    let domain = domain();
    let mut keep = BTreeMap::new();
    for j in jobs.iter().filter(|j| j.pid.is_none()) {
        let target = format!("{domain}/{}", j.label);
        if let Outcome::Ok(s) = exec(TIMEOUT, "/bin/launchctl", &["print", &target], &[]).await {
            keep.insert(j.label.clone(), parse_print(&s));
        }
    }
    Outcome::Ok(t.units(&jobs, &keep, &domain))
}

#[cfg(target_os = "macos")]
pub async fn sample(t: &mut Tracker) -> Outcome<Vec<Unit>> {
    let first = t.0.is_empty();
    let o = look(t).await;
    if first && t.0.values().any(|s| s.down > 0) {
        tokio::time::sleep(RECHECK).await;
        return look(t).await;
    }
    o
}
