//! Host actions on the agent: an outbound long-poll for jobs queued on the hub, opt-in per
//! capability group, and a safe executor (snapshot → apply → verify → roll back).
//!
//! Nothing runs unless the agent was started with `--allow-actions` or the allow file
//! (default `/etc/noc/actions.allow`) names the group. The file is re-read on every poll,
//! so emptying it turns actions off without a restart.
//!
//! Platform code lives behind [`context`]: Linux reads ufw/nftables; other platforms report
//! `supported: false` until they get a backend (plans are rendered per backend in
//! `noc_domain::action::plan`).
pub mod exec;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod sys;

use noc_domain::action::plan::state_path;
use noc_domain::action::{Action, Group, HostCtx, Msg, guard, plan};
use noc_proto::actions::{Job, JobState, Poll, Report};
use std::time::{Duration, Instant};

pub const DEFAULT_ALLOW_FILE: &str = "/etc/noc/actions.allow";
pub const DEFAULT_DIR: &str = "/etc/noc/actions";

#[derive(Clone, Debug)]
pub struct Settings {
    pub hub: String,
    pub token: String,
    pub host: String,
    /// Groups enabled with `--allow-actions`.
    pub flag_groups: Vec<Group>,
    pub allow_file: String,
    /// Groups in effect (flag ∪ file), refreshed on each poll.
    pub groups: Vec<Group>,
    /// Where `state.json` and `noc.nft` live.
    pub dir: String,
    /// How long to keep trying to reach the hub after a change before rolling it back.
    pub confirm_timeout: Duration,
    /// Self-update (group `update`).
    pub update: crate::update::UpdateSettings,
}

impl Settings {
    pub fn new(hub: &str, token: &str, host: &str) -> Settings {
        Settings {
            hub: hub.trim_end_matches('/').to_string(),
            token: token.to_string(),
            host: host.to_string(),
            flag_groups: Vec::new(),
            allow_file: DEFAULT_ALLOW_FILE.into(),
            groups: Vec::new(),
            dir: DEFAULT_DIR.into(),
            confirm_timeout: Duration::from_secs(60),
            update: Default::default(),
        }
    }

    /// Flag groups plus those in the allow file (a missing file adds none).
    pub fn read_groups(&self) -> Result<Vec<Group>, String> {
        let mut g = self.flag_groups.clone();
        match std::fs::read_to_string(&self.allow_file) {
            Ok(s) => {
                let (known, unknown) = Group::parse_known(&s);
                g.extend(known);
                // The file may be written for another version: an unknown name enables
                // nothing, and must not keep the agent from reporting.
                if !unknown.is_empty() {
                    static WARNED: std::sync::Once = std::sync::Once::new();
                    WARNED.call_once(|| {
                        tracing::warn!("{}: ignored unknown groups {unknown:?}", self.allow_file)
                    });
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", self.allow_file)),
        }
        g.sort();
        g.dedup();
        Ok(g)
    }
}

/// What the agent reports when no group is enabled (runs no commands).
pub fn light_context(s: &Settings) -> HostCtx {
    HostCtx {
        os: std::env::consts::OS.into(),
        supported: cfg!(target_os = "linux"),
        groups: s.groups.clone(),
        allow_file: s.allow_file.clone(),
        dir: s.dir.clone(),
        ..Default::default()
    }
}

/// Full host context for planning.
pub async fn context(s: &Settings) -> HostCtx {
    #[cfg(target_os = "linux")]
    {
        linux::context(s).await
    }
    #[cfg(not(target_os = "linux"))]
    {
        light_context(s)
    }
}

pub enum PollError {
    /// The hub has no action endpoint (older hub).
    Unsupported,
    Other(String),
}

pub struct Client {
    http: reqwest::Client,
    base: String,
    token: String,
}

/// The hub holds a poll up to ~25 s.
const POLL_TIMEOUT: Duration = Duration::from_secs(45);

impl Client {
    pub fn new(hub: &str, token: &str) -> anyhow::Result<Client> {
        Ok(Client {
            http: reqwest::Client::builder().timeout(POLL_TIMEOUT).build()?,
            base: hub.trim_end_matches('/').to_string(),
            token: token.to_string(),
        })
    }

    pub async fn poll(&self, p: &Poll) -> Result<Option<Job>, PollError> {
        let r = self
            .http
            .post(format!("{}/api/agent/actions/poll", self.base))
            .bearer_auth(&self.token)
            .json(p)
            .send()
            .await
            .map_err(|e| PollError::Other(e.without_url().to_string()))?;
        match r.status().as_u16() {
            200 => r
                .json::<Job>()
                .await
                .map(Some)
                .map_err(|e| PollError::Other(format!("bad job: {}", e.without_url()))),
            204 => Ok(None),
            404 | 405 => Err(PollError::Unsupported),
            s => Err(PollError::Other(format!("hub answered {s}"))),
        }
    }

    pub async fn report(&self, r: &Report, timeout: Duration) -> anyhow::Result<()> {
        let code = self.report_status(r, timeout).await?;
        if !(200..300).contains(&code) {
            anyhow::bail!("hub answered {code}");
        }
        Ok(())
    }

    /// Send a report; the hub's HTTP status.
    pub async fn report_status(&self, r: &Report, timeout: Duration) -> anyhow::Result<u16> {
        let resp = self
            .http
            .post(format!("{}/api/agent/actions/result", self.base))
            .bearer_auth(&self.token)
            .timeout(timeout)
            .json(r)
            .send()
            .await
            .map_err(|e| e.without_url())?;
        Ok(resp.status().as_u16())
    }
}

/// After a change: tell the hub it is applied, retrying until `timeout`. Success proves the
/// hub is still reachable over a fresh connection.
pub async fn confirm(c: &Client, host: &str, id: &str, timeout: Duration) -> bool {
    let end = Instant::now() + timeout;
    let r = Report {
        host: host.into(),
        id: id.into(),
        state: JobState::Applied,
        ..Default::default()
    };
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        match c.report(&r, left.min(Duration::from_secs(5))).await {
            Ok(()) => return true,
            Err(e) => tracing::warn!("actions: confirm {id}: {e:#}"),
        }
        tokio::time::sleep(
            Duration::from_secs(3).min(end.saturating_duration_since(Instant::now())),
        )
        .await;
    }
}

/// Send a final report, retrying for up to 10 minutes (the hub may be briefly away).
async fn report_final(c: &Client, r: Report) {
    let end = Instant::now() + Duration::from_secs(600);
    loop {
        match c.report(&r, Duration::from_secs(10)).await {
            Ok(()) => return,
            Err(e) if Instant::now() < end => {
                tracing::warn!("actions: report {}: {e:#}", r.id);
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            Err(e) => {
                tracing::error!("actions: giving up reporting {}: {e:#}", r.id);
                return;
            }
        }
    }
}

fn report(s: &Settings, job: &Job, state: JobState, output: String, msg: Option<Msg>) -> Report {
    Report {
        host: s.host.clone(),
        id: job.id.clone(),
        state,
        output,
        msg,
    }
}

/// Check, plan, run and report one job.
pub async fn handle(c: &Client, s: &Settings, job: Job) {
    tracing::info!("actions: job {} {}", job.id, job.action.summary());
    if let Action::AgentUpdate { .. } = job.action {
        return crate::update::handle(c, s, &job).await;
    }
    let ctx = context(s).await;
    let p = match plan::plan(&job.action, &ctx) {
        Ok(p) => p,
        Err(m) => {
            tracing::warn!("actions: job {} refused: {m}", job.id);
            return report_final(
                c,
                report(s, &job, JobState::Refused, String::new(), Some(m)),
            )
            .await;
        }
    };
    if p.fingerprint != job.fingerprint {
        let m = Msg::new(
            "changed",
            "The host changed since the preview; review the change again",
        );
        return report_final(
            c,
            report(s, &job, JobState::Refused, String::new(), Some(m)),
        )
        .await;
    }
    let _ = c
        .report(
            &report(s, &job, JobState::Running, String::new(), None),
            Duration::from_secs(5),
        )
        .await;
    let state = match &p.managed {
        Some(m) => match serde_json::to_vec_pretty(m) {
            Ok(j) => Some((state_path(&s.dir), j)),
            Err(e) => {
                let m = Msg::new("state", format!("serialize state: {e}"));
                return report_final(c, report(s, &job, JobState::Failed, String::new(), Some(m)))
                    .await;
            }
        },
        None => None,
    };
    let before = guard::blocked_ports(&ctx);
    let out = exec::execute(&sys::RealSys, &p, state, || async {
        let after = context(s).await;
        let newly: Vec<String> = guard::blocked_ports(&after)
            .into_iter()
            .filter(|p| !before.contains(p))
            .map(|p| p.to_string())
            .collect();
        if !newly.is_empty() {
            let ports = newly.join(", ");
            return Err(Msg::new(
                "ports_blocked",
                format!("After the change port(s) {ports} were blocked; rolled back"),
            )
            .with("ports", ports));
        }
        if !confirm(c, &s.host, &job.id, s.confirm_timeout).await {
            return Err(Msg::new(
                "hub_unreachable",
                format!(
                    "The hub was unreachable for {} s after the change; rolled back",
                    s.confirm_timeout.as_secs()
                ),
            )
            .with("secs", s.confirm_timeout.as_secs()));
        }
        Ok(())
    })
    .await;
    tracing::info!("actions: job {} {}", job.id, out.state.as_str());
    report_final(c, report(s, &job, out.state, out.output, out.msg)).await;
}

/// The action loop: never returns.
pub async fn run(mut s: Settings) {
    let c = loop {
        match Client::new(&s.hub, &s.token) {
            Ok(c) => break c,
            Err(e) => {
                tracing::error!("actions client: {e:#}");
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        }
    };
    let mut warned = false;
    loop {
        match s.read_groups() {
            Ok(g) => s.groups = g,
            Err(e) => {
                if !warned {
                    tracing::error!("actions: {e} (actions stay off)");
                }
                warned = true;
                s.groups = Vec::new();
            }
        }
        // `update` travels in its own field: an older hub would reject the unknown group.
        let update = s.groups.contains(&Group::Update);
        s.groups.retain(|g| *g != Group::Update);
        let mut ctx = if s.groups.is_empty() {
            light_context(&s)
        } else {
            context(&s).await
        };
        ctx.update = Some(crate::update::context(&s.update, update, &s.allow_file));
        let poll = Poll {
            host: s.host.clone(),
            ctx,
        };
        match c.poll(&poll).await {
            Ok(Some(job)) => handle(&c, &s, job).await,
            Ok(None) => {}
            Err(PollError::Unsupported) => tokio::time::sleep(Duration::from_secs(300)).await,
            Err(PollError::Other(e)) => {
                tracing::debug!("actions poll: {e}");
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        }
    }
}
