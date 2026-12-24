//! Host actions on the hub: the job queue agents long-poll, the dashboard API (preview,
//! run, list), and the audit trail (every request and result becomes a hub event).
//!
//! Admin-only: a session + `X-NOC-CSRF: 1` for every change, and the password (or PIN, from
//! nearby addresses) once per 10 minutes per session before a job is queued. Jobs live in
//! memory (the last 200); their audit events are journaled like any other event.
use crate::routes::{App, json_response, text, unauthorized};
use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use noc_domain::action::{Action, HostCtx, Msg, Plan, plan};
use noc_domain::classify::codes;
use noc_domain::event::Fields;
use noc_domain::severity::{Category, Severity};
use noc_proto::actions::{Job, JobState, Poll, Report};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::Notify;

const MAX_JOBS: usize = 200;
const MAX_POLL_BODY: usize = 512 << 10;
/// A queued job nobody picked up within this long is dropped as lost.
pub const PENDING_TTL_MS: i64 = 10 * 60 * 1000;
/// A running job without a final report within this long is lost.
pub const RUNNING_TTL_MS: i64 = 5 * 60 * 1000;
/// After the password/PIN is re-entered, actions need no re-entry for this long.
pub const UNLOCK_MS: i64 = 10 * 60 * 1000;
/// An agent that has not polled for this long counts as not connected.
pub const AGENT_STALE_MS: i64 = 90 * 1000;
const OUTPUT_IN_EVENT: usize = 300;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobView {
    pub id: String,
    pub host: String,
    pub action: Action,
    pub summary: String,
    pub plan: Plan,
    pub state: JobState,
    pub created_ms: i64,
    pub updated_ms: i64,
    /// Who asked: the dashboard session's device and address.
    pub by: String,
    pub ip: String,
    pub output: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub msg: Option<Msg>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostView {
    pub name: String,
    pub ctx: HostCtx,
    pub seen_ms: i64,
    pub connected: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct View {
    pub hosts: Vec<HostView>,
    pub jobs: Vec<JobView>,
    /// The caller's session may queue actions without re-entering the password.
    pub unlocked: bool,
}

#[derive(Default)]
struct Inner {
    hosts: BTreeMap<String, (HostCtx, i64)>,
    jobs: VecDeque<JobView>,
    unlocked: HashMap<String, i64>,
    seq: u64,
}

/// Job queue and agent contexts. Cheap to share (`Arc`).
pub struct Actions {
    inner: Mutex<Inner>,
    wake: Mutex<HashMap<String, Arc<Notify>>>,
    poll_wait: Duration,
}

impl Default for Actions {
    fn default() -> Self {
        Actions::new(Duration::from_secs(25))
    }
}

impl Actions {
    /// `poll_wait`: how long an agent poll is held open when nothing is queued.
    pub fn new(poll_wait: Duration) -> Actions {
        Actions {
            inner: Mutex::default(),
            wake: Mutex::default(),
            poll_wait,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn notify_for(&self, host: &str) -> Arc<Notify> {
        self.wake
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(host.to_string())
            .or_default()
            .clone()
    }

    pub fn seen(&self, host: &str, ctx: HostCtx, now_ms: i64) {
        self.lock().hosts.insert(host.to_string(), (ctx, now_ms));
    }

    pub fn ctx(&self, host: &str, now_ms: i64) -> Option<HostCtx> {
        self.lock()
            .hosts
            .get(host)
            .filter(|(_, t)| now_ms - t < AGENT_STALE_MS)
            .map(|(c, _)| c.clone())
    }

    /// Hand the oldest pending job of `host` to its agent (it becomes running).
    pub fn take(&self, host: &str, now_ms: i64) -> Option<Job> {
        let mut g = self.lock();
        let j = g
            .jobs
            .iter_mut()
            .rev()
            .find(|j| j.host == host && j.state == JobState::Pending)?;
        j.state = JobState::Running;
        j.updated_ms = now_ms;
        Some(Job {
            id: j.id.clone(),
            action: j.action.clone(),
            fingerprint: j.plan.fingerprint.clone(),
        })
    }

    pub fn enqueue(
        &self,
        host: &str,
        action: Action,
        plan: Plan,
        by: &str,
        ip: &str,
        now_ms: i64,
    ) -> JobView {
        let mut g = self.lock();
        g.seq += 1;
        let j = JobView {
            id: format!("a{now_ms:x}{:x}", g.seq),
            host: host.to_string(),
            summary: action.summary(),
            action,
            plan,
            state: JobState::Pending,
            created_ms: now_ms,
            updated_ms: now_ms,
            by: by.to_string(),
            ip: ip.to_string(),
            output: String::new(),
            msg: None,
        };
        g.jobs.push_front(j.clone());
        g.jobs.truncate(MAX_JOBS);
        drop(g);
        self.notify_for(host).notify_one();
        j
    }

    /// The unfinished job of `kind` on `host`, if any.
    pub fn open_job(&self, host: &str, kind: &str) -> Option<JobView> {
        self.lock()
            .jobs
            .iter()
            .find(|j| j.host == host && j.action.kind() == kind && !j.state.is_final())
            .cloned()
    }

    /// Apply an agent's report. `Err` is the HTTP status to answer; `Ok(Some(job))` when the
    /// job reached a final state or says where it is (for the audit event).
    pub fn report(&self, r: &Report, now_ms: i64) -> Result<Option<JobView>, StatusCode> {
        let mut g = self.lock();
        let j = g
            .jobs
            .iter_mut()
            .find(|j| j.id == r.id && j.host == r.host)
            .ok_or(StatusCode::NOT_FOUND)?;
        if j.state == r.state {
            // Progress: a running job with something new to say. It also proves it is alive.
            if r.state != JobState::Running || r.msg.is_none() || r.msg == j.msg {
                return Ok(None);
            }
            j.msg = r.msg.clone();
            j.updated_ms = now_ms;
            return Ok(Some(j.clone()));
        }
        let ok = match (j.state, r.state) {
            (JobState::Running, s) => s != JobState::Pending && s != JobState::Lost,
            (JobState::Applied, s) => s.is_final() && s != JobState::Lost,
            _ => false,
        };
        if !ok {
            return Err(StatusCode::CONFLICT);
        }
        j.state = r.state;
        j.updated_ms = now_ms;
        if !r.output.is_empty() {
            j.output = r.output.chars().take(8000).collect();
        }
        if r.msg.is_some() {
            j.msg = r.msg.clone();
        }
        Ok(r.state.is_final().then(|| j.clone()))
    }

    /// Mark jobs that nobody picked up or finished as lost; returns them.
    pub fn expire(&self, now_ms: i64) -> Vec<JobView> {
        let mut g = self.lock();
        let mut out = Vec::new();
        for j in g.jobs.iter_mut() {
            let ttl = match j.state {
                JobState::Pending => PENDING_TTL_MS,
                JobState::Running | JobState::Applied => RUNNING_TTL_MS,
                _ => continue,
            };
            if now_ms - j.updated_ms > ttl {
                j.msg = Some(if j.state == JobState::Pending {
                    Msg::new("not_picked_up", "The agent did not pick the job up")
                } else {
                    Msg::new("no_answer", "The agent did not report a result")
                });
                j.state = JobState::Lost;
                j.updated_ms = now_ms;
                out.push(j.clone());
            }
        }
        out
    }

    pub fn unlocked(&self, session: &str, now_ms: i64) -> bool {
        self.lock()
            .unlocked
            .get(session)
            .is_some_and(|t| *t > now_ms)
    }

    pub fn unlock(&self, session: &str, now_ms: i64) {
        let mut g = self.lock();
        g.unlocked.retain(|_, t| *t > now_ms);
        g.unlocked.insert(session.to_string(), now_ms + UNLOCK_MS);
    }

    pub fn view(&self, session: &str, now_ms: i64) -> View {
        let g = self.lock();
        View {
            hosts: g
                .hosts
                .iter()
                .map(|(n, (c, t))| HostView {
                    name: n.clone(),
                    ctx: c.clone(),
                    seen_ms: *t,
                    connected: now_ms - t < AGENT_STALE_MS,
                })
                .collect(),
            jobs: g.jobs.iter().cloned().collect(),
            unlocked: g.unlocked.get(session).is_some_and(|t| *t > now_ms),
        }
    }

    pub fn forget(&self, host: &str) {
        self.lock().hosts.remove(host);
    }
}

pub(crate) fn routes() -> Router<App> {
    Router::new()
        .route("/api/actions", get(list))
        .route("/api/actions/preview", post(preview))
        .route("/api/actions/run", post(run))
        .route(
            "/api/agent/actions/poll",
            post(agent_poll).layer(DefaultBodyLimit::max(MAX_POLL_BODY)),
        )
        .route("/api/agent/actions/result", post(agent_result))
}

fn json_err(code: StatusCode, e: &str, msg: Option<&Msg>) -> Response {
    let mut r = json_response(&serde_json::json!({ "error": e, "msg": msg }));
    *r.status_mut() = code;
    r
}

/// Record an audit event for a job, attributed to the target host.
pub(crate) fn audit(a: &App, j: &JobView, code: &str, sev: Severity) {
    let state = j.state.as_str();
    let mut p = Fields::new();
    p.insert("summary".into(), j.summary.clone());
    p.insert("kind".into(), j.action.kind().into());
    // The UI re-renders the summary in the viewer's language from the action itself.
    if let Ok(act) = serde_json::to_string(&j.action) {
        p.insert("action".into(), act);
    }
    p.insert("job".into(), j.id.clone());
    p.insert("by".into(), j.by.clone());
    p.insert("ip".into(), j.ip.clone());
    p.insert("state".into(), state.into());
    if let Some(m) = &j.msg {
        p.insert("reason".into(), m.msg.clone());
    }
    if !j.output.is_empty() {
        let tail: String = j
            .output
            .trim()
            .chars()
            .rev()
            .take(OUTPUT_IN_EVENT)
            .collect();
        p.insert("output".into(), tail.chars().rev().collect());
    }
    let msg = match code {
        codes::ACTION_REQUESTED => format!(
            "Change requested on {} by {} ({}): {}",
            j.host, j.by, j.ip, j.summary
        ),
        _ => format!(
            "Change on {} {}: {}{}",
            j.host,
            state.replace('_', " "),
            j.summary,
            j.msg
                .as_ref()
                .map(|m| format!(" ({})", m.msg))
                .unwrap_or_default()
        ),
    };
    let now = a.now_ms();
    a.hub()
        .record_on(&j.host, Category::Sys, sev, code, msg, p, now);
}

fn audit_final(a: &App, j: &JobView) {
    let (code, sev) = match j.state {
        JobState::Running => (codes::ACTION_PROGRESS, Severity::Info),
        JobState::Done => (codes::ACTION_DONE, Severity::Notice),
        JobState::Refused => (codes::ACTION_REFUSED, Severity::Notice),
        JobState::RolledBack => (codes::ACTION_ROLLED_BACK, Severity::Warn),
        JobState::Lost => (codes::ACTION_LOST, Severity::Warn),
        _ => (codes::ACTION_FAILED, Severity::Warn),
    };
    audit(a, j, code, sev);
}

pub(crate) fn expire(a: &App) {
    for j in a.cfg.actions.expire(a.now_ms()) {
        audit_final(a, &j);
    }
}

async fn list(State(a): State<App>, h: HeaderMap) -> Response {
    let Some(sid) = a.session(&h) else {
        return unauthorized();
    };
    expire(&a);
    json_response(&a.cfg.actions.view(&sid, a.now_ms()))
}

#[derive(Deserialize)]
struct PreviewBody {
    host: String,
    action: Action,
}

async fn read_json<T: serde::de::DeserializeOwned>(
    body: Body,
    limit: usize,
) -> Result<T, Box<Response>> {
    let bytes = axum::body::to_bytes(body, limit)
        .await
        .map_err(|_| Box::new(text(StatusCode::PAYLOAD_TOO_LARGE, "too large")))?;
    serde_json::from_slice(&bytes).map_err(|e| {
        Box::new(json_err(
            StatusCode::BAD_REQUEST,
            "bad_request",
            Some(&Msg::new("bad_request", e.to_string())),
        ))
    })
}

/// Plan `action` for `host` from the context its agent last reported.
fn plan_for(a: &App, host: &str, action: &Action) -> Result<Plan, Box<Response>> {
    let Some(ctx) = a.cfg.actions.ctx(host, a.now_ms()) else {
        return Err(Box::new(json_err(
            StatusCode::CONFLICT,
            "not_connected",
            Some(&Msg::new(
                "not_connected",
                "The agent on this host is not connected for actions",
            )),
        )));
    };
    plan::plan(action, &ctx).map_err(|m| {
        Box::new(json_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "refused",
            Some(&m),
        ))
    })
}

/// POST /api/actions/preview `{host, action}` → the exact plan, or 422 with the reason.
async fn preview(State(a): State<App>, h: HeaderMap, body: Body) -> Response {
    if !a.admin_ok(&h) {
        return unauthorized();
    }
    let b: PreviewBody = match read_json(body, 16 << 10).await {
        Ok(b) => b,
        Err(r) => return *r,
    };
    match plan_for(&a, &b.host, &b.action) {
        Ok(p) => json_response(&p),
        Err(r) => *r,
    }
}

#[derive(Deserialize)]
struct RunBody {
    host: String,
    action: Action,
    fingerprint: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    pin: Option<String>,
}

/// POST /api/actions/run `{host, action, fingerprint, password?|pin?}`: queue a job whose
/// plan still matches the confirmed preview.
async fn run(
    State(a): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    body: Body,
) -> Response {
    let Some(sid) = a.admin(&h) else {
        return unauthorized();
    };
    let peer = SocketAddr::new(peer.ip().to_canonical(), peer.port());
    let b: RunBody = match read_json(body, 16 << 10).await {
        Ok(b) => b,
        Err(r) => return *r,
    };
    let p = match plan_for(&a, &b.host, &b.action) {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if p.fingerprint != b.fingerprint {
        return json_err(
            StatusCode::CONFLICT,
            "changed",
            Some(&Msg::new(
                "changed",
                "The host changed since the preview; review the change again",
            )),
        );
    }
    if !a.cfg.actions.unlocked(&sid, a.now_ms()) {
        if let Err(r) = crate::authapi::reauth_any(&a, peer, b.password, b.pin).await {
            return *r;
        }
        a.cfg.actions.unlock(&sid, a.now_ms());
    }
    json_response(&queue(&a, &sid, peer, &b.host, b.action, p))
}

/// Queue a job on behalf of session `sid` and put the request on record.
pub(crate) fn queue(
    a: &App,
    sid: &str,
    peer: SocketAddr,
    host: &str,
    action: Action,
    plan: Plan,
) -> JobView {
    let now = a.now_ms();
    let device = a
        .cfg
        .auth
        .sessions()
        .list(now, Some(sid))
        .into_iter()
        .find(|s| s.current)
        .map(|s| s.device)
        .unwrap_or_else(|| "dashboard".into());
    let j = a
        .cfg
        .actions
        .enqueue(host, action, plan, &device, &peer.ip().to_string(), now);
    tracing::info!("action {} queued for {}: {}", j.id, j.host, j.summary);
    audit(a, &j, codes::ACTION_REQUESTED, Severity::Info);
    j
}

/// The agent's token must be the shared one or the per-host token of `host`.
pub(crate) fn agent_ok(a: &App, h: &HeaderMap, host: &str) -> bool {
    use subtle::ConstantTimeEq;
    let tok = h
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let tok = tok.strip_prefix("Bearer ").unwrap_or(tok);
    let shared = !a.cfg.agent_token.is_empty()
        && bool::from(tok.as_bytes().ct_eq(a.cfg.agent_token.as_bytes()));
    !host.is_empty() && (shared || a.cfg.agents.check(tok, host))
}

/// POST /api/agent/actions/poll `{host, ctx}`: the next job (200) or 204 after waiting.
async fn agent_poll(State(a): State<App>, h: HeaderMap, body: Body) -> Response {
    let p: Poll = match read_json(body, MAX_POLL_BODY).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    if !agent_ok(&a, &h, &p.host) || !crate::agents::valid_host(&p.host) {
        return unauthorized();
    }
    let acts = a.cfg.actions.clone();
    acts.seen(&p.host, p.ctx, a.now_ms());
    expire(&a);
    let notify = acts.notify_for(&p.host);
    let end = tokio::time::Instant::now() + acts.poll_wait;
    loop {
        let fut = notify.notified();
        let mut fut = std::pin::pin!(fut);
        fut.as_mut().enable();
        if let Some(job) = acts.take(&p.host, a.now_ms()) {
            return json_response(&job);
        }
        if tokio::time::timeout_at(end, fut).await.is_err() {
            return StatusCode::NO_CONTENT.into_response();
        }
    }
}

/// POST /api/agent/actions/result: progress or final result of a job.
async fn agent_result(State(a): State<App>, h: HeaderMap, body: Body) -> Response {
    let r: Report = match read_json(body, 64 << 10).await {
        Ok(r) => r,
        Err(resp) => return *resp,
    };
    if !agent_ok(&a, &h, &r.host) {
        return unauthorized();
    }
    match a.cfg.actions.report(&r, a.now_ms()) {
        Ok(Some(j)) => {
            tracing::info!("action {} on {}: {}", j.id, j.host, j.state.as_str());
            audit_final(&a, &j);
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(None) => StatusCode::NO_CONTENT.into_response(),
        Err(code) => (code, "unknown or finished job\n").into_response(),
    }
}
