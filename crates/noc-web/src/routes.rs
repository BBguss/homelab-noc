use crate::auth::COOKIE_NAME;
use crate::{WebConfig, agents, assets, authapi, guard, install, site, sse::SseBus};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::middleware;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use noc_app::{DayReader, Hub};
use noc_domain::watch::eval_alive;
use noc_proto::Ingest;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use subtle::ConstantTimeEq;

pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

#[derive(Clone)]
pub(crate) struct App {
    hub: Arc<Mutex<Hub>>,
    days: Arc<dyn DayReader>,
    pub(crate) history: Arc<noc_app::history::History>,
    bus: Arc<SseBus>,
    pub(crate) cfg: Arc<WebConfig>,
    clock: Clock,
    pub(crate) notify: Option<Arc<noc_notify::Notifier>>,
    pub(crate) layout: Option<Arc<crate::layout::LayoutStore>>,
    pub(crate) hist: Option<Arc<crate::temphist::TempHistory>>,
    /// Time of the hub's last evaluation, readable even when the hub lock is stuck.
    beat: Arc<AtomicI64>,
}

/// Values of every `noc_session` cookie in the request.
pub(crate) fn session_cookies(h: &HeaderMap) -> impl Iterator<Item = &str> {
    h.get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(';'))
        .filter_map(|p| p.trim().strip_prefix(COOKIE_NAME)?.strip_prefix('='))
}

impl App {
    pub(crate) fn now_ms(&self) -> i64 {
        (self.clock)()
    }
    pub(crate) fn hub(&self) -> MutexGuard<'_, Hub> {
        self.hub.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// Session plus the CSRF header for requests that change data (a cross-site page cannot
    /// set a custom header without a CORS preflight, which this server never allows).
    /// Returns the session id.
    pub(crate) fn admin(&self, h: &HeaderMap) -> Option<String> {
        if !h.get("x-noc-csrf").is_some_and(|v| v == "1") {
            return None;
        }
        self.session(h)
    }
    pub(crate) fn admin_ok(&self, h: &HeaderMap) -> bool {
        self.admin(h).is_some()
    }
    /// The id of the caller's live server-side session.
    pub(crate) fn session(&self, h: &HeaderMap) -> Option<String> {
        let now = self.now_ms();
        let sessions = self.cfg.auth.sessions();
        session_cookies(h).find_map(|tok| sessions.check(tok, now))
    }
    pub(crate) fn session_ok(&self, h: &HeaderMap) -> bool {
        self.session(h).is_some()
    }
}

/// Build the router. `clock` returns Unix milliseconds. Serve it with
/// `into_make_service_with_connect_info::<SocketAddr>()` so the guard sees the peer.
pub fn router(hub: Arc<Mutex<Hub>>, bus: Arc<SseBus>, cfg: Arc<WebConfig>, clock: Clock) -> Router {
    router_with_notify(hub, bus, cfg, clock, None)
}

/// `router` plus the notification API (`/api/notify*`) backed by `notify`.
pub fn router_with_notify(
    hub: Arc<Mutex<Hub>>,
    bus: Arc<SseBus>,
    cfg: Arc<WebConfig>,
    clock: Clock,
    notify: Option<Arc<noc_notify::Notifier>>,
) -> Router {
    router_full(hub, bus, cfg, clock, notify, None)
}

/// `router_with_notify` plus the dashboard layout API (`/api/ui/layout`) backed by `layout`.
pub fn router_full(
    hub: Arc<Mutex<Hub>>,
    bus: Arc<SseBus>,
    cfg: Arc<WebConfig>,
    clock: Clock,
    notify: Option<Arc<noc_notify::Notifier>>,
    layout: Option<Arc<crate::layout::LayoutStore>>,
) -> Router {
    router_all(hub, bus, cfg, clock, notify, layout, None)
}

/// `router_full` plus the temperature history API (`/api/history/temps`) backed by `hist`.
pub fn router_all(
    hub: Arc<Mutex<Hub>>,
    bus: Arc<SseBus>,
    cfg: Arc<WebConfig>,
    clock: Clock,
    notify: Option<Arc<noc_notify::Notifier>>,
    layout: Option<Arc<crate::layout::LayoutStore>>,
    hist: Option<Arc<crate::temphist::TempHistory>>,
) -> Router {
    let (days, tz, beat) = {
        let h = hub.lock().unwrap_or_else(|e| e.into_inner());
        (h.day_reader(), h.tz(), h.eval_beat())
    };
    let app = App {
        beat,
        hub,
        history: Arc::new(noc_app::history::History::new(days.clone(), tz)),
        days,
        bus,
        cfg: cfg.clone(),
        clock,
        notify,
        layout,
        hist,
    };
    Router::new()
        .route("/healthz", get(healthz))
        .route(
            "/api/ingest",
            post(ingest).layer(DefaultBodyLimit::max(4 << 20)),
        )
        .route("/api/login", post(authapi::login))
        .route("/api/logout", get(authapi::logout))
        .route("/api/auth/state", get(authapi::state))
        .route("/api/auth/setup", post(authapi::setup))
        .route("/api/auth/sessions", get(authapi::sessions))
        .route("/api/auth/sessions/revoke", post(authapi::revoke))
        .route("/api/auth/password", post(authapi::password))
        .route("/api/auth/pin", post(authapi::pin))
        .route("/api/snapshot", get(snapshot))
        .route("/api/capacity", get(capacity))
        .route("/api/stream", get(stream))
        .route("/api/events", get(events))
        .route("/api/agents", get(agents_list))
        .route("/api/agents/enroll", post(agents_enroll))
        .route("/api/agents/cancel", post(agents_cancel))
        .route("/api/agents/revoke", post(agents_revoke))
        .route("/api/agent/enroll", post(agent_enroll))
        .route("/install.sh", get(install_sh))
        .route("/install.ps1", get(install_ps1))
        .route("/dl/{name}", get(download_agent))
        .route("/login", get(login_page))
        .merge(crate::notify::routes())
        .merge(crate::layout::routes())
        .merge(crate::hostprefs::routes())
        .merge(crate::alertack::routes())
        .merge(crate::maint::routes())
        .merge(crate::insights::routes())
        .merge(crate::temphist::routes())
        .merge(crate::smarthist::routes())
        .merge(crate::actions::routes())
        .merge(crate::update::routes())
        .fallback(fallback)
        .layer(middleware::from_fn_with_state(cfg, guard::guard))
        .with_state(app)
}

/// Reached by typing the address only: nothing links to it and search engines skip it.
async fn login_page() -> Response {
    let mut r = assets::html("login.html").into_response();
    r.headers_mut().insert(
        "x-robots-tag",
        axum::http::HeaderValue::from_static("noindex"),
    );
    r
}

pub(crate) fn text(code: StatusCode, msg: &'static str) -> Response {
    (code, format!("{msg}\n")).into_response()
}

/// `{"error": {"code", "message"}}`: `code` is stable (clients translate it), `message` is
/// the English fallback.
pub(crate) fn api_error(status: StatusCode, code: &str, message: &str) -> Response {
    let mut r = json_response(&serde_json::json!({
        "error": {"code": code, "message": message}
    }));
    *r.status_mut() = status;
    r
}

pub(crate) fn unauthorized() -> Response {
    text(StatusCode::UNAUTHORIZED, "unauthorized")
}

/// For watchers outside the hub, without sign-in: only whether alerts are being evaluated.
/// Never takes the hub lock, so a stuck hub answers too.
async fn healthz(State(a): State<App>) -> Response {
    let (code, body) = if eval_alive(a.beat.load(Ordering::Relaxed), a.now_ms()) {
        (StatusCode::OK, "ok\n")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "stalled\n")
    };
    (code, [(header::CACHE_CONTROL, "no-store")], body).into_response()
}

async fn ingest(State(a): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let tok = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let tok = tok.strip_prefix("Bearer ").unwrap_or(tok);
    let shared = !a.cfg.agent_token.is_empty()
        && bool::from(tok.as_bytes().ct_eq(a.cfg.agent_token.as_bytes()));
    if !shared && !tok.starts_with("noca_") {
        return unauthorized();
    }
    match serde_json::from_slice::<Ingest>(&body) {
        // A per-host token only reports for the host it was enrolled as.
        Ok(inp) if !inp.host.is_empty() && !shared && !a.cfg.agents.check(tok, &inp.host) => {
            unauthorized()
        }
        Ok(inp) if !inp.host.is_empty() => {
            let now = a.now_ms();
            a.hub().ingest(inp, now);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => text(StatusCode::BAD_REQUEST, "bad request"),
    }
}

pub(crate) fn json_response<T: serde::Serialize>(v: &T) -> Response {
    match serde_json::to_vec(v) {
        Ok(mut b) => {
            b.push(b'\n');
            (
                [
                    (header::CONTENT_TYPE, "application/json"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                b,
            )
                .into_response()
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn snapshot(State(a): State<App>, h: HeaderMap) -> Response {
    if !a.session_ok(&h) {
        return unauthorized();
    }
    let snap = a.hub().snapshot(a.now_ms());
    json_response(&snap)
}

async fn capacity(State(a): State<App>, h: HeaderMap) -> Response {
    if !a.session_ok(&h) {
        return unauthorized();
    }
    let rep = a.hub().capacity_report(a.now_ms());
    json_response(&rep)
}

async fn stream(State(a): State<App>, h: HeaderMap) -> Response {
    if !a.session_ok(&h) {
        return unauthorized();
    }
    a.bus.response()
}

pub(crate) fn valid_day(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                *c == b'-'
            } else {
                c.is_ascii_digit()
            }
        })
        && s.parse::<jiff::civil::Date>().is_ok()
}

async fn events(
    State(a): State<App>,
    h: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if !a.session_ok(&h) {
        return unauthorized();
    }
    let day = q.get("day").map(String::as_str).unwrap_or("");
    if !valid_day(day) {
        return text(StatusCode::BAD_REQUEST, "day must be YYYY-MM-DD");
    }
    // Read outside the hub lock, on the blocking pool (Go reads without the lock too).
    let (reader, d) = (a.days.clone(), day.to_string());
    let evs = match tokio::task::spawn_blocking(move || reader.read_day(&d)).await {
        Ok(Ok(evs)) => evs,
        Ok(Err(e)) => {
            tracing::warn!("read events {day}: {e:#}");
            Vec::new()
        }
        Err(e) => {
            tracing::warn!("read events {day}: {e}");
            Vec::new()
        }
    };
    json_response(&evs)
}

#[derive(Deserialize, Default)]
struct HostBody {
    #[serde(default)]
    host: String,
}
#[derive(Deserialize, Default)]
struct IdBody {
    #[serde(default)]
    id: String,
}
#[derive(Deserialize, Default)]
struct EnrollBody {
    #[serde(default)]
    token: String,
    #[serde(default)]
    host: String,
}

pub(crate) async fn json_body<T: serde::de::DeserializeOwned + Default>(body: Body) -> T {
    let bytes = axum::body::to_bytes(body, 4096).await.unwrap_or_default();
    serde_json::from_slice(&bytes).unwrap_or_default()
}

pub(crate) fn server_error(what: &str, e: &anyhow::Error) -> Response {
    tracing::warn!("{what}: {e:#}");
    text(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

async fn agents_list(State(a): State<App>, h: HeaderMap) -> Response {
    if !a.session_ok(&h) {
        return unauthorized();
    }
    #[derive(serde::Serialize)]
    struct ListOut {
        #[serde(flatten)]
        view: agents::View,
        /// Agent downloads the hub has (`noc-darwin-arm64`, ...): the Access page offers
        /// install commands only for those OSes.
        downloads: Vec<String>,
        /// Build status of every host that reports, also those on the shared token.
        hosts: Vec<crate::update::HostBuild>,
    }
    let hosts = crate::update::host_builds(&a).await;
    let (dir, own) = (a.cfg.dl_dir.clone(), a.cfg.agent_binary.clone());
    let downloads =
        tokio::task::spawn_blocking(move || install::available(dir.as_deref(), own.as_deref()))
            .await
            .unwrap_or_default();
    let mut view = a.cfg.agents.view(a.now_ms());
    for r in &mut view.agents {
        r.build = hosts
            .iter()
            .find(|h| h.host == r.host)
            .map_or_else(Default::default, |h| h.build.clone());
    }
    json_response(&ListOut {
        view,
        downloads,
        hosts,
    })
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct EnrollOut {
    token: String,
    expires_ms: i64,
}

async fn agents_enroll(State(a): State<App>, h: HeaderMap) -> Response {
    if !a.admin_ok(&h) {
        return unauthorized();
    }
    match a.cfg.agents.create_enroll(a.now_ms()) {
        Ok((token, expires_ms)) => {
            tracing::info!(
                "enroll token created (valid {} min)",
                agents::ENROLL_TTL_MS / 60_000
            );
            json_response(&EnrollOut { token, expires_ms })
        }
        Err(e) => server_error("create enroll token", &e),
    }
}

async fn agents_cancel(State(a): State<App>, h: HeaderMap, body: Body) -> Response {
    if !a.admin_ok(&h) {
        return unauthorized();
    }
    let b: IdBody = json_body(body).await;
    match a.cfg.agents.cancel_enroll(&b.id) {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => text(StatusCode::NOT_FOUND, "not found"),
        Err(e) => server_error("cancel enroll token", &e),
    }
}

async fn agents_revoke(State(a): State<App>, h: HeaderMap, body: Body) -> Response {
    if !a.admin_ok(&h) {
        return unauthorized();
    }
    let b: HostBody = json_body(body).await;
    if !agents::valid_host(&b.host) {
        return text(StatusCode::BAD_REQUEST, "bad host");
    }
    let revoked = match a.cfg.agents.revoke(&b.host) {
        Ok(r) => r,
        Err(e) => return server_error("revoke agent", &e),
    };
    // Hosts on the shared token cannot be revoked here; they can still be removed from view.
    let known = a.hub().forget(&b.host);
    a.cfg.actions.forget(&b.host);
    if !revoked && !known {
        return text(StatusCode::NOT_FOUND, "not found");
    }
    tracing::info!("agent {} revoked (token: {revoked})", b.host);
    StatusCode::NO_CONTENT.into_response()
}

async fn agent_enroll(
    State(a): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Body,
) -> Response {
    let peer = peer.ip().to_canonical();
    let b: EnrollBody = json_body(body).await;
    match a.cfg.agents.enroll(&b.token, &b.host, a.now_ms()) {
        Ok(Some(tok)) => {
            tracing::info!("agent {} enrolled from {peer}", b.host);
            (
                [
                    (header::CONTENT_TYPE, "text/plain"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                tok,
            )
                .into_response()
        }
        Ok(None) => {
            tokio::time::sleep(a.cfg.login_fail_delay).await;
            tracing::warn!("agent enroll refused from {peer}");
            text(StatusCode::FORBIDDEN, "invalid or expired enroll token")
        }
        Err(e) => server_error("enroll agent", &e),
    }
}

fn installer(h: &HeaderMap, ctype: &'static str, render: fn(&str) -> String) -> Response {
    let host = h
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !install::valid_authority(host) {
        return text(StatusCode::BAD_REQUEST, "bad Host header");
    }
    (
        [
            (header::CONTENT_TYPE, ctype),
            (header::CACHE_CONTROL, "no-store"),
        ],
        render(host),
    )
        .into_response()
}

async fn install_sh(h: HeaderMap) -> Response {
    installer(&h, "text/x-shellscript; charset=utf-8", install::script)
}

async fn install_ps1(h: HeaderMap) -> Response {
    installer(&h, "text/plain; charset=utf-8", install::script_ps1)
}

async fn download_agent(
    State(a): State<App>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Response {
    let (dir, own) = (a.cfg.dl_dir.clone(), a.cfg.agent_binary.clone());
    let found = tokio::task::spawn_blocking(move || {
        install::resolve(dir.as_deref(), own.as_deref(), &name)
    })
    .await
    .ok()
    .flatten();
    let Some(path) = found else {
        return text(StatusCode::NOT_FOUND, "404 page not found");
    };
    match tokio::task::spawn_blocking(move || std::fs::read(path)).await {
        Ok(Ok(bytes)) => (
            [
                (header::CONTENT_TYPE, "application/octet-stream"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            bytes,
        )
            .into_response(),
        Ok(Err(e)) => {
            tracing::warn!("read agent binary: {}", e.kind());
            text(StatusCode::NOT_FOUND, "404 page not found")
        }
        Err(e) => {
            tracing::warn!("read agent binary: {e}");
            text(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
    }
}

async fn fallback(State(a): State<App>, method: Method, h: HeaderMap, uri: Uri) -> Response {
    let path = uri.path();
    if path == "/" || path == "/index.html" {
        if !a.session_ok(&h) {
            return match site::front(a.cfg.site_dir.as_deref(), &h).await {
                Some(r) => r,
                None => Redirect::to("/login").into_response(),
            };
        }
        return assets::html("index.html");
    }
    if path.ends_with(".html") {
        return text(StatusCode::NOT_FOUND, "404 page not found");
    }
    let r = assets::asset(path, &h);
    if r.status() != StatusCode::NOT_FOUND {
        return r;
    }
    site::page(a.cfg.site_dir.as_deref(), &method, path, &h)
        .await
        .unwrap_or(r)
}
