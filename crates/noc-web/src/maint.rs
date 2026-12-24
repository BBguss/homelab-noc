//! Maintenance API. The window of each host also travels with it (`host.maintenance`) in the
//! snapshot and the SSE `host` updates.
//!
//! - `GET /api/maintenance` (session): running windows.
//! - `POST /api/maintenance {"host", "minutes": 5..=10080, "reason"?}` (session + CSRF): the
//!   window; on a host already in maintenance it moves the end.
//! - `POST /api/maintenance/end {"host"}` (session + CSRF): `{"ok": true}`.
//!
//! Errors: `{"error": {"code", "message"}}`.
use crate::agents::valid_host;
use crate::alertack::who;
use crate::routes::{App, api_error, json_response};
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use noc_domain::maintenance::{MAX_MINUTES, MAX_REASON, MIN_MINUTES, MaintError};
use serde::Deserialize;

const MAX_BODY: usize = 4 << 10;

pub(crate) fn routes() -> Router<App> {
    Router::new()
        .route("/api/maintenance", get(list).post(start))
        .route("/api/maintenance/end", post(end))
}

#[derive(Deserialize)]
struct StartBody {
    host: String,
    minutes: i64,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
struct EndBody {
    host: String,
}

fn denied() -> Response {
    api_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "sign in first")
}

fn unknown_host() -> Response {
    api_error(
        StatusCode::NOT_FOUND,
        "UNKNOWN_HOST",
        "no host with that name",
    )
}

async fn read<T: serde::de::DeserializeOwned>(body: Body) -> Result<T, Box<Response>> {
    let Ok(b) = axum::body::to_bytes(body, MAX_BODY).await else {
        return Err(Box::new(api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "TOO_LARGE",
            "body is too large",
        )));
    };
    serde_json::from_slice(&b).map_err(|e| {
        Box::new(api_error(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            &format!("bad request: {e}"),
        ))
    })
}

async fn list(State(a): State<App>, h: HeaderMap) -> Response {
    if !a.session_ok(&h) {
        return denied();
    }
    let v = a.hub().maintenance_list(a.now_ms());
    json_response(&v)
}

async fn start(State(a): State<App>, h: HeaderMap, body: Body) -> Response {
    let Some(sid) = a.admin(&h) else {
        return denied();
    };
    let b: StartBody = match read(body).await {
        Ok(b) => b,
        Err(r) => return *r,
    };
    if !valid_host(&b.host) {
        return api_error(StatusCode::BAD_REQUEST, "BAD_HOST", "bad host name");
    }
    let by = who(&a, &sid);
    let now = a.now_ms();
    // An enrolled host may not have reported since the hub started.
    let enrolled = a.cfg.agents.has(&b.host);
    let res = {
        let mut hub = a.hub();
        if !enrolled && !hub.knows_host(&b.host) {
            return unknown_host();
        }
        hub.maintenance_start(&b.host, b.minutes, &b.reason, &by, now)
    };
    match res {
        Ok(m) => json_response(&m),
        Err(MaintError::Minutes) => api_error(
            StatusCode::BAD_REQUEST,
            "BAD_MINUTES",
            &format!("minutes must be {MIN_MINUTES} to {MAX_MINUTES}"),
        ),
        Err(MaintError::Reason) => api_error(
            StatusCode::BAD_REQUEST,
            "BAD_REASON",
            &format!("reason must be one line of at most {MAX_REASON} characters"),
        ),
    }
}

async fn end(State(a): State<App>, h: HeaderMap, body: Body) -> Response {
    let Some(sid) = a.admin(&h) else {
        return denied();
    };
    let b: EndBody = match read(body).await {
        Ok(b) => b,
        Err(r) => return *r,
    };
    if !valid_host(&b.host) {
        return api_error(StatusCode::BAD_REQUEST, "BAD_HOST", "bad host name");
    }
    let by = who(&a, &sid);
    let now = a.now_ms();
    let enrolled = a.cfg.agents.has(&b.host);
    let mut hub = a.hub();
    if hub.maintenance_end(&b.host, &by, now) {
        json_response(&serde_json::json!({"ok": true}))
    } else if enrolled || hub.knows_host(&b.host) {
        api_error(
            StatusCode::NOT_FOUND,
            "NOT_IN_MAINTENANCE",
            "the host is not in maintenance",
        )
    } else {
        unknown_host()
    }
}
