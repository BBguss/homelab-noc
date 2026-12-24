//! Alert acknowledgement API. The ack of each alert travels with it in the snapshot and the
//! SSE `alerts` payload (`alert.ack = {mode, until?, by, at}`); this module only changes it.
//!
//! - `POST /api/alerts/ack {"id", "mode": "ack"|"snooze"|"mute", "until"?}` (session + CSRF):
//!   200 `{"id", "ack"}`; 400 bad body; 404 no active alert with that id; 409 too many records.
//! - `POST /api/alerts/unack {"id"}` (session + CSRF): 204, or 404 when nothing was acked.
//! - `GET /api/alerts/mutes` (session): every muted id `[{id, host, title, by, at}]`, also
//!   those whose alert is not active now.
use crate::routes::{App, json_response, text, unauthorized};
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use noc_domain::alert::AckMode;
use noc_domain::alert::ack::{AckError, MAX_BY, MAX_ID};
use serde::Deserialize;

const MAX_BODY: usize = 4 << 10;

pub(crate) fn routes() -> Router<App> {
    Router::new()
        .route("/api/alerts/ack", post(ack))
        .route("/api/alerts/unack", post(unack))
        .route("/api/alerts/mutes", get(mutes))
}

#[derive(Deserialize)]
struct AckBody {
    id: String,
    mode: AckMode,
    #[serde(default)]
    until: Option<i64>,
}

#[derive(Deserialize)]
struct IdBody {
    id: String,
}

fn bad(msg: String) -> Response {
    (StatusCode::BAD_REQUEST, format!("{msg}\n")).into_response()
}

async fn read<T: serde::de::DeserializeOwned>(body: Body) -> Result<T, Box<Response>> {
    let Ok(bytes) = axum::body::to_bytes(body, MAX_BODY).await else {
        return Err(Box::new(text(StatusCode::PAYLOAD_TOO_LARGE, "too large")));
    };
    let v: T =
        serde_json::from_slice(&bytes).map_err(|e| Box::new(bad(format!("bad request: {e}"))))?;
    Ok(v)
}

pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID && !id.chars().any(char::is_control)
}

/// Who is acking: the session's device label (the dashboard has one operator account).
pub(crate) fn who(a: &App, sid: &str) -> String {
    let d = a
        .cfg
        .auth
        .sessions()
        .list(a.now_ms(), Some(sid))
        .into_iter()
        .find(|s| s.current)
        .map(|s| s.device)
        .filter(|d| !d.trim().is_empty())
        .unwrap_or_else(|| "dashboard".into());
    let d: String = d.chars().filter(|c| !c.is_control()).take(MAX_BY).collect();
    if d.is_empty() { "dashboard".into() } else { d }
}

async fn ack(State(a): State<App>, h: HeaderMap, body: Body) -> Response {
    let Some(sid) = a.admin(&h) else {
        return unauthorized();
    };
    let b: AckBody = match read(body).await {
        Ok(b) => b,
        Err(r) => return *r,
    };
    if !valid_id(&b.id) {
        return text(StatusCode::BAD_REQUEST, "bad id");
    }
    let by = who(&a, &sid);
    let now = a.now_ms();
    let res = a.hub().ack(&b.id, b.mode, b.until, &by, now);
    match res {
        Ok(v) => json_response(&serde_json::json!({"id": b.id, "ack": v})),
        Err(AckError::NotFound) => text(StatusCode::NOT_FOUND, "no active alert with that id"),
        Err(AckError::Invalid(m)) => bad(m.to_string()),
        Err(AckError::Full) => text(StatusCode::CONFLICT, "too many acknowledged alerts"),
    }
}

async fn unack(State(a): State<App>, h: HeaderMap, body: Body) -> Response {
    let Some(sid) = a.admin(&h) else {
        return unauthorized();
    };
    let b: IdBody = match read(body).await {
        Ok(b) => b,
        Err(r) => return *r,
    };
    if !valid_id(&b.id) {
        return text(StatusCode::BAD_REQUEST, "bad id");
    }
    let by = who(&a, &sid);
    let now = a.now_ms();
    if a.hub().unack(&b.id, &by, now) {
        StatusCode::NO_CONTENT.into_response()
    } else {
        text(StatusCode::NOT_FOUND, "alert is not acknowledged")
    }
}

async fn mutes(State(a): State<App>, h: HeaderMap) -> Response {
    if !a.session_ok(&h) {
        return unauthorized();
    }
    let v = a.hub().mutes();
    json_response(&v)
}
