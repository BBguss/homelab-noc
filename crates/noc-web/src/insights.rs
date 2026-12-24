//! What the alert history says (session, read only). Day files are read on the blocking pool,
//! without the hub lock.
//!
//! - `GET /api/noise?days=7`: alerts by noise score; `days` 1 to 14, more counts as 14.
//! - `GET /api/report?day=YYYY-MM-DD` (default today, hub time zone).
//! - `GET /api/incident?id=<alert id>&ts=<ms>`: `ts` = a moment the alert was active, such as
//!   its raise or clear; without it, the newest occurrence.
//!
//! Errors: `{"error": {"code", "message"}}`.
use crate::alertack::valid_id;
use crate::routes::{App, api_error, json_response, valid_day};
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::get;
use noc_app::history::{History, Live, MAX_DAYS};
use std::collections::HashMap;

pub(crate) fn routes() -> Router<App> {
    Router::new()
        .route("/api/noise", get(noise))
        .route("/api/report", get(report))
        .route("/api/incident", get(incident))
}

type Params = Query<HashMap<String, String>>;

fn denied() -> Response {
    api_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "sign in first")
}

/// Run `f` on the blocking pool with a copy of the live state.
async fn read<T: Send + 'static>(
    a: &App,
    f: impl FnOnce(&History, &Live, i64) -> anyhow::Result<T> + Send + 'static,
) -> Result<T, Box<Response>> {
    let now = a.now_ms();
    let live = a.hub().live(now);
    let hist = a.history.clone();
    let res = tokio::task::spawn_blocking(move || f(&hist, &live, now)).await;
    match res {
        Ok(Ok(v)) => return Ok(v),
        Ok(Err(e)) => tracing::warn!("read alert history: {e:#}"),
        Err(e) => tracing::warn!("read alert history: {e}"),
    }
    Err(Box::new(api_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "READ_FAILED",
        "could not read the event log",
    )))
}

async fn noise(State(a): State<App>, h: HeaderMap, Query(q): Params) -> Response {
    if !a.session_ok(&h) {
        return denied();
    }
    let days = match q.get("days").map(|d| d.parse::<u32>()) {
        None => 7,
        Some(Ok(d)) if d >= 1 => d.min(MAX_DAYS as u32),
        Some(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "BAD_DAYS",
                "days must be a number from 1 to 14",
            );
        }
    };
    match read(&a, move |hist, live, now| hist.noise(days, live, now)).await {
        Ok(rows) => json_response(&serde_json::json!({"days": days, "alerts": *rows})),
        Err(r) => *r,
    }
}

async fn report(State(a): State<App>, h: HeaderMap, Query(q): Params) -> Response {
    if !a.session_ok(&h) {
        return denied();
    }
    let day = match q.get("day") {
        None => a.history.today(a.now_ms()),
        Some(d) if valid_day(d) => d.clone(),
        Some(_) => {
            return api_error(StatusCode::BAD_REQUEST, "BAD_DAY", "day must be YYYY-MM-DD");
        }
    };
    match read(&a, move |hist, live, now| hist.report(&day, live, now)).await {
        Ok(Some(r)) => json_response(&r),
        Ok(None) => api_error(
            StatusCode::NOT_FOUND,
            "NO_DATA",
            "the hub has no events of that day",
        ),
        Err(r) => *r,
    }
}

async fn incident(State(a): State<App>, h: HeaderMap, Query(q): Params) -> Response {
    if !a.session_ok(&h) {
        return denied();
    }
    let id = q.get("id").cloned().unwrap_or_default();
    if !valid_id(&id) {
        return api_error(StatusCode::BAD_REQUEST, "BAD_ID", "bad alert id");
    }
    let ts = match q.get("ts").map(|t| t.parse::<i64>()) {
        None => None,
        Some(Ok(t)) if t > 0 => Some(t),
        Some(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "BAD_TS",
                "ts must be a time in unix ms",
            );
        }
    };
    match read(&a, move |hist, live, now| hist.incident(&id, ts, live, now)).await {
        Ok(Some(i)) => json_response(&i),
        Ok(None) => api_error(
            StatusCode::NOT_FOUND,
            "ALERT_NOT_FOUND",
            "that alert was not active at that time",
        ),
        Err(r) => *r,
    }
}
