//! `/api/notify*`: notification settings (secrets masked), channel test, send log.
use crate::routes::{App, json_response, text, unauthorized};
use axum::Router;
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use noc_notify::{Notifier, Settings};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;

const MAX_BODY: usize = 64 << 10;
const LOG_MAX: usize = 500;

pub(crate) fn routes() -> Router<App> {
    Router::new()
        .route("/api/notify", get(view).put(update))
        .route("/api/notify/test", post(test))
        .route("/api/notify/log", get(log))
}

fn notifier(a: &App) -> Option<Arc<Notifier>> {
    a.notify.clone()
}

fn disabled() -> Response {
    text(StatusCode::NOT_FOUND, "notifications disabled")
}

async fn view(State(a): State<App>, h: HeaderMap) -> Response {
    if !a.session_ok(&h) {
        return unauthorized();
    }
    match notifier(&a) {
        Some(n) => json_response(&n.view()),
        None => disabled(),
    }
}

async fn update(State(a): State<App>, h: HeaderMap, body: Body) -> Response {
    if !a.admin_ok(&h) {
        return unauthorized();
    }
    let Some(n) = notifier(&a) else {
        return disabled();
    };
    let Ok(bytes) = axum::body::to_bytes(body, MAX_BODY).await else {
        return text(StatusCode::PAYLOAD_TOO_LARGE, "too large");
    };
    let s: Settings = match serde_json::from_slice(&bytes) {
        Ok(s) => s,
        Err(_) => return text(StatusCode::BAD_REQUEST, "bad settings"),
    };
    match tokio::task::spawn_blocking(move || n.update(s)).await {
        Ok(Ok(v)) => {
            tracing::info!("notification settings updated");
            json_response(&v)
        }
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, format!("{e}\n")).into_response(),
        Err(_) => text(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}

#[derive(Deserialize, Default)]
struct IdBody {
    #[serde(default)]
    id: String,
}

#[derive(serde::Serialize)]
struct TestOut {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

async fn test(State(a): State<App>, h: HeaderMap, body: Body) -> Response {
    if !a.admin_ok(&h) {
        return unauthorized();
    }
    let Some(n) = notifier(&a) else {
        return disabled();
    };
    let bytes = axum::body::to_bytes(body, 4096).await.unwrap_or_default();
    let b: IdBody = serde_json::from_slice(&bytes).unwrap_or_default();
    let res = n.test(&b.id).await;
    json_response(&TestOut {
        ok: res.is_ok(),
        error: res.err(),
    })
}

async fn log(
    State(a): State<App>,
    h: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if !a.session_ok(&h) {
        return unauthorized();
    }
    let Some(n) = notifier(&a) else {
        return disabled();
    };
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(100)
        .clamp(1, LOG_MAX);
    match tokio::task::spawn_blocking(move || n.log(limit)).await {
        Ok(v) => json_response(&v),
        Err(_) => text(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}
