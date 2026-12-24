//! `GET /api/history/smart?host=<name>`: the hub's daily SMART snapshots for one host with the
//! 7 and 30 day changes (session required). Unknown hosts get an empty `disks` list.
use crate::routes::{App, json_response, text, unauthorized};
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::get;
use std::collections::HashMap;

pub(crate) fn routes() -> Router<App> {
    Router::new().route("/api/history/smart", get(smart))
}

async fn smart(
    State(a): State<App>,
    h: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if !a.session_ok(&h) {
        return unauthorized();
    }
    let host = q.get("host").map(String::as_str).unwrap_or("");
    if host.is_empty() || host.len() > 128 {
        return text(StatusCode::BAD_REQUEST, "host required");
    }
    json_response(&a.hub().smart_history(host))
}
