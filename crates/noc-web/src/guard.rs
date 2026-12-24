use crate::WebConfig;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use std::net::SocketAddr;
use std::sync::Arc;

pub const CSP: &str = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/// CIDR allowlist (v4-mapped peers are canonicalised first) plus security headers. Handlers get
/// the visitor's real address as `ConnectInfo`, also behind a tunnel or proxy on this machine.
pub async fn guard(
    State(cfg): State<Arc<WebConfig>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut req: Request,
    next: Next,
) -> Response {
    let ip = peer.ip().to_canonical();
    if !cfg.allow.iter().any(|n| n.contains(&ip)) {
        return (StatusCode::FORBIDDEN, "forbidden\n").into_response();
    }
    let real = crate::auth::client::real_ip(ip, req.headers());
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(real, peer.port())));
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    res
}
