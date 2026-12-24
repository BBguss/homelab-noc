//! Sign-in endpoints: first-run setup, password/PIN login, logout, and account management
//! (sessions, password, PIN). Errors are JSON `{"error": "<code>"}`; a locked client gets 429
//! `{"error": "locked", "retry_after": <s>}`. Every attempt becomes an AUTH hub event; secrets
//! never reach the log or the events.
use crate::auth::lockout::Attempt;
use crate::auth::{COOKIE_NAME, SetupError, client, creds};
use crate::routes::{App, json_body, json_response, server_error, session_cookies, unauthorized};
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use noc_domain::classify::codes;
use noc_domain::event::Fields;
use noc_domain::severity::{Category, Severity};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};
use tokio::sync::Semaphore;

/// Browser-side cookie lifetime; the server decides when a session really ends (30 days idle).
const COOKIE_MAX_AGE_S: i64 = 400 * 24 * 3600;

fn json_status<T: Serialize>(code: StatusCode, v: &T) -> Response {
    let mut r = json_response(v);
    *r.status_mut() = code;
    r
}

fn err(code: StatusCode, e: &str) -> Response {
    json_status(code, &serde_json::json!({ "error": e }))
}

fn locked(secs: i64) -> Response {
    let mut r = json_status(
        StatusCode::TOO_MANY_REQUESTS,
        &serde_json::json!({ "error": "locked", "retry_after": secs }),
    );
    if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
        r.headers_mut().insert(header::RETRY_AFTER, v);
    }
    r
}

fn canonical(peer: SocketAddr) -> SocketAddr {
    SocketAddr::new(peer.ip().to_canonical(), peer.port())
}

/// Add an AUTH event to the hub journal and live feed.
fn record(a: &App, code: &str, sev: Severity, msg: String, params: &[(&str, &str)]) {
    let p: Fields = params
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let now = a.now_ms();
    a.hub().record(Category::Auth, sev, code, msg, p, now);
}

/// Seconds the client must still wait, if locked.
fn locked_for(a: &App, ip: IpAddr) -> Option<i64> {
    let now = a.now_ms();
    a.cfg.auth.lockout().locked(ip, now)
}

/// Count an attempt right before its secret is checked. `Err` is the 429 to send instead.
fn attempt(a: &App, ip: IpAddr) -> Result<Attempt, Box<Response>> {
    let now = a.now_ms();
    let r = a.cfg.auth.lockout().attempt(ip, now);
    r.map_err(|s| Box::new(locked(s)))
}

/// The secret was wrong: log and record it, slow down when there are many. Returns `resp`, or
/// 429 when this attempt locked the client.
async fn failed(
    a: &App,
    peer: SocketAddr,
    method: &str,
    Attempt {
        locks: lock,
        backoff,
    }: Attempt,
    resp: Response,
) -> Response {
    let ip = peer.ip();
    let ips = ip.to_string();
    tracing::warn!("login failed from {peer} ({method})");
    record(
        a,
        codes::AUTH_LOGIN_FAILED,
        Severity::Notice,
        format!("Dashboard sign-in failed from {ip} ({method})"),
        &[("ip", &ips), ("method", method)],
    );
    if let Some(s) = lock {
        let minutes = (s / 60).to_string();
        tracing::warn!("login locked for {ip} ({minutes} min)");
        record(
            a,
            codes::AUTH_LOCKED,
            Severity::Warn,
            format!("Too many failed sign-ins from {ip}; locked for {minutes} minutes"),
            &[("ip", &ips), ("minutes", &minutes)],
        );
    }
    if backoff {
        tokio::time::sleep(a.cfg.login_fail_delay).await;
    }
    match lock {
        Some(s) => locked(s),
        None => resp,
    }
}

/// argon2 verification on the blocking pool, two at a time: each takes about 19 MB and a core,
/// so a flood of sign-ins must not run them all at once.
async fn verify(secret: String, phc: String) -> bool {
    static SLOTS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(2)));
    let Ok(slot) = SLOTS.clone().acquire_owned().await else {
        return false;
    };
    tokio::task::spawn_blocking(move || {
        // Held until the work ends, also when the client hangs up.
        let _slot = slot;
        creds::verify(&secret, &phc)
    })
    .await
    .unwrap_or(false)
}

/// Create a session for the caller and answer 204 with its cookie.
fn start_session(a: &App, h: &HeaderMap, ip: IpAddr) -> Result<(Response, String), Box<Response>> {
    let ua = h
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let device = client::device(ua);
    let now = a.now_ms();
    let token = a
        .cfg
        .auth
        .sessions()
        .create(&device, &ip.to_string(), now)
        .map_err(|e| Box::new(server_error("create session", &e)))?;
    let cookie = format!(
        "{COOKIE_NAME}={token}; Path=/; Max-Age={COOKIE_MAX_AGE_S}; HttpOnly; SameSite=Strict"
    );
    Ok((
        (StatusCode::NO_CONTENT, [(header::SET_COOKIE, cookie)]).into_response(),
        device,
    ))
}

#[derive(Serialize)]
struct StateOut {
    configured: bool,
    pin_enabled: bool,
    pin_allowed_here: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after: Option<i64>,
}

/// GET /api/auth/state (no session): what the sign-in page should offer.
pub(crate) async fn state(
    State(a): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    let ip = peer.ip().to_canonical();
    let auth = &a.cfg.auth;
    json_response(&StateOut {
        configured: auth.configured(),
        pin_enabled: auth.pin_enabled(),
        pin_allowed_here: client::pin_allowed(ip),
        retry_after: locked_for(&a, ip),
    })
}

#[derive(Deserialize, Default)]
struct SetupBody {
    #[serde(default)]
    code: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    pin: Option<String>,
}

/// POST /api/auth/setup `{code, password, pin?}`: first-run admin password (and PIN). Accepts
/// the setup code or the old login key. Signs the caller in.
pub(crate) async fn setup(
    State(a): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    body: Body,
) -> Response {
    let peer = canonical(peer);
    let ip = peer.ip();
    if a.cfg.auth.configured() {
        return err(StatusCode::CONFLICT, "configured");
    }
    if let Some(s) = locked_for(&a, ip) {
        return locked(s);
    }
    let b: SetupBody = json_body(body).await;
    let n = match attempt(&a, ip) {
        Ok(n) => n,
        Err(r) => return *r,
    };
    if !a.cfg.auth.code_ok(&b.code) {
        return failed(&a, peer, "setup", n, err(StatusCode::FORBIDDEN, "bad_code")).await;
    }
    // The code was right; what can still fail is not a guess.
    a.cfg.auth.lockout().success(ip);
    let pin = b.pin.filter(|p| !p.is_empty());
    let with_pin = pin.is_some();
    let (auth, now) = (a.cfg.auth.clone(), a.now_ms());
    let res =
        tokio::task::spawn_blocking(move || auth.setup(&b.code, &b.password, pin.as_deref(), now))
            .await
            .unwrap_or_else(|e| Err(SetupError::Io(e.to_string())));
    match res {
        Ok(()) => {}
        Err(SetupError::Configured) => return err(StatusCode::CONFLICT, "configured"),
        Err(SetupError::BadCode) => {
            return failed(&a, peer, "setup", n, err(StatusCode::FORBIDDEN, "bad_code")).await;
        }
        Err(SetupError::WeakPassword) => return err(StatusCode::BAD_REQUEST, "weak_password"),
        Err(SetupError::BadPin) => return err(StatusCode::BAD_REQUEST, "bad_pin"),
        Err(SetupError::Io(e)) => return server_error("setup", &anyhow::anyhow!(e)),
    }
    tracing::info!("admin password set up from {peer}");
    let ips = ip.to_string();
    record(
        &a,
        codes::AUTH_SETUP,
        Severity::Info,
        format!("Dashboard sign-in set up from {ip}"),
        &[("ip", &ips), ("pin", if with_pin { "on" } else { "off" })],
    );
    match start_session(&a, &h, ip) {
        Ok((r, _)) => r,
        Err(r) => *r,
    }
}

#[derive(Deserialize, Default)]
struct LoginBody {
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    pin: Option<String>,
}

/// POST /api/login `{password}` or `{pin}`. 409 `{"setup":true}` while unconfigured; a PIN
/// only from nearby addresses (see `client::pin_allowed`).
pub(crate) async fn login(
    State(a): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    body: Body,
) -> Response {
    let peer = canonical(peer);
    let ip = peer.ip();
    let auth = a.cfg.auth.clone();
    if !auth.configured() {
        return json_status(StatusCode::CONFLICT, &serde_json::json!({ "setup": true }));
    }
    if let Some(s) = locked_for(&a, ip) {
        return locked(s);
    }
    let b: LoginBody = json_body(body).await;
    let (method, secret, phc) = match b.pin {
        Some(pin) => {
            if !client::pin_allowed(ip) {
                tracing::warn!("PIN login refused from {peer} (not a private address)");
                return err(StatusCode::FORBIDDEN, "pin_not_allowed");
            }
            let Some(phc) = auth.pin_hash() else {
                return err(StatusCode::BAD_REQUEST, "pin_disabled");
            };
            let pin = if creds::pin_ok(&pin) {
                pin
            } else {
                String::new()
            };
            ("pin", pin, phc)
        }
        None => (
            "password",
            b.password.unwrap_or_default(),
            auth.password_hash().unwrap_or_default(),
        ),
    };
    let n = match attempt(&a, ip) {
        Ok(n) => n,
        Err(r) => return *r,
    };
    if secret.is_empty() || !verify(secret, phc).await {
        return failed(
            &a,
            peer,
            method,
            n,
            err(StatusCode::UNAUTHORIZED, "invalid"),
        )
        .await;
    }
    auth.lockout().success(ip);
    let (resp, device) = match start_session(&a, &h, ip) {
        Ok(x) => x,
        Err(r) => return *r,
    };
    tracing::info!("login ok from {peer} ({method})");
    let ips = ip.to_string();
    record(
        &a,
        codes::AUTH_LOGIN_OK,
        Severity::Info,
        format!("Dashboard sign-in from {ip} ({method}, {device})"),
        &[("ip", &ips), ("method", method), ("device", &device)],
    );
    resp
}

/// GET /api/logout: end the server session and clear the cookie.
pub(crate) async fn logout(
    State(a): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
) -> Response {
    let ip = peer.ip().to_canonical();
    let mut ended = false;
    for tok in session_cookies(&h) {
        match a.cfg.auth.sessions().revoke_token(tok) {
            Ok(hit) => ended |= hit,
            Err(e) => tracing::warn!("logout: {e:#}"),
        }
    }
    if ended {
        let ips = ip.to_string();
        record(
            &a,
            codes::AUTH_LOGOUT,
            Severity::Info,
            format!("Dashboard sign-out from {ip}"),
            &[("ip", &ips)],
        );
    }
    let cookie = format!("{COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict");
    ([(header::SET_COOKIE, cookie)], Redirect::to("/login")).into_response()
}

/// GET /api/auth/sessions: live sessions, the caller's marked `current`.
pub(crate) async fn sessions(State(a): State<App>, h: HeaderMap) -> Response {
    let Some(id) = a.session(&h) else {
        return unauthorized();
    };
    json_response(&a.cfg.auth.sessions().list(a.now_ms(), Some(&id)))
}

#[derive(Deserialize, Default)]
struct IdBody {
    #[serde(default)]
    id: String,
}

/// POST /api/auth/sessions/revoke `{id}`: sign out another device (not the caller's own).
pub(crate) async fn revoke(
    State(a): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    body: Body,
) -> Response {
    let Some(me) = a.admin(&h) else {
        return unauthorized();
    };
    let b: IdBody = json_body(body).await;
    if b.id == me {
        return err(StatusCode::BAD_REQUEST, "current");
    }
    match a.cfg.auth.sessions().revoke(&b.id) {
        Ok(Some(device)) => {
            let ip = peer.ip().to_canonical().to_string();
            tracing::info!("session {} ({device}) revoked from {ip}", b.id);
            record(
                &a,
                codes::AUTH_SESSION_REVOKED,
                Severity::Info,
                format!("Dashboard session on {device} signed out from {ip}"),
                &[("ip", &ip), ("device", &device), ("session", &b.id)],
            );
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(None) => err(StatusCode::NOT_FOUND, "not_found"),
        Err(e) => server_error("revoke session", &e),
    }
}

/// Re-check the admin password for an account change (counts toward the lockout).
/// `Err` is the response to send.
async fn reauth(a: &App, peer: SocketAddr, password: String) -> Result<(), Box<Response>> {
    let n = attempt(a, peer.ip())?;
    let phc = a.cfg.auth.password_hash().unwrap_or_default();
    if password.is_empty() || !verify(password, phc).await {
        let r = failed(a, peer, "reauth", n, err(StatusCode::FORBIDDEN, "invalid")).await;
        return Err(Box::new(r));
    }
    a.cfg.auth.lockout().success(peer.ip());
    Ok(())
}

/// Re-check the admin password, or the PIN from a nearby address, before a host action.
/// Counts toward the lockout like a sign-in. `Err` is the response to send.
pub(crate) async fn reauth_any(
    a: &App,
    peer: SocketAddr,
    password: Option<String>,
    pin: Option<String>,
) -> Result<(), Box<Response>> {
    let Some(pin) = pin.filter(|p| !p.is_empty()) else {
        return reauth(a, peer, password.unwrap_or_default()).await;
    };
    if let Some(s) = locked_for(a, peer.ip()) {
        return Err(Box::new(locked(s)));
    }
    if !client::pin_allowed(peer.ip()) {
        return Err(Box::new(err(StatusCode::FORBIDDEN, "pin_not_allowed")));
    }
    let Some(phc) = a.cfg.auth.pin_hash() else {
        return Err(Box::new(err(StatusCode::BAD_REQUEST, "pin_disabled")));
    };
    let n = attempt(a, peer.ip())?;
    if !creds::pin_ok(&pin) || !verify(pin, phc).await {
        let r = failed(a, peer, "reauth", n, err(StatusCode::FORBIDDEN, "invalid")).await;
        return Err(Box::new(r));
    }
    a.cfg.auth.lockout().success(peer.ip());
    Ok(())
}

#[derive(Deserialize, Default)]
struct PasswordBody {
    #[serde(default)]
    current: String,
    #[serde(default)]
    new: String,
}

/// POST /api/auth/password `{current, new}`: change the password; signs out every other session.
pub(crate) async fn password(
    State(a): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    body: Body,
) -> Response {
    let Some(me) = a.admin(&h) else {
        return unauthorized();
    };
    let peer = canonical(peer);
    let b: PasswordBody = json_body(body).await;
    if let Err(r) = reauth(&a, peer, b.current).await {
        return *r;
    }
    if !a.cfg.auth.password_acceptable(&b.new) {
        return err(StatusCode::BAD_REQUEST, "weak_password");
    }
    let (auth, now) = (a.cfg.auth.clone(), a.now_ms());
    let res = tokio::task::spawn_blocking(move || auth.set_password(&b.new, now))
        .await
        .unwrap_or_else(|e| Err(anyhow::anyhow!("{e}")));
    if let Err(e) = res {
        return server_error("set password", &e);
    }
    let gone = match a.cfg.auth.sessions().revoke_others(&me) {
        Ok(n) => n,
        Err(e) => return server_error("revoke sessions", &e),
    };
    let ip = peer.ip().to_string();
    tracing::info!("admin password changed from {ip}; {gone} other session(s) signed out");
    record(
        &a,
        codes::AUTH_PASSWORD_CHANGED,
        Severity::Info,
        format!("Dashboard password changed from {ip}; {gone} other session(s) signed out"),
        &[("ip", &ip), ("sessions", &gone.to_string())],
    );
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize, Default)]
struct PinBody {
    #[serde(default)]
    current_password: String,
    #[serde(default)]
    pin: Option<String>,
}

/// POST /api/auth/pin `{current_password, pin}`: set the PIN, or clear it with `pin: null`.
pub(crate) async fn pin(
    State(a): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    body: Body,
) -> Response {
    if a.admin(&h).is_none() {
        return unauthorized();
    }
    let peer = canonical(peer);
    let b: PinBody = json_body(body).await;
    if let Err(r) = reauth(&a, peer, b.current_password).await {
        return *r;
    }
    if b.pin.as_deref().is_some_and(|p| !creds::pin_ok(p)) {
        return err(StatusCode::BAD_REQUEST, "bad_pin");
    }
    let set = b.pin.is_some();
    let (auth, now) = (a.cfg.auth.clone(), a.now_ms());
    let res = tokio::task::spawn_blocking(move || auth.set_pin(b.pin.as_deref(), now))
        .await
        .unwrap_or_else(|e| Err(anyhow::anyhow!("{e}")));
    if let Err(e) = res {
        return server_error("set pin", &e);
    }
    let ip = peer.ip().to_string();
    let (code, msg) = if set {
        (codes::AUTH_PIN_SET, format!("Dashboard PIN set from {ip}"))
    } else {
        (
            codes::AUTH_PIN_CLEARED,
            format!("Dashboard PIN removed from {ip}"),
        )
    };
    tracing::info!("{msg}");
    record(&a, code, Severity::Info, msg, &[("ip", &ip)]);
    StatusCode::NO_CONTENT.into_response()
}
