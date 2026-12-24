use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use noc_app::{Hub, HubConfig};
use noc_store_jsonl::{JsonAlertStore, JsonlEventLog};
use noc_web::auth::Auth;
use noc_web::{SseBus, WebConfig, router};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

const TOKEN: &str = "tok-example";
const KEY: &str = "key-example-0123456789";
const NOW_MS: i64 = 1_800_000_000_000;
const PW: &str = "correct horse battery";

/// What a test needs besides the router.
struct Ctx {
    hub: Arc<Mutex<Hub>>,
    auth: Arc<Auth>,
    _dir: Option<tempfile::TempDir>,
}

impl Ctx {
    /// Cookie of a fresh server-side session.
    fn cookie(&self) -> String {
        let tok = self
            .auth
            .sessions()
            .create("test", "192.0.2.5", NOW_MS)
            .unwrap();
        format!("noc_session={tok}")
    }
    fn code(&self) -> String {
        self.auth.setup_code().unwrap()
    }
}

fn app_full(peer: &str, allow: &str, dir: &std::path::Path) -> (Router, Ctx) {
    let bus = Arc::new(SseBus::new());
    let hub = Hub::new(
        HubConfig {
            ignore_units: Default::default(),
            tz: jiff::tz::TimeZone::get("Asia/Jakarta").unwrap(),
            hostname: "hub".into(),
            version: "t".into(),
            ..Default::default()
        },
        Box::new(JsonlEventLog::new(dir.to_path_buf()).unwrap()),
        Box::new(JsonAlertStore::new(dir.to_path_buf())),
        bus.clone(),
    );
    let auth = Arc::new(Auth::open(dir, Some(KEY.into())).unwrap());
    let cfg = Arc::new(WebConfig {
        allow: allow.split(',').map(|n| n.parse().unwrap()).collect(),
        agent_token: TOKEN.into(),
        agents: Arc::new(noc_web::agents::Registry::memory()),
        agent_binary: None,
        dl_dir: None,
        site_dir: Some(dir.join("site")),
        auth: auth.clone(),
        login_fail_delay: Duration::ZERO,
        actions: Arc::new(noc_web::actions::Actions::new(Duration::from_millis(200))),
    });
    let hub = Arc::new(Mutex::new(hub));
    let r = router(hub.clone(), bus, cfg, Arc::new(|| NOW_MS))
        .layer(MockConnectInfo(peer.parse::<SocketAddr>().unwrap()));
    (
        r,
        Ctx {
            hub,
            auth,
            _dir: None,
        },
    )
}

fn app_for(peer: &str, allow: &str, dir: &std::path::Path) -> Router {
    app_full(peer, allow, dir).0
}

fn app() -> (Router, Ctx) {
    let d = tempfile::tempdir().unwrap();
    let (r, mut c) = app_full("192.0.2.5:1", "192.0.2.0/24", d.path());
    c._dir = Some(d);
    (r, c)
}

fn get(path: &str, cookie: Option<&str>) -> Request<Body> {
    let mut r = Request::get(path);
    if let Some(c) = cookie {
        r = r.header(header::COOKIE, c);
    }
    r.body(Body::empty()).unwrap()
}

fn ingest(auth: Option<&str>, body: Vec<u8>) -> Request<Body> {
    let mut r = Request::post("/api/ingest");
    if let Some(a) = auth {
        r = r.header(header::AUTHORIZATION, a);
    }
    r.body(Body::from(body)).unwrap()
}

#[tokio::test]
async fn public_ip_is_forbidden() {
    let d = tempfile::tempdir().unwrap();
    let a = app_for("8.8.8.8:1", "192.0.2.0/24", d.path());
    let r = a.oneshot(get("/login", None)).await.unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn v4_mapped_peer_matches_v4_allowlist() {
    let d = tempfile::tempdir().unwrap();
    let a = app_for("[::ffff:198.51.100.1]:1", "198.51.100.0/24", d.path());
    let r = a.oneshot(get("/login", None)).await.unwrap();
    assert_ne!(r.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn security_headers_present() {
    let (a, _d) = app();
    let r = a.oneshot(get("/login", None)).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let h = r.headers();
    assert_eq!(
        h["content-security-policy"],
        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    );
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["referrer-policy"], "no-referrer");
    assert_eq!(h["x-frame-options"], "DENY");
    assert_eq!(h["cache-control"], "no-store");
}

#[tokio::test]
async fn ingest_requires_bearer() {
    let (a, _d) = app();
    let r = a
        .clone()
        .oneshot(ingest(None, br#"{"host":"h"}"#.to_vec()))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = a
        .oneshot(ingest(Some("Bearer nope"), br#"{"host":"h"}"#.to_vec()))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn ingest_rejects_missing_host() {
    let (a, _d) = app();
    let auth = format!("Bearer {TOKEN}");
    let r = a
        .clone()
        .oneshot(ingest(Some(&auth), br#"{"host":""}"#.to_vec()))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let r = a
        .oneshot(ingest(Some(&auth), b"not json".to_vec()))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn ingest_rejects_oversize_body() {
    let (a, _d) = app();
    let auth = format!("Bearer {TOKEN}");
    let r = a
        .oneshot(ingest(Some(&auth), vec![b' '; 5 << 20]))
        .await
        .unwrap();
    assert!(matches!(
        r.status(),
        StatusCode::PAYLOAD_TOO_LARGE | StatusCode::BAD_REQUEST
    ));
}

#[tokio::test]
async fn ingest_ok_returns_204_and_updates_snapshot() {
    let (a, t) = app();
    let auth = format!("Bearer {TOKEN}");
    let r = a
        .clone()
        .oneshot(ingest(Some(&auth), br#"{"host":"box1"}"#.to_vec()))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let r = a
        .oneshot(get("/api/snapshot", Some(&t.cookie())))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v: serde_json::Value =
        serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(v["hosts"][0]["name"], "box1");
}

fn login(body: &str) -> Request<Body> {
    Request::post("/api/login")
        .header(
            header::USER_AGENT,
            "Mozilla/5.0 (X11; Linux x86_64; rv:135.0) Gecko/20100101 Firefox/135.0",
        )
        .body(Body::from(body.to_owned()))
        .unwrap()
}

fn pw_body(pw: &str) -> String {
    serde_json::json!({ "password": pw }).to_string()
}

fn set_cookie(r: &axum::response::Response) -> String {
    r.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

async fn json_of(r: axum::response::Response) -> serde_json::Value {
    serde_json::from_str(&body_string(r).await).unwrap()
}

/// Configure the admin password (and PIN) directly.
fn configure(t: &Ctx, pin: Option<&str>) {
    t.auth.setup(&t.code(), PW, pin, NOW_MS).unwrap();
}

fn auth_events(t: &Ctx) -> Vec<noc_domain::event::Event> {
    t.hub
        .lock()
        .unwrap()
        .events()
        .iter()
        .filter(|e| e.cat == noc_domain::severity::Category::Auth)
        .cloned()
        .collect()
}

/// Collects formatted log output of the whole test binary. A global subscriber,
/// because a thread-local one races with callsite-interest caching when other
/// tests log concurrently with no subscriber.
#[derive(Clone)]
struct LogBuf(&'static Mutex<Vec<u8>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn captured_logs() -> &'static Mutex<Vec<u8>> {
    static BUF: std::sync::OnceLock<&'static Mutex<Vec<u8>>> = std::sync::OnceLock::new();
    BUF.get_or_init(|| {
        let buf: &'static Mutex<Vec<u8>> = Box::leak(Box::default());
        let sub = tracing_subscriber::fmt()
            .with_writer(move || LogBuf(buf))
            .with_ansi(false)
            .finish();
        tracing::subscriber::set_global_default(sub).unwrap();
        buf
    })
}

#[tokio::test]
async fn failed_login_logs_peer_but_never_the_password() {
    let buf = captured_logs();
    let d = tempfile::tempdir().unwrap();
    let (a, t) = app_full("[::ffff:192.0.2.9]:4321", "192.0.2.0/24", d.path());
    configure(&t, None);
    let r = a
        .oneshot(login(&pw_body("wrong-password-guess")))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert!(r.headers().get(header::SET_COOKIE).is_none());
    assert_eq!(json_of(r).await["error"], "invalid");
    let out = String::from_utf8_lossy(&buf.lock().unwrap()).into_owned();
    assert!(
        out.contains("login failed from 192.0.2.9:4321 (password)"),
        "{out}"
    );
    assert!(
        !out.contains("wrong-password-guess") && !out.contains(PW),
        "{out}"
    );
    let ev = auth_events(&t);
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].code.as_deref(), Some("auth.login_failed"));
    assert_eq!(ev[0].sev, noc_domain::severity::Severity::Notice);
    assert_eq!(ev[0].params["ip"], "192.0.2.9");
    assert_eq!(ev[0].params["method"], "password");
    assert!(
        !serde_json::to_string(&ev)
            .unwrap()
            .contains("wrong-password")
    );
}

#[tokio::test]
async fn unconfigured_login_is_409_and_old_key_does_not_log_in() {
    let (a, _t) = app();
    for body in [pw_body(PW), format!(r#"{{"key":"{KEY}"}}"#)] {
        let r = a.clone().oneshot(login(&body)).await.unwrap();
        assert_eq!(r.status(), StatusCode::CONFLICT);
        assert_eq!(json_of(r).await["setup"], true);
    }
    let r = a.oneshot(get("/api/auth/state", None)).await.unwrap();
    let v = json_of(r).await;
    assert_eq!(v["configured"], false);
    assert_eq!(v["pin_enabled"], false);
}

#[tokio::test]
async fn setup_then_login_session_and_logout() {
    let (a, t) = app();
    let setup = |code: &str, pw: &str, pin: Option<&str>| {
        post_json(
            "/api/auth/setup",
            None,
            false,
            &serde_json::json!({ "code": code, "password": pw, "pin": pin }).to_string(),
        )
    };
    // wrong code, weak password, bad PIN
    let r = a.clone().oneshot(setup("AAAAAA", PW, None)).await.unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(json_of(r).await["error"], "bad_code");
    let r = a
        .clone()
        .oneshot(setup(&t.code(), "short", None))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(r).await["error"], "weak_password");
    let r = a
        .clone()
        .oneshot(setup(&t.code(), PW, Some("12345")))
        .await
        .unwrap();
    assert_eq!(json_of(r).await["error"], "bad_pin");
    // setup signs the owner in
    let code = t.code().to_lowercase();
    let r = a.clone().oneshot(setup(&code, PW, None)).await.unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let first = set_cookie(&r);
    assert!(t.auth.setup_code().is_none());
    let r = a.clone().oneshot(setup(&code, PW, None)).await.unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let r = a
        .clone()
        .oneshot(get("/api/auth/state", None))
        .await
        .unwrap();
    assert_eq!(json_of(r).await["configured"], true);
    // password login
    let r = a
        .clone()
        .oneshot(login(&pw_body("nope nope nope")))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = a.clone().oneshot(login(&pw_body(PW))).await.unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let sc = r.headers()[header::SET_COOKIE].to_str().unwrap().to_owned();
    assert!(sc.contains("Path=/") && sc.contains("HttpOnly") && sc.contains("SameSite=Strict"));
    assert!(!sc.contains("Secure"), "no TLS here");
    let cookie = set_cookie(&r);
    assert!(cookie.starts_with("noc_session=nocs_"));
    for c in [&first, &cookie] {
        let r = a
            .clone()
            .oneshot(get("/api/snapshot", Some(c)))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
    // the session list marks the caller's own
    let r = a
        .clone()
        .oneshot(get("/api/auth/sessions", Some(&cookie)))
        .await
        .unwrap();
    let v = json_of(r).await;
    let list = v.as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list.iter().filter(|s| s["current"] == true).count(), 1);
    let mine = list.iter().find(|s| s["current"] == true).unwrap();
    assert_eq!(mine["device"], "Firefox · Linux");
    assert_eq!(mine["ip"], "192.0.2.5");
    assert!(!v.to_string().contains("nocs_"));
    // logout ends the server session
    let r = a
        .clone()
        .oneshot(get("/api/logout", Some(&cookie)))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let r = a
        .clone()
        .oneshot(get("/api/snapshot", Some(&cookie)))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = a.oneshot(get("/api/snapshot", Some(&first))).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    // AUTH events, never a secret
    let codes: Vec<_> = auth_events(&t)
        .iter()
        .map(|e| e.code.clone().unwrap())
        .collect();
    assert_eq!(
        codes,
        [
            "auth.login_failed",
            "auth.setup",
            "auth.login_failed",
            "auth.login_ok",
            "auth.logout"
        ]
    );
    let ok = &auth_events(&t)[3];
    assert_eq!(ok.params["method"], "password");
    assert_eq!(ok.params["device"], "Firefox · Linux");
    let all = serde_json::to_string(&auth_events(&t)).unwrap();
    assert!(!all.contains(PW) && !all.contains("nope nope"));
}

#[tokio::test]
async fn old_login_key_is_accepted_as_setup_code() {
    let (a, _t) = app();
    let body = serde_json::json!({ "code": KEY, "password": PW }).to_string();
    let r = a
        .clone()
        .oneshot(post_json("/api/auth/setup", None, false, &body))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let r = a.oneshot(login(&pw_body(KEY))).await.unwrap();
    assert_eq!(
        r.status(),
        StatusCode::UNAUTHORIZED,
        "the key is not a password"
    );
}

#[tokio::test]
async fn pin_refused_from_a_public_peer() {
    let (a, t) = app(); // 192.0.2.5: TEST-NET, not private
    configure(&t, Some("123456"));
    let r = a
        .clone()
        .oneshot(get("/api/auth/state", None))
        .await
        .unwrap();
    let v = json_of(r).await;
    assert_eq!(
        (v["pin_enabled"].as_bool(), v["pin_allowed_here"].as_bool()),
        (Some(true), Some(false))
    );
    let r = a.oneshot(login(r#"{"pin":"123456"}"#)).await.unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(json_of(r).await["error"], "pin_not_allowed");
}

#[tokio::test]
async fn pin_login_from_a_private_peer() {
    let d = tempfile::tempdir().unwrap();
    let (a, t) = app_full("[::ffff:10.1.2.3]:9", "10.0.0.0/8", d.path());
    let r = a
        .clone()
        .oneshot(login(r#"{"pin":"123456"}"#))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT, "unconfigured");
    configure(&t, None);
    let r = a
        .clone()
        .oneshot(login(r#"{"pin":"123456"}"#))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(r).await["error"], "pin_disabled");
    t.auth.set_pin(Some("123456"), NOW_MS).unwrap();
    let r = a
        .clone()
        .oneshot(get("/api/auth/state", None))
        .await
        .unwrap();
    assert_eq!(json_of(r).await["pin_allowed_here"], true);
    for bad in ["654321", "12345", "abcdef"] {
        let body = serde_json::json!({ "pin": bad }).to_string();
        let r = a.clone().oneshot(login(&body)).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{bad}");
    }
    let r = a
        .clone()
        .oneshot(login(r#"{"pin":"123456"}"#))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let c = set_cookie(&r);
    let r = a.oneshot(get("/api/snapshot", Some(&c))).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let ok = auth_events(&t).pop().unwrap();
    assert_eq!(ok.code.as_deref(), Some("auth.login_ok"));
    assert_eq!(ok.params["method"], "pin");
    assert_eq!(ok.params["ip"], "10.1.2.3");
}

#[tokio::test]
async fn five_failures_lock_the_ip_with_429() {
    let (a, t) = app();
    configure(&t, None);
    for _ in 0..4 {
        let r = a
            .clone()
            .oneshot(login(&pw_body("bad guess 123")))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    let r = a
        .clone()
        .oneshot(login(&pw_body("bad guess 123")))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.headers()[header::RETRY_AFTER], "900");
    let v = json_of(r).await;
    assert_eq!(
        (v["error"].as_str(), v["retry_after"].as_i64()),
        (Some("locked"), Some(900))
    );
    // even the right password waits now
    let r = a.clone().oneshot(login(&pw_body(PW))).await.unwrap();
    assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    let r = a.oneshot(get("/api/auth/state", None)).await.unwrap();
    assert_eq!(json_of(r).await["retry_after"], 900);
    let locked: Vec<_> = auth_events(&t)
        .into_iter()
        .filter(|e| e.code.as_deref() == Some("auth.locked"))
        .collect();
    assert_eq!(locked.len(), 1);
    assert_eq!(locked[0].sev, noc_domain::severity::Severity::Warn);
    assert_eq!(locked[0].params["ip"], "192.0.2.5");
}

#[tokio::test]
async fn expired_or_unknown_cookie_is_401() {
    let (a, t) = app();
    let old = t
        .auth
        .sessions()
        .create(
            "old",
            "192.0.2.5",
            NOW_MS - noc_web::auth::sessions::SESSION_TTL_MS,
        )
        .unwrap();
    let expired = format!("noc_session={old}");
    let tampered = format!("{}0", t.cookie());
    let unknown = format!("noc_session=nocs_{}", "ab".repeat(32));
    let hmac_style =
        "noc_session=1800000100.ccd229da89151788bb12d6ec43688ea3d1856b3c5c1f326ba88afbcb286f766f"
            .to_string();
    for c in [expired, tampered, unknown, hmac_style] {
        let r = a
            .clone()
            .oneshot(get("/api/snapshot", Some(&c)))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{c}");
    }
    let r = a.oneshot(get("/api/snapshot", None)).await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn account_changes_need_session_and_csrf() {
    let (a, t) = app();
    configure(&t, None);
    let c = t.cookie();
    for (path, body) in [
        (
            "/api/auth/password",
            format!(r#"{{"current":"{PW}","new":"another password"}}"#),
        ),
        (
            "/api/auth/pin",
            format!(r#"{{"current_password":"{PW}","pin":"123456"}}"#),
        ),
        (
            "/api/auth/sessions/revoke",
            r#"{"id":"000000000000"}"#.to_string(),
        ),
    ] {
        for (cookie, csrf) in [(Some(c.as_str()), false), (None, true)] {
            let r = a
                .clone()
                .oneshot(post_json(path, cookie, csrf, &body))
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{path} {csrf}");
        }
    }
    let r = a.oneshot(get("/api/auth/sessions", None)).await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert!(creds_verify(&t, PW), "nothing changed");
    assert!(!t.auth.pin_enabled());
}

fn creds_verify(t: &Ctx, pw: &str) -> bool {
    noc_web::auth::creds::verify(pw, &t.auth.password_hash().unwrap())
}

#[tokio::test]
async fn change_password_signs_out_other_sessions() {
    let (a, t) = app();
    configure(&t, None);
    let (me, other) = (t.cookie(), t.cookie());
    let change = |cur: &str, new: &str| {
        post_json(
            "/api/auth/password",
            Some(&me),
            true,
            &serde_json::json!({ "current": cur, "new": new }).to_string(),
        )
    };
    let r = a
        .clone()
        .oneshot(change("wrong one!!", "another password"))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(json_of(r).await["error"], "invalid");
    let r = a.clone().oneshot(change(PW, "short")).await.unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(r).await["error"], "weak_password");
    let r = a
        .clone()
        .oneshot(change(PW, "another password"))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert!(creds_verify(&t, "another password"));
    let r = a
        .clone()
        .oneshot(get("/api/snapshot", Some(&other)))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = a
        .clone()
        .oneshot(get("/api/snapshot", Some(&me)))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let r = a
        .oneshot(login(&pw_body("another password")))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let ch = auth_events(&t)
        .into_iter()
        .find(|e| e.code.as_deref() == Some("auth.password_changed"))
        .unwrap();
    assert_eq!(ch.params["sessions"], "1");
}

#[tokio::test]
async fn set_and_clear_pin() {
    let (a, t) = app();
    configure(&t, None);
    let c = t.cookie();
    let pin = |pw: &str, pin: Option<&str>| {
        post_json(
            "/api/auth/pin",
            Some(&c),
            true,
            &serde_json::json!({ "current_password": pw, "pin": pin }).to_string(),
        )
    };
    let r = a.clone().oneshot(pin(PW, Some("12a456"))).await.unwrap();
    assert_eq!(json_of(r).await["error"], "bad_pin");
    let r = a
        .clone()
        .oneshot(pin("wrong password", Some("123456")))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = a.clone().oneshot(pin(PW, Some("123456"))).await.unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert!(t.auth.pin_enabled());
    let r = a.clone().oneshot(pin(PW, None)).await.unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert!(!t.auth.pin_enabled());
    let codes: Vec<_> = auth_events(&t)
        .iter()
        .map(|e| e.code.clone().unwrap())
        .collect();
    assert!(
        codes.contains(&"auth.pin_set".to_string())
            && codes.contains(&"auth.pin_cleared".to_string())
    );
}

#[tokio::test]
async fn revoke_another_session_but_not_ones_own() {
    let (a, t) = app();
    let (me, other) = (t.cookie(), t.cookie());
    let r = a
        .clone()
        .oneshot(get("/api/auth/sessions", Some(&me)))
        .await
        .unwrap();
    let list = json_of(r).await;
    let id_of = |current: bool| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|s| s["current"] == current)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let (mine, theirs) = (id_of(true), id_of(false));
    assert_eq!(mine.len(), 12);
    let revoke = |id: &str| {
        post_json(
            "/api/auth/sessions/revoke",
            Some(&me),
            true,
            &serde_json::json!({ "id": id }).to_string(),
        )
    };
    let r = a.clone().oneshot(revoke(&mine)).await.unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let r = a.clone().oneshot(revoke(&theirs)).await.unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let r = a.clone().oneshot(revoke(&theirs)).await.unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let r = a
        .clone()
        .oneshot(get("/api/snapshot", Some(&other)))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = a.oneshot(get("/api/snapshot", Some(&me))).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let ev = auth_events(&t).pop().unwrap();
    assert_eq!(ev.code.as_deref(), Some("auth.session_revoked"));
    assert_eq!(ev.params["session"], theirs);
}

#[tokio::test]
async fn root_redirects_to_login_without_session() {
    let (a, t) = app();
    let r = a.clone().oneshot(get("/", None)).await.unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(r.headers()[header::LOCATION], "/login");
    let r = a.oneshot(get("/", Some(&t.cookie()))).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

#[tokio::test]
async fn other_html_is_404_and_assets_served() {
    let (a, _d) = app();
    let r = a.clone().oneshot(get("/foo.html", None)).await.unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let r = a.oneshot(get("/app.js", None)).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()[header::CACHE_CONTROL], "no-cache");
}

#[tokio::test]
async fn events_day_validation() {
    let (a, t) = app();
    let c = t.cookie();
    let r = a
        .clone()
        .oneshot(get("/api/events?day=x", Some(&c)))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let r = a
        .clone()
        .oneshot(get("/api/events", Some(&c)))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let r = a
        .oneshot(get("/api/events?day=2026-01-02", Some(&c)))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

// multi_thread: with a lock-taking handler the request blocks one worker and
// the timeout fires on another instead of hanging the test.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // deliberate: the endpoint must not need the hub lock
async fn events_read_day_file_without_hub_lock() {
    let d = tempfile::tempdir().unwrap();
    let line = |id: &str, count: u32| {
        format!(
            r#"{{"id":"{id}","ts":1,"last":2,"count":{count},"host":"host-a","cat":"NFS","sev":"notice","msg":"x"}}"#
        )
    };
    std::fs::write(
        d.path().join("events-2026-01-02.jsonl"),
        [line("a", 1), line("b", 1), line("a", 3)].join("\n") + "\n",
    )
    .unwrap();
    let (a, t) = app_full("192.0.2.5:1", "192.0.2.0/24", d.path());
    let cookie = t.cookie();
    let held = t.hub.lock().unwrap(); // a hub mid-ingest
    let r = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::spawn(a.oneshot(get("/api/events?day=2026-01-02", Some(&cookie)))),
    )
    .await
    .expect("/api/events blocked on the hub lock")
    .unwrap()
    .unwrap();
    drop(held);
    assert_eq!(r.status(), StatusCode::OK);
    let body = r.into_body().collect().await.unwrap().to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let evs = v.as_array().unwrap();
    assert_eq!(evs.len(), 2, "last line per id wins");
    assert_eq!(
        (evs[0]["id"].as_str(), evs[0]["count"].as_u64()),
        (Some("a"), Some(3))
    );
}

#[tokio::test]
async fn logout_clears_cookie_and_redirects() {
    let (a, _d) = app();
    let r = a.oneshot(get("/api/logout", None)).await.unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(r.headers()[header::LOCATION], "/login");
    assert!(
        r.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
}

#[tokio::test]
async fn stream_starts_with_retry() {
    let (a, t) = app();
    let r = a
        .oneshot(get("/api/stream", Some(&t.cookie())))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()[header::CONTENT_TYPE], "text/event-stream");
    assert_eq!(r.headers()["x-accel-buffering"], "no");
    let mut body = r.into_body();
    let f = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(&f[..], b"retry: 3000\n\n");
}

async fn body_string(r: axum::response::Response) -> String {
    let b = axum::body::to_bytes(r.into_body(), usize::MAX)
        .await
        .unwrap();
    String::from_utf8(b.to_vec()).unwrap()
}

#[tokio::test]
async fn serves_v6_shell() {
    let (a, t) = app();
    let r = a.oneshot(get("/", Some(&t.cookie()))).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let body = body_string(r).await;
    assert!(body.contains("<script type=\"module\" src=\"/app.js\">"));
    assert!(body.contains("href=\"/app.css\""));
    assert!(!body.contains("fonts.googleapis"));
}

#[tokio::test]
async fn serves_font_woff2() {
    let (a, _d) = app();
    let r = a
        .oneshot(get("/fonts/inter-400.woff2", None))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()[header::CONTENT_TYPE], "font/woff2");
}

#[tokio::test]
async fn serves_js_module_mime() {
    let (a, _d) = app();
    let r = a.oneshot(get("/app.js", None)).await.unwrap();
    let ct = r.headers()[header::CONTENT_TYPE]
        .to_str()
        .unwrap()
        .to_string();
    assert!(ct.starts_with("text/javascript"), "{ct}");
}

#[tokio::test]
async fn test_files_not_embedded() {
    let (a, _d) = app();
    let r = a
        .clone()
        .oneshot(get("/test/store.test.js", None))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let r = a.oneshot(get("/package.json", None)).await.unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn login_page_v6() {
    let (a, _d) = app();
    let r = a.oneshot(get("/login", None)).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let body = body_string(r).await;
    assert!(body.contains("src=\"/login.js\""));
    assert!(!body.contains("<script>"));
}

#[tokio::test]
async fn assets_etag_and_304() {
    let (a, _d) = app();
    let r = a.clone().oneshot(get("/app.css", None)).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()[header::CACHE_CONTROL], "no-cache");
    let etag = r.headers()[header::ETAG].to_str().unwrap().to_string();
    assert!(
        etag.len() == 66 && etag.starts_with('"') && etag.ends_with('"'),
        "{etag}"
    );
    let cond = |v: &str| {
        Request::get("/app.css")
            .header(header::IF_NONE_MATCH, v)
            .body(Body::empty())
            .unwrap()
    };
    for v in [
        etag.clone(),
        format!("W/{etag}"),
        format!("\"x\", {etag}"),
        "*".into(),
    ] {
        let r = a.clone().oneshot(cond(&v)).await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_MODIFIED, "{v}");
        assert_eq!(r.headers()[header::ETAG], etag.as_str());
        assert_eq!(r.headers()[header::CACHE_CONTROL], "no-cache");
        assert!(body_string(r).await.is_empty());
    }
    let r = a.clone().oneshot(cond("\"stale\"")).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(!body_string(r).await.is_empty());
    // A different file has a different tag.
    let r = a.oneshot(get("/app.js", None)).await.unwrap();
    assert_ne!(r.headers()[header::ETAG], etag.as_str());
}

fn post_json(path: &str, cookie: Option<&str>, csrf: bool, body: &str) -> Request<Body> {
    let mut r = Request::post(path).header(header::CONTENT_TYPE, "application/json");
    if let Some(c) = cookie {
        r = r.header(header::COOKIE, c);
    }
    if csrf {
        r = r.header("x-noc-csrf", "1");
    }
    r.body(Body::from(body.to_string())).unwrap()
}

#[tokio::test]
async fn enroll_flow_per_host_token_and_revoke() {
    let d = tempfile::tempdir().unwrap();
    let (a, t) = app_full("192.0.2.5:1", "192.0.2.0/24", d.path());
    let hub = t.hub.clone();
    let c = t.cookie();
    // enroll token: needs a session and the CSRF header
    let r = a
        .clone()
        .oneshot(post_json("/api/agents/enroll", Some(&c), false, ""))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = a
        .clone()
        .oneshot(post_json("/api/agents/enroll", None, true, ""))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = a
        .clone()
        .oneshot(post_json("/api/agents/enroll", Some(&c), true, ""))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body_string(r).await).unwrap();
    let join = v["token"].as_str().unwrap().to_string();
    assert_eq!(v["expiresMs"].as_i64().unwrap(), NOW_MS + 30 * 60 * 1000);
    // exchange it (no session needed) for a per-host token
    let body = format!(r#"{{"token":"{join}","host":"pi"}}"#);
    let r = a
        .clone()
        .oneshot(post_json("/api/agent/enroll", None, false, &body))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let tok = body_string(r).await;
    assert!(tok.starts_with("noca_"));
    // one-time
    let r = a
        .clone()
        .oneshot(post_json("/api/agent/enroll", None, false, &body))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    // the token reports for its own host only
    let auth = format!("Bearer {tok}");
    let r = a
        .clone()
        .oneshot(ingest(Some(&auth), br#"{"host":"pi"}"#.to_vec()))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let r = a
        .clone()
        .oneshot(ingest(Some(&auth), br#"{"host":"forge"}"#.to_vec()))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    // the shared token still works for any host
    let r = a
        .clone()
        .oneshot(ingest(
            Some(&format!("Bearer {TOKEN}")),
            br#"{"host":"forge"}"#.to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    // listing shows the agent, never a token
    let r = a
        .clone()
        .oneshot(get("/api/agents", Some(&c)))
        .await
        .unwrap();
    let list = body_string(r).await;
    assert!(list.contains(r#""host":"pi""#) && !list.contains("noca_") && !list.contains("nocj_"));
    // revoke: token rejected and host dropped from the snapshot
    let r = a
        .clone()
        .oneshot(post_json(
            "/api/agents/revoke",
            Some(&c),
            true,
            r#"{"host":"pi"}"#,
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let r = a
        .clone()
        .oneshot(ingest(Some(&auth), br#"{"host":"pi"}"#.to_vec()))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let snap = hub.lock().unwrap().snapshot(NOW_MS);
    assert!(snap.hosts.iter().all(|h| h.host.name != "pi"));
}

#[tokio::test]
async fn install_script_uses_host_header_and_rejects_bad_ones() {
    let (a, _d) = app();
    let r = a
        .clone()
        .oneshot(
            Request::get("/install.sh")
                .header(header::HOST, "10.1.2.3:5195")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(body_string(r).await.contains("HUB='http://10.1.2.3:5195'"));
    let r = a
        .oneshot(
            Request::get("/install.sh")
                .header(header::HOST, "x';id;'")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // holding it is the point
async fn healthz_needs_no_session_and_notices_a_stuck_evaluation() {
    let (a, t) = app();
    let check = async |a: Router| {
        let r = a.oneshot(get("/healthz", None)).await.unwrap();
        let code = r.status();
        (code, r.into_body().collect().await.unwrap().to_bytes())
    };
    let (code, body) = check(a.clone()).await;
    assert_eq!(
        (code, &body[..]),
        (StatusCode::SERVICE_UNAVAILABLE, &b"stalled\n"[..])
    );
    t.hub.lock().unwrap().eval(NOW_MS);
    // The answer comes without the hub lock.
    let held = t.hub.lock().unwrap();
    let (code, body) = check(a.clone()).await;
    assert_eq!((code, &body[..]), (StatusCode::OK, &b"ok\n"[..]));
    drop(held);
    t.hub.lock().unwrap().eval(NOW_MS - 60_000);
    assert_eq!(check(a).await.0, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn public_pages_greet_visitors_and_leave_the_dashboard_alone() {
    let (a, t) = app();
    let site = t._dir.as_ref().unwrap().path().join("site");
    let ask = async |req: Request<Body>| {
        let r = a.clone().oneshot(req).await.unwrap();
        let (h, code) = (r.headers().clone(), r.status());
        let b = r.into_body().collect().await.unwrap().to_bytes();
        (code, h, String::from_utf8_lossy(&b).into_owned())
    };
    // No pages installed: straight to sign-in, as before.
    let (code, h, _) = ask(get("/", None)).await;
    assert_eq!(
        (code, &h["location"]),
        (StatusCode::SEE_OTHER, &"/login".parse().unwrap())
    );

    std::fs::create_dir_all(site.join("privacy")).unwrap();
    for (f, s) in [
        ("index.html", "LANDING"),
        ("404.html", "LOST"),
        ("privacy/index.html", "PRIVACY"),
        ("style.css", "body{}"),
        ("app.css", "SHADOWED"),
        ("_headers", "private"),
    ] {
        std::fs::write(site.join(f), s).unwrap();
    }
    let (code, h, body) = ask(get("/", None)).await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, "LANDING"));
    assert_eq!(h["cache-control"], "no-store");
    assert!(h.contains_key("content-security-policy"));
    let (code, _, body) = ask(get("/", Some(&t.cookie()))).await;
    assert_eq!(code, StatusCode::OK);
    assert!(!body.contains("LANDING"), "signed in: the dashboard");

    let (code, h, body) = ask(get("/style.css", None)).await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, "body{}"));
    assert_eq!(h["content-type"], "text/css; charset=utf-8");
    let again = Request::get("/style.css").header(header::IF_NONE_MATCH, &h["etag"]);
    assert_eq!(
        ask(again.body(Body::empty()).unwrap()).await.0,
        StatusCode::NOT_MODIFIED
    );
    assert_eq!(ask(get("/privacy/", None)).await.2, "PRIVACY");
    let (code, h, _) = ask(get("/privacy", None)).await;
    assert_eq!(
        (code, &h["location"]),
        (
            StatusCode::PERMANENT_REDIRECT,
            &"/privacy/".parse().unwrap()
        )
    );

    // The hub's own files win, and nothing outside the public pages is served.
    assert!(!ask(get("/app.css", None)).await.2.contains("SHADOWED"));
    assert_eq!(ask(get("/login", None)).await.0, StatusCode::OK);
    assert_eq!(
        ask(get("/api/snapshot", None)).await.0,
        StatusCode::UNAUTHORIZED
    );
    for p in [
        "/_headers",
        "/../agents.json",
        "/%2e%2e/agents.json",
        "//evil.example/",
        "/api/nope",
    ] {
        let (code, _, body) = ask(get(p, None)).await;
        assert_eq!(
            (code, body.contains("private")),
            (StatusCode::NOT_FOUND, false),
            "{p}"
        );
    }
    let page = Request::get("/nope").header(header::ACCEPT, "text/html");
    let (code, _, body) = ask(page.body(Body::empty()).unwrap()).await;
    assert_eq!((code, body.as_str()), (StatusCode::NOT_FOUND, "LOST"));
}

/// A request as the Cloudflare tunnel on the hub machine passes it on.
fn via_tunnel(mut r: Request<Body>, visitor: &str) -> Request<Body> {
    r.headers_mut()
        .insert("cf-connecting-ip", visitor.parse().unwrap());
    r
}

#[tokio::test]
async fn tunnel_visitors_are_judged_by_their_own_address() {
    let d = tempfile::tempdir().unwrap();
    let (a, t) = app_full("127.0.0.1:1", "127.0.0.0/8", d.path());
    configure(&t, Some("482913"));
    let send = |r| a.clone().oneshot(r);
    let pin = || login(r#"{"pin":"482913"}"#);

    // the PIN is not for the internet, whatever the visitor claims
    for v in ["203.0.113.7", "192.168.1.4", "127.0.0.1", "x"] {
        let r = send(via_tunnel(pin(), v)).await.unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "{v}");
    }
    let r = send(via_tunnel(get("/api/auth/state", None), "203.0.113.7")).await;
    assert_eq!(json_of(r.unwrap()).await["pin_allowed_here"], false);

    // one visitor locks only itself out
    for _ in 0..5 {
        send(via_tunnel(login(&pw_body("bad guess 123")), "203.0.113.7"))
            .await
            .unwrap();
    }
    let r = send(via_tunnel(login(&pw_body(PW)), "203.0.113.7")).await;
    assert_eq!(r.unwrap().status(), StatusCode::TOO_MANY_REQUESTS);
    let r = send(via_tunnel(login(&pw_body(PW)), "203.0.113.8")).await;
    assert_eq!(r.unwrap().status(), StatusCode::NO_CONTENT);
    assert_eq!(
        send(pin()).await.unwrap().status(),
        StatusCode::NO_CONTENT,
        "on the hub itself"
    );
    assert!(
        auth_events(&t)
            .iter()
            .any(|e| e.params["ip"] == "203.0.113.7")
    );
}

#[tokio::test]
async fn parallel_guesses_do_not_slip_past_the_lock() {
    let (a, t) = app();
    configure(&t, None);
    let rs = futures_join((0..40).map(|_| {
        let a = a.clone();
        tokio::spawn(async move { a.oneshot(login(&pw_body("bad guess 123"))).await.unwrap() })
    }))
    .await;
    let checked = auth_events(&t)
        .iter()
        .filter(|e| e.code.as_deref() == Some("auth.login_failed"))
        .count();
    assert_eq!(checked, 5);
    let refused = rs
        .iter()
        .filter(|r| r.status() == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert_eq!(refused, 36);
}

async fn futures_join<T>(it: impl Iterator<Item = tokio::task::JoinHandle<T>>) -> Vec<T> {
    let mut out = Vec::new();
    for h in it.collect::<Vec<_>>() {
        out.push(h.await.unwrap());
    }
    out
}

#[tokio::test]
async fn login_page_is_not_indexed() {
    let (a, _t) = app();
    let r = a.oneshot(get("/login", None)).await.unwrap();
    assert_eq!(r.headers()["x-robots-tag"], "noindex");
}
