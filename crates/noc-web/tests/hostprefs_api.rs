//! `/api/ui/hosts`: session for GET, session + CSRF for PUT, validation, file round trip, and 404
//! when the hub has no host-preferences store.
use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use noc_app::{Hub, HubConfig};
use noc_store_jsonl::{JsonAlertStore, JsonlEventLog};
use noc_web::auth::Auth;
use noc_web::hostprefs::{HOSTS_FILE, HostPrefsStore};
use noc_web::{SseBus, WebConfig, router_full};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tower::ServiceExt;

static AUTH: LazyLock<Arc<Auth>> = LazyLock::new(|| Arc::new(Auth::memory("ABCDEF", None)));
const NOW_MS: i64 = 1_800_000_000_000;

fn app(dir: &std::path::Path, prefs: Option<Arc<HostPrefsStore>>) -> Router {
    let bus = Arc::new(SseBus::new());
    let hub = Hub::new(
        HubConfig {
            ignore_units: Default::default(),
            tz: jiff::tz::TimeZone::UTC,
            hostname: "hub".into(),
            version: "t".into(),
            ..Default::default()
        },
        Box::new(JsonlEventLog::new(dir.to_path_buf()).unwrap()),
        Box::new(JsonAlertStore::new(dir.to_path_buf())),
        bus.clone(),
    );
    let cfg = Arc::new(WebConfig {
        allow: vec!["192.0.2.0/24".parse().unwrap()],
        agent_token: "tok-example".into(),
        agents: Arc::new(noc_web::agents::Registry::memory()),
        agent_binary: None,
        dl_dir: None,
        site_dir: None,
        auth: AUTH.clone(),
        login_fail_delay: Duration::ZERO,
        actions: Arc::new(noc_web::actions::Actions::new(Duration::from_millis(200))),
    });
    let router = router_full(
        Arc::new(Mutex::new(hub)),
        bus,
        cfg,
        Arc::new(|| NOW_MS),
        None,
        None,
    );
    let router = match prefs {
        Some(p) => router.layer(axum::Extension(p)),
        None => router,
    };
    router.layer(MockConnectInfo(
        "192.0.2.5:1".parse::<SocketAddr>().unwrap(),
    ))
}

fn cookie() -> String {
    let tok = AUTH.sessions().create("test", "192.0.2.5", NOW_MS).unwrap();
    format!("noc_session={tok}")
}

fn req(method: Method, cookie: Option<&str>, csrf: bool, body: Vec<u8>) -> Request<Body> {
    let mut r = Request::builder().method(method).uri("/api/ui/hosts");
    if let Some(c) = cookie {
        r = r.header(header::COOKIE, c);
    }
    if csrf {
        r = r.header("x-noc-csrf", "1");
    }
    r.body(Body::from(body)).unwrap()
}

async fn call(app: &Router, r: Request<Body>) -> (StatusCode, Value) {
    let res = app.clone().oneshot(r).await.unwrap();
    let st = res.status();
    let b = res.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

#[tokio::test]
async fn auth_validation_round_trip_and_disabled() {
    let d = tempfile::tempdir().unwrap();
    let store = Arc::new(HostPrefsStore::open(d.path()).unwrap());
    let a = app(d.path(), Some(store));
    let c = cookie();
    let (st, _) = call(&a, req(Method::GET, None, false, vec![])).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, v) = call(&a, req(Method::GET, Some(&c), false, vec![])).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["hosts"], json!({}));
    let doc = json!({"version":1,"hosts":{"forge":{"label":"Server","color":"#AABBCC"}}});
    let (st, _) = call(
        &a,
        req(Method::PUT, Some(&c), false, doc.to_string().into_bytes()),
    )
    .await;
    assert_ne!(st, StatusCode::OK, "PUT needs the CSRF header");
    let (st, v) = call(
        &a,
        req(Method::PUT, Some(&c), true, doc.to_string().into_bytes()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["hosts"]["forge"]["color"], "#aabbcc");
    let bad = json!({"version":1,"hosts":{"forge":{"color":"red"}}});
    let (st, _) = call(
        &a,
        req(Method::PUT, Some(&c), true, bad.to_string().into_bytes()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(d.path().join(HOSTS_FILE).exists());
    let again = HostPrefsStore::open(d.path()).unwrap();
    assert_eq!(again.get()["hosts"]["forge"]["label"], "Server");
}

#[tokio::test]
async fn missing_store_is_404() {
    let d = tempfile::tempdir().unwrap();
    let a = app(d.path(), None);
    let (st, _) = call(&a, req(Method::GET, Some(&cookie()), false, vec![])).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}
