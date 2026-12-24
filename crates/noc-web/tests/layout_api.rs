//! `/api/ui/layout`: session for GET, session + CSRF for PUT, validation, size limit,
//! file round trip, and 404 when the hub has no layout store.
use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use noc_app::{Hub, HubConfig};
use noc_store_jsonl::{JsonAlertStore, JsonlEventLog};
use noc_web::auth::Auth;
use noc_web::layout::{LAYOUT_FILE, LayoutStore, MAX_BODY};
use noc_web::{SseBus, WebConfig, router_full};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tower::ServiceExt;

static AUTH: LazyLock<Arc<Auth>> = LazyLock::new(|| Arc::new(Auth::memory("ABCDEF", None)));
const NOW_MS: i64 = 1_800_000_000_000;

fn app(dir: &std::path::Path, layout: Option<Arc<LayoutStore>>) -> Router {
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
    router_full(
        Arc::new(Mutex::new(hub)),
        bus,
        cfg,
        Arc::new(|| NOW_MS),
        None,
        layout,
    )
    .layer(MockConnectInfo(
        "192.0.2.5:1".parse::<SocketAddr>().unwrap(),
    ))
}

fn cookie() -> String {
    let tok = AUTH.sessions().create("test", "192.0.2.5", NOW_MS).unwrap();
    format!("noc_session={tok}")
}

fn req(method: Method, cookie: Option<&str>, csrf: bool, body: Vec<u8>) -> Request<Body> {
    let mut r = Request::builder().method(method).uri("/api/ui/layout");
    if let Some(c) = cookie {
        r = r.header(header::COOKIE, c);
    }
    if csrf {
        r = r.header("x-noc-csrf", "1");
    }
    r.body(Body::from(body)).unwrap()
}

async fn call(a: &Router, r: Request<Body>) -> (StatusCode, Vec<u8>) {
    let res = a.clone().oneshot(r).await.unwrap();
    let st = res.status();
    (
        st,
        res.into_body().collect().await.unwrap().to_bytes().to_vec(),
    )
}

fn doc() -> Vec<u8> {
    serde_json::to_vec(&json!({"version":1,"widgets":[
        {"id":"w1","type":"status","w":12},
        {"id":"w2","type":"chart","w":6,"h":2,"settings":{"host":"alpha","metric":"cpu","range":"1h"}},
        {"id":"w3","type":"from-a-newer-ui","w":4,"settings":{"anything":[1,"two"]}}
    ]}))
    .unwrap()
}

#[tokio::test]
async fn get_needs_session_and_starts_empty() {
    let d = tempfile::tempdir().unwrap();
    let a = app(
        d.path(),
        Some(Arc::new(LayoutStore::open(d.path()).unwrap())),
    );
    assert_eq!(
        call(&a, req(Method::GET, None, false, vec![])).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &a,
            req(Method::GET, Some("noc_session=forged"), false, vec![])
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let (st, body) = call(&a, req(Method::GET, Some(&cookie()), false, vec![])).await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v, json!({"layout": null}));
}

#[tokio::test]
async fn put_needs_session_and_csrf() {
    let d = tempfile::tempdir().unwrap();
    let a = app(
        d.path(),
        Some(Arc::new(LayoutStore::open(d.path()).unwrap())),
    );
    assert_eq!(
        call(&a, req(Method::PUT, None, true, doc())).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&a, req(Method::PUT, Some(&cookie()), false, doc()))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert!(!d.path().join(LAYOUT_FILE).exists());
}

#[tokio::test]
async fn put_round_trips_and_persists() {
    let d = tempfile::tempdir().unwrap();
    let a = app(
        d.path(),
        Some(Arc::new(LayoutStore::open(d.path()).unwrap())),
    );
    let c = cookie();
    let (st, body) = call(&a, req(Method::PUT, Some(&c), true, doc())).await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (st, body) = call(&a, req(Method::GET, Some(&c), false, vec![])).await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_slice(&body).unwrap();
    let ws = v["layout"]["widgets"].as_array().unwrap();
    assert_eq!(ws.len(), 3);
    assert_eq!(ws[1]["settings"]["range"], "1h");
    assert_eq!(ws[2]["type"], "from-a-newer-ui", "unknown types are kept");
    assert_eq!(v["layout"]["updatedMs"], NOW_MS);

    // On disk (0600) and loaded again by a fresh hub.
    use std::os::unix::fs::PermissionsExt;
    let p = d.path().join(LAYOUT_FILE);
    assert_eq!(
        std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let b = app(
        d.path(),
        Some(Arc::new(LayoutStore::open(d.path()).unwrap())),
    );
    let (_, body) = call(&b, req(Method::GET, Some(&c), false, vec![])).await;
    let w: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(w["layout"], v["layout"]);
}

#[tokio::test]
async fn put_rejects_invalid_and_oversized() {
    let d = tempfile::tempdir().unwrap();
    let a = app(
        d.path(),
        Some(Arc::new(LayoutStore::open(d.path()).unwrap())),
    );
    let c = cookie();
    for bad in [
        b"not json".to_vec(),
        br#"{"version":1,"widgets":[{"id":"x","type":"t","w":40}]}"#.to_vec(),
        br#"{"version":99,"widgets":[]}"#.to_vec(),
    ] {
        assert_eq!(
            call(&a, req(Method::PUT, Some(&c), true, bad)).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    let note = "x".repeat(MAX_BODY);
    let big = serde_json::to_vec(&json!({"version":1,"widgets":[
        {"id":"n","type":"note","w":4,"settings":{"text": note}}
    ]}))
    .unwrap();
    assert_eq!(
        call(&a, req(Method::PUT, Some(&c), true, big)).await.0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    // Nothing was stored by the failed requests.
    let (_, body) = call(&a, req(Method::GET, Some(&c), false, vec![])).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"layout": null})
    );
}

#[tokio::test]
async fn without_a_store_the_api_is_404() {
    let d = tempfile::tempdir().unwrap();
    let a = app(d.path(), None);
    let c = cookie();
    assert_eq!(
        call(&a, req(Method::GET, Some(&c), false, vec![])).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&a, req(Method::PUT, Some(&c), true, doc())).await.0,
        StatusCode::NOT_FOUND
    );
}
