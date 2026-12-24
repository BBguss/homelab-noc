//! `/api/history/temps`: needs a session, validates host and range, returns recorded series,
//! 404 when the hub has no history store.
use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use noc_app::{Hub, HubConfig};
use noc_store_jsonl::{JsonAlertStore, JsonlEventLog};
use noc_web::auth::Auth;
use noc_web::temphist::TempHistory;
use noc_web::{SseBus, WebConfig, router_all};
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tower::ServiceExt;

static AUTH: LazyLock<Arc<Auth>> = LazyLock::new(|| Arc::new(Auth::memory("ABCDEF", None)));
const NOW_MS: i64 = 1_800_000_000_000;

fn app(dir: &std::path::Path, hist: Option<Arc<TempHistory>>) -> Router {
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
    router_all(
        Arc::new(Mutex::new(hub)),
        bus,
        cfg,
        Arc::new(|| NOW_MS),
        None,
        None,
        hist,
    )
    .layer(MockConnectInfo(
        "192.0.2.5:1".parse::<SocketAddr>().unwrap(),
    ))
}

fn get(uri: &str, session: bool) -> Request<Body> {
    let mut r = Request::builder().uri(uri);
    if session {
        let tok = AUTH.sessions().create("test", "192.0.2.5", NOW_MS).unwrap();
        r = r.header(header::COOKIE, format!("noc_session={tok}"));
    }
    r.body(Body::empty()).unwrap()
}

async fn call(a: &Router, r: Request<Body>) -> (StatusCode, Vec<u8>) {
    let res = a.clone().oneshot(r).await.unwrap();
    let st = res.status();
    (
        st,
        res.into_body().collect().await.unwrap().to_bytes().to_vec(),
    )
}

#[tokio::test]
async fn needs_session_and_valid_query() {
    let d = tempfile::tempdir().unwrap();
    let a = app(d.path(), Some(Arc::new(TempHistory::memory())));
    let (st, _) = call(&a, get("/api/history/temps?host=nas", false)).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = call(&a, get("/api/history/temps", true)).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = call(&a, get("/api/history/temps?host=nas&range=1y", true)).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn returns_recorded_series() {
    let d = tempfile::tempdir().unwrap();
    let hist = Arc::new(TempHistory::memory());
    for i in 0..3 {
        let t = NOW_MS - (3 - i) * 60_000;
        hist.record(
            "nas",
            &[
                ("disk:sata1".to_string(), 40.0 + i as f64),
                ("cpu".into(), 60.0),
            ],
            t,
        );
    }
    let a = app(d.path(), Some(hist));
    let (st, body) = call(&a, get("/api/history/temps?host=nas&range=24h", true)).await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["host"], "nas");
    let s = v["series"].as_array().unwrap();
    assert_eq!(s.len(), 2);
    let disk = s.iter().find(|x| x["id"] == "disk:sata1").unwrap();
    assert_eq!(disk["name"], "sata1");
    assert_eq!(disk["v"], serde_json::json!([40.0, 41.0, 42.0]));
    let (_, body) = call(&a, get("/api/history/temps?host=ghost&range=7d", true)).await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert!(v["series"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn disabled_store_is_404() {
    let d = tempfile::tempdir().unwrap();
    let a = app(d.path(), None);
    let (st, _) = call(&a, get("/api/history/temps?host=nas", true)).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}
