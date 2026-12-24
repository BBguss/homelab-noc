//! `/api/history/smart`: session required, host required, returns the hub's snapshots.
use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use noc_app::{Hub, HubConfig};
use noc_domain::inv::{Inventory, SmartDisk};
use noc_domain::model::Metrics;
use noc_proto::Ingest;
use noc_store_jsonl::{JsonAlertStore, JsonSmartStore, JsonlEventLog};
use noc_web::auth::Auth;
use noc_web::{SseBus, WebConfig, router_full};
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tower::ServiceExt;

static AUTH: LazyLock<Arc<Auth>> = LazyLock::new(|| Arc::new(Auth::memory("ABCDEF", None)));
const DAY: i64 = 86_400_000;
const NOW_MS: i64 = 20_500 * DAY;

fn app(dir: &std::path::Path) -> Router {
    let bus = Arc::new(SseBus::new());
    let mut hub = Hub::new(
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
    hub.set_smart_store(Box::new(JsonSmartStore::new(dir.to_path_buf())));
    for d in 0..9 {
        hub.ingest(
            Ingest {
                host: "nas".into(),
                metrics: Some(Metrics::default()),
                inv: Some(Inventory {
                    smart: vec![SmartDisk {
                        dev: "/dev/sda".into(),
                        passed: true,
                        realloc: if d == 8 { 3 } else { 0 },
                        wear: -1.0,
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                ..Default::default()
            },
            NOW_MS + d * DAY,
        );
    }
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
        Arc::new(|| NOW_MS + 8 * DAY),
        None,
        None,
    )
    .layer(MockConnectInfo(
        "192.0.2.5:1".parse::<SocketAddr>().unwrap(),
    ))
}

async fn get(a: &Router, uri: &str, cookie: Option<&str>) -> (StatusCode, Vec<u8>) {
    let mut r = Request::builder().uri(uri);
    if let Some(c) = cookie {
        r = r.header(header::COOKIE, c);
    }
    let res = a
        .clone()
        .oneshot(r.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let st = res.status();
    (
        st,
        res.into_body().collect().await.unwrap().to_bytes().to_vec(),
    )
}

#[tokio::test]
async fn smart_history_api() {
    let d = tempfile::tempdir().unwrap();
    let a = app(d.path());
    assert_eq!(
        get(&a, "/api/history/smart?host=nas", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let tok = AUTH.sessions().create("test", "192.0.2.5", NOW_MS).unwrap();
    let c = format!("noc_session={tok}");
    assert_eq!(
        get(&a, "/api/history/smart", Some(&c)).await.0,
        StatusCode::BAD_REQUEST
    );
    let (st, b) = get(&a, "/api/history/smart?host=nas", Some(&c)).await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["host"], "nas");
    assert_eq!(v["disks"][0]["dev"], "sda");
    assert_eq!(v["disks"][0]["now"]["realloc"], 3);
    assert_eq!(v["disks"][0]["d7"]["realloc"], 3);
    assert_eq!(v["disks"][0]["points"].as_array().unwrap().len(), 9);
    let (_, b) = get(&a, "/api/history/smart?host=zzz", Some(&c)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["disks"].as_array().unwrap().len(), 0);
}

#[test]
fn history_file_round_trips() {
    let d = tempfile::tempdir().unwrap();
    let _ = app(d.path());
    // the hub wrote nothing yet only if throttled; force by flushing a fresh hub is covered in
    // noc-app; here just check an existing file reloads.
    let s = JsonSmartStore::new(d.path().to_path_buf());
    use noc_app::SmartStore;
    let mut t = noc_domain::smarttrend::SmartTrends::default();
    t.record(
        "h",
        &[SmartDisk {
            dev: "/dev/sdb".into(),
            ..Default::default()
        }],
        NOW_MS,
    );
    s.save(&t).unwrap();
    assert_eq!(s.load().unwrap(), t);
    std::fs::write(d.path().join("smart-trends.json"), b"garbage").unwrap();
    assert!(s.load().unwrap().hosts.is_empty());
}
