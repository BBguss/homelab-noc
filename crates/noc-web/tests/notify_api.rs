//! `/api/notify*`: auth, CSRF, masking, blank-secret keep, test result, log.
use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use noc_app::{Hub, HubConfig};
use noc_store_jsonl::{JsonAlertStore, JsonlEventLog};
use noc_web::auth::Auth;
use noc_web::{SseBus, WebConfig, router_with_notify};
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tower::ServiceExt;

const KEY: &str = "key-example";
/// One in-memory auth shared by every test (sessions are per token, so tests do not interfere).
static AUTH: LazyLock<Arc<Auth>> =
    LazyLock::new(|| Arc::new(Auth::memory("ABCDEF", Some(KEY.into()))));
const NOW_MS: i64 = 1_800_000_000_000;

fn app(dir: &std::path::Path, notify: bool) -> Router {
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
    let clock: noc_notify::Clock = Arc::new(|| NOW_MS);
    let n = notify.then(|| {
        noc_notify::Notifier::open(
            dir,
            jiff::tz::TimeZone::UTC,
            clock.clone(),
            noc_notify::Options {
                retries: 0,
                ..Default::default()
            },
        )
    });
    router_with_notify(Arc::new(Mutex::new(hub)), bus, cfg, Arc::new(|| NOW_MS), n).layer(
        MockConnectInfo("192.0.2.5:1".parse::<SocketAddr>().unwrap()),
    )
}

fn cookie() -> String {
    let tok = AUTH.sessions().create("test", "192.0.2.5", NOW_MS).unwrap();
    format!("noc_session={tok}")
}

fn req(m: Method, path: &str, auth: bool, csrf: bool, body: &str) -> Request<Body> {
    let mut r = Request::builder()
        .method(m)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json");
    if auth {
        r = r.header(header::COOKIE, cookie());
    }
    if csrf {
        r = r.header("x-noc-csrf", "1");
    }
    r.body(Body::from(body.to_string())).unwrap()
}

async fn body(r: axum::response::Response) -> String {
    String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

const SETTINGS: &str = r#"{"channels":[{"type":"telegram","name":"Phone","bot_token":"123456:EXAMPLE-TOKEN","chat_id":"42"}],
 "warn_delay_min":3,"quiet":{"enabled":true,"start":"23:00","end":"06:30"},"summary":{"enabled":false,"at":"08:00"},"lang":"id"}"#;

#[tokio::test]
async fn auth_and_csrf_required() {
    let d = tempfile::tempdir().unwrap();
    let a = app(d.path(), true);
    let r = a
        .clone()
        .oneshot(req(Method::GET, "/api/notify", false, false, ""))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = a
        .clone()
        .oneshot(req(Method::GET, "/api/notify/log", false, false, ""))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = a
        .clone()
        .oneshot(req(Method::PUT, "/api/notify", true, false, SETTINGS))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = a
        .oneshot(req(
            Method::POST,
            "/api/notify/test",
            true,
            false,
            r#"{"id":"x"}"#,
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn put_get_masks_and_keeps_blank_secret() {
    let d = tempfile::tempdir().unwrap();
    let a = app(d.path(), true);
    let r = a
        .clone()
        .oneshot(req(Method::GET, "/api/notify", true, false, ""))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body(r).await).unwrap();
    assert_eq!(v["warn_delay_min"], 5);
    assert_eq!(v["channels"].as_array().unwrap().len(), 0);

    let r = a
        .clone()
        .oneshot(req(Method::PUT, "/api/notify", true, true, SETTINGS))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let txt = body(r).await;
    assert!(!txt.contains("EXAMPLE-TOKEN"), "{txt}");
    let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
    assert_eq!(v["channels"][0]["set"]["bot_token"], true);
    assert_eq!(v["lang"], "id");
    let id = v["channels"][0]["id"].as_str().unwrap().to_string();

    // Rename with the secret left blank: kept.
    let upd = format!(
        r#"{{"channels":[{{"id":"{id}","type":"telegram","name":"Phone 2","bot_token":"","chat_id":"42"}}]}}"#
    );
    let r = a
        .clone()
        .oneshot(req(Method::PUT, "/api/notify", true, true, &upd))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let raw = std::fs::read_to_string(d.path().join("notify.json")).unwrap();
    assert!(!raw.contains("EXAMPLE-TOKEN") && raw.contains("Phone 2"));
    let r = a
        .clone()
        .oneshot(req(Method::GET, "/api/notify", true, false, ""))
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&body(r).await).unwrap();
    assert_eq!(v["channels"][0]["set"]["bot_token"], true);

    // Invalid: error text, nothing saved.
    let bad = r#"{"channels":[{"type":"discord","name":"D","webhook_url":"nope"}]}"#;
    let r = a
        .clone()
        .oneshot(req(Method::PUT, "/api/notify", true, true, bad))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(body(r).await.contains("webhook URL"));
    let r = a
        .oneshot(req(Method::PUT, "/api/notify", true, true, "{not json"))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_unknown_channel_and_log() {
    let d = tempfile::tempdir().unwrap();
    let a = app(d.path(), true);
    let r = a
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/notify/test",
            true,
            true,
            r#"{"id":"nope"}"#,
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body(r).await).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["error"], "unknown channel");
    let r = a
        .oneshot(req(Method::GET, "/api/notify/log?limit=5", true, false, ""))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(body(r).await.trim(), "[]");
}

#[tokio::test]
async fn disabled_without_notifier() {
    let d = tempfile::tempdir().unwrap();
    let a = app(d.path(), false);
    let r = a
        .oneshot(req(Method::GET, "/api/notify", true, false, ""))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}
