//! `/api/alerts/ack|unack|mutes`: session + CSRF for changes, validation, 404 for unknown ids,
//! and the ack visible on the alert in `/api/snapshot`.
use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use noc_app::{Hub, HubConfig};
use noc_domain::model::State;
use noc_proto::Ingest;
use noc_store_jsonl::{ACKS_FILE, JsonAckStore, JsonAlertStore, JsonlEventLog};
use noc_web::auth::Auth;
use noc_web::{SseBus, WebConfig, router_full};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tower::ServiceExt;

static AUTH: LazyLock<Arc<Auth>> = LazyLock::new(|| Arc::new(Auth::memory("ABCDEF", None)));
const NOW_MS: i64 = 1_800_000_000_000;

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
    hub.set_ack_store(Box::new(JsonAckStore::new(dir.to_path_buf())));
    hub.ingest(
        Ingest {
            host: "nas".into(),
            state: Some(State {
                failed_units: vec!["synoindex-checkpackage.service".into()],
                ..Default::default()
            }),
            ..Default::default()
        },
        NOW_MS,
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
        None,
    )
    .layer(MockConnectInfo(
        "192.0.2.5:1".parse::<SocketAddr>().unwrap(),
    ))
}

fn cookie() -> String {
    let tok = AUTH
        .sessions()
        .create("Firefox on Linux", "192.0.2.5", NOW_MS)
        .unwrap();
    format!("noc_session={tok}")
}

fn req(method: Method, uri: &str, cookie: Option<&str>, csrf: bool, body: Value) -> Request<Body> {
    let mut r = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        r = r.header(header::COOKIE, c);
    }
    if csrf {
        r = r.header("x-noc-csrf", "1");
    }
    let b = if body.is_null() {
        Vec::new()
    } else {
        body.to_string().into_bytes()
    };
    r.body(Body::from(b)).unwrap()
}

async fn call(app: &Router, r: Request<Body>) -> (StatusCode, Value, String) {
    let res = app.clone().oneshot(r).await.unwrap();
    let st = res.status();
    let b = res.into_body().collect().await.unwrap().to_bytes();
    let txt = String::from_utf8_lossy(&b).to_string();
    (st, serde_json::from_slice(&b).unwrap_or(Value::Null), txt)
}

#[tokio::test]
async fn ack_snooze_mute_unack_round_trip() {
    let d = tempfile::tempdir().unwrap();
    let a = app(d.path());
    let c = cookie();
    let id = "nas/units";

    let body = json!({"id": id, "mode": "ack"});
    let (st, _, _) = call(
        &a,
        req(Method::POST, "/api/alerts/ack", None, true, body.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = call(
        &a,
        req(
            Method::POST,
            "/api/alerts/ack",
            Some(&c),
            false,
            body.clone(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "needs the CSRF header");

    let (st, v, _) = call(
        &a,
        req(Method::POST, "/api/alerts/ack", Some(&c), true, body),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["ack"]["mode"], "ack");
    assert_eq!(v["ack"]["by"], "Firefox on Linux");

    let (_, snap, _) = call(
        &a,
        req(Method::GET, "/api/snapshot", Some(&c), false, Value::Null),
    )
    .await;
    let al = &snap["alerts"][0];
    assert_eq!(al["id"], id);
    assert_eq!(al["ack"]["mode"], "ack");
    assert_eq!(al["ack"]["at"], NOW_MS);
    assert!(d.path().join(ACKS_FILE).exists());

    // Snooze needs a future `until`.
    let (st, _, txt) = call(
        &a,
        req(
            Method::POST,
            "/api/alerts/ack",
            Some(&c),
            true,
            json!({"id": id, "mode": "snooze"}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(txt.contains("snooze"), "{txt}");
    let (st, v, _) = call(
        &a,
        req(
            Method::POST,
            "/api/alerts/ack",
            Some(&c),
            true,
            json!({"id": id, "mode": "snooze", "until": NOW_MS + 3_600_000}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["ack"]["until"], NOW_MS + 3_600_000);

    // Bad mode, unknown id.
    let (st, _, _) = call(
        &a,
        req(
            Method::POST,
            "/api/alerts/ack",
            Some(&c),
            true,
            json!({"id": id, "mode": "forever"}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _, _) = call(
        &a,
        req(
            Method::POST,
            "/api/alerts/ack",
            Some(&c),
            true,
            json!({"id": "nas/nope", "mode": "ack"}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Mute shows in the mutes list.
    let (st, _, _) = call(
        &a,
        req(
            Method::POST,
            "/api/alerts/ack",
            Some(&c),
            true,
            json!({"id": id, "mode": "mute"}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, m, _) = call(
        &a,
        req(
            Method::GET,
            "/api/alerts/mutes",
            Some(&c),
            false,
            Value::Null,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(m[0]["id"], id);
    assert_eq!(m[0]["host"], "nas");
    let (st, _, _) = call(
        &a,
        req(Method::GET, "/api/alerts/mutes", None, false, Value::Null),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Unack: CSRF needed, 204, then 404.
    let un = json!({"id": id});
    let (st, _, _) = call(
        &a,
        req(
            Method::POST,
            "/api/alerts/unack",
            Some(&c),
            false,
            un.clone(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = call(
        &a,
        req(
            Method::POST,
            "/api/alerts/unack",
            Some(&c),
            true,
            un.clone(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _, _) = call(
        &a,
        req(Method::POST, "/api/alerts/unack", Some(&c), true, un),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (_, snap, _) = call(
        &a,
        req(Method::GET, "/api/snapshot", Some(&c), false, Value::Null),
    )
    .await;
    assert!(snap["alerts"][0].get("ack").is_none());
    // The timeline has both events.
    let codes: Vec<&str> = snap["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["code"].as_str())
        .collect();
    assert!(codes.contains(&"alert.acked"));
    assert!(codes.contains(&"alert.unacked"));
}
