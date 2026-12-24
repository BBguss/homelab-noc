//! Channel requests against a local axum mock server (no real network).
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::routing::post;
use noc_domain::severity::Severity;
use noc_notify::channels::{Endpoints, send, send_once};
use noc_notify::config::{Channel, ChannelKind, Settings};
use noc_notify::message::render;
use noc_notify::{ActiveRef, AlertEv, Kind, Msg, Notifier, Options};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Debug)]
struct Got {
    path: String,
    headers: HeaderMap,
    body: String,
}

#[derive(Clone, Default)]
struct Mock {
    got: Arc<Mutex<Vec<Got>>>,
    /// Status to answer with (0 = 200).
    status: Arc<Mutex<u16>>,
}

async fn capture(
    State(m): State<Mock>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, String) {
    m.got.lock().unwrap().push(Got {
        path: uri.path().to_string(),
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    });
    let s = *m.status.lock().unwrap();
    if s == 0 {
        (StatusCode::OK, "{\"ok\":true}".into())
    } else {
        (
            StatusCode::from_u16(s).unwrap(),
            "{\"ok\":false,\"description\":\"Unauthorized\"}".into(),
        )
    }
}

async fn mock() -> (String, Mock) {
    let m = Mock::default();
    let app = Router::new().fallback(post(capture)).with_state(m.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}"), m)
}

fn raised(sev: Severity) -> AlertEv {
    AlertEv {
        kind: Kind::Raised,
        id: "disk:host1:/".into(),
        host: "host1".into(),
        sev,
        title: "Disk / 97%".into(),
        detail: "97% used".into(),
        ts: 1_800_000_000_000,
        active_ms: None,
        code: String::new(),
        params: Default::default(),
        persist: String::new(),
    }
}

fn client() -> reqwest::Client {
    noc_notify::channels::http_client()
}

#[tokio::test]
async fn telegram_request() {
    let (base, m) = mock().await;
    let k = ChannelKind::Telegram {
        bot_token: "123456:EXAMPLE".into(),
        chat_id: "-100200".into(),
    };
    let ep = Endpoints { telegram: base };
    let r = render(&Msg::Alert(raised(Severity::Crit)), noc_notify::Lang::En);
    send_once(&client(), &k, &r, &ep).await.unwrap();
    let g = m.got.lock().unwrap()[0].clone();
    assert_eq!(g.path, "/bot123456:EXAMPLE/sendMessage");
    let v: serde_json::Value = serde_json::from_str(&g.body).unwrap();
    assert_eq!(v["chat_id"], "-100200");
    assert_eq!(v["text"], "[CRIT] host1: Disk / 97%\n97% used");
}

#[tokio::test]
async fn telegram_error_is_reported_without_token() {
    let (base, m) = mock().await;
    *m.status.lock().unwrap() = 401;
    let k = ChannelKind::Telegram {
        bot_token: "123456:EXAMPLE".into(),
        chat_id: "1".into(),
    };
    let r = render(&Msg::Test, noc_notify::Lang::En);
    let e = send_once(&client(), &k, &r, &Endpoints { telegram: base })
        .await
        .unwrap_err();
    assert!(
        e.starts_with("HTTP 401") && e.contains("Unauthorized"),
        "{e}"
    );
    assert!(!e.contains("EXAMPLE"));
}

#[tokio::test]
async fn discord_request() {
    let (base, m) = mock().await;
    let k = ChannelKind::Discord {
        webhook_url: format!("{base}/api/webhooks/1/abc"),
    };
    let r = render(&Msg::Test, noc_notify::Lang::Id);
    send_once(&client(), &k, &r, &Endpoints::default())
        .await
        .unwrap();
    let g = m.got.lock().unwrap()[0].clone();
    assert_eq!(g.path, "/api/webhooks/1/abc");
    let v: serde_json::Value = serde_json::from_str(&g.body).unwrap();
    assert_eq!(v["content"], "Pesan uji NOC: channel ini berfungsi.");
}

#[tokio::test]
async fn ntfy_request_with_priority_and_token() {
    let (base, m) = mock().await;
    let k = ChannelKind::Ntfy {
        server: base,
        topic: "noc-test".into(),
        token: "tk_example".into(),
    };
    let r = render(&Msg::Alert(raised(Severity::Crit)), noc_notify::Lang::En);
    send_once(&client(), &k, &r, &Endpoints::default())
        .await
        .unwrap();
    let g = m.got.lock().unwrap()[0].clone();
    assert_eq!(g.path, "/noc-test");
    assert_eq!(g.headers["priority"], "5");
    assert_eq!(g.headers["title"], "[CRIT] host1: Disk / 97%");
    assert_eq!(g.headers["authorization"], "Bearer tk_example");
    assert_eq!(g.body, "[CRIT] host1: Disk / 97%\n97% used");
}

#[tokio::test]
async fn webhook_request_json_and_bearer() {
    let (base, m) = mock().await;
    let k = ChannelKind::Webhook {
        url: format!("{base}/hook"),
        bearer: "s3cr3t-example".into(),
    };
    let r = render(&Msg::Alert(raised(Severity::Warn)), noc_notify::Lang::En);
    send_once(&client(), &k, &r, &Endpoints::default())
        .await
        .unwrap();
    let g = m.got.lock().unwrap()[0].clone();
    assert_eq!(g.headers["authorization"], "Bearer s3cr3t-example");
    let v: serde_json::Value = serde_json::from_str(&g.body).unwrap();
    assert_eq!(v["kind"], "raised");
    assert_eq!(v["host"], "host1");
    assert_eq!(v["sev"], "warn");
    assert_eq!(v["alert"], "disk:host1:/");
}

#[tokio::test]
async fn retries_then_gives_up() {
    let (base, m) = mock().await;
    *m.status.lock().unwrap() = 500;
    let k = ChannelKind::Webhook {
        url: format!("{base}/hook"),
        bearer: String::new(),
    };
    let r = render(&Msg::Test, noc_notify::Lang::En);
    let e = send(
        &client(),
        &k,
        &r,
        &Endpoints::default(),
        2,
        Duration::from_millis(5),
    )
    .await
    .unwrap_err();
    assert!(e.starts_with("HTTP 500"), "{e}");
    assert_eq!(m.got.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn connect_error_hides_url_secret() {
    // Nothing listens on port 9 of 127.0.0.1 (discard; closed in test sandboxes).
    let k = ChannelKind::Discord {
        webhook_url: "http://127.0.0.1:9/api/webhooks/1/SECRETPART".into(),
    };
    let r = render(&Msg::Test, noc_notify::Lang::En);
    let e = send_once(&client(), &k, &r, &Endpoints::default())
        .await
        .unwrap_err();
    assert!(!e.contains("SECRETPART"), "{e}");
}

fn webhook_settings(base: &str) -> Settings {
    Settings {
        channels: vec![Channel {
            id: String::new(),
            name: "hook".into(),
            enabled: true,
            min_sev: Severity::Warn,
            kind: ChannelKind::Webhook {
                url: format!("{base}/hook"),
                bearer: "bearer-example".into(),
            },
        }],
        ..Default::default()
    }
}

#[tokio::test]
async fn notifier_end_to_end_survives_restart() {
    let (base, m) = mock().await;
    let d = tempfile::tempdir().unwrap();
    let now = Arc::new(Mutex::new(1_800_000_000_000i64));
    let clock: noc_notify::Clock = {
        let now = now.clone();
        Arc::new(move || *now.lock().unwrap())
    };
    let opts = Options {
        retries: 0,
        ..Default::default()
    };
    let tz = jiff::tz::TimeZone::UTC;
    let n = Notifier::open(d.path(), tz.clone(), clock.clone(), opts.clone());
    let view = n.update(webhook_settings(&base)).unwrap();
    assert!(!view.to_string().contains("bearer-example"));
    let id = view["channels"][0]["id"].as_str().unwrap().to_string();

    // Blank secret on update keeps it.
    let mut again: Settings = serde_json::from_value(view.clone()).unwrap();
    again.warn_delay_min = 1;
    n.update(again).unwrap();

    for h in n.on_event(&raised(Severity::Crit)) {
        h.await.unwrap();
    }
    assert_eq!(m.got.lock().unwrap().len(), 1);
    assert_eq!(
        m.got.lock().unwrap()[0].headers["authorization"],
        "Bearer bearer-example"
    );

    n.test(&id).await.unwrap();
    assert!(n.test("nope").await.is_err());
    let log = n.log(10);
    assert_eq!(log.len(), 2);
    assert_eq!(
        (log[0].kind.as_str(), log[1].kind.as_str()),
        ("test", "raised")
    );
    assert!(log.iter().all(|e| e.ok));
    drop(n);

    // Restart: the sent raise is remembered, so its CLEARED goes out; nothing re-sent on tick.
    let n = Notifier::open(d.path(), tz, clock, opts);
    let act = [ActiveRef {
        id: "disk:host1:/".into(),
        host: "host1".into(),
        sev: Severity::Crit,
        title: "Disk / 97%".into(),
        held: false,
    }];
    *now.lock().unwrap() += 60_000;
    assert!(n.on_tick(&act).is_empty());
    let mut c = raised(Severity::Crit);
    c.kind = Kind::Cleared;
    c.ts += 120_000;
    c.active_ms = Some(120_000);
    for h in n.on_event(&c) {
        h.await.unwrap();
    }
    let got = m.got.lock().unwrap();
    assert_eq!(got.len(), 3);
    let v: serde_json::Value = serde_json::from_str(&got[2].body).unwrap();
    assert_eq!(v["kind"], "cleared");
    assert_eq!(v["active_ms"], 120_000);
    // Nothing secret in the files besides the sealed config.
    for f in ["notify-state.json", "notify-log.jsonl", "notify.json"] {
        let s = std::fs::read_to_string(d.path().join(f)).unwrap();
        assert!(!s.contains("bearer-example"), "{f}");
    }
}
