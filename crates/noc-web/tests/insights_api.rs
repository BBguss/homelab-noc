//! `/api/maintenance*`, `/api/noise`, `/api/report`, `/api/incident` over real day files:
//! session and CSRF, limits, error codes, happy path.
use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use noc_app::history::History;
use noc_app::{EventLog, Hub, HubConfig};
use noc_domain::alert::{Alert, Transition, TransitionKind, transition_event};
use noc_domain::event::Event;
use noc_domain::model::State;
use noc_domain::severity::{Category, Severity};
use noc_proto::Ingest;
use noc_store_jsonl::{JsonAlertStore, JsonMaintStore, JsonlEventLog, MAINT_FILE};
use noc_web::auth::Auth;
use noc_web::{SseBus, WebConfig, router};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tower::ServiceExt;

static AUTH: LazyLock<Arc<Auth>> = LazyLock::new(|| Arc::new(Auth::memory("ABCDEF", None)));
/// 2027-01-15 08:00 UTC, which is 15:00 in the hub's zone.
const NOW: i64 = 1_800_000_000_000;
const MIN: i64 = 60_000;
const H: i64 = 60 * MIN;

fn tz() -> jiff::tz::TimeZone {
    jiff::tz::TimeZone::get("Asia/Jakarta").unwrap()
}

fn log_event(log: &mut JsonlEventLog, ev: &Event) {
    log.append(ev, &noc_domain::timefmt::day(ev.ts, &tz()))
        .unwrap();
}

fn episode(log: &mut JsonlEventLog, id: &str, start: i64, ms: i64) {
    let alert = Alert {
        id: id.into(),
        sev: Severity::Crit,
        host: id.split('/').next().unwrap().into(),
        title: "Internet down".into(),
        detail: "no reply".into(),
        since: start,
        ..Default::default()
    };
    for (kind, at) in [
        (TransitionKind::Raised, start),
        (TransitionKind::Cleared, start + ms),
    ] {
        let t = Transition {
            kind,
            alert: alert.clone(),
            prev: None,
        };
        log_event(log, &transition_event(&t, at, &tz()));
    }
}

fn app(dir: &Path) -> Router {
    let mut log = JsonlEventLog::new(dir.to_path_buf()).unwrap();
    for i in 0..4 {
        episode(
            &mut log,
            "nas/reach-internet",
            NOW - 5 * H + i * 10 * MIN,
            MIN,
        );
    }
    // Yesterday, across midnight of the hub's zone (17:00 UTC).
    episode(
        &mut log,
        "pi/reach-internet",
        NOW - 15 * H - 5 * MIN,
        10 * MIN,
    );
    for (id, host) in [("e1", "nas"), ("e2", "pi")] {
        log_event(
            &mut log,
            &Event {
                id: id.into(),
                ts: NOW - 5 * H - MIN,
                host: host.into(),
                cat: Category::Net,
                sev: Severity::Warn,
                msg: "link down".into(),
                code: Some("link.down".into()),
                ..Default::default()
            },
        );
    }
    let bus = Arc::new(SseBus::new());
    let mut hub = Hub::new(
        HubConfig {
            ignore_units: Default::default(),
            tz: tz(),
            hostname: "hub".into(),
            build: String::new(),
            built: 0,
            version: "t".into(),
        },
        Box::new(log),
        Box::new(JsonAlertStore::new(dir.to_path_buf())),
        bus.clone(),
    );
    hub.set_maintenance_store(Box::new(JsonMaintStore::new(dir.to_path_buf())));
    for (host, failed) in [("nas", vec!["x.service".to_string()]), ("calm", vec![])] {
        let i = Ingest {
            host: host.into(),
            state: Some(State {
                failed_units: failed,
                ..Default::default()
            }),
            ..Default::default()
        };
        hub.ingest(i, NOW);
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
    router(Arc::new(Mutex::new(hub)), bus, cfg, Arc::new(|| NOW)).layer(MockConnectInfo(
        "192.0.2.5:1".parse::<SocketAddr>().unwrap(),
    ))
}

struct Client(Router, String);

impl Client {
    fn new(dir: &Path) -> Client {
        let tok = AUTH
            .sessions()
            .create("Firefox on Linux", "192.0.2.5", NOW)
            .unwrap();
        Client(app(dir), format!("noc_session={tok}"))
    }

    async fn send(&self, m: Method, uri: &str, auth: bool, csrf: bool, b: String) -> (u16, Value) {
        let mut r = Request::builder().method(m).uri(uri);
        if auth {
            r = r.header(header::COOKIE, &self.1);
        }
        if csrf {
            r = r.header("x-noc-csrf", "1");
        }
        let res = self.0.clone().oneshot(r.body(Body::from(b)).unwrap()).await;
        let res = res.unwrap();
        let st: StatusCode = res.status();
        let b = res.into_body().collect().await.unwrap().to_bytes();
        (
            st.as_u16(),
            serde_json::from_slice(&b).unwrap_or(Value::Null),
        )
    }

    async fn get(&self, uri: &str) -> (u16, Value) {
        self.send(Method::GET, uri, true, false, String::new())
            .await
    }

    async fn post(&self, uri: &str, b: Value) -> (u16, Value) {
        self.send(Method::POST, uri, true, true, b.to_string())
            .await
    }

    async fn get_err(&self, uri: &str) -> (u16, String) {
        let (st, v) = self.get(uri).await;
        (st, code(&v))
    }

    async fn post_err(&self, uri: &str, b: Value) -> (u16, String) {
        let (st, v) = self.post(uri, b).await;
        (st, code(&v))
    }
}

fn code(v: &Value) -> String {
    assert!(v["error"]["message"].is_string(), "{v}");
    v["error"]["code"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn session_and_csrf_are_required() {
    let d = tempfile::tempdir().unwrap();
    let c = Client::new(d.path());
    for uri in [
        "/api/maintenance",
        "/api/noise",
        "/api/report",
        "/api/incident?id=nas/x&ts=1",
    ] {
        let (st, v) = c.send(Method::GET, uri, false, true, String::new()).await;
        assert_eq!((st, code(&v).as_str()), (401, "UNAUTHORIZED"), "{uri}");
    }
    let b = json!({"host": "nas", "minutes": 60}).to_string();
    for uri in ["/api/maintenance", "/api/maintenance/end"] {
        for (auth, csrf) in [(false, true), (true, false)] {
            let (st, _) = c.send(Method::POST, uri, auth, csrf, b.clone()).await;
            assert_eq!(st, 401, "{uri} auth={auth} csrf={csrf}");
        }
    }
    assert_eq!(c.get("/api/maintenance").await.1, json!([]));
}

#[tokio::test]
async fn maintenance_round_trip_and_limits() {
    let d = tempfile::tempdir().unwrap();
    let c = Client::new(d.path());
    let u = "/api/maintenance";
    for (b, st, want) in [
        (json!({"host": "nas"}), 400, "BAD_REQUEST"),
        (json!({"host": "nas", "minutes": 4}), 400, "BAD_MINUTES"),
        (json!({"host": "nas", "minutes": 10081}), 400, "BAD_MINUTES"),
        (json!({"host": "a/b", "minutes": 60}), 400, "BAD_HOST"),
        (json!({"host": "nope", "minutes": 60}), 404, "UNKNOWN_HOST"),
        (
            json!({"host": "nas", "minutes": 60, "reason": "x".repeat(201)}),
            400,
            "BAD_REASON",
        ),
        (
            json!({"host": "nas", "minutes": 60, "reason": "x".repeat(5000)}),
            413,
            "TOO_LARGE",
        ),
    ] {
        assert_eq!(c.post_err(u, b).await, (st, want.to_string()));
    }
    assert!(!d.path().join(MAINT_FILE).exists());

    let (st, m) = c
        .post(
            u,
            json!({"host": "nas", "minutes": 60, "reason": "disk swap"}),
        )
        .await;
    assert_eq!(st, 200);
    let want = json!({"host": "nas", "since": NOW, "until": NOW + H,
        "by": "Firefox on Linux", "reason": "disk swap"});
    assert_eq!(m, want);
    assert_eq!(c.get(u).await.1, json!([want]));
    let (_, snap) = c.get("/api/snapshot").await;
    let hosts = snap["hosts"].as_array().unwrap();
    let nas = hosts.iter().find(|h| h["name"] == "nas").unwrap();
    assert_eq!(nas["maintenance"], want);
    assert!(d.path().join(MAINT_FILE).exists());
    // Its alerts do not ask for action meanwhile.
    let (_, r) = c.get("/api/report").await;
    assert_eq!(r["action"], json!([]));

    let end = "/api/maintenance/end";
    assert_eq!(
        c.post(end, json!({"host": "nas"})).await,
        (200, json!({"ok": true}))
    );
    assert_eq!(
        c.post_err(end, json!({"host": "nas"})).await,
        (404, "NOT_IN_MAINTENANCE".into())
    );
    assert_eq!(
        c.post_err(end, json!({"host": "nope"})).await,
        (404, "UNKNOWN_HOST".into())
    );
}

#[tokio::test]
async fn noise_scores_and_limits() {
    let d = tempfile::tempdir().unwrap();
    let c = Client::new(d.path());
    for q in ["0", "-1", "x", ""] {
        let r = c.get_err(&format!("/api/noise?days={q}")).await;
        assert_eq!(r, (400, "BAD_DAYS".into()), "{q}");
    }
    assert_eq!(c.get("/api/noise?days=400").await.1["days"], 14);
    let (st, v) = c.get("/api/noise").await;
    assert_eq!((st, &v["days"]), (200, &json!(7)));
    let a = &v["alerts"][0];
    assert_eq!(a["id"], "nas/reach-internet");
    assert_eq!((&a["raised"], &a["shortLived"]), (&json!(4), &json!(4)));
    assert_eq!((&a["medianMs"], &a["acked"]), (&json!(MIN), &json!(0)));
    assert_eq!(a["advice"], "flapping");
    assert_eq!(a["lastTs"], NOW - 5 * H + 30 * MIN);
    // One day only: the alert raised before midnight is out.
    let (_, v) = c.get("/api/noise?days=1").await;
    let ids: Vec<&str> = v["alerts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["nas/reach-internet", "nas/units"]);
}

#[tokio::test]
async fn report_by_day_in_the_hub_zone() {
    let d = tempfile::tempdir().unwrap();
    let c = Client::new(d.path());
    for q in ["x", "2027-02-30", "../../etc"] {
        let r = c.get_err(&format!("/api/report?day={q}")).await;
        assert_eq!(r, (400, "BAD_DAY".into()), "{q}");
    }
    // No file, too old, in the future: never an empty "all quiet" report.
    for q in ["2027-01-10", "2020-01-01", "2027-01-16"] {
        let r = c.get_err(&format!("/api/report?day={q}")).await;
        assert_eq!(r, (404, "NO_DATA".into()), "{q}");
    }
    let (st, r) = c.get("/api/report?day=2027-01-15").await;
    assert_eq!(st, 200);
    assert_eq!(r["day"], "2027-01-15");
    let recovered = r["recovered"].as_array().unwrap();
    assert_eq!(recovered.len(), 2);
    assert_eq!(recovered[0]["id"], "pi/reach-internet");
    assert_eq!(recovered[0]["activeMs"], 10 * MIN);
    assert_eq!(recovered[1]["times"], 4);
    assert_eq!(r["action"][0]["id"], "nas/units");
    assert_eq!(r["action"][0]["since"], NOW);
    assert_eq!(r["quiet"], json!(["calm"]));
    assert_eq!(c.get("/api/report").await.1, r);

    let (_, r) = c.get("/api/report?day=2027-01-14").await;
    assert_eq!(r["broke"][0]["id"], "pi/reach-internet");
    assert_eq!((&r["recovered"], &r["action"]), (&json!([]), &json!([])));
}

#[test]
fn an_outage_across_midnight_keeps_what_happened_the_day_before() {
    let d = tempfile::tempdir().unwrap();
    let mut log = JsonlEventLog::new(d.path().to_path_buf()).unwrap();
    // Midnight of the hub's zone. `pi` came back before it, `nas` an hour after it.
    let day = NOW - 15 * H;
    let since = day - 30 * MIN;
    for (kind, at, missing) in [
        (TransitionKind::Raised, since, "nas,pi"),
        (TransitionKind::Updated, day - 10 * MIN, "nas"),
        (TransitionKind::Updated, day + 20 * MIN, "nas,pi"),
        (TransitionKind::Cleared, day + H, "nas,pi"),
    ] {
        let seen = format!("{},{}", since - MIN, since - MIN);
        let params = [
            ("hosts", "nas,pi"),
            ("last_seen", &seen),
            ("missing", missing),
        ];
        let alert = Alert {
            id: "hub/outage".into(),
            sev: Severity::Crit,
            host: "hub".into(),
            code: "hub.link".into(),
            params: params.map(|(k, v)| (k.into(), v.into())).into(),
            since,
            ..Default::default()
        };
        let t = Transition {
            kind,
            alert,
            prev: None,
        };
        log_event(&mut log, &transition_event(&t, at, &tz()));
    }
    let h = History::new(log.day_reader(), tz());
    let down = |day: &str| {
        let r = h.report(day, &Default::default(), NOW).unwrap().unwrap();
        let ms: Vec<_> = r
            .hosts
            .iter()
            .map(|h| (h.host.clone(), h.down_ms))
            .collect();
        (ms, r.broke.len(), r.recovered.len())
    };
    let row = |h: &str, ms| (h.to_string(), ms);
    assert_eq!(
        down("2027-01-15"),
        (
            vec![row("hub", 0), row("nas", H), row("pi", 40 * MIN)],
            0,
            1
        )
    );
    assert_eq!(
        down("2027-01-14"),
        (
            vec![row("hub", 0), row("nas", 31 * MIN), row("pi", 21 * MIN)],
            1,
            0
        )
    );
}

#[tokio::test]
async fn incident_timeline() {
    let d = tempfile::tempdir().unwrap();
    let c = Client::new(d.path());
    let ts = NOW - 5 * H;
    for (q, st, want) in [
        ("ts=1", 400, "BAD_ID"),
        ("id=nas/x&ts=", 400, "BAD_TS"),
        ("id=nas/x&ts=-4", 400, "BAD_TS"),
        ("id=nas/x%0A&ts=5", 400, "BAD_ID"),
        ("id=nas/reach-internet&ts=5", 404, "ALERT_NOT_FOUND"),
        (
            "id=nas/reach-internet&ts=9223372036854775807",
            404,
            "ALERT_NOT_FOUND",
        ),
    ] {
        let r = c.get_err(&format!("/api/incident?{q}")).await;
        assert_eq!(r, (st, want.to_string()), "{q}");
    }
    let (st, v) = c
        .get(&format!("/api/incident?id=nas/reach-internet&ts={ts}"))
        .await;
    assert_eq!(st, 200);
    assert_eq!(v["alert"]["cleared"], ts + MIN);
    assert_eq!(
        (&v["from"], &v["to"]),
        (&json!(ts - 10 * MIN), &json!(ts + 6 * MIN))
    );
    let got: Vec<(&str, &str)> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| (i["kind"].as_str().unwrap(), i["code"].as_str().unwrap()))
        .collect();
    assert_eq!(
        got,
        [
            ("event", "link.down"),
            ("alert", "alert.raised"),
            ("alert", "alert.cleared")
        ]
    );
    assert_eq!(v["truncated"], false);
    assert_eq!(v["items"][2]["params"]["active_ms"], MIN.to_string());
    // Without ts: the newest occurrence; an active alert has its ack.
    let (_, v) = c.get("/api/incident?id=nas/reach-internet").await;
    assert_eq!(v["alert"]["since"], NOW - 5 * H + 30 * MIN);
    let b = json!({"id": "nas/units", "mode": "ack"});
    assert_eq!(c.post("/api/alerts/ack", b).await.0, 200);
    let (_, v) = c.get("/api/incident?id=nas/units").await;
    assert_eq!(
        (&v["alert"]["active"], &v["alert"]["ack"]["mode"]),
        (&json!(true), &json!("ack"))
    );
    assert_eq!(
        c.get_err("/api/incident?id=nas/nope").await,
        (404, "ALERT_NOT_FOUND".into())
    );
    // Across midnight, asked by its clear time.
    let ts = NOW - 15 * H + 5 * MIN;
    let (_, v) = c
        .get(&format!("/api/incident?id=pi/reach-internet&ts={ts}"))
        .await;
    assert_eq!(v["items"].as_array().unwrap().len(), 2);
}
