use axum::extract::State as AxState;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use jiff::tz::TimeZone;
use noc_agent::runtime::AgentState;
use noc_agent::sender::Sender;
use noc_domain::classify::Classifier;
use noc_domain::event::Event;
use noc_domain::model::State;
use noc_domain::severity::{Category, Severity};
use noc_proto::Ingest;
use std::sync::{Arc, Mutex};

const T0: i64 = 1_794_600_000_000;
const TOKEN: &str = "t0k3n-0123456789";

type Got = (Option<String>, Ingest);

#[derive(Clone)]
struct Hub {
    got: Arc<Mutex<Vec<Got>>>,
    status: StatusCode,
}

async fn start(status: StatusCode) -> (String, Hub) {
    let hub = Hub {
        got: Arc::default(),
        status,
    };
    let app = Router::new()
        .route(
            "/api/ingest",
            post(
                |AxState(h): AxState<Hub>, hd: HeaderMap, Json(i): Json<Ingest>| async move {
                    let auth = hd
                        .get("authorization")
                        .map(|v| v.to_str().unwrap().to_string());
                    h.got.lock().unwrap().push((auth, i));
                    h.status
                },
            ),
        )
        .with_state(hub.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (url, hub)
}

fn agent() -> Mutex<AgentState> {
    let c = Classifier::new(TimeZone::UTC, vec![]);
    Mutex::new(AgentState::new("web1".into(), c))
}

fn ev(ts: i64, count: u32, sev: Severity, msg: &str, state: Option<&str>) -> Event {
    let mut e = Event {
        ts,
        last: ts,
        count,
        cat: Category::Svc,
        sev,
        msg: msg.into(),
        ..Default::default()
    };
    if let Some(s) = state {
        e.set_field("state", s);
    }
    e
}

fn st(m: &Mutex<AgentState>) -> std::sync::MutexGuard<'_, AgentState> {
    m.lock().unwrap()
}

#[tokio::test]
async fn push_sends_recovery_and_held_quiet_later_over_http() {
    let (url, hub) = start(StatusCode::NO_CONTENT).await;
    let sender = Sender::new(&url, TOKEN).unwrap();
    let a = agent();
    {
        let mut s = st(&a);
        s.set_state(State {
            hostname: "web1".into(),
            ..Default::default()
        });
        s.emit(ev(T0, 1, Severity::Notice, "pulih", Some("pulih")));
        // a quiet event already sent once, with a repeat now waiting
        s.emit(ev(T0, 1, Severity::Info, "login", None));
    }
    assert!(AgentState::tick(&a, &sender, T0, None).await);
    {
        let mut s = st(&a);
        // second occurrence of the same message folds into count 2 (same id)
        s.emit(ev(T0 + 1000, 1, Severity::Info, "login", None));
    }
    assert!(AgentState::tick(&a, &sender, T0 + 2_000, None).await);
    assert!(AgentState::tick(&a, &sender, T0 + 30_000, None).await);

    let got = hub.got.lock().unwrap();
    assert_eq!(got.len(), 3);
    for (auth, i) in got.iter() {
        assert_eq!(auth.as_deref(), Some("Bearer t0k3n-0123456789"));
        assert_eq!(i.host, "web1");
    }
    let msgs = |i: &Ingest| i.events.iter().map(|e| e.msg.clone()).collect::<Vec<_>>();
    assert_eq!(msgs(&got[0].1), ["pulih", "login"]);
    assert!(got[0].1.state.is_some());
    assert!(got[1].1.events.is_empty(), "quiet repeat held");
    assert!(got[1].1.state.is_none(), "state unchanged, gated");
    assert_eq!(msgs(&got[2].1), ["login"]);
    assert_eq!(got[2].1.events[0].count, 2);
}

#[tokio::test]
async fn non_204_keeps_queue() {
    let (url, hub) = start(StatusCode::INTERNAL_SERVER_ERROR).await;
    let sender = Sender::new(&url, TOKEN).unwrap();
    let a = agent();
    st(&a).emit(ev(T0, 1, Severity::Warn, "boom", None));
    assert!(!AgentState::tick(&a, &sender, T0, None).await);
    assert_eq!(st(&a).queue_len(), 1);
    assert_eq!(hub.got.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn supervisor_names_the_task_that_panicked() {
    use noc_agent::runtime::Tasks;
    let mut t = Tasks::default();
    t.spawn("steady", std::future::pending());
    t.spawn("journal", async { panic!("boom") });
    let (name, how) = t.first_exit().await;
    assert_eq!((name, how.as_str()), ("journal", "panicked"));
}

#[tokio::test]
async fn supervisor_reports_a_task_that_returns() {
    use noc_agent::runtime::Tasks;
    let mut t = Tasks::default();
    t.spawn("gpu", async {});
    assert_eq!(t.first_exit().await, ("gpu", "returned".to_string()));
}

fn svc(name: &str, active: &str, sub: &str) -> noc_domain::inv::Unit {
    noc_domain::inv::Unit {
        name: name.into(),
        active: active.into(),
        sub: sub.into(),
        ..Default::default()
    }
}

/// Polled services (launchd, Windows SCM): already failed at the first poll → silent;
/// later transitions → unit.failed / unit.recovered; a failed service that disappears
/// recovers as "removed".
#[tokio::test]
async fn polled_services_emit_transitions() {
    use noc_domain::classify::codes;
    let (url, hub) = start(StatusCode::NO_CONTENT).await;
    let sender = Sender::new(&url, TOKEN).unwrap();
    let a = agent();
    {
        let mut s = st(&a);
        s.set_state(State {
            hostname: "web1".into(),
            ..Default::default()
        });
        s.service_poll(
            &[
                svc("a", "failed", "exit-code 1"),
                svc("b", "active", "running"),
            ],
            T0,
        );
        assert_eq!(s.queue_len(), 0, "first poll is silent");
        s.service_poll(
            &[
                svc("a", "failed", "exit-code 1"),
                svc("b", "failed", "exit-code 3"),
            ],
            T0 + 60_000,
        );
        s.service_poll(&[svc("b", "active", "running")], T0 + 120_000);
    }
    assert!(AgentState::tick(&a, &sender, T0 + 121_000, None).await);
    let got = hub.got.lock().unwrap();
    let codes_seen: Vec<(String, String)> = got
        .iter()
        .flat_map(|(_, i)| i.events.iter())
        .map(|e| {
            (
                e.code.clone().unwrap_or_default(),
                e.fields.get("unit").cloned().unwrap_or_default(),
            )
        })
        .collect();
    assert!(
        codes_seen.contains(&(codes::UNIT_FAILED.into(), "b".into())),
        "{codes_seen:?}"
    );
    let recovered: Vec<&String> = codes_seen
        .iter()
        .filter(|(c, _)| c == codes::UNIT_RECOVERED)
        .map(|(_, u)| u)
        .collect();
    assert_eq!(recovered.len(), 2, "{codes_seen:?}");
}
