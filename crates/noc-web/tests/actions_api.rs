//! Host-action command channel: agent long-poll, dashboard preview/run (admin + re-auth),
//! results and the audit trail.
use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use noc_app::{Hub, HubConfig};
use noc_domain::action::{Backend, Bins, Group, HostCtx, IfaceInfo};
use noc_store_jsonl::{JsonAlertStore, JsonlEventLog};
use noc_web::auth::Auth;
use noc_web::{SseBus, WebConfig, router};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tower::ServiceExt;

const TOKEN: &str = "tok-example-0123456789";
const NOW_MS: i64 = 1_800_000_000_000;
const PW: &str = "correct horse battery";

struct T {
    app: Router,
    hub: Arc<Mutex<Hub>>,
    cookie: String,
    agents: Arc<noc_web::agents::Registry>,
    _dir: tempfile::TempDir,
}

fn setup(poll_wait: Duration) -> T {
    setup_at(poll_wait, "192.0.2.5:1")
}

fn setup_at(poll_wait: Duration, peer: &str) -> T {
    let dir = tempfile::tempdir().unwrap();
    let dl = dir.path().join("dl");
    std::fs::create_dir(&dl).unwrap();
    let bus = Arc::new(SseBus::new());
    let hub = Hub::new(
        HubConfig {
            ignore_units: Default::default(),
            tz: jiff::tz::TimeZone::UTC,
            hostname: "hub".into(),
            version: "t".into(),
            build: "bbbbbbbbbbbb".into(),
            built: 2_000,
        },
        Box::new(JsonlEventLog::new(dir.path().to_path_buf()).unwrap()),
        Box::new(JsonAlertStore::new(dir.path().to_path_buf())),
        bus.clone(),
    );
    let auth = Arc::new(Auth::open(dir.path(), None).unwrap());
    auth.setup(&auth.setup_code().unwrap(), PW, Some("123456"), NOW_MS)
        .unwrap();
    let tok = auth
        .sessions()
        .create("Firefox on Linux", "192.0.2.5", NOW_MS)
        .unwrap();
    let agents = Arc::new(noc_web::agents::Registry::memory());
    let cfg = Arc::new(WebConfig {
        allow: vec![
            "192.0.2.0/24".parse().unwrap(),
            "10.0.0.0/8".parse().unwrap(),
        ],
        agent_token: TOKEN.into(),
        agents: agents.clone(),
        agent_binary: None,
        dl_dir: Some(dl),
        site_dir: None,
        auth,
        login_fail_delay: Duration::ZERO,
        actions: Arc::new(noc_web::actions::Actions::new(poll_wait)),
    });
    let hub = Arc::new(Mutex::new(hub));
    let app = router(hub.clone(), bus, cfg, Arc::new(|| NOW_MS))
        .layer(MockConnectInfo(peer.parse::<SocketAddr>().unwrap()));
    T {
        app,
        hub,
        cookie: format!("noc_session={tok}"),
        agents,
        _dir: dir,
    }
}

fn ctx() -> HostCtx {
    HostCtx {
        os: "linux".into(),
        supported: true,
        groups: vec![Group::Firewall],
        backend: Backend::Ufw,
        fw_active: true,
        ifaces: vec![IfaceInfo {
            name: "eth0".into(),
            v4: vec!["192.0.2.10/24".into()],
            up: true,
        }],
        uplink: "eth0".into(),
        ssh_ports: vec![22],
        hub_port: 5195,
        bins: Bins {
            ufw: "/usr/sbin/ufw".into(),
            nft: "/usr/sbin/nft".into(),
            ..Default::default()
        },
        dir: "/etc/noc/actions".into(),
        ..Default::default()
    }
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let r = app.clone().oneshot(req).await.unwrap();
    let st = r.status();
    let b = r.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

fn agent_post(path: &str, tok: &str, body: Value) -> Request<Body> {
    Request::post(path)
        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn poll_req(host: &str, tok: &str) -> Request<Body> {
    agent_post(
        "/api/agent/actions/poll",
        tok,
        json!({ "host": host, "ctx": ctx() }),
    )
}

fn admin_post(t: &T, path: &str, body: Value, csrf: bool) -> Request<Body> {
    let mut r = Request::post(path)
        .header(header::COOKIE, &t.cookie)
        .header(header::CONTENT_TYPE, "application/json");
    if csrf {
        r = r.header("x-noc-csrf", "1");
    }
    r.body(Body::from(body.to_string())).unwrap()
}

fn allow_ssh() -> Value {
    json!({ "kind": "fw_add", "rule": { "verdict": "allow", "proto": "tcp", "ports": "22" } })
}

async fn connect(t: &T) {
    let (st, _) = send(&t.app, poll_req("pi", TOKEN)).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
}

fn event_codes(t: &T) -> Vec<(String, String)> {
    t.hub
        .lock()
        .unwrap()
        .events()
        .iter()
        .filter_map(|e| Some((e.code.clone()?, e.host.clone())))
        .filter(|(c, _)| c.starts_with("action."))
        .collect()
}

#[tokio::test]
async fn agent_auth_and_empty_poll() {
    let t = setup(Duration::from_millis(150));
    let (st, _) = send(&t.app, poll_req("pi", "wrong-token-0123456789")).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // A per-host token only polls for its own host.
    let (j, _) = t.agents.create_enroll(NOW_MS).unwrap();
    let own = t.agents.enroll(&j, "nas", NOW_MS).unwrap().unwrap();
    let (st, _) = send(&t.app, poll_req("pi", &own)).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let started = Instant::now();
    let (st, _) = send(&t.app, poll_req("nas", &own)).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert!(started.elapsed() >= Duration::from_millis(140), "held open");
    // The dashboard now sees the host's context.
    let (st, v) = send(
        &t.app,
        Request::get("/api/actions")
            .header(header::COOKIE, &t.cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["hosts"][0]["name"], "nas");
    assert_eq!(v["hosts"][0]["connected"], true);
    assert_eq!(v["hosts"][0]["ctx"]["groups"][0], "firewall");
    assert_eq!(v["unlocked"], false);
    let (st, _) = send(
        &t.app,
        Request::get("/api/actions").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn preview_is_admin_only_and_explains_refusals() {
    let t = setup(Duration::from_millis(50));
    let body = json!({ "host": "pi", "action": allow_ssh() });
    let (st, v) = send(
        &t.app,
        admin_post(&t, "/api/actions/preview", body.clone(), true),
    )
    .await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("not_connected"))
    );
    connect(&t).await;
    let (st, _) = send(
        &t.app,
        admin_post(&t, "/api/actions/preview", body.clone(), false),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "CSRF header required");
    let (st, v) = send(&t.app, admin_post(&t, "/api/actions/preview", body, true)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["summary"], "Allow SSH (22/tcp) from anywhere");
    assert_eq!(
        v["steps"][0]["argv"],
        json!(["/usr/sbin/ufw", "allow", "22/tcp"])
    );
    assert_eq!(v["undo"]["kind"], "fw_delete");
    // Lockout: default deny is on and SSH is not allowed → enabling... here: deleting is
    // impossible (no rule), and blocking SSH from anywhere is refused.
    let deny = json!({ "host": "pi", "action": { "kind": "fw_add", "rule": { "verdict": "deny", "proto": "tcp", "ports": "22" } } });
    let (st, v) = send(&t.app, admin_post(&t, "/api/actions/preview", deny, true)).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(v["msg"]["code"], "deny_ssh");
    // Sharing is not enabled on this agent.
    let share = json!({ "host": "pi", "action": { "kind": "share_off" } });
    let (_, v) = send(&t.app, admin_post(&t, "/api/actions/preview", share, true)).await;
    assert_eq!(v["msg"]["code"], "group_off");
    // Shell-ish input never parses.
    let bad = json!({ "host": "pi", "action": { "kind": "fw_add", "rule": { "verdict": "allow", "ports": "22 && id" } } });
    let (st, _) = send(&t.app, admin_post(&t, "/api/actions/preview", bad, true)).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn run_needs_password_then_job_flows_to_agent_and_back() {
    let t = setup(Duration::from_millis(50));
    connect(&t).await;
    let (_, plan) = send(
        &t.app,
        admin_post(
            &t,
            "/api/actions/preview",
            json!({ "host": "pi", "action": allow_ssh() }),
            true,
        ),
    )
    .await;
    let fp = plan["fingerprint"].as_str().unwrap().to_string();
    let run = |pw: Option<&str>, fp: &str| {
        let mut b = json!({ "host": "pi", "action": allow_ssh(), "fingerprint": fp });
        if let Some(p) = pw {
            b["password"] = json!(p);
        }
        admin_post(&t, "/api/actions/run", b, true)
    };
    let (st, v) = send(&t.app, run(None, &fp)).await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("invalid"))
    );
    let (st, v) = send(&t.app, run(Some("wrong password!"), &fp)).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
    let (st, v) = send(&t.app, run(Some(PW), "0000000000000000")).await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("changed"))
    );
    let (st, job) = send(&t.app, run(Some(PW), &fp)).await;
    assert_eq!(st, StatusCode::OK, "{job}");
    assert_eq!(job["state"], "pending");
    assert_eq!(job["by"], "Firefox on Linux");
    let id = job["id"].as_str().unwrap().to_string();

    // The agent picks it up with the confirmed fingerprint.
    let (st, j) = send(&t.app, poll_req("pi", TOKEN)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        (j["id"].as_str(), j["fingerprint"].as_str()),
        (Some(id.as_str()), Some(fp.as_str()))
    );
    assert_eq!(j["action"], allow_ssh());
    let rep = |state: &str| {
        agent_post(
            "/api/agent/actions/result",
            TOKEN,
            json!({ "host": "pi", "id": id, "state": state, "output": "Rule added" }),
        )
    };
    assert_eq!(send(&t.app, rep("applied")).await.0, StatusCode::NO_CONTENT);
    assert_eq!(send(&t.app, rep("done")).await.0, StatusCode::NO_CONTENT);
    assert_eq!(
        send(&t.app, rep("rolled_back")).await.0,
        StatusCode::CONFLICT,
        "final is final"
    );
    let other = agent_post(
        "/api/agent/actions/result",
        TOKEN,
        json!({ "host": "nas", "id": id, "state": "done" }),
    );
    assert_eq!(
        send(&t.app, other).await.0,
        StatusCode::NOT_FOUND,
        "job of another host"
    );

    // Unlocked for 10 minutes: no password needed for the next one.
    let (_, v) = send(
        &t.app,
        Request::get("/api/actions")
            .header(header::COOKIE, &t.cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(v["unlocked"], true);
    assert_eq!(v["jobs"][0]["state"], "done");
    assert_eq!(v["jobs"][0]["output"], "Rule added");
    let (st, _) = send(&t.app, run(None, &fp)).await;
    assert_eq!(st, StatusCode::OK);

    // Audit trail on the target host, plus the failed re-auth on the hub.
    let ev = event_codes(&t);
    assert!(
        ev.contains(&("action.requested".into(), "pi".into())),
        "{ev:?}"
    );
    assert!(ev.contains(&("action.done".into(), "pi".into())), "{ev:?}");
    let hub = t.hub.lock().unwrap();
    let done = hub
        .events()
        .iter()
        .find(|e| e.code.as_deref() == Some("action.done"))
        .unwrap();
    assert_eq!(done.params["summary"], "Allow SSH (22/tcp) from anywhere");
    assert_eq!(
        serde_json::from_str::<Value>(&done.params["action"]).unwrap(),
        allow_ssh()
    );
    assert_eq!(done.params["by"], "Firefox on Linux");
    assert_eq!(done.params["output"], "Rule added");
    assert!(
        hub.events()
            .iter()
            .any(|e| e.code.as_deref() == Some("auth.login_failed"))
    );
}

#[tokio::test]
async fn poll_wakes_up_when_a_job_is_queued() {
    // A private peer may use the PIN instead of the password.
    let t = setup_at(Duration::from_secs(10), "10.0.0.5:1");
    let app = t.app.clone();
    let poller = tokio::spawn(async move { send(&app, poll_req("pi", TOKEN)).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (_, plan) = send(
        &t.app,
        admin_post(
            &t,
            "/api/actions/preview",
            json!({ "host": "pi", "action": allow_ssh() }),
            true,
        ),
    )
    .await;
    let started = Instant::now();
    let body = json!({ "host": "pi", "action": allow_ssh(), "fingerprint": plan["fingerprint"], "pin": "123456" });
    let (st, job) = send(&t.app, admin_post(&t, "/api/actions/run", body, true)).await;
    assert_eq!(st, StatusCode::OK, "PIN works from a nearby address: {job}");
    let (st, j) = tokio::time::timeout(Duration::from_secs(3), poller)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(st, StatusCode::OK);
    assert_eq!(j["id"], job["id"]);
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn unanswered_jobs_expire() {
    use noc_domain::action::{Action, Plan};
    use noc_web::actions::{Actions, PENDING_TTL_MS, RUNNING_TTL_MS};
    let a = Actions::new(Duration::from_millis(1));
    a.enqueue("pi", Action::FwEnable, Plan::default(), "d", "ip", 0);
    let j2 = a.enqueue("pi", Action::FwDisable, Plan::default(), "d", "ip", 0);
    const { assert!(RUNNING_TTL_MS < PENDING_TTL_MS) };
    let taken = a.take("pi", 10).unwrap();
    assert_ne!(taken.id, j2.id, "oldest first");
    assert!(a.expire(10 + RUNNING_TTL_MS).is_empty());
    let lost = a.expire(10 + RUNNING_TTL_MS + 1);
    assert_eq!(lost.len(), 1);
    assert_eq!(lost[0].id, taken.id);
    assert_eq!(lost[0].msg.as_ref().unwrap().code, "no_answer");
    let lost = a.expire(PENDING_TTL_MS + 1);
    assert_eq!(lost.len(), 1);
    assert_eq!(lost[0].id, j2.id);
    assert_eq!(lost[0].msg.as_ref().unwrap().code, "not_picked_up");
}

/// Put a release for linux-amd64 in the download folder.
fn release(t: &T, build: &str, built: i64) {
    use noc_proto::release::Manifest;
    let m = Manifest {
        version: "2.0.0".into(),
        build: build.into(),
        built,
        os: "linux".into(),
        arch: "amd64".into(),
        size: 3,
        sha256: "ab".repeat(32),
        key: "0123456789abcdef".into(),
    };
    let dl = t._dir.path().join("dl");
    std::fs::write(dl.join("noc-linux-amd64"), "bin").unwrap();
    std::fs::write(dl.join("noc-linux-amd64.sig"), m.render(&"00".repeat(64))).unwrap();
}

async fn poll_update(t: &T, tok: &str, update: Value) -> (StatusCode, Value) {
    let mut c = serde_json::to_value(ctx()).unwrap();
    c["update"] = update;
    let body = json!({ "host": "pi", "agentVer": "2.0.0", "proto": 1, "ctx": c });
    send(&t.app, agent_post("/api/agent/actions/poll", tok, body)).await
}

async fn agents_row(t: &T) -> Value {
    let req = Request::get("/api/agents")
        .header(header::COOKIE, &t.cookie)
        .body(Body::empty())
        .unwrap();
    let (st, v) = send(&t.app, req).await;
    assert_eq!(st, StatusCode::OK);
    let find = |k: &str| {
        let l = v[k].as_array().unwrap();
        l.iter().find(|r| r["host"] == "pi").cloned()
    };
    let (row, host) = (find("agents").unwrap(), find("hosts").unwrap());
    assert_eq!(row["canUpdate"], host["canUpdate"]);
    row
}

#[tokio::test]
async fn agent_update_flows_from_dashboard_to_host_events() {
    let t = setup(Duration::from_millis(20));
    let (join, _) = t.agents.create_enroll(NOW_MS).unwrap();
    let tok = t.agents.enroll(&join, "pi", NOW_MS).unwrap().unwrap();
    let ingest = json!({ "host": "pi", "events": [],
        "state": { "host": "pi", "agentBuild": "aaaaaaaaaaaa", "agentBuilt": 1_000 } });
    let (st, v) = send(&t.app, agent_post("/api/ingest", &tok, ingest)).await;
    assert!(st.is_success(), "{v}");
    let up = |pw: Option<&str>, csrf: bool| {
        let mut b = json!({ "host": "pi" });
        if let Some(p) = pw {
            b["password"] = json!(p);
        }
        admin_post(&t, "/api/agents/update", b, csrf)
    };

    let r = agents_row(&t).await;
    assert_eq!(
        (r["build"].as_str(), r["built"].as_i64()),
        (Some("aaaaaaaaaaaa"), Some(1_000))
    );
    assert_eq!(
        (r["status"].as_str(), r["canUpdate"].as_bool()),
        (Some("old"), Some(false))
    );
    assert_eq!(r["updateReason"]["code"], "not_connected");

    let ready = json!({ "enabled": true, "ready": true, "os": "linux", "arch": "amd64",
        "build": "aaaaaaaaaaaa", "built": 1_000, "keys": ["0123456789abcdef"] });
    poll_update(
        &t,
        &tok,
        json!({ "enabled": false, "ready": false,
        "reason": { "code": "not_enabled", "msg": "off here" } }),
    )
    .await;
    let (st, v) = send(&t.app, up(Some(PW), true)).await;
    assert_eq!(
        (st, v["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("NOT_ENABLED"))
    );
    poll_update(&t, &tok, ready.clone()).await;
    assert_eq!(agents_row(&t).await["updateReason"]["code"], "no_release");
    release(&t, "bbbbbbbbbbbb", 2_000);
    let r = agents_row(&t).await;
    assert_eq!(
        (r["canUpdate"].as_bool(), r["updateTo"].as_str()),
        (Some(true), Some("bbbbbbbbbbbb"))
    );

    // Same gate as an action run: session, CSRF header, password.
    let anon = Request::post("/api/agents/update")
        .header("content-type", "application/json")
        .header("x-noc-csrf", "1")
        .body(Body::from(r#"{"host":"pi"}"#))
        .unwrap();
    assert_eq!(send(&t.app, anon).await.0, StatusCode::UNAUTHORIZED);
    assert!(send(&t.app, up(Some(PW), false)).await.0.is_client_error());
    assert_eq!(send(&t.app, up(None, true)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        send(&t.app, up(Some("wrong password!"), true)).await.0,
        StatusCode::FORBIDDEN
    );
    let (st, v) = send(&t.app, up(Some(PW), true)).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let id = v["job"]["id"].as_str().unwrap().to_string();
    let (st, v) = send(&t.app, up(None, true)).await;
    assert_eq!(
        (st, v["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("UPDATE_RUNNING"))
    );

    let (st, j) = poll_update(&t, &tok, ready).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        j["action"],
        json!({ "kind": "agent_update", "build": "bbbbbbbbbbbb", "built": 2_000 })
    );
    let rep = |state: &str, msg: &str| {
        let b =
            json!({ "host": "pi", "id": id, "state": state, "msg": { "code": "x", "msg": msg } });
        agent_post("/api/agent/actions/result", &tok, b)
    };
    for (s, m) in [
        ("running", "downloading it"),
        ("running", "trying it"),
        ("rolled_back", "it crashed"),
    ] {
        assert_eq!(send(&t.app, rep(s, m)).await.0, StatusCode::NO_CONTENT);
    }
    let snap = serde_json::to_string(&t.hub.lock().unwrap().snapshot(NOW_MS)).unwrap();
    for want in [
        "downloading it",
        "trying it",
        "it crashed",
        "action.progress",
        "action.rolled_back",
    ] {
        assert!(snap.contains(want), "{want} not on the host's timeline");
    }
}
