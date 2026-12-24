#![cfg_attr(not(unix), allow(unused_imports))]
use noc_agent::collect::inv::docker_events::{
    DockerEvent, Tracker, events_path, follow, parse_event, url_encode,
};
use noc_domain::event::Event;
use noc_domain::fold::Folder;
use noc_domain::severity::{Category, Severity};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const T0: i64 = 1_763_380_000_000;

fn lines() -> Vec<String> {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/inv/docker/events.jsonl",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
    .lines()
    .map(str::to_owned)
    .collect()
}

fn events() -> Vec<DockerEvent> {
    lines().iter().filter_map(|l| parse_event(l)).collect()
}

/// Every fixture event through one tracker: (index in `events()`, agent event).
fn tracked() -> Vec<(usize, Event)> {
    let mut t = Tracker::default();
    events()
        .iter()
        .enumerate()
        .filter_map(|(i, e)| t.on_event(e).map(|ev| (i, ev)))
        .collect()
}

fn p<'a>(ev: &'a Event, k: &str) -> &'a str {
    ev.params.get(k).map(String::as_str).unwrap_or("")
}

#[test]
fn parse_legacy_and_current_shapes() {
    let ls = lines();
    let a = parse_event(&ls[0]).unwrap();
    assert_eq!(a.action, "start");
    assert_eq!(a.name, "api-1");
    assert_eq!(a.image, "example/api-1:1");
    assert_eq!(a.ts, T0);
    assert_eq!(a.exit_code, None);
    assert_eq!(a.id.len(), 64);
    let d = parse_event(&ls[1]).unwrap();
    assert_eq!(d.action, "die");
    assert_eq!(d.exit_code, Some(1));
    assert_eq!(d.ts, T0 + 1000);
}

#[test]
fn parse_health_slash_name_and_skips() {
    let ls = lines();
    let h = parse_event(&ls[11]).unwrap();
    assert_eq!(
        (h.action.as_str(), h.health.as_str()),
        ("health_status", "unhealthy")
    );
    let s = parse_event(&ls[14]).unwrap();
    assert_eq!(s.name, "stack_svc.1.k3x9q2w7e1r5t8y4u6i0o2p3a");
    // Network event, chunk-size line, blank line, garbage.
    assert_eq!(parse_event(&ls[15]), None);
    assert_eq!(parse_event(&ls[16]), None);
    assert_eq!(parse_event(&ls[17]), None);
    assert_eq!(parse_event("{not json"), None);
    assert_eq!(events().len(), 17);
}

#[test]
fn tracker_codes_in_order() {
    let got: Vec<(usize, String, Severity)> = tracked()
        .into_iter()
        .map(|(i, e)| (i, e.code.unwrap(), e.sev))
        .collect();
    let want: Vec<(usize, &str, Severity)> = vec![
        (0, "docker.started", Severity::Info),
        (1, "docker.died", Severity::Warn),
        (2, "docker.recovered", Severity::Notice),
        (3, "docker.died", Severity::Warn),
        (4, "docker.recovered", Severity::Notice),
        // 5 = kill: no event
        (6, "docker.stopped", Severity::Info),
        (7, "docker.stopped", Severity::Info),
        (8, "docker.oom", Severity::Crit),
        (9, "docker.died", Severity::Warn),
        // 10 = health starting: none
        (11, "docker.unhealthy", Severity::Warn),
        (12, "docker.healthy", Severity::Notice),
        // 13 = restart: none
        (14, "docker.started", Severity::Info),
        (15, "docker.died", Severity::Warn),
        (16, "docker.started", Severity::Info),
    ];
    let want: Vec<(usize, String, Severity)> = want
        .into_iter()
        .map(|(i, c, s)| (i, c.to_owned(), s))
        .collect();
    assert_eq!(got, want);
}

#[test]
fn tracker_params_and_fields() {
    let t = tracked();
    let at = |i: usize| &t.iter().find(|(j, _)| *j == i).unwrap().1;
    let died = at(1);
    assert_eq!(died.cat, Category::Docker);
    assert_eq!(p(died, "name"), "web-1");
    assert_eq!(p(died, "image"), "example/web-1:1");
    assert_eq!(p(died, "exit_code"), "1");
    assert_eq!(died.fields.get("state").unwrap(), "down");
    assert_eq!(died.ts, T0 + 1000);
    assert!(died.msg.contains("web-1") && died.msg.contains("code 1"));

    let rec = at(2);
    assert_eq!(rec.fields.get("down_ms").unwrap(), "2000");
    assert_eq!(rec.fields.get("state").unwrap(), "recovered");

    // docker stop: SIGTERM then exit 143 is a stop, not a crash.
    assert_eq!(p(at(6), "exit_code"), "143");
    assert_eq!(p(at(8), "name"), "mem-1");
    assert_eq!(at(12).fields.get("down_ms").unwrap(), "30000");
    assert_eq!(p(at(14), "name"), "stack_svc.1.k3x9q2w7e1r5t8y4u6i0o2p3a");
}

#[test]
fn healthy_without_unhealthy_is_quiet() {
    let mut t = Tracker::default();
    let e = DockerEvent {
        action: "health_status".into(),
        health: "healthy".into(),
        name: "web-1".into(),
        ts: T0,
        ..Default::default()
    };
    assert!(t.on_event(&e).is_none());
}

#[test]
fn crash_loop_folds_into_one_event_per_kind() {
    let mut t = Tracker::default();
    let mut f = Folder::new("h1".into());
    let mut ids = std::collections::BTreeMap::<String, Event>::new();
    for k in 0..10i64 {
        for (action, dt, code) in [("die", 0, Some(1)), ("start", 2000, None)] {
            let e = DockerEvent {
                action: action.into(),
                name: "web-1".into(),
                image: "example/web:1".into(),
                exit_code: code,
                ts: T0 + k * 5000 + dt,
                ..Default::default()
            };
            if let Some(ev) = t.on_event(&e) {
                let ev = f.emit(ev, e.ts);
                ids.insert(ev.id.clone(), ev);
            }
        }
    }
    assert_eq!(ids.len(), 2, "{:?}", ids.keys());
    let died = ids
        .values()
        .find(|e| e.code.as_deref() == Some("docker.died"))
        .unwrap();
    assert_eq!(died.count, 10);
    let rec = ids
        .values()
        .find(|e| e.code.as_deref() == Some("docker.recovered"))
        .unwrap();
    assert_eq!(rec.count, 10);
    assert_eq!(rec.fields.get("down_total_ms").unwrap(), "20000");
}

#[test]
fn path_is_url_encoded() {
    assert_eq!(url_encode("a b{\"c\"}"), "a%20b%7B%22c%22%7D");
    let p = events_path();
    assert!(p.starts_with("/events?filters=%7B%22type%22%3A%5B%22container%22%5D"));
    assert!(!p[1..].contains(['{', '"', '[', ' ']));
}

/// Fake daemon: answers the first connection with two events then closes, the second
/// with one more; `follow` must reconnect and deliver all three.
#[cfg(unix)]
#[tokio::test]
async fn follow_streams_and_reconnects() {
    let dir = std::env::temp_dir().join(format!("noc-dev-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("docker.sock");
    let _ = std::fs::remove_file(&sock);
    let l = tokio::net::UnixListener::bind(&sock).unwrap();
    let ls = lines();
    let bodies = [format!("{}\n{}\n", ls[1], ls[2]), format!("{}\n", ls[3])];
    let paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let pp = paths.clone();
    tokio::spawn(async move {
        for b in bodies {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            pp.lock()
                .unwrap()
                .push(req.lines().next().unwrap_or("").to_owned());
            s.write_all(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n")
                .await
                .unwrap();
            s.write_all(b.as_bytes()).await.unwrap();
        }
        // Keep the listener alive (no third answer) until the test ends.
        std::future::pending::<()>().await;
    });
    let got = Arc::new(Mutex::new(Vec::<DockerEvent>::new()));
    let g = got.clone();
    let h = tokio::spawn(follow(sock.clone(), move |e| g.lock().unwrap().push(e)));
    for _ in 0..50 {
        if got.lock().unwrap().len() >= 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    h.abort();
    let got = got.lock().unwrap().clone();
    assert_eq!(
        got.iter().map(|e| e.action.as_str()).collect::<Vec<_>>(),
        ["die", "start", "die"]
    );
    let paths = paths.lock().unwrap().clone();
    assert!(paths[0].starts_with("GET /events?filters=%7B"), "{paths:?}");
    let _ = std::fs::remove_dir_all(&dir);
}
