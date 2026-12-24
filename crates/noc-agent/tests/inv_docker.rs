#![cfg_attr(not(unix), allow(unused_imports))]
use noc_agent::collect::inv::Outcome;
use noc_agent::collect::inv::docker::{
    CpuSample, Docker, apply_inspect, cpu_percent, health_from_status, mem_used, parse_http,
    parse_list, parse_stats, ts_ms,
};
use noc_domain::inv::Container;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn dir() -> String {
    format!("{}/tests/fixtures/inv/docker", env!("CARGO_MANIFEST_DIR"))
}

fn fx(n: &str) -> String {
    std::fs::read_to_string(format!("{}/{n}", dir())).unwrap()
}

fn list() -> Vec<Container> {
    parse_list(&fx("list.json")).unwrap()
}

fn by<'a>(l: &'a [Container], name: &str) -> &'a Container {
    l.iter().find(|c| c.name == name).unwrap()
}

#[test]
fn list_sorted_by_name_with_short_ids() {
    let l = list();
    let names: Vec<&str> = l.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "app-starting",
            "db_postgres.1.abcdefghijklmnopqrstuvwxy",
            "flaky",
            "jellyfin",
            "uptime-kuma",
            "worker"
        ]
    );
    let k = by(&l, "uptime-kuma");
    assert_eq!(k.id, "1111aaaa0001");
    assert_eq!(k.image, "louislam/uptime-kuma:1");
    assert_eq!(k.state, "running");
    assert_eq!(k.status, "Up 4 hours (healthy)");
    assert!(l.iter().all(|c| c.cpu < 0.0));
}

#[test]
fn health_from_status_text() {
    let l = list();
    assert_eq!(by(&l, "uptime-kuma").health, "healthy");
    assert_eq!(by(&l, "jellyfin").health, "unhealthy");
    assert_eq!(by(&l, "app-starting").health, "starting");
    assert_eq!(by(&l, "worker").health, "");
    assert_eq!(by(&l, "flaky").health, "");
    assert_eq!(health_from_status("Up 2 minutes"), "");
}

#[test]
fn ports_published_unpublished_and_v6_dupes() {
    let l = list();
    assert_eq!(by(&l, "uptime-kuma").ports, vec!["0.0.0.0:3001->3001/tcp"]);
    assert_eq!(
        by(&l, "db_postgres.1.abcdefghijklmnopqrstuvwxy").ports,
        vec!["5432/tcp"]
    );
    assert_eq!(
        by(&l, "jellyfin").ports,
        vec![
            "[::]:1900->1900/udp",
            "192.0.2.10:8096->8096/tcp",
            "127.0.0.1:8920->8920/tcp"
        ]
    );
    assert!(by(&l, "worker").ports.is_empty());
    assert!(by(&l, "app-starting").ports.is_empty());
}

#[test]
fn group_from_compose_or_swarm_labels() {
    let l = list();
    assert_eq!(by(&l, "uptime-kuma").group, "monitoring");
    assert_eq!(
        by(&l, "db_postgres.1.abcdefghijklmnopqrstuvwxy").group,
        "db_postgres"
    );
    assert_eq!(by(&l, "worker").group, "jobs");
    assert_eq!(by(&l, "flaky").group, "");
    assert_eq!(by(&l, "jellyfin").group, "");
    assert_eq!(by(&l, "app-starting").group, "");
}

#[test]
fn bad_list_is_error() {
    assert!(parse_list("{\"message\":\"nope\"}").is_err());
    assert!(parse_list("not json").is_err());
    assert!(parse_list("[]").unwrap().is_empty());
}

#[test]
fn inspect_exited_oom() {
    let mut l = list();
    let w = l.iter_mut().find(|c| c.name == "worker").unwrap();
    apply_inspect(w, &fx("inspect-worker.json")).unwrap();
    assert!(w.oom_killed);
    assert_eq!(w.exit_code, 137);
    assert_eq!(w.restarts, 1);
    assert_eq!(w.mem_limit, 268_435_456);
    assert_eq!(w.started, ts_ms("2026-11-12T06:00:00.5Z"));
    assert_eq!(w.finished % 1000, 123);
    assert!(w.finished > w.started);
}

#[test]
fn inspect_running_zero_finish_and_health() {
    let mut l = list();
    let k = l.iter_mut().find(|c| c.name == "uptime-kuma").unwrap();
    apply_inspect(k, &fx("inspect-uptime-kuma.json")).unwrap();
    // Running: the FinishedAt of a previous run is ignored.
    assert_eq!(k.finished, 0);
    assert_eq!(k.started, 1_794_616_426_559);
    assert_eq!(k.mem_limit, 0);
    assert_eq!(k.health, "healthy");

    let p = l
        .iter_mut()
        .find(|c| c.name.starts_with("db_postgres"))
        .unwrap();
    apply_inspect(p, &fx("inspect-postgres.json")).unwrap();
    assert_eq!(p.restarts, 2);
    assert_eq!(p.finished, 0);
    assert_eq!(p.mem_limit, 536_870_912);
    assert_eq!(p.health, "");
}

#[test]
fn inspect_restarting() {
    let mut l = list();
    let f = l.iter_mut().find(|c| c.name == "flaky").unwrap();
    apply_inspect(f, &fx("inspect-flaky.json")).unwrap();
    assert_eq!(f.state, "restarting");
    assert_eq!(f.restarts, 17);
    assert_eq!(f.exit_code, 1);
    assert!(!f.oom_killed);
    assert_eq!(f.finished - f.started, 5_750);
}

#[test]
fn timestamps() {
    assert_eq!(ts_ms("0001-01-01T00:00:00Z"), 0);
    assert_eq!(ts_ms(""), 0);
    assert_eq!(ts_ms("garbage"), 0);
    assert_eq!(ts_ms("1970-01-01T00:00:01.999999999Z"), 1_999);
    assert_eq!(ts_ms("2026-11-14T00:33:46.559047146Z"), 1_794_616_426_559);
}

#[test]
fn chunked_http_body() {
    let raw = std::fs::read(format!("{}/chunked.http", dir())).unwrap();
    let (code, body) = parse_http(&raw).unwrap();
    assert_eq!(code, 200);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["a"][2], 3);
    assert_eq!(v["b"], "ok");
}

#[test]
fn plain_http_status_and_length() {
    let (code, body) =
        parse_http(b"HTTP/1.0 404 Not Found\r\nContent-Length: 2\r\n\r\n{}trailing").unwrap();
    assert_eq!(code, 404);
    assert_eq!(body, b"{}");
    let (code, body) = parse_http(b"HTTP/1.1 200 OK\r\n\r\n[1]").unwrap();
    assert_eq!((code, body.as_slice()), (200, b"[1]".as_slice()));
    assert!(parse_http(b"HTTP/1.0 200 OK\r\n").is_err());
    assert!(parse_http(b"SSH-2.0 hi\r\n\r\n").is_err());
    assert!(parse_http(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n").is_err());
}

#[test]
fn stats_cgroup_v2() {
    let s = parse_stats(&fx("stats-v2.json")).unwrap();
    assert_eq!(s.mem, 106_688_512 - 6_918_144);
    assert_eq!(s.limit, 33_514_135_552);
    assert_eq!(
        s.cpu,
        Some(CpuSample {
            total: 100_000_000_000,
            system: 5_000_000_000_000_000,
            cpus: 12
        })
    );
}

#[test]
fn stats_cgroup_v1() {
    let s = parse_stats(&fx("stats-v1.json")).unwrap();
    // total_inactive_file wins over cache.
    assert_eq!(s.mem, 209_715_200 - 41_943_040);
    assert_eq!(s.cpu.unwrap().cpus, 4);
    let v: serde_json::Value = serde_json::from_str(&fx("stats-v1-cache.json")).unwrap();
    assert_eq!(mem_used(&v), 209_715_200 - 52_428_800);
    // No system_cpu_usage: no CPU sample.
    assert_eq!(parse_stats(&fx("stats-v1-cache.json")).unwrap().cpu, None);
}

#[test]
fn cpu_percent_like_docker_cli() {
    let a = parse_stats(&fx("stats-v2.json")).unwrap().cpu.unwrap();
    let b = parse_stats(&fx("stats-v2-b.json")).unwrap().cpu.unwrap();
    // Δcpu 3e9 / Δsystem 3.6e11 * 12 cpus * 100 = 10 %.
    assert!((cpu_percent(&a, &b) - 10.0).abs() < 1e-9);
    assert_eq!(cpu_percent(&a, &a), 0.0);
    assert_eq!(cpu_percent(&b, &a), 0.0);
}

#[cfg(unix)]
/// Fake Docker daemon on a unix socket serving the fixtures. Stats responses are chunked;
/// the first list run gets `stats-v2.json`, later runs `stats-v2-b.json`.
async fn fake_daemon(sock: PathBuf) {
    let _ = std::fs::remove_file(&sock);
    let l = tokio::net::UnixListener::bind(&sock).unwrap();
    let runs = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let runs = runs.clone();
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut buf).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    req.extend_from_slice(&buf[..n]);
                }
                let req = String::from_utf8_lossy(&req).into_owned();
                let line = req.lines().next().unwrap();
                assert!(line.starts_with("GET "), "only GET: {line}");
                let path = line.split(' ').nth(1).unwrap();
                let names = [
                    ("1111aaaa0001", "uptime-kuma"),
                    ("2222bbbb0002", "postgres"),
                    ("3333cccc0003", "jellyfin"),
                    ("4444dddd0004", "worker"),
                    ("5555eeee0005", "flaky"),
                    ("6666ffff0006", "app-starting"),
                ];
                let resp = if path == "/containers/json?all=1" {
                    runs.fetch_add(1, Ordering::SeqCst);
                    let b = fx("list.json");
                    format!(
                        "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}",
                        b.len()
                    )
                } else if let Some(rest) = path.strip_prefix("/containers/") {
                    let (id, tail) = rest.split_once('/').unwrap();
                    let name = names.iter().find(|(i, _)| *i == id).unwrap().1;
                    if tail == "json" {
                        let b = fx(&format!("inspect-{name}.json"));
                        format!("HTTP/1.0 200 OK\r\n\r\n{b}")
                    } else {
                        assert_eq!(tail, "stats?stream=false&one-shot=true");
                        let f = if runs.load(Ordering::SeqCst) <= 1 {
                            "stats-v2.json"
                        } else {
                            "stats-v2-b.json"
                        };
                        let b = fx(f);
                        let (x, y) = b.split_at(b.len() / 2);
                        format!(
                            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{x}\r\n{:x}\r\n{y}\r\n0\r\n\r\n",
                            x.len(),
                            y.len()
                        )
                    }
                } else {
                    "HTTP/1.0 404 Not Found\r\n\r\n{\"message\":\"page not found\"}".into()
                };
                s.write_all(resp.as_bytes()).await.unwrap();
                s.shutdown().await.ok();
            });
        }
    });
}

#[cfg(unix)]
#[tokio::test]
async fn end_to_end_fake_socket_two_runs() {
    let d = std::env::temp_dir().join(format!("noc-inv-docker-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let sock = d.join("docker.sock");
    fake_daemon(sock.clone()).await;

    let mut dk = Docker::new(sock.clone());
    let Outcome::Ok(first) = dk.sample().await else {
        panic!("first run not ok")
    };
    assert_eq!(first.len(), 6);
    assert_eq!(first[0].name, "app-starting");
    assert!(first.iter().all(|c| c.cpu < 0.0));
    let k = by(&first, "uptime-kuma");
    assert_eq!(k.mem, 106_688_512 - 6_918_144);
    assert_eq!(k.health, "healthy");
    let w = by(&first, "worker");
    assert!(w.oom_killed);
    assert_eq!(w.mem, 0);
    assert_eq!(by(&first, "flaky").restarts, 17);

    let Outcome::Ok(second) = dk.sample().await else {
        panic!("second run not ok")
    };
    for c in &second {
        if c.state == "running" {
            assert!((c.cpu - 10.0).abs() < 1e-9, "{}: {}", c.name, c.cpu);
            assert_eq!(c.mem, 100_000_000);
        } else {
            assert!(c.cpu < 0.0, "{}", c.name);
        }
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[tokio::test]
async fn missing_socket_is_absent() {
    let p = std::env::temp_dir().join(format!("noc-no-such-docker-{}.sock", std::process::id()));
    let out = Docker::new(p).sample().await;
    assert_eq!(out, Outcome::Absent("no docker socket".into()));
}

#[cfg(unix)]
#[tokio::test]
async fn non_socket_file_is_error() {
    let d = std::env::temp_dir().join(format!("noc-inv-docker-file-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let f = d.join("docker.sock");
    std::fs::write(&f, b"").unwrap();
    let out = Docker::new(f).sample().await;
    assert!(matches!(out, Outcome::Error(_)), "{out:?}");
    let _ = std::fs::remove_dir_all(&d);
}

/// Live check against the local daemon: `cargo test -p noc-agent --test inv_docker -- --ignored`.
/// Prints only counts, never names, images or ports.
#[tokio::test]
#[ignore]
async fn live_local_daemon() {
    let mut dk = Docker::new("/var/run/docker.sock");
    let _ = dk.sample().await;
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    match dk.sample().await {
        Outcome::Ok(l) => {
            let n = |f: &dyn Fn(&Container) -> bool| l.iter().filter(|c| f(c)).count();
            println!(
                "containers={} running={} healthy={} unhealthy={} cpu_sampled={} mem>0={} with_ports={} grouped={}",
                l.len(),
                n(&|c| c.state == "running"),
                n(&|c| c.health == "healthy"),
                n(&|c| c.health == "unhealthy"),
                n(&|c| c.cpu >= 0.0),
                n(&|c| c.mem > 0),
                n(&|c| !c.ports.is_empty()),
                n(&|c| !c.group.is_empty()),
            );
        }
        other => println!("outcome: {:?}", other.state()),
    }
}
