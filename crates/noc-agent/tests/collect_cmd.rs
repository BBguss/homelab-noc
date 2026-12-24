use noc_agent::collect::cmd::{
    os_pretty, parse_failed_units, parse_pm2, parse_tailscale, parse_who, run,
};
use noc_agent::collect::gpu::parse_nvidia;
use std::time::{Duration, Instant};

fn fx(n: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/fixtures/{n}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

#[test]
fn nvidia_all_fields_and_na_power() {
    let g = parse_nvidia(&fx("nvidia-smi.csv"));
    assert_eq!(g.len(), 2);
    assert_eq!(g[0].index, 0);
    assert_eq!(g[0].name, "NVIDIA GeForce GTX 1070");
    assert_eq!(g[0].util, 37.0);
    assert_eq!(g[0].mem_used, 1024.0);
    assert_eq!(g[0].mem_total, 8192.0);
    assert_eq!(g[0].temp, 61.0);
    assert_eq!(g[0].power, 75.5);
    assert_eq!(g[1].power, 0.0);
}

#[test]
fn failed_units_first_field() {
    assert_eq!(
        parse_failed_units(&fx("systemctl-failed.txt")),
        vec!["foo.service", "bar.mount"]
    );
    assert!(parse_failed_units("").is_empty());
}

#[test]
fn pm2_skips_warning_and_sorts() {
    let p = parse_pm2(&fx("pm2-jlist.txt")).unwrap();
    assert_eq!(p.len(), 2);
    assert_eq!(p[0].name, "api-a");
    assert_eq!(p[0].status, "stopped");
    assert_eq!(p[1].name, "web-b");
    assert_eq!(p[1].status, "online");
    assert_eq!(p[1].pid, 4242);
    assert_eq!(p[1].mem, 52428800);
    assert_eq!(p[1].cpu, 1.5);
    assert_eq!(p[1].restarts, 3);
    assert_eq!(p[1].since, 1700000000000);
}

#[test]
fn pm2_garbage_is_none() {
    assert!(parse_pm2("not json at all").is_none());
    assert!(parse_pm2("[oops").is_none());
}

#[test]
fn tailscale_sorted_online_first() {
    let t = parse_tailscale(&fx("tailscale-status.json")).unwrap();
    assert_eq!(t.self_, "host-a");
    assert_eq!(t.ip, "192.0.2.1");
    assert_eq!(t.total, 3);
    assert_eq!(t.online, 2);
    let names: Vec<_> = t.peers.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["host-b", "host-z", "host-c"]);
    assert_eq!(t.peers[0].ip, "");
    assert!(!t.peers[0].direct);
    assert_eq!(t.peers[0].relay, "sin");
    assert!(t.peers[1].direct);
    assert_eq!(t.peers[1].os, "linux");
    assert_eq!(t.peers[1].ip, "192.0.2.2");
    assert!(!t.peers[2].online);
    assert!(parse_tailscale("{").is_none());
}

#[test]
fn who_with_and_without_from() {
    let s = parse_who(&fx("who.txt"));
    assert_eq!(s.len(), 2);
    assert_eq!(s[0].user, "alice");
    assert_eq!(s[0].tty, "pts/0");
    assert_eq!(s[0].since, "2026-11-16 09:12");
    assert_eq!(s[0].from, "192.0.2.10");
    assert_eq!(s[1].user, "bob");
    assert_eq!(s[1].from, "");
}

#[test]
fn os_pretty_cases() {
    assert_eq!(
        os_pretty("NAME=x\nPRETTY_NAME=\"Example OS 1.0\"\nID=x\n"),
        "Example OS 1.0"
    );
    assert_eq!(os_pretty(""), "linux");
}

#[tokio::test]
async fn run_times_out_and_reports_failures() {
    let t = Instant::now();
    assert!(
        run(Duration::from_millis(100), "/bin/sleep", &["5"])
            .await
            .is_none()
    );
    assert!(t.elapsed() < Duration::from_secs(1));
    assert!(
        run(Duration::from_secs(1), "/bin/false", &[])
            .await
            .is_none()
    );
    assert!(
        run(Duration::from_secs(1), "/nonexistent/x", &[])
            .await
            .is_none()
    );
    assert_eq!(
        run(Duration::from_secs(1), "/bin/echo", &["hi"])
            .await
            .as_deref(),
        Some("hi\n")
    );
}
