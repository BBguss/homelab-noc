//! Collector statuses: reason and tool, per-platform coverage, and how they are sent.
use jiff::tz::TimeZone;
use noc_agent::collect::coverage::{ALL, from_metrics, unsupported, why};
use noc_agent::collect::inv::Outcome;
use noc_agent::runtime::AgentState;
use noc_domain::classify::Classifier;
use noc_domain::inv::CollectorState;
use noc_domain::model::{Metrics, Psi, Wifi};

fn w<T>(o: Outcome<T>) -> (&'static str, String) {
    let (s, m) = o.state();
    why(&s, &m)
}

#[test]
fn reason_and_tool_from_messages() {
    let t = |r, tool: &str| (r, tool.to_string());
    let abs = |m: &str| Outcome::<()>::Absent(m.into());
    let err = |m: &str| Outcome::<()>::Error(m.into());
    let den = |m: &str| Outcome::<()>::Denied(m.into());
    assert_eq!(w(Outcome::Ok(())), t("", ""));
    assert_eq!(
        w(abs("smartctl not installed")),
        t("not_installed", "smartctl")
    );
    assert_eq!(
        w(abs("upsc/apcaccess not installed")),
        t("not_installed", "upsc/apcaccess")
    );
    assert_eq!(w(abs("no docker socket")), t("not_present", ""));
    assert_eq!(w(abs("not supported on macOS")), t("unsupported", ""));
    assert_eq!(w(err("zpool: timed out after 10s")), t("timeout", "zpool"));
    assert_eq!(w(err("nft: exit 1: syntax error")), t("failed", "nft"));
    assert_eq!(
        w(den("/proc/net/tcp: permission denied")),
        t("denied", "/proc/net/tcp")
    );
    assert_eq!(w(den("SMART needs root")), t("denied", ""));
}

#[tokio::test]
async fn exec_failures_carry_reason_and_tool() {
    use noc_agent::collect::inv::exec;
    use std::time::Duration;
    let s = Duration::from_secs(5);
    let o = exec(s, "noc-no-such-tool", &[], &[]).await;
    assert_eq!(w(o), ("not_installed", "noc-no-such-tool".into()));
    #[cfg(unix)]
    {
        let o = exec(Duration::from_millis(50), "sleep", &["5"], &[]).await;
        assert_eq!(w(o), ("timeout", "sleep".into()));
        let o = exec(s, "sh", &["-c", "echo Permission denied >&2; exit 1"], &[]).await;
        assert_eq!(w(o), ("denied", "sh".into()));
        let o = exec(s, "sh", &["-c", "exit 3"], &[]).await;
        assert_eq!(w(o), ("failed", "sh".into()));
    }
}

#[test]
fn metric_sources_and_unsupported_ones_do_not_overlap() {
    assert!(ALL.is_sorted());
    for os in ["linux", "darwin", "windows"] {
        let mut names: Vec<_> = from_metrics(os, &Metrics::default())
            .iter()
            .map(|x| x.0)
            .chain(unsupported(os).iter().map(|x| x.0))
            .collect();
        names.sort();
        let n = names.len();
        names.dedup();
        assert_eq!(n, names.len(), "{os}");
        assert!(names.iter().all(|x| ALL.contains(x)), "{os}: {names:?}");
        for (_, msg) in unsupported(os) {
            assert_eq!(why(&CollectorState::Absent, msg).0, "unsupported", "{msg}");
        }
        for m in [
            "cpu_temp",
            "load",
            "mem_pressure",
            "oom",
            "psi",
            "top_procs",
            "wifi",
        ] {
            assert!(names.contains(&m), "{os}: {m}");
        }
    }
}

#[test]
fn metric_sources_on_an_old_kernel_and_on_a_full_one() {
    let reason = |m: &Metrics, n: &str| {
        let v = from_metrics("linux", m);
        let (_, o) = v.iter().find(|x| x.0 == n).unwrap();
        w(o.clone()).0
    };
    let old = Metrics::default();
    assert_eq!(reason(&old, "psi"), "unsupported");
    assert_eq!(reason(&old, "oom"), "unsupported");
    assert_eq!(reason(&old, "wifi"), "not_present");
    assert_eq!(reason(&old, "cpu_temp"), "not_present");
    let full = Metrics {
        psi: Some(Psi::default()),
        oom_kills: Some(0),
        cpu_temp: 41.0,
        wifi: Some(Wifi::default()),
        ..Default::default()
    };
    for (n, o) in from_metrics("linux", &full) {
        assert_eq!(o, Outcome::Ok(()), "{n}");
    }
}

#[test]
fn status_is_sorted_replaced_and_keeps_the_last_good_run() {
    let mut a = AgentState::new("web1".into(), Classifier::new(TimeZone::UTC, vec![]));
    a.set_status(
        "zfs",
        &Outcome::<()>::Absent("zpool not installed".into()),
        5,
    );
    a.set_status("docker", &Outcome::Ok(()), 10);
    let before = a.inventory().clone();
    a.set_status("docker", &Outcome::Ok(()), 20);
    assert_eq!(
        *a.inventory(),
        before,
        "another good run alone is not a changed inventory"
    );
    a.set_status(
        "docker",
        &Outcome::<()>::Error("docker: timed out after 5s".into()),
        30,
    );
    let v = a.stamped_inv();
    assert_eq!(
        v.collectors
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>(),
        ["docker", "zfs"]
    );
    let d = &v.collectors[0];
    assert_eq!(
        (d.reason.as_str(), d.tool.as_str(), d.ok_at),
        ("timeout", "docker", 20)
    );
    assert_eq!(v.collectors[1].ok_at, 0);
}
