use noc_app::{AlertStore, EventLog};
use noc_domain::alert::{Alert, SavedAlert};
use noc_domain::event::Event;
use noc_domain::severity::{Category, Severity};
use noc_store_jsonl::{JsonAlertStore, JsonlEventLog, Skipped};
use std::os::unix::fs::PermissionsExt;

fn ev(id: &str, count: u32, msg: &str) -> Event {
    Event {
        id: id.into(),
        ts: 1_700_000_000_000,
        last: 1_700_000_000_000,
        count,
        host: "h".into(),
        cat: Category::Svc,
        sev: Severity::Warn,
        msg: msg.into(),
        ..Default::default()
    }
}

fn ids(v: &[Event]) -> Vec<&str> {
    v.iter().map(|e| e.id.as_str()).collect()
}

#[test]
fn append_then_read_day_last_line_wins() {
    let t = tempfile::tempdir().unwrap();
    let mut log = JsonlEventLog::new(t.path().join("data")).unwrap();
    log.append(&ev("a", 1, "one"), "2026-11-15").unwrap();
    log.append(&ev("b", 1, "two"), "2026-11-15").unwrap();
    log.append(&ev("a", 5, "one again"), "2026-11-15").unwrap();
    let got = log.read_day("2026-11-15").unwrap();
    assert_eq!(ids(&got), ["a", "b"]);
    assert_eq!(got[0].count, 5);
    assert_eq!(got[0].msg, "one again");
    assert!(log.read_day("2026-11-14").unwrap().is_empty());

    let dir_mode = std::fs::metadata(t.path().join("data"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(dir_mode & 0o777, 0o750);
    let f = t.path().join("data/events-2026-11-15.jsonl");
    assert_eq!(
        std::fs::metadata(f).unwrap().permissions().mode() & 0o777,
        0o640
    );
}

#[test]
fn day_change_switches_file() {
    let t = tempfile::tempdir().unwrap();
    let mut log = JsonlEventLog::new(t.path().to_path_buf()).unwrap();
    log.append(&ev("a", 1, "x"), "2026-11-15").unwrap();
    log.append(&ev("b", 1, "y"), "2026-11-16").unwrap();
    assert_eq!(ids(&log.read_day("2026-11-15").unwrap()), ["a"]);
    assert_eq!(ids(&log.read_day("2026-11-16").unwrap()), ["b"]);
}

#[test]
fn load_days_keeps_first_seen_order() {
    let t = tempfile::tempdir().unwrap();
    let mut log = JsonlEventLog::new(t.path().to_path_buf()).unwrap();
    log.append(&ev("a", 1, "a1"), "2026-11-15").unwrap();
    log.append(&ev("b", 1, "b1"), "2026-11-15").unwrap();
    log.append(&ev("c", 1, "c1"), "2026-11-16").unwrap();
    log.append(&ev("a", 9, "a2"), "2026-11-16").unwrap();
    let days = [
        "2026-11-14".to_string(),
        "2026-11-15".into(),
        "2026-11-16".into(),
    ];
    let got = log.load_days(&days).unwrap();
    assert_eq!(ids(&got), ["a", "b", "c"]);
    assert_eq!(got[0].msg, "a2");
    assert_eq!(got[0].count, 9);
}

#[test]
fn bad_jsonl_lines_are_skipped() {
    let t = tempfile::tempdir().unwrap();
    let good = serde_json::to_string(&ev("ok", 1, "fine")).unwrap();
    let huge = format!(
        r#"{{"id":"huge","ts":1,"cat":"SYS","sev":"info","msg":"{}"}}"#,
        "x".repeat(1024 * 1024 + 10)
    );
    let body = format!(
        "not json\n{good}\n{{\"id\":\"x\",\"ts\":\n\n\u{1}\u{ff}garbage\n{huge}\n{{\"cat\":\"WAT\"}}\n"
    );
    std::fs::write(t.path().join("events-2026-11-16.jsonl"), body.as_bytes()).unwrap();
    let log = JsonlEventLog::new(t.path().to_path_buf()).unwrap();
    let (got, skipped) = log.read_day_counted("2026-11-16").unwrap();
    assert_eq!(ids(&got), ["ok"]);
    // not json, truncated json, blank, garbage bytes, unknown cat/missing fields
    assert_eq!(
        skipped,
        Skipped {
            parse_errors: 5,
            oversize: 1
        }
    );
    let got = log.load_days(&["2026-11-16".to_string()]).unwrap();
    assert_eq!(ids(&got), ["ok"]);
}

#[test]
fn prune_removes_older_than_cut() {
    let t = tempfile::tempdir().unwrap();
    let mut log = JsonlEventLog::new(t.path().to_path_buf()).unwrap();
    for d in ["2026-10-30", "2026-10-31", "2026-11-01", "2026-11-02"] {
        log.append(&ev("a", 1, d), d).unwrap();
    }
    std::fs::write(t.path().join("alerts.json"), "[]").unwrap();
    assert_eq!(log.prune_before("2026-11-01").unwrap(), 2);
    assert!(!t.path().join("events-2026-10-30.jsonl").exists());
    assert!(!t.path().join("events-2026-10-31.jsonl").exists());
    assert!(t.path().join("events-2026-11-01.jsonl").exists());
    assert!(t.path().join("events-2026-11-02.jsonl").exists());
    assert!(t.path().join("alerts.json").exists());
}

#[test]
fn invalid_day_is_rejected() {
    let t = tempfile::tempdir().unwrap();
    let mut log = JsonlEventLog::new(t.path().to_path_buf()).unwrap();
    assert!(log.read_day("../etc/passwd").is_err());
    assert!(log.append(&ev("a", 1, "x"), "../x").is_err());
}

fn saved(sig: &str) -> SavedAlert {
    SavedAlert {
        alert: Alert {
            id: "host-a/units".into(),
            sev: Severity::Warn,
            host: "host-a".into(),
            title: "1 unit systemd gagal".into(),
            detail: "logrotate.service".into(),
            since: 1_700_000_000_000,
            sig: String::new(),
            ..Default::default()
        },
        sig: sig.into(),
    }
}

#[test]
fn alerts_round_trip_with_sig() {
    let t = tempfile::tempdir().unwrap();
    let store = JsonAlertStore::new(t.path().to_path_buf());
    assert!(store.load().unwrap().is_empty(), "missing file is empty");
    let list = vec![saved("logrotate.service")];
    store.save(&list).unwrap();
    let raw = std::fs::read_to_string(t.path().join("alerts.json")).unwrap();
    assert!(raw.contains(r#""sig":"logrotate.service""#), "{raw}");
    assert!(!t.path().join("alerts.json.tmp").exists());
    let mode = std::fs::metadata(t.path().join("alerts.json"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o640);
    assert_eq!(store.load().unwrap(), list);
    store.save(&[]).unwrap();
    assert_eq!(
        std::fs::read_to_string(t.path().join("alerts.json")).unwrap(),
        "[]"
    );
}

#[test]
fn corrupt_alerts_json_loads_empty() {
    let t = tempfile::tempdir().unwrap();
    std::fs::write(t.path().join("alerts.json"), b"[{\"id\": tru").unwrap();
    let store = JsonAlertStore::new(t.path().to_path_buf());
    assert!(store.load().unwrap().is_empty());
}

#[test]
fn reads_go_written_files() {
    // Shape of a real Go hub line (hub.go persist), values sanitized to
    // documentation addresses and example names.
    let lines = [
        r#"{"id":"web1-1794762000271-81","ts":1794762000271,"last":1794762300271,"count":3,"host":"web1","cat":"SSH","sev":"warn","msg":"Login SSH gagal untuk alice dari 203.0.113.7 (x3)","fields":{"fail":"1","ip":"203.0.113.7","user":"alice"}}"#,
        r#"{"id":"web1-1794764253678-56","ts":1794764253678,"last":1794764253678,"count":1,"host":"web1","cat":"KERNEL","sev":"warn","msg":"WARNING! power/level is deprecated; use power/control instead"}"#,
        r#"{"id":"alert-web1/units-1794770000000000000","ts":1794770000000,"last":1794770000000,"count":1,"host":"web1","cat":"ALERT","sev":"info","msg":"CLEARED 1 unit systemd gagal — logrotate.service (aktif 2 mnt 5 dtk)","fields":{"alert":"web1/units","state":"pulih","since":"2026-11-16T10:00:00+07:00"}}"#,
    ];
    let t = tempfile::tempdir().unwrap();
    std::fs::write(
        t.path().join("events-2026-11-16.jsonl"),
        lines.join("\n") + "\n",
    )
    .unwrap();
    let log = JsonlEventLog::new(t.path().to_path_buf()).unwrap();
    let got = log.read_day("2026-11-16").unwrap();
    assert_eq!(got.len(), 3);
    for (ev, line) in got.iter().zip(lines) {
        let want: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(serde_json::to_value(ev).unwrap(), want);
    }

    let go_alerts = r#"[{"id":"web1/units","sev":"warn","host":"web1","title":"1 unit systemd gagal","detail":"logrotate.service","since":1794770000000,"sig":"logrotate.service"}]"#;
    std::fs::write(t.path().join("alerts.json"), go_alerts).unwrap();
    let loaded = JsonAlertStore::new(t.path().to_path_buf()).load().unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(
        serde_json::to_value(&loaded).unwrap(),
        serde_json::from_str::<serde_json::Value>(go_alerts).unwrap()
    );
}

#[test]
fn scan_day_filters_lines_and_reports_missing_files() {
    use noc_app::LineFilter;
    let d = tempfile::tempdir().unwrap();
    let mut log = JsonlEventLog::new(d.path().to_path_buf()).unwrap();
    let day = "2026-12-22";
    for (id, ts, host) in [
        ("a", 10, "nas"),
        // Text that looks like another host or time does not fool the filter.
        ("\",\"ts\":99,\"", 20, "nas"),
        ("b", 20, "pi"),
        ("c", 30, "nas"),
        ("c", 30, "nas"),
    ] {
        let ev = noc_domain::event::Event {
            id: id.into(),
            ts,
            host: host.into(),
            ..Default::default()
        };
        log.append(&ev, day).unwrap();
    }
    let p = d.path().join(format!("events-{day}.jsonl"));
    let mut f = std::fs::OpenOptions::new().append(true).open(p).unwrap();
    std::io::Write::write_all(&mut f, b"{\"id\":\"half\",\"ts\":20,\"host\":\"nas\"").unwrap();
    let r = log.day_reader();
    let scan = |day: &str, ts| {
        let mut got = Vec::new();
        let f = LineFilter {
            contains: "\"host\":\"nas\"",
            ts,
        };
        let found = r.scan_day(day, &f, &mut |e| got.push(e.ts)).unwrap();
        (found, got)
    };
    assert_eq!(scan(day, None), (true, vec![10, 20, 30, 30]));
    assert_eq!(scan(day, Some((20, 29))), (true, vec![20]));
    assert_eq!(scan("2026-12-21", None), (false, vec![]));
    let f = LineFilter {
        contains: "",
        ts: None,
    };
    assert!(r.scan_day("../x", &f, &mut |_| ()).is_err());
}
