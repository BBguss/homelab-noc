mod common;
use common::*;
use noc_domain::classify::parse_systemd_time;
use noc_domain::severity::{Category, Severity};

#[test]
fn unit_failure_then_finished_records_recovery() {
    let mut c = classifier();
    let fail = must_keep(
        &mut c,
        sysd(
            T0,
            "logrotate.service",
            "logrotate.service: Failed with result 'exit-code'.",
        ),
    );
    assert_eq!(fail.cat, Category::Svc);
    assert_eq!(fail.sev, Severity::Warn);
    assert_eq!(fail.fields["unit"], "logrotate.service");
    assert_eq!(fail.fields["state"], "failed");
    assert_eq!(fail.code.as_deref(), Some("unit.failed"));
    must_keep(
        &mut c,
        sysd(
            T0 + 10,
            "logrotate.service",
            "Failed to start logrotate.service - Rotate log files.",
        ),
    );
    must_drop(
        &mut c,
        sysd(
            T0 + 3600000,
            "logrotate.service",
            "Starting logrotate.service - Rotate log files...",
        ),
    );
    let up = must_keep(
        &mut c,
        sysd(
            T0 + 3600500,
            "logrotate.service",
            "Finished logrotate.service - Rotate log files.",
        ),
    );
    assert_eq!(up.cat, Category::Svc);
    assert_eq!(up.sev, Severity::Notice);
    assert_eq!(up.fields["state"], "recovered");
    assert_eq!(up.fields["down_ms"], "3600500");
    assert_eq!(up.code.as_deref(), Some("unit.recovered"));
    assert!(up.msg.contains("logrotate.service"), "{}", up.msg);
    assert!(up.msg.contains("recovered"), "{}", up.msg);
    assert!(up.msg.contains("1h 0m"), "{}", up.msg);
    must_drop(
        &mut c,
        sysd(
            T0 + 3600600,
            "logrotate.service",
            "logrotate.service: Deactivated successfully.",
        ),
    );
}

#[test]
fn unit_started_after_failure_is_recovery() {
    let mut c = classifier();
    must_keep(
        &mut c,
        sysd(
            T0,
            "app.service",
            "app.service: Main process exited, code=exited, status=1/FAILURE",
        ),
    );
    let up = must_keep(
        &mut c,
        sysd(T0 + 5000, "app.service", "Started app.service - App."),
    );
    assert_eq!(up.fields["state"], "recovered");
    assert_eq!(up.fields["down_ms"], "5000");
}

#[test]
fn unit_success_without_prior_failure_is_dropped() {
    let mut c = classifier();
    must_drop(
        &mut c,
        sysd(
            T0,
            "logrotate.service",
            "Finished logrotate.service - Rotate log files.",
        ),
    );
    must_drop(&mut c, sysd(T0, "x.service", "Started x.service - X."));
}

#[test]
fn unit_recovery_message_does_not_repeat_unit_name() {
    let mut c = classifier();
    must_keep(
        &mut c,
        sysd(
            T0,
            "logrotate.service",
            "logrotate.service: Failed with result 'exit-code'.",
        ),
    );
    let up = must_keep(
        &mut c,
        sysd(
            T0 + 2000,
            "logrotate.service",
            "logrotate.service: Deactivated successfully.",
        ),
    );
    let want = "logrotate.service recovered: Deactivated successfully. · failed 2s";
    assert!(
        up.msg.starts_with(want),
        "msg = {:?}, want prefix {want:?}",
        up.msg
    );
}

#[test]
fn unit_already_failed_at_start_records_recovery() {
    let mut c = classifier();
    c.unit_failed("logrotate.service", T0);
    let up = must_keep(
        &mut c,
        sysd(
            T0 + 2000,
            "logrotate.service",
            "Finished logrotate.service - Rotate log files.",
        ),
    );
    assert_eq!(up.fields["state"], "recovered");
    assert_eq!(up.fields["down_ms"], "2000");
}

#[test]
fn unit_codes() {
    let mut c = classifier();
    let f = must_keep(
        &mut c,
        sysd(T0, "a.service", "a.service: Failed with result 'timeout'."),
    );
    assert_eq!(f.code.as_deref(), Some("unit.failed"));
    let r = must_keep(&mut c, sysd(T0 + 1, "a.service", "Started a.service - A."));
    assert_eq!(r.code.as_deref(), Some("unit.recovered"));
}

#[test]
fn systemd_high_priority_log_and_low_dropped() {
    let mut c = classifier();
    let mut e = sysd(T0, "", "Something bad");
    e.priority = 3;
    let ev = must_keep(&mut c, e);
    assert_eq!(ev.code.as_deref(), Some("systemd.log"));
    assert_eq!(ev.sev, Severity::Warn);
    must_drop(&mut c, sysd(T0, "", "chatter"));
}

#[test]
fn parse_systemd_time_uses_local_zone_abbreviation() {
    let tz = jkt();
    let want = jiff::civil::date(2026, 11, 14)
        .at(0, 0, 2, 0)
        .to_zoned(tz.clone())
        .unwrap()
        .timestamp()
        .as_millisecond();
    assert_eq!(
        parse_systemd_time("Sat 2026-11-14 00:00:02 WIB", &tz),
        Some(want)
    );
    assert_eq!(parse_systemd_time("n/a", &tz), None);
    assert_eq!(parse_systemd_time("", &tz), None);
}

#[test]
fn polled_service_failure_then_recovery() {
    let mut c = classifier();
    let f = c
        .service_change(T0, "com.example.web", true, "exited with code 1")
        .unwrap();
    assert_eq!(f.code.as_deref(), Some("unit.failed"));
    assert_eq!(f.cat, Category::Svc);
    assert_eq!(f.fields["unit"], "com.example.web");
    assert_eq!(f.fields["state"], "failed");
    assert_eq!(c.open_outages(), 1);
    let r = c
        .service_change(T0 + 60_000, "com.example.web", false, "running")
        .unwrap();
    assert_eq!(r.code.as_deref(), Some("unit.recovered"));
    assert_eq!(r.fields["down_ms"], "60000");
    assert_eq!(c.open_outages(), 0);
    // No failure seen: no recovery reported.
    assert!(c.service_change(T0, "other", false, "running").is_none());
}
