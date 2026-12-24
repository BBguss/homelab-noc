use std::sync::{Arc, Mutex};
use std::time::Duration;

use noc_agent::journal::{follow, journal_args, parse_line};

#[test]
fn parses_string_message_and_realtime_ts() {
    let l = br#"{"MESSAGE":"  hello \n","__REALTIME_TIMESTAMP":"1794600522000123","PRIORITY":"4","SYSLOG_IDENTIFIER":"sshd","_TRANSPORT":"syslog","UNIT":"a.service"}"#;
    let e = parse_line(l, 5).unwrap();
    assert_eq!(e.ts, 1794600522000);
    assert_eq!(e.msg, "hello");
    assert_eq!(e.priority, 4);
    assert_eq!(e.ident, "sshd");
    assert_eq!(e.transport, "syslog");
    assert_eq!(e.unit, "a.service");
}

#[test]
fn missing_timestamp_uses_now_and_non_json_is_none() {
    assert_eq!(parse_line(br#"{"MESSAGE":"x"}"#, 77).unwrap().ts, 77);
    assert!(parse_line(b"not json", 0).is_none());
    assert_eq!(parse_line(br#"{"MESSAGE":42}"#, 0).unwrap().msg, "42");
}

#[test]
fn user_unit_is_used_when_unit_missing() {
    let e = parse_line(br#"{"MESSAGE":"x","USER_UNIT":"u.service"}"#, 0).unwrap();
    assert_eq!(e.unit, "u.service");
}

#[test]
fn missing_priority_defaults_to_6() {
    assert_eq!(parse_line(br#"{"MESSAGE":"x"}"#, 0).unwrap().priority, 6);
    assert_eq!(
        parse_line(br#"{"MESSAGE":"x","PRIORITY":"zz"}"#, 0)
            .unwrap()
            .priority,
        6
    );
}

#[test]
fn empty_message_is_dropped() {
    assert!(parse_line(br#"{"MESSAGE":"   "}"#, 0).is_none());
    assert!(parse_line(br#"{"PRIORITY":"3"}"#, 0).is_none());
}

#[test]
fn byte_array_message_replaces_invalid_runs_with_one_question_mark() {
    let e = parse_line(br#"{"MESSAGE":[104,105,255,254,33]}"#, 0).unwrap();
    assert_eq!(e.msg, "hi?!");
}

#[test]
fn args_place_extra_idents_before_systemd() {
    let got = journal_args(&["example-net-watchdog".to_string()]);
    let want: Vec<&str> = vec![
        "-f",
        "-o",
        "json",
        "-n",
        "0",
        "--no-pager",
        "_TRANSPORT=kernel",
        "+",
        "SYSLOG_IDENTIFIER=sshd",
        "+",
        "SYSLOG_IDENTIFIER=sshd-session",
        "+",
        "SYSLOG_IDENTIFIER=sudo",
        "+",
        "SYSLOG_IDENTIFIER=NetworkManager",
        "+",
        "SYSLOG_IDENTIFIER=wpa_supplicant",
        "+",
        "SYSLOG_IDENTIFIER=example-net-watchdog",
        "+",
        "SYSLOG_IDENTIFIER=systemd",
        "+",
        "_TRANSPORT=audit",
        "_AUDIT_TYPE_NAME=AVC",
        "_AUDIT_TYPE_NAME=USER_AVC",
        "+",
        "PRIORITY=0",
        "PRIORITY=1",
        "PRIORITY=2",
        "PRIORITY=3",
    ];
    assert_eq!(got, want);
    assert!(
        !journal_args(&[])
            .iter()
            .any(|a| a.contains("example-net-watchdog"))
    );
}

#[tokio::test]
async fn follower_restarts_after_exit() {
    let got = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&got);
    let args = vec![
        "-c".to_string(),
        r#"echo '{"MESSAGE":"x","__REALTIME_TIMESTAMP":"1000"}'"#.to_string(),
    ];
    let _ = tokio::time::timeout(
        Duration::from_millis(400),
        follow(
            "/bin/sh".into(),
            args,
            move |e| sink.lock().unwrap().push(e),
            Duration::from_millis(50),
        ),
    )
    .await;
    let v = got.lock().unwrap();
    assert!(v.len() >= 2, "got {} entries", v.len());
    assert_eq!(v[0].ts, 1);
    assert_eq!(v[0].msg, "x");
}
