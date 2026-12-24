//! macOS unified log: `log stream --style ndjson` lines → [`JournalEntry`] for the shared
//! classifier.
//!
//! macOS logs on the order of a thousand errors a minute from its own daemons (sandbox
//! denials, entitlement faults, ...), so the stream is narrowed with a predicate:
//! OpenSSH (`sshd`, `sshd-session`, `sshd-auth`; Info level, which is why `--level info`)
//! and `sudo` without Apple's directory-service chatter, kernel memory-pressure kills and
//! I/O errors, errors/faults from third-party (non-Apple) programs, and any extra
//! process names given with `--journal-ident`.
use noc_domain::classify::JournalEntry;
use serde_json::Value;

/// Apple's own programs and frameworks: their errors are excluded (too many to be useful).
const APPLE: &[&str] = &[
    r#"processImagePath BEGINSWITH "/System/""#,
    r#"processImagePath BEGINSWITH "/usr/""#,
    r#"processImagePath BEGINSWITH "/sbin/""#,
    r#"processImagePath BEGINSWITH "/bin/""#,
    r#"processImagePath BEGINSWITH "/Library/Apple/""#,
    r#"process == "kernel""#,
    r#"subsystem BEGINSWITH "com.apple.""#,
];

/// Process names may only use these characters in the predicate (no quoting games).
fn safe_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
}

/// NSPredicate for `log stream`.
pub fn predicate(extra_idents: &[String]) -> String {
    let mut p = vec![
        // `subsystem == ""` never matches an unset subsystem, and `== nil` crashes `log`.
        r#"(process BEGINSWITH "sshd" AND eventType == logEvent AND NOT subsystem BEGINSWITH "com.apple.")"#.to_string(),
        r#"(process == "sudo" AND eventType == logEvent AND NOT subsystem BEGINSWITH "com.apple.")"#.to_string(),
        r#"(process == "kernel" AND (eventMessage BEGINSWITH "memorystatus: kill" OR eventMessage CONTAINS[c] "I/O error"))"#.to_string(),
        format!("(messageType >= error AND NOT ({}))", APPLE.join(" OR ")),
    ];
    for x in extra_idents.iter().filter(|x| safe_ident(x)) {
        p.push(format!(r#"process == "{x}""#));
    }
    p.join(" OR ")
}

/// Arguments for `/usr/bin/log`.
pub fn log_args(extra_idents: &[String]) -> Vec<String> {
    [
        "stream",
        "--style",
        "ndjson",
        "--level",
        "info",
        "--predicate",
    ]
    .map(String::from)
    .into_iter()
    .chain([predicate(extra_idents)])
    .collect()
}

/// `2026-11-19 10:29:35.934363+0700` → unix ms.
pub fn parse_ts(s: &str) -> Option<i64> {
    jiff::Timestamp::strptime("%Y-%m-%d %H:%M:%S%.f%z", s.trim())
        .ok()
        .map(|t| t.as_millisecond())
}

/// `messageType` → syslog priority. Errors and faults both map to err (3): a fault in
/// macOS terms is a bug report, not an outage.
pub fn priority(message_type: &str) -> i32 {
    match message_type {
        "Fault" | "Error" => 3,
        "Default" => 5,
        "Info" => 6,
        _ => 7,
    }
}

/// One ndjson line. `None` for non-log events (activities, the stream banner) and empty
/// messages. Process names: the OpenSSH helpers become `sshd`; the kernel gets the
/// `kernel` transport, everything else `oslog`; `unit` carries the subsystem.
pub fn parse_line(line: &[u8], now_ms: i64) -> Option<JournalEntry> {
    let v: Value = serde_json::from_slice(line).ok()?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
    if s("eventType") != "logEvent" {
        return None;
    }
    let msg = s("eventMessage").trim();
    if msg.is_empty() {
        return None;
    }
    let path = s("processImagePath");
    let proc_name = path.rsplit('/').next().unwrap_or(path);
    let ident = if proc_name.starts_with("sshd") {
        "sshd"
    } else {
        proc_name
    };
    Some(JournalEntry {
        ts: parse_ts(s("timestamp")).unwrap_or(now_ms),
        priority: priority(s("messageType")),
        ident: ident.to_string(),
        transport: if ident == "kernel" { "kernel" } else { "oslog" }.to_string(),
        unit: s("subsystem").to_string(),
        msg: msg.to_string(),
    })
}
