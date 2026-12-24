use std::collections::HashMap;

use noc_domain::classify::JournalEntry;
use serde_json::value::RawValue;

/// `args` of [`journal_args`], starting at unix second `t` instead of now.
pub fn since(args: &[String], t: i64) -> Vec<String> {
    let mut a = vec!["--no-tail".to_string(), format!("--since=@{t}")];
    let mut it = args.iter();
    while let Some(x) = it.next() {
        if x == "-n" {
            it.next();
        } else {
            a.push(x.clone());
        }
    }
    a
}

/// Arguments for `journalctl`: kernel, a fixed ident set, audit AVC and priority <= err.
/// `extra_idents` replace Go's hard-coded network watchdog entry, in the same position.
pub fn journal_args(extra_idents: &[String]) -> Vec<String> {
    let mut a: Vec<String> = [
        "-f",
        "-o",
        "json",
        "-n",
        "0",
        "--no-pager",
        "_TRANSPORT=kernel",
    ]
    .map(String::from)
    .to_vec();
    let ident = |a: &mut Vec<String>, x: &str| {
        a.push("+".into());
        a.push(format!("SYSLOG_IDENTIFIER={x}"));
    };
    for x in [
        "sshd",
        "sshd-session",
        "sudo",
        "NetworkManager",
        "wpa_supplicant",
    ] {
        ident(&mut a, x);
    }
    for x in extra_idents {
        ident(&mut a, x);
    }
    ident(&mut a, "systemd");
    a.extend(
        [
            "+",
            "_TRANSPORT=audit",
            "_AUDIT_TYPE_NAME=AVC",
            "_AUDIT_TYPE_NAME=USER_AVC",
            "+",
            "PRIORITY=0",
            "PRIORITY=1",
            "PRIORITY=2",
            "PRIORITY=3",
        ]
        .map(String::from),
    );
    a
}

/// Port of Go `jsonStr`: strings as-is, byte arrays decoded lossily (one `?` per invalid run),
/// anything else as its raw JSON text, missing as empty.
fn json_str(raw: Option<&RawValue>) -> String {
    let Some(raw) = raw else {
        return String::new();
    };
    let text = raw.get();
    match text.as_bytes().first() {
        Some(b'"') => serde_json::from_str::<String>(text).unwrap_or_default(),
        Some(b'[') => {
            let bytes: Vec<u8> = serde_json::from_str::<Vec<i64>>(text)
                .map(|v| v.into_iter().map(|i| i as u8).collect())
                .unwrap_or_default();
            lossy_question(&bytes)
        }
        _ => text.to_owned(),
    }
}

/// Like Go `strings.ToValidUTF8(s, "?")`: a run of invalid bytes becomes a single `?`.
/// `Utf8Chunks` yields one chunk per invalid sequence, so adjacent ones are merged.
fn lossy_question(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut in_bad_run = false;
    for chunk in bytes.utf8_chunks() {
        if !chunk.valid().is_empty() {
            out.push_str(chunk.valid());
            in_bad_run = false;
        }
        if !chunk.invalid().is_empty() && !in_bad_run {
            out.push('?');
            in_bad_run = true;
        }
    }
    out
}

/// Port of Go `parseJournal`. `None` when not a JSON object or the message is empty.
pub fn parse_line(line: &[u8], now_ms: i64) -> Option<JournalEntry> {
    let m: HashMap<String, Box<RawValue>> = serde_json::from_slice(line).ok()?;
    let get = |k: &str| json_str(m.get(k).map(AsRef::as_ref));
    let mut e = JournalEntry {
        ts: 0,
        priority: 6,
        ident: get("SYSLOG_IDENTIFIER"),
        transport: get("_TRANSPORT"),
        unit: get("UNIT"),
        msg: get("MESSAGE").trim().to_owned(),
    };
    if e.unit.is_empty() {
        e.unit = get("USER_UNIT");
    }
    if let Ok(p) = get("PRIORITY").parse::<i32>() {
        e.priority = p;
    }
    e.ts = match get("__REALTIME_TIMESTAMP").parse::<i64>() {
        Ok(us) => us / 1000,
        Err(_) => now_ms,
    };
    (!e.msg.is_empty()).then_some(e)
}
