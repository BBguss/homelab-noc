//! Windows Event Log → [`JournalEntry`] for the shared classifier.
//!
//! Polled with `wevtutil qe <channel> /q:<XPath> /f:RenderedXml` every few seconds, from
//! the newest record at start-up on (no backfill):
//! - `System` and `Application`: Critical and Error events (sys.log via the classifier);
//! - `Security`: logons 4624 (interactive, RDP, cached) and failures 4625 (any type),
//!   rewritten as OpenSSH-style lines so they become the same ssh.login_ok / login_failed
//!   / invalid_user events as on Linux (method = logon type: `rdp`, `network`, ...);
//! - `OpenSSH/Operational` (Win32-OpenSSH server), whose `sshd:` lines are OpenSSH's own.
//!
//! The XML extractor is hand-written for this one well-formed shape; it never panics on
//! odd input, it just skips the event.
use noc_domain::classify::JournalEntry;

/// Channels and the XPath filter (without the record-id part).
pub const CHANNELS: &[(&str, &str)] = &[
    ("System", "(Level=1 or Level=2)"),
    ("Application", "(Level=1 or Level=2)"),
    ("Security", "(EventID=4624 or EventID=4625)"),
    ("OpenSSH/Operational", ""),
];

/// At most this many events per channel per poll.
pub const BATCH: u32 = 500;

/// Noisy, harmless errors: (provider, event id).
const IGNORE: &[(&str, u32)] = &[
    // DCOM permission errors logged by stock Windows components.
    ("Microsoft-Windows-DistributedCOM", 10016),
    ("Microsoft-Windows-DistributedCOM", 10010),
];

#[derive(Clone, Debug, Default, PartialEq)]
pub struct EvRec {
    pub record_id: u64,
    pub provider: String,
    pub event_id: u32,
    pub level: u32,
    pub ts_ms: Option<i64>,
    pub channel: String,
    pub data: Vec<(String, String)>,
    pub message: String,
}

impl EvRec {
    pub fn data(&self, name: &str) -> &str {
        self.data
            .iter()
            .find(|(k, _)| k == name)
            .map_or("", |(_, v)| v.as_str())
    }
}

/// XPath for one channel's poll: events after `last_id`.
pub fn query(filter: &str, last_id: u64) -> String {
    if filter.is_empty() {
        format!("*[System[EventRecordID>{last_id}]]")
    } else {
        format!("*[System[{filter} and EventRecordID>{last_id}]]")
    }
}

/// `wevtutil` arguments for a poll.
pub fn poll_args(channel: &str, filter: &str, last_id: u64) -> Vec<String> {
    vec![
        "qe".into(),
        channel.into(),
        format!("/q:{}", query(filter, last_id)),
        "/f:RenderedXml".into(),
        format!("/c:{BATCH}"),
    ]
}

/// `wevtutil` arguments for the newest record of a channel.
pub fn newest_args(channel: &str) -> Vec<String> {
    vec![
        "qe".into(),
        channel.into(),
        "/c:1".into(),
        "/rd:true".into(),
        "/f:xml".into(),
    ]
}

/// wevtutil output may be UTF-16LE (with or without BOM) or UTF-8 depending on how it
/// is redirected; decode either.
pub fn decode_output(b: &[u8]) -> String {
    let utf16 = b.starts_with(&[0xff, 0xfe])
        || (b.len() >= 4 && b.len().is_multiple_of(2) && b[1] == 0 && b[3] == 0);
    if utf16 {
        let skip = usize::from(b.starts_with(&[0xff, 0xfe])) * 2;
        let w: Vec<u16> = b[skip..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16_lossy(&w)
    } else {
        String::from_utf8_lossy(b.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(b)).into_owned()
    }
}

fn unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let Some(end) = tail.find(';').filter(|&e| e <= 10) else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let ent = &tail[1..end];
        let ch = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            e if e.starts_with("#x") => u32::from_str_radix(&e[2..], 16)
                .ok()
                .and_then(char::from_u32),
            e if e.starts_with('#') => e[1..].parse().ok().and_then(char::from_u32),
            _ => None,
        };
        match ch {
            Some(c) => out.push(c),
            None => out.push_str(&tail[..=end]),
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Text of the first `<tag ...>text</tag>` in `s`.
fn tag_text<'a>(s: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let mut from = 0;
    while let Some(i) = s[from..].find(&open) {
        let start = from + i;
        let after = &s[start + open.len()..];
        // `<Level>` must not match `<LevelX>`.
        match after.chars().next() {
            Some('>') | Some(' ') | Some('/') => {}
            _ => {
                from = start + open.len();
                continue;
            }
        }
        let gt = after.find('>')?;
        if after[..gt].ends_with('/') {
            return Some("");
        }
        let body = &after[gt + 1..];
        let close = body.find(&format!("</{tag}>"))?;
        return Some(&body[..close]);
    }
    None
}

/// Value of `attr` on the first `<tag ...>` element.
fn tag_attr<'a>(s: &'a str, tag: &str, attr: &str) -> Option<&'a str> {
    let open = format!("<{tag} ");
    let i = s.find(&open)?;
    let el = &s[i..i + s[i..].find('>')?];
    let a = format!("{attr}=");
    let j = el.find(&a)? + a.len();
    let q = el[j..].chars().next()?;
    if q != '\'' && q != '"' {
        return None;
    }
    let v = &el[j + 1..];
    Some(&v[..v.find(q)?])
}

/// Split concatenated `<Event ...>...</Event>` documents.
pub fn split_events(xml: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find("<Event ").or_else(|| rest.find("<Event>")) {
        let tail = &rest[i..];
        let Some(end) = tail.find("</Event>") else {
            break;
        };
        out.push(&tail[..end + "</Event>".len()]);
        rest = &tail[end + "</Event>".len()..];
    }
    out
}

/// One `<Event>` document.
pub fn parse_event(ev: &str) -> Option<EvRec> {
    let sys = tag_text(ev, "System")?;
    let record_id = tag_text(sys, "EventRecordID")?.trim().parse().ok()?;
    let ts_ms = tag_attr(sys, "TimeCreated", "SystemTime")
        .and_then(|t| t.parse::<jiff::Timestamp>().ok())
        .map(|t| t.as_millisecond());
    let mut data = Vec::new();
    if let Some(ed) = tag_text(ev, "EventData") {
        let mut rest = ed;
        while let Some(i) = rest.find("<Data") {
            let tail = &rest[i..];
            let Some(gt) = tail.find('>') else { break };
            let head = &tail[..gt];
            let name = tag_attr(&tail[..=gt], "Data", "Name")
                .unwrap_or("")
                .to_string();
            if head.ends_with('/') {
                data.push((name, String::new()));
                rest = &tail[gt + 1..];
                continue;
            }
            let body = &tail[gt + 1..];
            let Some(end) = body.find("</Data>") else {
                break;
            };
            data.push((name, unescape(&body[..end])));
            rest = &body[end..];
        }
    }
    let message = tag_text(ev, "RenderingInfo")
        .and_then(|r| tag_text(r, "Message"))
        .map(unescape)
        .unwrap_or_default();
    Some(EvRec {
        record_id,
        provider: tag_attr(sys, "Provider", "Name")
            .map(unescape)
            .unwrap_or_default(),
        event_id: tag_text(sys, "EventID")?.trim().parse().ok()?,
        level: tag_text(sys, "Level")
            .and_then(|l| l.trim().parse().ok())
            .unwrap_or(0),
        ts_ms,
        channel: tag_text(sys, "Channel").map(unescape).unwrap_or_default(),
        data,
        message,
    })
}

/// Logon type → the `method` shown for the login.
pub fn logon_method(t: &str) -> &'static str {
    match t.trim() {
        "2" => "interactive",
        "3" => "network",
        "4" => "batch",
        "5" => "service",
        "7" => "unlock",
        "8" => "network-cleartext",
        "9" => "new-credentials",
        "10" => "rdp",
        "11" => "cached",
        _ => "logon",
    }
}

/// Service and machine accounts that log on all the time.
fn system_account(user: &str) -> bool {
    let u = user.to_ascii_uppercase();
    u.is_empty()
        || u == "-"
        || u.ends_with('$')
        || matches!(
            u.as_str(),
            "SYSTEM" | "ANONYMOUS LOGON" | "LOCAL SERVICE" | "NETWORK SERVICE"
        )
        || u.starts_with("DWM-")
        || u.starts_with("UMFD-")
}

fn clean(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join("_")
}

/// `STATUS_NO_SUCH_USER`: 4625 for a user name that does not exist.
const NO_SUCH_USER: &str = "0xc0000064";

/// Event → classifier input, or `None` when it is not reported.
pub fn to_entry(r: &EvRec, now_ms: i64) -> Option<JournalEntry> {
    let ts = r.ts_ms.unwrap_or(now_ms);
    let entry = |ident: &str, priority: i32, msg: String| JournalEntry {
        ts,
        priority,
        ident: ident.to_string(),
        transport: "eventlog".into(),
        unit: r.channel.clone(),
        msg,
    };
    if r.channel == "Security" {
        let user = r.data("TargetUserName");
        if system_account(user) {
            return None;
        }
        let ltype = r.data("LogonType");
        let ip = match r.data("IpAddress").trim() {
            "" | "-" => "local",
            a => a,
        };
        let port = r.data("IpPort").trim().parse::<u32>().unwrap_or(0);
        let method = logon_method(ltype);
        return match r.event_id {
            4624 if matches!(ltype.trim(), "2" | "10" | "11") => Some(entry(
                "sshd",
                6,
                format!(
                    "Accepted {method} for {} from {ip} port {port}",
                    clean(user)
                ),
            )),
            4625 => {
                let invalid = r.data("SubStatus").eq_ignore_ascii_case(NO_SUCH_USER)
                    || r.data("Status").eq_ignore_ascii_case(NO_SUCH_USER);
                Some(entry(
                    "sshd",
                    6,
                    format!(
                        "Failed {method} for {}{} from {ip} port {port}",
                        if invalid { "invalid user " } else { "" },
                        clean(user)
                    ),
                ))
            }
            _ => None,
        };
    }
    let first_line = r
        .message
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .to_string();
    if r.channel.starts_with("OpenSSH") {
        // `sshd: Accepted password for alice from 192.0.2.1 port 50000 ssh2`
        let msg = first_line
            .strip_prefix("sshd:")
            .unwrap_or(&first_line)
            .trim();
        if msg.is_empty() {
            return None;
        }
        let prio = match r.level {
            1 | 2 => 3,
            3 => 4,
            _ => 6,
        };
        return Some(entry("sshd", prio, msg.to_string()));
    }
    if IGNORE.contains(&(r.provider.as_str(), r.event_id)) {
        return None;
    }
    let prio = match r.level {
        1 => 2,
        2 => 3,
        3 => 4,
        _ => 6,
    };
    let msg = if first_line.is_empty() {
        format!("event {}", r.event_id)
    } else {
        format!("{first_line} (event {})", r.event_id)
    };
    let ident = if r.provider.is_empty() {
        "eventlog"
    } else {
        &r.provider
    };
    Some(entry(ident, prio, msg))
}

/// Parse one poll's output → (entries, highest record id seen).
pub fn parse_poll(out: &str, now_ms: i64) -> (Vec<JournalEntry>, u64) {
    let mut max = 0;
    let mut v = Vec::new();
    for ev in split_events(out) {
        let Some(r) = parse_event(ev) else { continue };
        max = max.max(r.record_id);
        if let Some(e) = to_entry(&r, now_ms) {
            v.push(e);
        }
    }
    (v, max)
}

/// Poll every channel every `every`, forever.
pub async fn follow(mut on_entry: impl FnMut(JournalEntry) + Send, every: std::time::Duration) {
    use crate::collect::inv::{Outcome, exec};
    use std::time::Duration;
    let t = Duration::from_secs(30);
    let mut last: Vec<Option<u64>> = vec![None; CHANNELS.len()];
    loop {
        for (i, (ch, filter)) in CHANNELS.iter().enumerate() {
            let Some(id) = last[i] else {
                // Start from the newest record (none yet: 0). A missing channel
                // (OpenSSH not installed) is retried on the next round.
                let args = newest_args(ch);
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                if let Outcome::Ok(s) = exec(t, "wevtutil", &refs, &[]).await {
                    let s = decode_output(s.as_bytes());
                    last[i] = Some(parse_poll(&s, 0).1);
                }
                continue;
            };
            let args = poll_args(ch, filter, id);
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            match exec(t, "wevtutil", &refs, &[]).await {
                Outcome::Ok(s) => {
                    let (entries, max) = parse_poll(&decode_output(s.as_bytes()), now());
                    if max > id {
                        last[i] = Some(max);
                    }
                    for e in entries {
                        on_entry(e);
                    }
                }
                o => tracing::debug!("wevtutil {ch}: {:?}", o.state().1),
            }
        }
        tokio::time::sleep(every).await;
    }
}

fn now() -> i64 {
    jiff::Timestamp::now().as_millisecond()
}
