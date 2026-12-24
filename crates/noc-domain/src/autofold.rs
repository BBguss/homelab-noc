//! Folding of routine automation noise: the same sudo command, firewall block or log line
//! arriving again and again becomes one rolling event per day.
//!
//! The first occurrences of a key are kept as ordinary events. From the `MIN_REPEATS`th
//! occurrence inside `WINDOW_MS` on, occurrences are counted into one event per key and day
//! that carries the count, first and last time, an hour-by-hour count (`fields.hours`) and a
//! few distinct samples (`fields.samples`). Only the listed codes are eligible; anything
//! critical and any failed authentication is never folded, and because the key holds the
//! user pair and the whole command (only changing ids normalised), a new command or user is
//! a new key and stays visible. Memory is bounded.
use crate::classify::codes;
use crate::event::Event;
use crate::severity::Severity;
use crate::timefmt::trunc;
use regex::Regex;
use std::collections::HashMap;
use std::sync::LazyLock;

/// This many occurrences of one key inside `WINDOW_MS` make it routine.
pub const MIN_REPEATS: u32 = 3;
/// A day, so that hourly and few-hourly cron jobs are recognised.
pub const WINDOW_MS: i64 = 24 * 3_600_000;
/// A key silent for this long is classified afresh (longer than a daily job's period).
pub const IDLE_MS: i64 = 26 * 3_600_000;
pub const MAX_KEYS: usize = 8192;
const MAX_IDS: usize = 16_384;
const SAMPLES: usize = 2;
const SAMPLE_CHARS: usize = 100;
/// An unseen event that already spans longer than this is a long-running fold seen again
/// (hub restart): only its newest occurrence is new. A shorter one (also one an agent sends
/// late) counts in full.
const FRESH_MS: i64 = 5 * 60_000;
pub const ID_PREFIX: &str = "fold-";

const ELIGIBLE: [&str; 9] = [
    codes::SUDO_COMMAND,
    codes::KERNEL_LOG,
    codes::SYS_LOG,
    codes::SSH_LOG,
    codes::IDENT_LOG,
    codes::SYSTEMD_LOG,
    codes::LOG_BURST,
    codes::UNIT_FAILED,
    codes::UNIT_RECOVERED,
];

/// Text that marks a failed authentication in an otherwise generic log line.
const AUTH_FAILURE: [&str; 5] = [
    "authentication failure",
    "authentication failed",
    "failed password",
    "incorrect password",
    "invalid user",
];

fn re(p: &str) -> Regex {
    Regex::new(p).expect("static regex")
}
/// Random suffix of a temporary file (`/tmp/x.K3fIj3fh`): six or more characters with a
/// digit or a capital, so that `.sh` or `.socket` are kept.
static RE_TMP: LazyLock<Regex> = LazyLock::new(|| re(r#"(/tmp/[^\s'"\\]*\.)([A-Za-z0-9]{6,})"#));
/// A generated id: an optional one- or two-letter tag and 8+ hex digits.
static RE_HEXID: LazyLock<Regex> = LazyLock::new(|| re(r"\b([a-z]{0,2})([0-9a-f]{8,})"));
static RE_LONGNUM: LazyLock<Regex> = LazyLock::new(|| re(r"[0-9]{5,}"));
static RE_NUM: LazyLock<Regex> = LazyLock::new(|| re(r"[0-9]+"));
static RE_FW: LazyLock<Regex> =
    LazyLock::new(|| re(r"^(.*?)\bIN=.*?\bSRC=(\S+).*?\bPROTO=(\S+)(?:.*?\bDPT=(\d+))?"));

/// A command with the parts that change from run to run replaced. Short numbers (modes,
/// limits, ports) are kept: they can change what a command does.
pub fn norm_cmd(cmd: &str) -> String {
    let s = RE_TMP.replace_all(cmd, |c: &regex::Captures| {
        if c[2]
            .bytes()
            .any(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
        {
            format!("{}#", &c[1])
        } else {
            c[0].to_string()
        }
    });
    let s = RE_HEXID.replace_all(&s, |c: &regex::Captures| {
        if c[2].bytes().any(|b| b.is_ascii_digit()) {
            format!("{}#", &c[1])
        } else {
            c[0].to_string()
        }
    });
    RE_LONGNUM.replace_all(&s, "#").into_owned()
}

/// A log message with ids and numbers replaced.
pub fn norm_msg(msg: &str) -> String {
    let s = norm_cmd(msg);
    RE_NUM.replace_all(&s, "#").into_owned()
}

/// What makes two events "the same routine", or `None` for events that are never folded.
pub fn key(ev: &Event) -> Option<String> {
    let code = ev.code.as_deref()?;
    if !ELIGIBLE.contains(&code)
        || ev.sev == Severity::Crit
        || ev.fields.get("result").is_some_and(|r| r == "fail")
    {
        return None;
    }
    let host = &ev.host;
    let param = |k: &str| ev.params.get(k).map_or("", String::as_str);
    if code == codes::SUDO_COMMAND {
        let user = ev.fields.get("user").map_or("", String::as_str);
        // A cut command is matched by the hash of all of it (agents that send none: by
        // the preview).
        let cmd = match ev.fields.get("cmd_hash") {
            Some(h) => format!("cut:{h}"),
            None => norm_cmd(param("cmd")),
        };
        return Some(format!("{host}|sudo|{user}|{}|{cmd}", param("target")));
    }
    let low = ev.msg.to_ascii_lowercase();
    if AUTH_FAILURE.iter().any(|p| low.contains(p)) {
        return None;
    }
    let sev = ev.sev.as_str();
    if code == codes::KERNEL_LOG
        && let Some(m) = RE_FW.captures(&ev.msg)
    {
        // An ephemeral destination port (replies to our own requests) is not a service.
        let port = m.get(4).map_or("", |p| p.as_str());
        let port = if port.parse::<u32>().is_ok_and(|p| p >= 32_768) {
            "ephemeral"
        } else {
            port
        };
        return Some(format!(
            "{host}|fw|{sev}|{}|{}|{}|{port}",
            norm_msg(m[1].trim()),
            &m[2],
            &m[3]
        ));
    }
    let unit = ev
        .fields
        .get("unit")
        .map_or_else(|| param("ident"), String::as_str);
    // For a unit (and a burst of one program) the program is the routine, not the wording.
    let text = match code {
        codes::UNIT_FAILED | codes::UNIT_RECOVERED | codes::LOG_BURST if !unit.is_empty() => {
            String::new()
        }
        _ => norm_msg(&ev.msg),
    };
    Some(format!("{host}|{code}|{sev}|{}|{text}", norm_cmd(unit)))
}

/// FNV-1a: ids must stay the same across hub restarts and versions.
fn hash(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// The part of a rolling event that continues after a restart.
#[derive(Clone, Default)]
struct Day {
    first_ts: i64,
    total: u32,
    hours: [u32; 24],
    samples: Vec<String>,
}

fn hours_text(h: &[u32; 24]) -> String {
    let v: Vec<String> = (0..24)
        .filter(|&i| h[i] > 0)
        .map(|i| format!("{i}:{}", h[i]))
        .collect();
    v.join(" ")
}

fn parse_hours(s: &str) -> [u32; 24] {
    let mut h = [0; 24];
    for (i, n) in s.split_whitespace().filter_map(|p| p.split_once(':')) {
        if let (Ok(i), Ok(n)) = (i.parse::<usize>(), n.parse())
            && i < 24
        {
            h[i] = n;
        }
    }
    h
}

#[derive(Default)]
struct Src {
    hits: u32,
    since: i64,
    last_seen: i64,
    routine: bool,
    day: String,
    cur: Day,
}

#[derive(Debug, PartialEq)]
pub enum Verdict {
    /// Handle the event as usual.
    Pass,
    /// Handle this rolling event (stable id, upserted in place) instead.
    Replace(Box<Event>),
    /// Nothing new (the same occurrences again): do not list.
    Drop,
}

/// When an event occurs: the day and hour (hub time zone) its count belongs to.
#[derive(Clone, Copy)]
pub struct When<'a> {
    pub day: &'a str,
    pub hour: u8,
    pub now_ms: i64,
}

#[derive(Default)]
pub struct AutoFold {
    keys: HashMap<String, Src>,
    /// Count last seen per incoming event id (agents fold repeats into one growing event).
    seen: HashMap<String, (u32, i64)>,
    /// Rolling events of an earlier run, by id.
    restored: HashMap<String, Day>,
}

/// Drop the older half of a full map.
fn shrink<V>(map: &mut HashMap<String, V>, max: usize, at: impl Fn(&V) -> i64) {
    if map.len() < max {
        return;
    }
    let mut times: Vec<i64> = map.values().map(&at).collect();
    let mid = times.len() / 2;
    let (_, cut, _) = times.select_nth_unstable(mid);
    let cut = *cut;
    map.retain(|_, v| at(v) > cut);
}

impl AutoFold {
    /// Remember a rolling event read back from the journal, so its count continues.
    pub fn restore(&mut self, ev: &Event) {
        if !ev.id.starts_with(ID_PREFIX) {
            return;
        }
        let f = |k: &str| ev.fields.get(k).map_or("", String::as_str);
        self.restored.insert(
            ev.id.clone(),
            Day {
                first_ts: ev.ts,
                total: ev.count,
                hours: parse_hours(f("hours")),
                samples: f("samples").lines().map(str::to_string).collect(),
            },
        );
    }

    pub fn filter(&mut self, ev: &Event, at: When) -> Verdict {
        let Some(k) = key(ev) else {
            return Verdict::Pass;
        };
        let now = at.now_ms;
        let count = ev.count.max(1);
        shrink(&mut self.seen, MAX_IDS, |v| v.1);
        let delta = match self.seen.insert(ev.id.clone(), (count, now)) {
            Some((prev, _)) => count.saturating_sub(prev),
            None if ev.last - ev.ts <= FRESH_MS => count,
            None => 1,
        };
        if !self.keys.contains_key(&k) {
            shrink(&mut self.keys, MAX_KEYS, |s| s.last_seen);
        }
        let id = format!("{ID_PREFIX}{}-{:016x}-{}", ev.host, hash(&k), at.day);
        let s = self.keys.entry(k).or_default();
        if now - s.last_seen > IDLE_MS || (!s.routine && now - s.since > WINDOW_MS) {
            *s = Src {
                since: now,
                ..Src::default()
            };
        }
        s.last_seen = now;
        if delta == 0 {
            return if s.routine {
                Verdict::Drop
            } else {
                Verdict::Pass
            };
        }
        if !s.routine {
            let first = s.hits == 0;
            s.hits = s.hits.saturating_add(delta);
            // The first event of a key is always listed, however many it stands for.
            if !self.restored.contains_key(&id) && (first || s.hits < MIN_REPEATS) {
                return Verdict::Pass;
            }
            s.routine = true;
        }
        if s.day != at.day {
            s.day = at.day.to_string();
            s.cur = self.restored.remove(&id).unwrap_or(Day {
                first_ts: ev.last.max(ev.ts),
                ..Day::default()
            });
        }
        let d = &mut s.cur;
        d.total = d.total.saturating_add(delta);
        let h = &mut d.hours[usize::from(at.hour.min(23))];
        *h = h.saturating_add(delta);
        let sample = ev.params.get("cmd").unwrap_or(&ev.msg).replace('\n', " ");
        let sample = trunc(&sample, SAMPLE_CHARS);
        if d.samples.len() < SAMPLES && !d.samples.contains(&sample) {
            d.samples.push(sample);
        }
        let mut out = ev.clone();
        out.id = id;
        out.ts = d.first_ts;
        out.last = ev.last.max(ev.ts);
        out.count = d.total;
        out.set_field("hours", hours_text(&d.hours));
        if d.samples.len() > 1 {
            out.set_field("samples", d.samples.join("\n"));
        }
        Verdict::Replace(Box::new(out))
    }

    pub fn tracked_len(&self) -> usize {
        self.keys.len()
    }
}
