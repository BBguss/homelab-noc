//! Event folding: repeats of the same (normalized) message within a window
//! collapse into one event with a count. Ports `agent.go` emit/foldFields.
use crate::classify::codes;
use crate::event::{Event, Fields};
use crate::timefmt::{fmt_dur, trunc};
use regex::Regex;
use std::collections::HashMap;
use std::sync::LazyLock;

pub const FOLD_WINDOW_MS: i64 = 60_000;
const PRUNE_THRESHOLD: usize = 500;
/// Distinct `sys.log` messages one program may produce per `FOLD_WINDOW_MS` before the rest
/// fold into a single `log.burst` event for that program.
pub const BURST_MAX: u32 = 10;

static RE_DIGITS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[0-9a-fA-F]{4,}|[0-9]+").expect("static regex"));

/// Key that folds messages differing only in numbers/hex (e.g. NVRM spam).
pub fn dedupe_key(ev: &Event) -> String {
    let mut key = format!(
        "{}|{}|{}",
        ev.cat.as_str(),
        ev.sev.as_str(),
        RE_DIGITS.replace_all(&ev.msg, "#")
    );
    // A cut sudo command is told apart by its hash, not only by the preview in `msg`.
    if let Some(h) = ev.fields.get("cmd_hash") {
        key.push('|');
        key.push_str(h);
    }
    key
}

/// `cur` plus, when both occurrences carry `down_ms`, the running total
/// (`down_total_ms`) and maximum (`down_max_ms`) downtime.
pub fn fold_fields(prev: &Fields, cur: &Fields) -> Fields {
    let mut out = cur.clone();
    let Some(d) = cur.get("down_ms").and_then(|s| s.parse::<i64>().ok()) else {
        return out;
    };
    let pick = |a: &str, b: &str| -> String {
        let a_v = prev.get(a).map(String::as_str).unwrap_or("");
        if a_v.is_empty() {
            prev.get(b).cloned().unwrap_or_default()
        } else {
            a_v.to_string()
        }
    };
    let Ok(p_tot) = pick("down_total_ms", "down_ms").parse::<i64>() else {
        return out;
    };
    let p_max = pick("down_max_ms", "down_ms").parse::<i64>().unwrap_or(0);
    out.insert("down_total_ms".into(), (p_tot + d).to_string());
    out.insert("down_max_ms".into(), p_max.max(d).to_string());
    out
}

struct Track {
    ev: Event,
    last_ms: i64,
}

pub struct Folder {
    host: String,
    seq: u64,
    tracked: HashMap<String, Track>,
    /// Per program: (window start, distinct messages in the window).
    bursts: HashMap<String, (i64, u32)>,
}

impl Folder {
    pub fn new(host: String) -> Self {
        Self {
            host,
            seq: 0,
            tracked: HashMap::new(),
            bursts: HashMap::new(),
        }
    }

    pub fn tracked_len(&self) -> usize {
        self.tracked.len()
    }

    /// Returns the event to queue: either a fresh one or the full folded event.
    pub fn emit(&mut self, mut ev: Event, now_ms: i64) -> Event {
        ev.host = self.host.clone();
        let mut key = dedupe_key(&ev);
        if !self.is_live(&key, now_ms)
            && let Some(k) = self.burst(&mut ev, now_ms)
        {
            key = k;
        }
        if let Some(t) = self.tracked.get_mut(&key)
            && now_ms - t.last_ms < FOLD_WINDOW_MS
        {
            t.ev.count += 1;
            t.ev.last = ev.ts;
            t.ev.fields = fold_fields(&t.ev.fields, &ev.fields);
            t.ev.msg = ev.msg;
            if let Some(tot) =
                t.ev.fields
                    .get("down_total_ms")
                    .and_then(|s| s.parse::<i64>().ok())
            {
                t.ev.msg.push_str(" · total ");
                t.ev.msg.push_str(&fmt_dur(tot));
            }
            t.last_ms = now_ms;
            return t.ev.clone();
        }
        self.seq += 1;
        ev.id = format!("{}-{}-{}", self.host, ev.ts, self.seq);
        self.tracked.insert(
            key,
            Track {
                ev: ev.clone(),
                last_ms: now_ms,
            },
        );
        if self.tracked.len() > PRUNE_THRESHOLD {
            self.tracked
                .retain(|_, t| now_ms - t.last_ms <= FOLD_WINDOW_MS);
            self.bursts
                .retain(|_, (start, _)| now_ms - *start < FOLD_WINDOW_MS);
        }
        ev
    }

    fn is_live(&self, key: &str, now_ms: i64) -> bool {
        self.tracked
            .get(key)
            .is_some_and(|t| now_ms - t.last_ms < FOLD_WINDOW_MS)
    }

    /// Counts a new `sys.log` message against its program's budget; past `BURST_MAX` in the
    /// window, rewrites `ev` into the program's `log.burst` event and returns its fold key.
    fn burst(&mut self, ev: &mut Event, now_ms: i64) -> Option<String> {
        if ev.code.as_deref() != Some(codes::SYS_LOG) {
            return None;
        }
        let ident = ev.params.get("ident").filter(|i| !i.is_empty())?.clone();
        let slot = self.bursts.entry(ident.clone()).or_insert((now_ms, 0));
        if now_ms - slot.0 >= FOLD_WINDOW_MS {
            *slot = (now_ms, 0);
        }
        slot.1 += 1;
        if slot.1 <= BURST_MAX {
            return None;
        }
        let key = format!("burst|{}|{}", ev.cat.as_str(), ident);
        let example = ev
            .msg
            .strip_prefix(&format!("{ident}: "))
            .unwrap_or(&ev.msg)
            .to_string();
        ev.msg = trunc(
            &format!("{ident}: many different messages; last: {example}"),
            400,
        );
        ev.code = Some(codes::LOG_BURST.into());
        ev.params.insert("example".into(), example);
        Some(key)
    }
}
