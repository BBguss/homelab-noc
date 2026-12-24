//! Noise score: which alerts come and go so often that they hide the real ones.
use crate::alertlog::{AlertRec, Episode, Step};
use serde::Serialize;
use std::collections::BTreeMap;

/// An alert that clears sooner than this was not worth a look.
pub const SHORT_MS: i64 = 2 * 60_000;
const FLAP_WINDOW_MS: i64 = 60 * 60_000;
/// This many raises within `FLAP_WINDOW_MS` is flapping.
const FLAP_RAISES: usize = 3;
/// Raises a day at which the volume part of the score is full.
const FULL_PER_DAY: f64 = 3.0;
const NEVER_ACKED_RAISES: u32 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Advice {
    /// Raised 3 or more times within an hour.
    Flapping,
    /// Most clear by themselves within 2 minutes.
    Short,
    /// Raised 5 or more times and nobody ever acknowledged it.
    NeverAcked,
    Ok,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NoiseRow {
    pub id: String,
    pub host: String,
    pub code: String,
    pub title: String,
    pub raised: u32,
    /// Cleared within `SHORT_MS`.
    pub short_lived: u32,
    /// How long it lasted (a recurring alert without its quiet times); `None` when it never
    /// cleared.
    pub median_ms: Option<i64>,
    pub max_ms: Option<i64>,
    /// How often it was acked, snoozed or muted.
    pub acked: u32,
    /// Start of the newest occurrence in the period (a valid `ts` for the incident timeline).
    pub last_ts: i64,
    /// 0 (fine) to 100.
    pub score: u32,
    pub advice: Advice,
}

#[derive(Default)]
struct Acc<'a> {
    last: Option<&'a Episode>,
    raises: Vec<i64>,
    lasted: Vec<i64>,
}

fn flapping(raises: &[i64]) -> bool {
    raises
        .windows(FLAP_RAISES)
        .any(|w| w[FLAP_RAISES - 1] - w[0] <= FLAP_WINDOW_MS)
}

/// 60% of the weight is the share of short-lived episodes; an alert somebody acknowledged
/// matters to somebody, so it scores a third lower.
fn score(raised: usize, short: usize, acked: u32, days: u32) -> u32 {
    let volume = (raised as f64 / (FULL_PER_DAY * f64::from(days.max(1)))).min(1.0);
    let share = short as f64 / raised.max(1) as f64;
    let s = 100.0 * volume * (0.4 + 0.6 * share.min(1.0));
    (if acked > 0 { s * 2.0 / 3.0 } else { s }).round() as u32
}

/// Score every alert raised at or after `from`, noisiest first. `eps` is ordered by start.
pub fn rows(eps: &[Episode], recs: &[AlertRec], from: i64, days: u32) -> Vec<NoiseRow> {
    let mut acks: BTreeMap<&str, u32> = BTreeMap::new();
    for r in recs
        .iter()
        .filter(|r| r.step == Step::Acked && r.ts >= from)
    {
        *acks.entry(&r.id).or_default() += 1;
    }
    let mut by: BTreeMap<&str, Acc> = BTreeMap::new();
    for e in eps.iter().filter(|e| !e.maintenance && e.start >= from) {
        let a = by.entry(&e.id).or_default();
        a.last = Some(e);
        a.raises.push(e.start);
        a.lasted.extend(e.lasted());
    }
    let mut out: Vec<NoiseRow> = by
        .into_iter()
        .filter_map(|(id, mut a)| {
            let e = a.last?;
            a.lasted.sort_unstable();
            let short = a.lasted.iter().filter(|&&d| d < SHORT_MS).count();
            let acked = acks.get(id).copied().unwrap_or(0);
            let raised = a.raises.len();
            let advice = if flapping(&a.raises) {
                Advice::Flapping
            } else if short >= 2 && short * 2 >= raised {
                Advice::Short
            } else if raised as u32 >= NEVER_ACKED_RAISES && acked == 0 {
                Advice::NeverAcked
            } else {
                Advice::Ok
            };
            Some(NoiseRow {
                id: id.to_string(),
                host: e.host.clone(),
                code: e.code.clone(),
                title: e.title.clone(),
                raised: raised as u32,
                short_lived: short as u32,
                median_ms: a.lasted.get(a.lasted.len() / 2).copied(),
                max_ms: a.lasted.last().copied(),
                acked,
                last_ts: e.start,
                score: score(raised, short, acked, days),
                advice,
            })
        })
        .collect();
    out.sort_by(|a, b| {
        (b.score, b.raised)
            .cmp(&(a.score, a.raised))
            .then_with(|| a.id.cmp(&b.id))
    });
    out
}
