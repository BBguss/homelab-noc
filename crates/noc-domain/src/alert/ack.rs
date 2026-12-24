//! Alert acknowledgement: an operator marks an active alert as handled (ack), hides it for a
//! while (snooze) or ignores its id for good (mute). Pure rules, no I/O; the hub keeps the
//! records in `alert-acks.json`.
//!
//! Semantics:
//! - **ack**: holds while the alert keeps the `sig` and severity it had when acked; lifted
//!   when the sig changes (something else broke) or the severity rises; removed when the
//!   alert clears, so a recurrence alerts again.
//! - **snooze**: an ack that also expires at `until`.
//! - **mute**: keyed by alert id only; survives clears, sig changes and escalation until an
//!   operator lifts it.
//!
//! An acked alert stays visible but is left out of counts, status colour and notifications.
use super::Alert;
use crate::severity::Severity;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// At most this many records (mutes included); new acks beyond it are refused.
pub const MAX_ACKS: usize = 1000;
/// Longest snooze accepted (the UI offers up to 7 days).
pub const MAX_SNOOZE_MS: i64 = 31 * 24 * 3600 * 1000;
pub const MAX_ID: usize = 256;
pub const MAX_BY: usize = 80;
const MAX_SIG: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AckMode {
    Ack,
    Snooze,
    Mute,
}

impl AckMode {
    pub fn as_str(self) -> &'static str {
        match self {
            AckMode::Ack => "ack",
            AckMode::Snooze => "snooze",
            AckMode::Mute => "mute",
        }
    }
}

/// One stored acknowledgement.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AckRec {
    pub mode: AckMode,
    /// Snooze end (Unix ms); only for `snooze`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
    /// Who acked (dashboard session label).
    pub by: String,
    /// When (Unix ms).
    pub at: i64,
    /// The alert's sig and severity when acked (ack/snooze are lifted when these change).
    #[serde(default)]
    pub sig: String,
    #[serde(default)]
    pub sev: Severity,
    /// Host and title at ack time, so a muted alert can be listed while it is not active.
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub title: String,
}

/// What clients see on an alert (`alert.ack`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AckView {
    pub mode: AckMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
    pub by: String,
    pub at: i64,
}

impl From<&AckRec> for AckView {
    fn from(r: &AckRec) -> Self {
        AckView {
            mode: r.mode,
            until: r.until,
            by: r.by.clone(),
            at: r.at,
        }
    }
}

/// An alert as published to clients: the alert plus its acknowledgement, if any holds.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
pub struct AlertOut {
    #[serde(flatten)]
    pub alert: Alert,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ack: Option<AckView>,
}

impl std::ops::Deref for AlertOut {
    type Target = Alert;
    fn deref(&self) -> &Alert {
        &self.alert
    }
}

/// A muted id, for the "ignored alerts" list (also when the alert is not active).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MuteView {
    pub id: String,
    pub host: String,
    pub title: String,
    pub by: String,
    pub at: i64,
}

/// Why a record was lifted without an operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lift {
    /// The alert cleared (no event: the clear itself is logged).
    Cleared,
    /// The snooze ran out.
    Expired,
    /// The alert's sig changed.
    Changed,
    /// The alert's severity rose.
    Escalated,
}

impl Lift {
    pub fn as_str(self) -> &'static str {
        match self {
            Lift::Cleared => "cleared",
            Lift::Expired => "expired",
            Lift::Changed => "changed",
            Lift::Escalated => "escalated",
        }
    }
}

/// Whether `r` holds for alert `a` at `now`.
pub fn holds(r: &AckRec, a: &Alert, now: i64) -> bool {
    lift_reason(r, Some(a), now).is_none()
}

/// Why `r` no longer holds (`a` = the alert now, `None` when it is not active).
pub fn lift_reason(r: &AckRec, a: Option<&Alert>, now: i64) -> Option<Lift> {
    if r.mode == AckMode::Mute {
        return None;
    }
    let Some(a) = a else {
        return Some(Lift::Cleared);
    };
    if a.sev > r.sev {
        return Some(Lift::Escalated);
    }
    if a.sig != r.sig {
        return Some(Lift::Changed);
    }
    if r.mode == AckMode::Snooze && r.until.is_none_or(|u| u <= now) {
        return Some(Lift::Expired);
    }
    None
}

/// Error of [`Acks::set`].
#[derive(Debug, PartialEq, Eq)]
pub enum AckError {
    Invalid(&'static str),
    /// No active alert with that id.
    NotFound,
    Full,
}

fn clean(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

/// All acknowledgement records by alert id.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Acks(pub BTreeMap<String, AckRec>);

impl Acks {
    /// Drop records that are malformed and anything past `MAX_ACKS` (loaded files).
    pub fn sanitize(&mut self) -> usize {
        let n = self.0.len();
        self.0.retain(|id, r| {
            clean(id, MAX_ID)
                && clean(&r.by, MAX_BY)
                && r.sig.len() <= MAX_SIG
                && r.host.len() <= MAX_ID
                && r.title.len() <= MAX_ID * 4
                && (r.mode == AckMode::Snooze) == r.until.is_some()
        });
        while self.0.len() > MAX_ACKS {
            self.0.pop_last();
        }
        n - self.0.len()
    }

    /// The record of `a`, if it holds at `now`.
    pub fn active(&self, a: &Alert, now: i64) -> Option<&AckRec> {
        self.0.get(&a.id).filter(|r| holds(r, a, now))
    }

    pub fn get(&self, id: &str) -> Option<&AckRec> {
        self.0.get(id)
    }

    /// Ack, snooze or mute the active alert `a` (replaces an existing record).
    pub fn set(
        &mut self,
        a: &Alert,
        mode: AckMode,
        until: Option<i64>,
        by: &str,
        now: i64,
    ) -> Result<&AckRec, AckError> {
        if !clean(by, MAX_BY) {
            return Err(AckError::Invalid("bad by"));
        }
        let until = match (mode, until) {
            (AckMode::Snooze, Some(u)) if u > now && u - now <= MAX_SNOOZE_MS => Some(u),
            (AckMode::Snooze, _) => {
                return Err(AckError::Invalid(
                    "snooze needs until in the future, at most 31 days ahead",
                ));
            }
            (_, Some(_)) => return Err(AckError::Invalid("until is only for snooze")),
            (_, None) => None,
        };
        if !self.0.contains_key(&a.id) && self.0.len() >= MAX_ACKS {
            return Err(AckError::Full);
        }
        let r = AckRec {
            mode,
            until,
            by: by.to_string(),
            at: now,
            sig: a.sig.clone(),
            sev: a.sev,
            host: a.host.clone(),
            title: a.title.chars().take(MAX_ID).collect(),
        };
        self.0.insert(a.id.clone(), r);
        Ok(&self.0[&a.id])
    }

    pub fn remove(&mut self, id: &str) -> Option<AckRec> {
        self.0.remove(id)
    }

    /// Drop records that no longer hold against the active alerts; returns them with why.
    pub fn reconcile(
        &mut self,
        active: &BTreeMap<String, Alert>,
        now: i64,
    ) -> Vec<(String, AckRec, Lift)> {
        let gone: Vec<(String, Lift)> = self
            .0
            .iter()
            .filter_map(|(id, r)| lift_reason(r, active.get(id), now).map(|l| (id.clone(), l)))
            .collect();
        gone.into_iter()
            .filter_map(|(id, l)| self.0.remove(&id).map(|r| (id, r, l)))
            .collect()
    }

    /// `alerts` decorated with the acks that hold.
    pub fn decorate<'a>(
        &self,
        alerts: impl IntoIterator<Item = &'a Alert>,
        now: i64,
    ) -> Vec<AlertOut> {
        alerts
            .into_iter()
            .map(|a| AlertOut {
                alert: a.clone(),
                ack: self.active(a, now).map(AckView::from),
            })
            .collect()
    }

    /// Every mute, newest first.
    pub fn mutes(&self) -> Vec<MuteView> {
        let mut v: Vec<MuteView> = self
            .0
            .iter()
            .filter(|(_, r)| r.mode == AckMode::Mute)
            .map(|(id, r)| MuteView {
                id: id.clone(),
                host: r.host.clone(),
                title: r.title.clone(),
                by: r.by.clone(),
                at: r.at,
            })
            .collect();
        v.sort_by(|a, b| b.at.cmp(&a.at).then(a.id.cmp(&b.id)));
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: i64 = 3_600_000;

    fn alert(id: &str, sev: Severity, sig: &str) -> Alert {
        Alert {
            id: id.into(),
            sev,
            host: "h".into(),
            title: "t".into(),
            detail: "d".into(),
            since: 0,
            sig: sig.into(),
            ..Default::default()
        }
    }

    fn map(list: &[Alert]) -> BTreeMap<String, Alert> {
        list.iter().map(|a| (a.id.clone(), a.clone())).collect()
    }

    #[test]
    fn ack_holds_until_sig_changes() {
        let mut k = Acks::default();
        let a = alert("h/units", Severity::Warn, "x.service");
        k.set(&a, AckMode::Ack, None, "me", 0).unwrap();
        assert!(k.active(&a, 10 * H).is_some());
        assert!(
            k.reconcile(&map(std::slice::from_ref(&a)), 10 * H)
                .is_empty()
        );
        let b = alert("h/units", Severity::Warn, "x.service,y.service");
        assert!(k.active(&b, 1).is_none());
        let lifted = k.reconcile(&map(&[b]), 1);
        assert_eq!(lifted.len(), 1);
        assert_eq!(lifted[0].2, Lift::Changed);
        assert!(k.0.is_empty());
    }

    #[test]
    fn ack_lifted_on_escalation_not_deescalation() {
        let mut k = Acks::default();
        let a = alert("h/disk", Severity::Warn, "");
        k.set(&a, AckMode::Ack, None, "me", 0).unwrap();
        let lower = alert("h/disk", Severity::Notice, "");
        assert!(k.active(&lower, 1).is_some());
        let crit = alert("h/disk", Severity::Crit, "");
        assert!(k.active(&crit, 1).is_none());
        assert_eq!(k.reconcile(&map(&[crit]), 1)[0].2, Lift::Escalated);
    }

    #[test]
    fn ack_removed_on_clear_so_recurrence_alerts() {
        let mut k = Acks::default();
        let a = alert("h/cpu", Severity::Warn, "");
        k.set(&a, AckMode::Ack, None, "me", 0).unwrap();
        let lifted = k.reconcile(&BTreeMap::new(), 1);
        assert_eq!(lifted[0].2, Lift::Cleared);
        assert!(k.active(&a, 2).is_none());
    }

    #[test]
    fn snooze_expires() {
        let mut k = Acks::default();
        let a = alert("h/cpu", Severity::Warn, "");
        k.set(&a, AckMode::Snooze, Some(H), "me", 0).unwrap();
        assert!(k.active(&a, H - 1).is_some());
        assert!(k.active(&a, H).is_none());
        assert_eq!(k.reconcile(&map(&[a]), H)[0].2, Lift::Expired);
    }

    #[test]
    fn mute_survives_everything() {
        let mut k = Acks::default();
        let a = alert("nas/units", Severity::Warn, "synoindex.service");
        k.set(&a, AckMode::Mute, None, "me", 0).unwrap();
        let worse = alert("nas/units", Severity::Crit, "other.service");
        assert!(k.active(&worse, 1).is_some());
        assert!(k.reconcile(&BTreeMap::new(), 1).is_empty());
        assert!(k.active(&worse, 100 * H).is_some());
        assert_eq!(k.mutes().len(), 1);
        assert_eq!(k.mutes()[0].id, "nas/units");
    }

    #[test]
    fn set_validates() {
        let mut k = Acks::default();
        let a = alert("h/x", Severity::Warn, "");
        assert!(k.set(&a, AckMode::Snooze, None, "me", 0).is_err());
        assert!(k.set(&a, AckMode::Snooze, Some(0), "me", 0).is_err());
        assert!(
            k.set(&a, AckMode::Snooze, Some(MAX_SNOOZE_MS + 1), "me", 0)
                .is_err()
        );
        assert!(k.set(&a, AckMode::Ack, Some(5), "me", 0).is_err());
        assert!(k.set(&a, AckMode::Ack, None, "", 0).is_err());
        assert!(k.set(&a, AckMode::Ack, None, "a\nb", 0).is_err());
        assert!(k.set(&a, AckMode::Snooze, Some(H), "me", 0).is_ok());
    }

    #[test]
    fn decorate_and_json_shape() {
        let mut k = Acks::default();
        let a = alert("h/x", Severity::Warn, "s");
        let b = alert("h/y", Severity::Warn, "s");
        k.set(&a, AckMode::Snooze, Some(H), "me", 5).unwrap();
        let out = k.decorate([&a, &b], 10);
        let v = serde_json::to_value(&out).unwrap();
        assert_eq!(v[0]["id"], "h/x");
        assert_eq!(v[0]["ack"]["mode"], "snooze");
        assert_eq!(v[0]["ack"]["until"], H);
        assert_eq!(v[0]["ack"]["by"], "me");
        assert_eq!(v[0]["ack"]["at"], 5);
        assert!(v[0].get("sig").is_none());
        assert!(v[1].get("ack").is_none());
    }

    #[test]
    fn sanitize_drops_bad_records() {
        let mut k: Acks = serde_json::from_value(serde_json::json!({
            "h/a": {"mode":"ack","by":"me","at":1},
            "h/b": {"mode":"snooze","by":"me","at":1},
            "": {"mode":"ack","by":"me","at":1},
            "h/c": {"mode":"mute","by":"","at":1}
        }))
        .unwrap();
        assert_eq!(k.sanitize(), 3);
        assert!(k.get("h/a").is_some());
    }
}
