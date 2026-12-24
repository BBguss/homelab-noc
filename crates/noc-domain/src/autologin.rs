//! Coalescing of repetitive successful SSH logins (monitoring probes, cron jobs).
//!
//! The same `(host, user, source ip, method)` logging in over and over is folded into one
//! rolling event per day (`ssh.login_repeated`) and its matching `ssh.session_closed` events
//! are counted into it instead of being listed. Failed logins, root, public source addresses
//! and the first few logins of any source are never touched, so a new or unusual source stays
//! fully visible until it proves repetitive.
use crate::alert::public_ip;
use crate::classify::codes;
use crate::event::Event;
use crate::severity::{Category, Severity};
use std::collections::{HashMap, VecDeque};

/// This many logins from one source inside `WINDOW_MS` make it "automated".
pub const MIN_REPEATS: usize = 5;
pub const WINDOW_MS: i64 = 10 * 60_000;
/// A source silent for this long is classified afresh next time.
pub const IDLE_MS: i64 = 30 * 60_000;

#[derive(Debug, PartialEq)]
pub enum Verdict {
    /// Not ours (or not repetitive yet): handle the event as usual.
    Pass,
    /// Handle this rolling event (stable id, upserted in place) instead.
    Replace(Event),
    /// Fold into the rolling event; do not list.
    Drop,
}

/// `(count, closed, first ts)` of an earlier version of the rolling event, so a hub restart
/// continues the day's total instead of restarting it.
pub type Prior = (u32, u32, i64);

#[derive(Default)]
struct Src {
    hits: VecDeque<i64>,
    auto: bool,
    day: String,
    total: u32,
    closed: u32,
    first_ts: i64,
    last_seen: i64,
}

#[derive(Default)]
pub struct AutoLogin {
    srcs: HashMap<(String, String, String, String), Src>,
    /// Count last seen per agent event id, to turn folded updates into increments.
    seen: HashMap<String, u32>,
}

pub fn rolling_id(host: &str, user: &str, ip: &str, method: &str, day: &str) -> String {
    format!("auto-{host}-{user}-{ip}-{method}-{day}")
}

impl AutoLogin {
    /// `prior` looks up the rolling event of that id (e.g. in the hub's event ring).
    pub fn filter(
        &mut self,
        ev: &Event,
        day: &str,
        now_ms: i64,
        prior: impl Fn(&str) -> Option<Prior>,
    ) -> Verdict {
        match ev.code.as_deref() {
            Some(codes::SSH_LOGIN_OK) => self.login(ev, day, now_ms, prior),
            Some(codes::SSH_SESSION_CLOSED) => self.closed(ev, now_ms),
            _ => Verdict::Pass,
        }
    }

    fn login(
        &mut self,
        ev: &Event,
        day: &str,
        now_ms: i64,
        prior: impl Fn(&str) -> Option<Prior>,
    ) -> Verdict {
        let f = |k: &str| ev.fields.get(k).map_or("", String::as_str);
        let (user, ip, method) = (f("user"), f("ip"), f("method"));
        if user.is_empty() || user == "root" || ip.is_empty() || public_ip(ip) {
            return Verdict::Pass;
        }
        let count = ev.count.max(1);
        let delta = match self.seen.insert(ev.id.clone(), count) {
            Some(p) => count.saturating_sub(p),
            // Unknown id carrying an old fold (hub restarted): only this one is new.
            None => 1,
        };
        if self.seen.len() > 4096 {
            self.seen.clear();
        }
        let key = (
            ev.host.clone(),
            user.to_string(),
            ip.to_string(),
            method.to_string(),
        );
        let s = self.srcs.entry(key).or_default();
        if s.auto && now_ms - s.last_seen > IDLE_MS {
            *s = Src::default();
        }
        s.last_seen = now_ms;
        for _ in 0..delta.min(MIN_REPEATS as u32) {
            s.hits.push_back(now_ms);
        }
        while s.hits.front().is_some_and(|&t| now_ms - t > WINDOW_MS) {
            s.hits.pop_front();
        }
        if !s.auto {
            if s.hits.len() < MIN_REPEATS {
                return Verdict::Pass;
            }
            s.auto = true;
            s.day.clear();
        }
        let id = rolling_id(&ev.host, user, ip, method, day);
        if s.day != day {
            s.day = day.to_string();
            let (n, closed, first) = prior(&id).unwrap_or((0, 0, ev.ts));
            s.total = n;
            s.closed = closed;
            s.first_ts = first;
            // Logins that tripped the threshold stay listed individually; not recounted.
        }
        s.total += delta;
        Verdict::Replace(rolling(ev, id, s, user, ip, method))
    }

    fn closed(&mut self, ev: &Event, now_ms: i64) -> Verdict {
        let f = |k: &str| ev.fields.get(k).map_or("", String::as_str);
        let (user, ip) = (f("user"), f("ip"));
        let delta = {
            let count = ev.count.max(1);
            match self.seen.insert(ev.id.clone(), count) {
                Some(p) => count.saturating_sub(p),
                None => 1,
            }
        };
        let mut hit = false;
        for ((h, u, i, _), s) in self.srcs.iter_mut() {
            if s.auto && now_ms - s.last_seen <= IDLE_MS && *h == ev.host && u == user && i == ip {
                s.closed += delta;
                hit = true;
            }
        }
        if hit { Verdict::Drop } else { Verdict::Pass }
    }
}

fn rolling(ev: &Event, id: String, s: &Src, user: &str, ip: &str, method: &str) -> Event {
    let mut out = Event {
        id,
        ts: s.first_ts,
        last: ev.last.max(ev.ts),
        count: s.total,
        host: ev.host.clone(),
        cat: Category::Ssh,
        sev: Severity::Notice,
        msg: format!(
            "Repeated logins: {user} from {ip} ({method}) ×{} today — automated?",
            s.total
        ),
        code: Some(codes::SSH_LOGIN_REPEATED.into()),
        ..Default::default()
    };
    out.set_field("user", user);
    out.set_field("ip", ip);
    out.set_field("method", method);
    out.set_field("result", "ok");
    out.set_field("n", s.total.to_string());
    out.set_field("closed", s.closed.to_string());
    out.set_field("automated", "1");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(id: &str, count: u32, user: &str, ip: &str) -> Event {
        let mut e = Event {
            id: id.into(),
            ts: 1_000,
            last: 1_000,
            count,
            host: "atlas".into(),
            cat: Category::Ssh,
            sev: Severity::Notice,
            code: Some(codes::SSH_LOGIN_OK.into()),
            ..Default::default()
        };
        e.set_field("user", user);
        e.set_field("ip", ip);
        e.set_field("method", "password");
        e
    }

    fn closed(id: &str, count: u32, user: &str, ip: &str) -> Event {
        let mut e = login(id, count, user, ip);
        e.code = Some(codes::SSH_SESSION_CLOSED.into());
        e.fields.remove("method");
        e
    }

    const D: &str = "2026-12-11";
    fn none(_: &str) -> Option<Prior> {
        None
    }

    #[test]
    fn probe_is_folded_after_threshold_and_sessions_close_silently() {
        let mut a = AutoLogin::default();
        let ip = "100.64.80.95";
        // Agent folds repeats into one event whose count grows.
        for i in 1..MIN_REPEATS as u32 {
            let ev = login("k-1", i, "atlas", ip);
            assert_eq!(a.filter(&ev, D, i as i64 * 10_000, none), Verdict::Pass);
        }
        let v = a.filter(
            &login("k-1", MIN_REPEATS as u32, "atlas", ip),
            D,
            50_000,
            none,
        );
        let Verdict::Replace(r) = v else {
            panic!("{v:?}")
        };
        assert_eq!(r.id, "auto-atlas-atlas-100.64.80.95-password-2026-12-11");
        assert_eq!(r.code.as_deref(), Some("ssh.login_repeated"));
        // 4 were listed already, this is the 5th: rolling total counts only what follows.
        assert_eq!(r.count, 1);
        let Verdict::Replace(r2) = a.filter(&login("k-1", 6, "atlas", ip), D, 60_000, none) else {
            panic!()
        };
        assert_eq!(r2.id, r.id);
        assert_eq!(r2.count, 2);
        assert!(
            r2.msg
                .contains("Repeated logins: atlas from 100.64.80.95 (password) ×2")
        );
        assert_eq!(
            a.filter(&closed("c-1", 1, "atlas", ip), D, 61_000, none),
            Verdict::Drop
        );
        let Verdict::Replace(r3) = a.filter(&login("k-1", 7, "atlas", ip), D, 70_000, none) else {
            panic!()
        };
        assert_eq!(r3.fields["closed"], "1");
    }

    #[test]
    fn root_public_and_sparse_sources_stay_visible() {
        let mut a = AutoLogin::default();
        for i in 1..=20 {
            let t = i as i64 * 1_000;
            assert_eq!(
                a.filter(&login("r", i, "root", "100.64.80.95"), D, t, none),
                Verdict::Pass
            );
            assert_eq!(
                a.filter(&login("p", i, "bob", "8.8.8.8"), D, t, none),
                Verdict::Pass
            );
        }
        // One login every 3 minutes never reaches 5 inside 10 minutes.
        for i in 1..=20u32 {
            let ev = login(&format!("s{i}"), 1, "alice", "192.168.1.5");
            assert_eq!(a.filter(&ev, D, i as i64 * 180_000, none), Verdict::Pass);
        }
        // A close from an unclassified source is listed.
        assert_eq!(
            a.filter(&closed("c", 1, "alice", "192.168.1.5"), D, 4_000_000, none),
            Verdict::Pass
        );
    }

    #[test]
    fn other_sources_and_users_are_not_swallowed() {
        let mut a = AutoLogin::default();
        for i in 1..=10 {
            a.filter(
                &login("k", i, "atlas", "100.64.80.95"),
                D,
                i as i64 * 1_000,
                none,
            );
        }
        // New IP for the same user: visible.
        assert_eq!(
            a.filter(&login("n", 1, "atlas", "100.64.80.77"), D, 11_000, none),
            Verdict::Pass
        );
        assert_eq!(
            a.filter(&closed("c", 1, "atlas", "100.64.80.77"), D, 12_000, none),
            Verdict::Pass
        );
        let mut failed = login("f", 1, "atlas", "100.64.80.95");
        failed.code = Some(codes::SSH_LOGIN_FAILED.into());
        assert_eq!(a.filter(&failed, D, 13_000, none), Verdict::Pass);
    }

    #[test]
    fn day_roll_idle_reset_and_restart_prior() {
        let mut a = AutoLogin::default();
        let ip = "100.64.80.95";
        for i in 1..=8 {
            a.filter(&login("k", i, "atlas", ip), D, i as i64 * 1_000, none);
        }
        let Verdict::Replace(r) = a.filter(&login("k", 9, "atlas", ip), "2026-12-12", 9_000, none)
        else {
            panic!()
        };
        assert!(r.id.ends_with("2026-12-12"));
        assert_eq!(r.count, 1);
        // After a long silence it is classified from scratch.
        let ev = login("z", 1, "atlas", ip);
        assert_eq!(a.filter(&ev, D, 9_000 + IDLE_MS + 1, none), Verdict::Pass);
        // A restarted hub continues the stored total.
        let mut b = AutoLogin::default();
        let mut out = None;
        for i in 1..=6 {
            out = Some(b.filter(
                &login("k", 500 + i, "atlas", ip),
                D,
                i as i64 * 1_000,
                |_| Some((1_900, 1_850, 5)),
            ));
        }
        let Some(Verdict::Replace(r)) = out else {
            panic!()
        };
        assert!(r.count >= 1_900 && r.ts == 5, "{r:?}");
    }
}
