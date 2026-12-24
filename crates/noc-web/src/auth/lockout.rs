//! Brute-force brakes for sign-in (in memory): 5 failures from one IP within 15 minutes lock
//! that IP for 15 minutes; more than 30 failures across all IPs within 15 minutes turn on a
//! global backoff (each further failure is answered slowly).
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

pub const MAX_FAILS: usize = 5;
pub const WINDOW_MS: i64 = 15 * 60 * 1000;
pub const LOCK_MS: i64 = 15 * 60 * 1000;
pub const GLOBAL_LIMIT: usize = 30;
/// Tracked IPs above which idle entries are swept.
const SWEEP_AT: usize = 1024;

#[derive(Default)]
struct Entry {
    fails: VecDeque<i64>,
    locked_until: i64,
}

#[derive(Default)]
pub struct Lockout {
    ips: HashMap<IpAddr, Entry>,
    global: VecDeque<i64>,
}

/// Result of recording a failure.
#[derive(Debug, PartialEq, Eq)]
pub struct Fail {
    /// This failure locked the IP: seconds until it may try again.
    pub locked: Option<i64>,
    /// Global backoff is on: answer slowly.
    pub backoff: bool,
}

fn secs_until(t_ms: i64, now_ms: i64) -> i64 {
    (t_ms - now_ms + 999).div_euclid(1000).max(1)
}

impl Lockout {
    /// Seconds the IP must still wait, or `None` when it may try.
    pub fn locked(&self, ip: IpAddr, now_ms: i64) -> Option<i64> {
        self.ips
            .get(&ip)
            .filter(|e| e.locked_until > now_ms)
            .map(|e| secs_until(e.locked_until, now_ms))
    }

    /// Record a failed attempt from `ip`.
    pub fn fail(&mut self, ip: IpAddr, now_ms: i64) -> Fail {
        let cut = now_ms - WINDOW_MS;
        while self.global.front().is_some_and(|&t| t <= cut) {
            self.global.pop_front();
        }
        self.global.push_back(now_ms);
        if self.ips.len() >= SWEEP_AT {
            self.ips
                .retain(|_, e| e.locked_until > now_ms || e.fails.back().is_some_and(|&t| t > cut));
        }
        let e = self.ips.entry(ip).or_default();
        while e.fails.front().is_some_and(|&t| t <= cut) {
            e.fails.pop_front();
        }
        e.fails.push_back(now_ms);
        let locked = if e.fails.len() >= MAX_FAILS {
            e.fails.clear();
            e.locked_until = now_ms + LOCK_MS;
            Some(secs_until(e.locked_until, now_ms))
        } else {
            None
        };
        Fail {
            locked,
            backoff: self.global.len() > GLOBAL_LIMIT,
        }
    }

    /// A successful sign-in clears the IP's failures.
    pub fn success(&mut self, ip: IpAddr) {
        self.ips.remove(&ip);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn five_failures_lock_for_fifteen_minutes() {
        let mut l = Lockout::default();
        let a = ip("192.0.2.1");
        for i in 0..4 {
            assert_eq!(l.fail(a, i * 1000).locked, None);
            assert_eq!(l.locked(a, i * 1000), None);
        }
        assert_eq!(l.fail(a, 4000).locked, Some(15 * 60));
        assert_eq!(l.locked(a, 4000), Some(15 * 60));
        assert_eq!(l.locked(a, 4000 + LOCK_MS - 1500), Some(2));
        assert_eq!(l.locked(a, 4000 + LOCK_MS), None);
        assert_eq!(l.locked(ip("192.0.2.2"), 4000), None, "per IP");
        // after the lock the count starts over
        assert_eq!(l.fail(a, 4000 + LOCK_MS).locked, None);
    }

    #[test]
    fn failures_outside_the_window_do_not_count() {
        let mut l = Lockout::default();
        let a = ip("192.0.2.1");
        for i in 0..4 {
            l.fail(a, i);
        }
        assert_eq!(l.fail(a, WINDOW_MS + 10).locked, None);
    }

    #[test]
    fn success_clears_the_counter() {
        let mut l = Lockout::default();
        let a = ip("192.0.2.1");
        for i in 0..4 {
            l.fail(a, i);
        }
        l.success(a);
        assert_eq!(l.fail(a, 10).locked, None);
    }

    #[test]
    fn global_backoff_above_thirty_failures() {
        let mut l = Lockout::default();
        for i in 0..GLOBAL_LIMIT as i64 {
            let f = l.fail(ip(&format!("198.51.100.{}", i % 200)), i);
            assert!(!f.backoff, "{i}");
        }
        assert!(l.fail(ip("198.51.100.250"), 100).backoff);
        // the window slides
        assert!(!l.fail(ip("198.51.100.250"), 100 + WINDOW_MS + 1).backoff);
    }

    #[test]
    fn idle_entries_are_swept() {
        let mut l = Lockout::default();
        for i in 0..SWEEP_AT as u32 {
            l.fail(IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i)), 0);
        }
        l.fail(ip("192.0.2.1"), WINDOW_MS + 1);
        assert_eq!(l.ips.len(), 1);
    }
}
