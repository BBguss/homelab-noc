//! Brute-force brakes for sign-in (in memory). An attempt is counted before the secret is
//! checked, so parallel requests cannot slip past the limit; a success takes it back.
//! - Per client (an IPv4 address or an IPv6 /64): 5 failures within 15 minutes lock it for
//!   15 minutes, then 1, 6 and 24 hours when it keeps going.
//! - All internet clients together: 60 failures within an hour refuse every further attempt
//!   from the internet until the oldest ones age out. Nearby clients are never held by this.
//! - More than 30 failures within 15 minutes: each further failure is answered slowly.
use super::client;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};

pub const MAX_FAILS: usize = 5;
pub const WINDOW_MS: i64 = 15 * 60 * 1000;
const MIN_MS: i64 = 60 * 1000;
/// Lock time for the first, second, ... lock in a row.
pub const LOCKS_MS: [i64; 4] = [15 * MIN_MS, 60 * MIN_MS, 360 * MIN_MS, 1440 * MIN_MS];
/// A client that stays quiet this long after a lock starts again at the shortest one.
const FORGET_MS: i64 = 1440 * MIN_MS;
pub const GLOBAL_LIMIT: usize = 30;
pub const PUBLIC_LIMIT: usize = 60;
pub const PUBLIC_WINDOW_MS: i64 = 60 * MIN_MS;
/// Tracked clients above which idle entries are swept.
const SWEEP_AT: usize = 1024;

#[derive(Default)]
struct Entry {
    fails: VecDeque<i64>,
    locked_until: i64,
    /// Locks in a row.
    strikes: usize,
}

#[derive(Default)]
pub struct Lockout {
    clients: HashMap<IpAddr, Entry>,
    global: VecDeque<i64>,
    public: VecDeque<i64>,
}

/// A counted attempt. Unless `success` follows, it stays a failure.
#[derive(Debug, PartialEq, Eq)]
pub struct Attempt {
    /// If this one fails, the client is locked: for this many seconds.
    pub locks: Option<i64>,
    /// Many failures lately: answer a failure slowly.
    pub backoff: bool,
}

fn secs_until(t_ms: i64, now_ms: i64) -> i64 {
    (t_ms - now_ms + 999).div_euclid(1000).max(1)
}

/// One IPv6 customer usually has a whole /64, so that counts as one client.
fn key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) if !v6.is_loopback() => {
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !u128::from(u64::MAX)))
        }
        ip => ip,
    }
}

fn expire(q: &mut VecDeque<i64>, cut: i64) {
    while q.front().is_some_and(|&t| t <= cut) {
        q.pop_front();
    }
}

impl Lockout {
    /// Seconds the client must still wait, or `None` when it may try.
    pub fn locked(&self, ip: IpAddr, now_ms: i64) -> Option<i64> {
        let own = self
            .clients
            .get(&key(ip))
            .map(|e| e.locked_until)
            .filter(|&t| t > now_ms);
        let all = if client::nearby(ip) {
            None
        } else {
            // With PUBLIC_LIMIT failures in the window, wait for the oldest of them to age out.
            self.public
                .len()
                .checked_sub(PUBLIC_LIMIT)
                .map(|i| self.public[i] + PUBLIC_WINDOW_MS)
                .filter(|&t| t > now_ms)
        };
        own.max(all).map(|t| secs_until(t, now_ms))
    }

    /// Count an attempt from `ip`, right before its secret is checked. `Err` is the seconds to
    /// wait: do not check the secret.
    pub fn attempt(&mut self, ip: IpAddr, now_ms: i64) -> Result<Attempt, i64> {
        if let Some(s) = self.locked(ip, now_ms) {
            return Err(s);
        }
        let cut = now_ms - WINDOW_MS;
        expire(&mut self.global, cut);
        expire(&mut self.public, now_ms - PUBLIC_WINDOW_MS);
        self.global.push_back(now_ms);
        if !client::nearby(ip) {
            self.public.push_back(now_ms);
        }
        if self.clients.len() >= SWEEP_AT {
            self.clients.retain(|_, e| {
                (e.strikes > 0 && e.locked_until + FORGET_MS > now_ms)
                    || e.fails.back().is_some_and(|&t| t > cut)
            });
        }
        let e = self.clients.entry(key(ip)).or_default();
        if e.locked_until + FORGET_MS <= now_ms {
            e.strikes = 0;
        }
        expire(&mut e.fails, cut);
        e.fails.push_back(now_ms);
        let locks = (e.fails.len() >= MAX_FAILS).then(|| {
            e.fails.clear();
            e.locked_until = now_ms + LOCKS_MS[e.strikes.min(LOCKS_MS.len() - 1)];
            e.strikes += 1;
            secs_until(e.locked_until, now_ms)
        });
        Ok(Attempt {
            locks,
            backoff: self.global.len() > GLOBAL_LIMIT,
        })
    }

    /// The attempt was right: forget the client's failures and take the attempt back.
    pub fn success(&mut self, ip: IpAddr) {
        if self.clients.remove(&key(ip)).is_some() {
            self.global.pop_back();
            if !client::nearby(ip) {
                self.public.pop_back();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// Five failures in a row at `t`; the seconds the last one locks for.
    fn five(l: &mut Lockout, a: IpAddr, t: i64) -> i64 {
        for _ in 0..4 {
            assert_eq!(l.attempt(a, t).unwrap().locks, None);
        }
        l.attempt(a, t).unwrap().locks.unwrap()
    }

    #[test]
    fn five_failures_lock_for_fifteen_minutes() {
        let mut l = Lockout::default();
        let a = ip("192.0.2.1");
        assert_eq!(five(&mut l, a, 4000), 900);
        assert_eq!(l.attempt(a, 4000), Err(900), "a parallel request waits too");
        assert_eq!(l.locked(a, 4000 + LOCKS_MS[0] - 1500), Some(2));
        assert_eq!(l.locked(a, 4000 + LOCKS_MS[0]), None);
        assert_eq!(l.locked(ip("192.0.2.2"), 4000), None, "per client");
    }

    #[test]
    fn locks_grow_and_are_forgotten_after_a_quiet_day() {
        let mut l = Lockout::default();
        let a = ip("192.168.1.9");
        let mut t = 0;
        for want in [900, 3600, 21_600, 86_400, 86_400] {
            assert_eq!(five(&mut l, a, t), want);
            t += want * 1000;
        }
        assert_eq!(five(&mut l, a, t + FORGET_MS), 900);
    }

    #[test]
    fn failures_outside_the_window_do_not_count() {
        let mut l = Lockout::default();
        let a = ip("192.0.2.1");
        for i in 0..4 {
            l.attempt(a, i).unwrap();
        }
        assert_eq!(l.attempt(a, WINDOW_MS + 10).unwrap().locks, None);
    }

    #[test]
    fn success_clears_the_counter_and_the_lock_of_its_own_attempt() {
        let mut l = Lockout::default();
        let a = ip("192.0.2.1");
        five(&mut l, a, 0);
        l.success(a);
        assert_eq!(l.locked(a, 1), None);
        assert_eq!(l.attempt(a, 10).unwrap().locks, None);
    }

    #[test]
    fn an_ipv6_network_is_one_client() {
        let mut l = Lockout::default();
        for i in 1..=5 {
            l.attempt(ip(&format!("2001:db8:0:1::{i}")), 0).unwrap();
        }
        assert!(l.locked(ip("2001:db8:0:1:ffff::9"), 1).is_some());
        assert_eq!(l.locked(ip("2001:db8:0:2::1"), 1), None);
    }

    #[test]
    fn many_internet_addresses_share_a_budget_that_spares_nearby_clients() {
        let mut l = Lockout::default();
        for i in 0..PUBLIC_LIMIT as i64 {
            let a = l.attempt(ip(&format!("198.51.100.{i}")), i * 1000).unwrap();
            assert_eq!(a.backoff, i >= GLOBAL_LIMIT as i64, "{i}");
        }
        let fresh = ip("203.0.113.1");
        assert_eq!(l.attempt(fresh, 60_000), Err(3540));
        assert!(l.attempt(ip("192.168.1.9"), 60_000).is_ok());
        assert!(l.attempt(ip("100.64.0.9"), 60_000).is_ok());
        assert!(
            l.attempt(fresh, PUBLIC_WINDOW_MS).is_ok(),
            "the window slides"
        );
        assert!(l.attempt(fresh, PUBLIC_WINDOW_MS).is_err());
    }

    #[test]
    fn idle_entries_are_swept() {
        let mut l = Lockout::default();
        for i in 0..SWEEP_AT as u32 {
            l.attempt(IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i)), 0)
                .unwrap();
        }
        l.attempt(ip("192.0.2.1"), WINDOW_MS + 1).unwrap();
        assert_eq!(l.clients.len(), 1);
    }
}
