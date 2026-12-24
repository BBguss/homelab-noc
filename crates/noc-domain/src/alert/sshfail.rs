use std::collections::BTreeMap;

const WINDOW_MS: i64 = 5 * 60 * 1000;

/// SSH failure timestamps per (host, ip).
#[derive(Default, Debug)]
pub struct SshFailTracker {
    fails: BTreeMap<(String, String), Vec<i64>>,
}

impl SshFailTracker {
    pub fn note(&mut self, host: &str, ip: &str, now_ms: i64) {
        self.fails
            .entry((host.to_string(), ip.to_string()))
            .or_default()
            .push(now_ms);
    }

    /// Drop failures older than 5 minutes and return the remaining counts.
    pub fn counts(&mut self, now_ms: i64) -> Vec<(String, String, usize)> {
        let cut = now_ms - WINDOW_MS;
        self.fails.retain(|_, ts| {
            let i = ts.iter().take_while(|&&t| t < cut).count();
            ts.drain(..i);
            !ts.is_empty()
        });
        self.fails
            .iter()
            .map(|((h, ip), ts)| (h.clone(), ip.clone(), ts.len()))
            .collect()
    }
}

/// Window for repeated web panel access (see `WebAccessTracker`).
pub const WEB_ACCESS_WINDOW_MS: i64 = 60 * 60 * 1000;
/// Accesses per (host, user, ip) within the window that raise an alert.
pub const WEB_ACCESS_ALERT: usize = 60;

/// `web.access` timestamps per (host, user, ip) over the last hour: a script signing in to a
/// NAS admin panel every few seconds shows up as one alert.
#[derive(Default, Debug)]
pub struct WebAccessTracker {
    hits: BTreeMap<(String, String, String), Vec<i64>>,
}

impl WebAccessTracker {
    pub fn note(&mut self, host: &str, user: &str, ip: &str, times: u32, now_ms: i64) {
        let v = self
            .hits
            .entry((host.to_string(), user.to_string(), ip.to_string()))
            .or_default();
        v.extend(std::iter::repeat_n(now_ms, times as usize));
    }

    /// Drop accesses older than the window and return (host, user, ip, count).
    pub fn counts(&mut self, now_ms: i64) -> Vec<(String, String, String, usize)> {
        let cut = now_ms - WEB_ACCESS_WINDOW_MS;
        self.hits.retain(|_, ts| {
            let i = ts.iter().take_while(|&&t| t < cut).count();
            ts.drain(..i);
            !ts.is_empty()
        });
        self.hits
            .iter()
            .map(|((h, u, ip), ts)| (h.clone(), u.clone(), ip.clone(), ts.len()))
            .collect()
    }
}
