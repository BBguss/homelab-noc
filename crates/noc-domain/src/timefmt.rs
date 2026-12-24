//! Time and text formatting ported from Go `journal.go`. Zones are always passed in.
use jiff::{Timestamp, Zoned, tz::TimeZone};

fn zoned(ms: i64, tz: &TimeZone) -> Zoned {
    Timestamp::from_millisecond(ms)
        .unwrap_or(Timestamp::UNIX_EPOCH)
        .to_zoned(tz.clone())
}

/// "8s", "2m 5s" or "1h 2m".
pub fn fmt_dur(ms: i64) -> String {
    let s = ms / 1000;
    if ms < 1000 {
        "<1s".into()
    } else if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m {}s", s / 60, s % 60)
    } else {
        format!("{}h {}m", s / 3600, s % 3600 / 60)
    }
}

/// Go `Duration.Round(time.Second).String()` (half away from zero).
pub fn go_dur(ms: i64) -> String {
    let secs = (ms.unsigned_abs() + 500) / 1000;
    let sign = if ms < 0 && secs > 0 { "-" } else { "" };
    let (h, m, s) = (secs / 3600, secs % 3600 / 60, secs % 60);
    if h > 0 {
        format!("{sign}{h}h{m}m{s}s")
    } else if m > 0 {
        format!("{sign}{m}m{s}s")
    } else {
        format!("{sign}{s}s")
    }
}

pub fn clock(ms: i64, tz: &TimeZone) -> String {
    zoned(ms, tz).strftime("%H:%M:%S").to_string()
}

pub fn rfc3339(ms: i64, tz: &TimeZone) -> String {
    let z = zoned(ms, tz);
    if z.offset().seconds() == 0 {
        z.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
    } else {
        z.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string()
    }
}

pub fn day(ms: i64, tz: &TimeZone) -> String {
    zoned(ms, tz).strftime("%Y-%m-%d").to_string()
}

/// Hour of the day, 0..23.
pub fn hour(ms: i64, tz: &TimeZone) -> u8 {
    zoned(ms, tz).hour().unsigned_abs()
}

/// Cut to at most `n` bytes at a char boundary, appending `…` when shortened.
pub fn trunc(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut cut = n;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &s[..cut])
}
