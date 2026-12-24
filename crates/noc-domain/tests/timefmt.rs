use jiff::tz::TimeZone;
use noc_domain::timefmt::{clock, day, fmt_dur, go_dur, rfc3339, trunc};

fn jkt() -> TimeZone {
    TimeZone::get("Asia/Jakarta").unwrap()
}
const T0: i64 = 1794600522000; // 2026-11-14 03:08:42 WIB

#[test]
fn fmt_dur_matches_go() {
    for (ms, want) in [
        (0, "<1s"),
        (748, "<1s"),
        (8000, "8s"),
        (125000, "2m 5s"),
        (3723000, "1h 2m"),
        (90000000, "25h 0m"),
    ] {
        assert_eq!(fmt_dur(ms), want);
    }
}

#[test]
fn go_dur_matches_go_duration_string() {
    for (ms, want) in [
        (0, "0s"),
        (15_400, "15s"),
        (15_500, "16s"),
        (60_000, "1m0s"),
        (3_725_000, "1h2m5s"),
    ] {
        assert_eq!(go_dur(ms), want);
    }
}

#[test]
fn clock_and_rfc3339_use_given_zone() {
    assert_eq!(clock(T0, &jkt()), "03:08:42");
    assert_eq!(rfc3339(T0, &jkt()), "2026-11-14T03:08:42+07:00");
    assert_eq!(rfc3339(T0, &TimeZone::UTC), "2026-11-13T20:08:42Z");
    assert_eq!(day(T0, &jkt()), "2026-11-14");
}

#[test]
fn trunc_never_splits_a_char() {
    assert_eq!(trunc("abc", 3), "abc");
    assert_eq!(trunc("abcd", 3), "abc…");
    assert_eq!(trunc("aé", 2), "a…");
}
