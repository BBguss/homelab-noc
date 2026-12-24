//! systemd unit failure/recovery rules and `systemctl` timestamp parsing.
use super::{Classifier, JournalEntry, codes, sev_from_priority};
use crate::event::Event;
use crate::severity::{Category, Severity};
use jiff::civil::DateTime;
use jiff::fmt::strtime::BrokenDownTime;
use jiff::tz::TimeZone;

/// Parses systemctl's `Sat 2026-11-14 00:00:02 WIB` as civil time in `tz` (the trailing zone
/// abbreviation is dropped). Returns unix ms, or `None` for `n/a` and other garbage.
pub fn parse_systemd_time(s: &str, tz: &TimeZone) -> Option<i64> {
    let (civil, _abbr) = s.trim().rsplit_once(char::is_whitespace)?;
    let tm = BrokenDownTime::parse("%a %Y-%m-%d %H:%M:%S", civil.trim_end()).ok()?;
    let dt: DateTime = tm.to_datetime().ok()?;
    Some(dt.to_zoned(tz.clone()).ok()?.timestamp().as_millisecond())
}

pub(super) fn classify(c: &mut Classifier, e: &JournalEntry, mut ev: Event) -> Option<Event> {
    let msg = e.msg.as_str();
    ev.cat = Category::Svc;
    if msg.contains("Failed with result")
        || msg.contains("Failed to start")
        || (msg.contains("Main process exited") && !msg.contains("status=0/SUCCESS"))
    {
        ev.sev = Severity::Warn;
        ev.code = Some(codes::UNIT_FAILED.into());
        if !e.unit.is_empty() {
            if !msg.starts_with(&e.unit) {
                ev.msg = format!("{}: {}", e.unit, ev.msg);
            }
            ev.set_field("unit", e.unit.as_str());
            c.outages.down(&mut ev, &format!("unit|{}", e.unit));
            ev.set_field("state", "failed");
        }
        return Some(ev);
    }
    if !e.unit.is_empty()
        && (msg.starts_with("Started ")
            || msg.starts_with("Finished ")
            || msg.contains("Deactivated successfully"))
    {
        let rest = ev
            .msg
            .strip_prefix(&format!("{}: ", e.unit))
            .unwrap_or(&ev.msg)
            .to_string();
        ev.sev = Severity::Notice;
        ev.msg = format!("{} recovered: {rest}", e.unit);
        ev.code = Some(codes::UNIT_RECOVERED.into());
        ev.set_field("unit", e.unit.as_str());
        let closed = c
            .outages
            .up(&mut ev, &format!("unit|{}", e.unit), "failed", &c.tz);
        return closed.then_some(ev);
    }
    if e.priority <= 3 {
        ev.sev = sev_from_priority(e.priority);
        ev.code = Some(codes::SYSTEMD_LOG.into());
        return Some(ev);
    }
    None
}
