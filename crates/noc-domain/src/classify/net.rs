//! NetworkManager, wpa_supplicant and configurable extra-ident rules.
//! `\S` is spelled as the ASCII class `[^\t\n\x0C\r ]` to match Go (see ssh.rs).
use super::{Classifier, JournalEntry, codes, sev_from_priority};
use crate::event::Event;
use crate::severity::{Category, Severity};
use regex::Regex;
use std::sync::LazyLock;

const S: &str = r"[^\t\n\x0C\r ]";

fn re(p: &str) -> Regex {
    Regex::new(&p.replace(r"\S", S)).unwrap()
}

static RE_NM_STATE: LazyLock<Regex> =
    LazyLock::new(|| re(r"device \((\S+)\): state change: (\S+) -> (\S+)"));
static RE_NM_GLOBAL: LazyLock<Regex> = LazyLock::new(|| re(r"NetworkManager state is now (\S+)"));

pub(super) fn classify_nm(c: &mut Classifier, e: &JournalEntry, mut ev: Event) -> Option<Event> {
    let msg = e.msg.as_str();
    ev.cat = Category::Net;
    if let Some(m) = RE_NM_STATE.captures(msg) {
        let (dev, from, to) = (&m[1], &m[2], &m[3]);
        ev.msg = format!("Interface {dev}: {from} → {to}");
        ev.set_field("iface", dev);
        ev.params.insert("from".into(), from.into());
        ev.params.insert("to".into(), to.into());
        let key = format!("nmdev|{dev}");
        match to {
            "disconnected" | "failed" | "unavailable" => {
                ev.sev = Severity::Warn;
                ev.code = Some(codes::NM_DEVICE_DOWN.into());
                c.outages.down(&mut ev, &key);
            }
            "activated" => {
                ev.sev = Severity::Notice;
                ev.code = Some(codes::NM_DEVICE_RECOVERED.into());
                c.outages.up(&mut ev, &key, "down", &c.tz);
            }
            _ => return None,
        }
        return Some(ev);
    }
    if let Some(m) = RE_NM_GLOBAL.captures(msg) {
        ev.msg = format!("NetworkManager: {}", &m[1]);
        ev.params.insert("nm_state".into(), m[1].into());
        if &m[1] == "CONNECTED_GLOBAL" {
            ev.sev = Severity::Notice;
            ev.code = Some(codes::NM_ONLINE.into());
            c.outages.up(&mut ev, "nm|global", "disconnected", &c.tz);
        } else {
            ev.sev = Severity::Warn;
            ev.code = Some(codes::NM_OFFLINE.into());
            c.outages.down(&mut ev, "nm|global");
        }
        return Some(ev);
    }
    if e.priority <= 3 {
        ev.sev = sev_from_priority(e.priority);
        ev.code = Some(codes::NM_LOG.into());
        return Some(ev);
    }
    None
}

pub(super) fn classify_wpa(c: &mut Classifier, e: &JournalEntry, mut ev: Event) -> Option<Event> {
    let msg = e.msg.as_str();
    ev.cat = Category::Net;
    let iface = msg.split_once(": ").map_or(msg, |(a, _)| a);
    ev.set_field("iface", iface);
    let key = format!("wpa|{iface}");
    if msg.contains("CTRL-EVENT-DISCONNECTED")
        || msg.contains("CTRL-EVENT-AUTH-REJECT")
        || msg.contains("CTRL-EVENT-ASSOC-REJECT")
    {
        ev.sev = Severity::Warn;
        ev.code = Some(codes::WIFI_DOWN.into());
        c.outages.down(&mut ev, &key);
    } else if msg.contains("CTRL-EVENT-CONNECTED") {
        ev.sev = Severity::Notice;
        ev.code = Some(codes::WIFI_RECOVERED.into());
        c.outages.up(&mut ev, &key, "down", &c.tz);
    } else {
        return None;
    }
    Some(ev)
}

/// Idents configured via `extra_idents` (Go: the hard-coded network watchdog arm).
pub(super) fn classify_extra(e: &JournalEntry, mut ev: Event) -> Event {
    ev.cat = Category::Net;
    ev.sev = sev_from_priority(e.priority);
    if ev.sev == Severity::Info {
        ev.sev = Severity::Notice;
    }
    ev.params.insert("ident".into(), e.ident.clone());
    ev.code = Some(codes::IDENT_LOG.into());
    ev
}
