//! AppArmor denials (AVC from the kernel, USER_AVC from dbus).
use super::codes;
use crate::event::Event;
use crate::severity::{Category, Severity};
use crate::timefmt::trunc;
use regex::Regex;
use std::collections::HashMap;
use std::sync::LazyLock;

// ASCII classes, as in Go's RE2 (`\w`, `\s` are ASCII-only there).
static RE_AUDIT_KV: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"([0-9A-Za-z_]+)=(?:"([^"]*)"|([^\t\n\x0c\r '"]+))"#).unwrap());

const FIELD_KEYS: [&str; 13] = [
    "class",
    "comm",
    "pid",
    "denied_mask",
    "mask",
    "bus",
    "path",
    "interface",
    "member",
    "peer",
    "peer_label",
    "capname",
    "signal",
];

/// Describes an AppArmor denial; `None` when the record is not a `DENIED` one.
pub(super) fn apparmor_event(mut ev: Event, msg: &str) -> Option<Event> {
    let body = match msg.find("msg='") {
        Some(i) => &msg[i + 5..], // USER_AVC: the denial sits inside msg='...'
        None => msg,
    };
    let mut kv: HashMap<&str, &str> = HashMap::new();
    for m in RE_AUDIT_KV.captures_iter(body) {
        let val = m.get(2).or_else(|| m.get(3)).map_or("", |x| x.as_str());
        kv.entry(m.get(1).unwrap().as_str()).or_insert(val); // first value wins
    }
    let get = |k: &str| kv.get(k).copied().unwrap_or("");
    if get("apparmor") != "DENIED" {
        return None;
    }
    let mut profile = get("profile");
    if profile.is_empty() {
        profile = get("label");
    }
    ev.cat = Category::Audit;
    ev.sev = Severity::Notice;
    ev.set_field("profile", profile);
    ev.set_field("operation", get("operation"));
    for k in FIELD_KEYS {
        if !get(k).is_empty() {
            ev.set_field(k, get(k));
        }
    }
    let mut target;
    let mut extra = String::new();
    if !get("bus").is_empty() {
        target = format!("{}.{}", get("interface"), get("member"))
            .trim_matches('.')
            .to_string();
        if !get("name").is_empty() {
            target.push_str(" → ");
            target.push_str(get("name"));
            ev.set_field("dbus_name", get("name"));
        }
        extra = format!("bus {}", get("bus"));
    } else if !get("capname").is_empty() {
        target = format!("capability {}", get("capname"));
    } else {
        target = get("name").to_string();
        if target.is_empty() {
            target = get("peer").to_string();
        }
        if !get("comm").is_empty() {
            extra = format!("comm {}", get("comm"));
        }
    }
    let mut mask = get("denied_mask");
    if mask.is_empty() {
        mask = get("mask"); // USER_AVC (dbus) names it plainly
    }
    if !mask.is_empty() {
        if !extra.is_empty() {
            extra.push_str(", ");
        }
        extra.push_str("mask ");
        extra.push_str(mask);
    }
    if !target.is_empty() {
        ev.set_field("target", target.as_str());
    }
    let mut out = format!("AppArmor DENIED {profile}: {} {target}", get("operation"))
        .trim()
        .to_string();
    if !extra.is_empty() {
        out.push_str(&format!(" ({extra})"));
    }
    ev.msg = trunc(&out, 400);
    ev.code = Some(codes::APPARMOR_DENIED.into());
    Some(ev)
}
