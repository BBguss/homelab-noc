//! UPS alerts: `ups-onbattery-<name>` (warn; crit on LB or under 5 minutes of runtime) and
//! `ups-battery-low-<name>` (crit on LB, warn under 20 % or when the UPS asks for a new battery).
use super::rules::{Want, num};
use crate::inv::Inventory;
use crate::severity::Severity;

/// Runtime (seconds) under which an outage on battery is critical.
pub const CRIT_RUNTIME_S: i64 = 300;
/// Charge (percent) under which the battery is called low.
pub const LOW_PCT: f64 = 20.0;

fn mins(s: i64) -> String {
    format!("{} min", (s + 59) / 60)
}

fn state(u: &crate::ups::Ups) -> String {
    let mut p = Vec::new();
    if u.battery >= 0.0 {
        p.push(format!("battery {:.0}%", u.battery));
    }
    if u.runtime >= 0 {
        p.push(format!("{} left", mins(u.runtime)));
    }
    if u.load >= 0.0 {
        p.push(format!("load {:.0}%", u.load));
    }
    p.join(" · ")
}

fn params(name: &str, u: &crate::ups::Ups) -> [(&'static str, String); 3] {
    // Empty when the UPS does not report the number.
    let known = |ok: bool, s: String| if ok { s } else { String::new() };
    [
        ("name", name.to_string()),
        ("pct", known(u.battery >= 0.0, num(u.battery))),
        ("runtime", known(u.runtime >= 0, u.runtime.to_string())),
    ]
}

pub(super) fn check(w: &mut Want, host: &str, v: &Inventory) {
    for u in &v.ups {
        let name = if u.name.is_empty() { "ups" } else { &u.name };
        if u.on_battery() {
            let crit = u.low_battery() || (u.runtime >= 0 && u.runtime < CRIT_RUNTIME_S);
            w.put(
                host,
                &format!("ups-onbattery-{name}"),
                if crit { Severity::Crit } else { Severity::Warn },
                format!("Power outage, UPS {name} on battery"),
                state(u),
                if crit { "crit" } else { "warn" },
            )
            .code("ups.onbattery", params(name, u));
        }
        let key = format!("ups-battery-low-{name}");
        if u.low_battery() {
            w.put(
                host,
                &key,
                Severity::Crit,
                format!("UPS {name} battery almost empty"),
                state(u),
                "lb",
            )
            .code("ups.battery", params(name, u));
        } else if u.replace_battery() {
            w.put(
                host,
                &key,
                Severity::Warn,
                format!("UPS {name} battery needs replacing"),
                state(u),
                "rb",
            )
            .code("ups.replace", params(name, u));
        } else if u.battery >= 0.0 && u.battery < LOW_PCT {
            w.put(
                host,
                &key,
                Severity::Warn,
                format!("UPS {name} battery low"),
                state(u),
                "low",
            )
            .code("ups.battery", params(name, u));
        }
    }
}
