//! UPS status through NUT (`upsc -l`, `upsc <name>`) or apcupsd (`apcaccess`). Neither tool is
//! installed by default: then the collector reports `absent`, which is not an error. See
//! docs/ups.md for how to enable it.
use super::{Outcome, exec, on_path};
use noc_domain::ups::Ups;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(10);
/// A host never has more than a handful of UPS units.
const MAX_UPS: usize = 8;

/// `key: value` lines of `upsc <name>` as pairs.
fn kv(s: &str) -> impl Iterator<Item = (&str, &str)> {
    s.lines().filter_map(|l| {
        let (k, v) = l.split_once(':')?;
        Some((k.trim(), v.trim()))
    })
}

/// Leading number of `"230.4 Volts"`, `"12"`, `"45.0 Minutes"`.
fn num(v: &str) -> Option<f64> {
    v.split_whitespace()
        .next()?
        .parse::<f64>()
        .ok()
        .filter(|n| n.is_finite())
}

/// Names from `upsc -l` (one per line; an optional `@host` part is kept as is).
pub fn parse_list(s: &str) -> Vec<String> {
    s.lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !l.contains(char::is_whitespace)
                && !l.starts_with("Error")
                && !l.starts_with("Init")
        })
        .map(String::from)
        .collect()
}

/// `upsc <name>` output. None when it has no `ups.status` (not a UPS answer).
pub fn parse_upsc(name: &str, s: &str) -> Option<Ups> {
    let mut u = Ups {
        name: name.to_string(),
        source: "nut".into(),
        battery: -1.0,
        runtime: -1,
        load: -1.0,
        input_v: -1.0,
        ..Default::default()
    };
    let mut have = false;
    for (k, v) in kv(s) {
        match k {
            "ups.status" => {
                u.status = v.split_whitespace().collect::<Vec<_>>().join(" ");
                have = true;
            }
            "battery.charge" => u.battery = num(v).unwrap_or(-1.0),
            "battery.runtime" => u.runtime = num(v).map_or(-1, |n| n as i64),
            "ups.load" => u.load = num(v).unwrap_or(-1.0),
            "input.voltage" => u.input_v = num(v).unwrap_or(-1.0),
            "device.model" | "ups.model" if u.model.is_empty() => u.model = v.to_string(),
            _ => {}
        }
    }
    have.then_some(u)
}

/// apcupsd status flags → NUT tokens.
fn apc_status(v: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for t in v.split_whitespace() {
        let m = match t.to_ascii_uppercase().as_str() {
            "ONLINE" => "OL",
            "ONBATT" => "OB",
            "LOWBATT" => "LB",
            "REPLACEBATT" => "RB",
            "CHARGING" => "CHRG",
            "DISCHARGING" => "DISCHRG",
            "OVERLOAD" => "OVER",
            "TRIM" => "TRIM",
            "BOOST" => "BOOST",
            "COMMLOST" => "OFF",
            "SHUTTING" | "DOWN" => continue,
            _ => continue,
        };
        if !out.contains(&m) {
            out.push(m);
        }
    }
    out.join(" ")
}

/// `apcaccess` (status) output. None without a `STATUS` line.
pub fn parse_apcaccess(s: &str) -> Option<Ups> {
    let mut u = Ups {
        source: "apcupsd".into(),
        battery: -1.0,
        runtime: -1,
        load: -1.0,
        input_v: -1.0,
        ..Default::default()
    };
    let mut have = false;
    for (k, v) in kv(s) {
        match k {
            "STATUS" => {
                u.status = apc_status(v);
                have = true;
            }
            "UPSNAME" => u.name = v.to_string(),
            "MODEL" => u.model = v.to_string(),
            "BCHARGE" => u.battery = num(v).unwrap_or(-1.0),
            "TIMELEFT" => u.runtime = num(v).map_or(-1, |n| (n * 60.0).round() as i64),
            "LOADPCT" => u.load = num(v).unwrap_or(-1.0),
            "LINEV" => u.input_v = num(v).unwrap_or(-1.0),
            _ => {}
        }
    }
    if u.name.is_empty() {
        u.name = "apcupsd".into();
    }
    have.then_some(u)
}

pub async fn sample() -> Outcome<Vec<Ups>> {
    let nut = on_path("upsc");
    let apc = on_path("apcaccess");
    if !nut && !apc {
        return Outcome::Absent("upsc/apcaccess not installed".into());
    }
    let mut out = Vec::new();
    let mut err: Option<Outcome<Vec<Ups>>> = None;
    if nut {
        match exec(TIMEOUT, "upsc", &["-l"], &[]).await {
            Outcome::Ok(list) => {
                for name in parse_list(&list).into_iter().take(MAX_UPS) {
                    match exec(TIMEOUT, "upsc", &[&name], &[]).await {
                        Outcome::Ok(s) => out.extend(parse_upsc(&name, &s)),
                        o => err = err.or(Some(o.map(|_| Vec::new()))),
                    }
                }
            }
            o => err = err.or(Some(o.map(|_| Vec::new()))),
        }
    }
    if apc {
        match exec(TIMEOUT, "apcaccess", &["status"], &[]).await {
            Outcome::Ok(s) => out.extend(parse_apcaccess(&s)),
            o => err = err.or(Some(o.map(|_| Vec::new()))),
        }
    }
    // A tool is installed but no UPS answered: report why; a working one wins.
    match err {
        Some(e) if out.is_empty() => e,
        _ => Outcome::Ok(out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UPSC_OL: &str = "battery.charge: 100\nbattery.runtime: 1820\nbattery.voltage: 13.6\ndevice.mfr: American Power Conversion\ndevice.model: Back-UPS ES 700G\ninput.voltage: 231.0\nups.load: 23\nups.status: OL\n";
    const UPSC_OB: &str = "battery.charge: 72\nbattery.runtime: 240\ndevice.model: SMT1500I\ninput.voltage: 0.0\nups.load: 41\nups.status: OB DISCHRG\n";

    #[test]
    fn nut_online() {
        let u = parse_upsc("apc", UPSC_OL).unwrap();
        assert_eq!(u.name, "apc");
        assert_eq!(u.source, "nut");
        assert_eq!(u.status, "OL");
        assert_eq!(u.battery, 100.0);
        assert_eq!(u.runtime, 1820);
        assert_eq!(u.load, 23.0);
        assert_eq!(u.input_v, 231.0);
        assert_eq!(u.model, "Back-UPS ES 700G");
        assert!(!u.on_battery() && !u.low_battery());
    }

    #[test]
    fn nut_on_battery_and_low() {
        let u = parse_upsc("smt", UPSC_OB).unwrap();
        assert!(u.on_battery());
        assert_eq!(u.status, "OB DISCHRG");
        assert_eq!(u.runtime, 240);
        assert_eq!(u.input_v, 0.0);
        let lb = parse_upsc("smt", "ups.status: OB LB\nbattery.charge: 9\n").unwrap();
        assert!(lb.on_battery() && lb.low_battery());
        assert_eq!(lb.runtime, -1);
        assert_eq!(lb.load, -1.0);
    }

    #[test]
    fn nut_error_or_garbage_is_none() {
        assert!(parse_upsc("x", "Error: Data stale\n").is_none());
        assert!(parse_upsc("x", "").is_none());
        let u = parse_upsc("x", "ups.status: OL\nbattery.charge: n/a\n").unwrap();
        assert_eq!(u.battery, -1.0);
    }

    #[test]
    fn nut_list() {
        assert_eq!(parse_list("apc\nserver-ups\n"), vec!["apc", "server-ups"]);
        assert!(parse_list("Error: Connection failure\n").is_empty());
        assert!(parse_list("").is_empty());
    }

    const APC: &str = "APC      : 001,036,0889\nDATE     : 2026-11-30 10:00:00 +0700\nHOSTNAME : forge\nUPSNAME  : rack-ups\nMODEL    : Smart-UPS 1500\nSTATUS   : ONLINE\nLINEV    : 229.0 Volts\nLOADPCT  : 18.0 Percent\nBCHARGE  : 100.0 Percent\nTIMELEFT : 52.0 Minutes\nMBATTCHG : 5 Percent\n";

    #[test]
    fn apcupsd_online() {
        let u = parse_apcaccess(APC).unwrap();
        assert_eq!(u.name, "rack-ups");
        assert_eq!(u.source, "apcupsd");
        assert_eq!(u.status, "OL");
        assert_eq!(u.battery, 100.0);
        assert_eq!(u.runtime, 52 * 60);
        assert_eq!(u.load, 18.0);
        assert_eq!(u.input_v, 229.0);
        assert_eq!(u.model, "Smart-UPS 1500");
    }

    #[test]
    fn apcupsd_on_battery_flags() {
        let s = "STATUS   : ONBATT LOWBATT\nBCHARGE  : 8.0 Percent\nTIMELEFT : 1.5 Minutes\n";
        let u = parse_apcaccess(s).unwrap();
        assert_eq!(u.status, "OB LB");
        assert_eq!(u.runtime, 90);
        assert_eq!(u.name, "apcupsd");
        assert!(parse_apcaccess("Error: cannot connect\n").is_none());
    }

    #[tokio::test]
    async fn sample_is_absent_or_ok_never_panics() {
        match sample().await {
            Outcome::Ok(_) | Outcome::Absent(_) | Outcome::Denied(_) | Outcome::Error(_) => {}
        }
    }
}
