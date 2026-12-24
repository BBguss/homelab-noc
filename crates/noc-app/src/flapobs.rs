//! Feeds a host's inventory/state into the flap tracker (`noc_domain::flap`).
use noc_domain::flap::{CONTAINER, FlapTracker, GUEST, PM2, Sample, UNIT};
use noc_domain::inv::Inventory;
use noc_domain::model::State;

/// Observe whatever the update carried. Units, containers and guests come from the inventory,
/// pm2 from the state; a kind the update does not carry is left alone.
pub(crate) fn observe(
    t: &mut FlapTracker,
    host: &str,
    state: Option<&State>,
    inv: Option<&Inventory>,
    now: i64,
) {
    if let Some(inv) = inv {
        // Oneshot/timer units cycle inactive->running by design; only a unit that is
        // `running` now counts a later start time as a restart.
        let units: Vec<Sample> = inv
            .units
            .iter()
            .map(|u| Sample {
                kind: UNIT,
                name: u.name.clone(),
                restarts: i64::from(u.restarts),
                since: u.since,
                up: u.sub == "running",
            })
            .collect();
        t.observe(host, &[UNIT], &units, now);
        if let Some(cs) = &inv.containers {
            let ctrs: Vec<Sample> = cs
                .iter()
                .map(|c| Sample {
                    kind: CONTAINER,
                    name: c.name.clone(),
                    restarts: i64::from(c.restarts),
                    since: c.started,
                    up: c.state == "running",
                })
                .collect();
            t.observe(host, &[CONTAINER], &ctrs, now);
        }
        if let Some(v) = &inv.virt {
            let guests: Vec<Sample> = v.guests.iter().filter(|g| !g.template).map(guest).collect();
            t.observe(host, &[GUEST], &guests, now);
        }
    }
    if let Some(st) = state {
        let apps: Vec<Sample> = st
            .pm2
            .iter()
            .map(|p| Sample {
                kind: PM2,
                name: p.name.clone(),
                restarts: i64::from(p.restarts),
                since: p.since,
                up: p.status == "online",
            })
            .collect();
        t.observe(host, &[PM2], &apps, now);
    }
}

/// A guest has no restart counter, only an uptime that starts over. The same reading can come
/// in many times, so its start time is not `now - uptime` but a scale on which only a lower
/// uptime, or running after having been stopped, is later.
fn guest(g: &noc_domain::inv::Guest) -> Sample {
    const LATEST: i64 = 1 << 52;
    let up = g.status == "running";
    Sample {
        kind: GUEST,
        name: if g.name.is_empty() {
            g.id.to_string()
        } else {
            g.name.clone()
        },
        restarts: 0,
        since: match g.status.as_str() {
            "running" => LATEST - i64::try_from(g.uptime).unwrap_or(0).min(LATEST / 2),
            "stopped" => 1,
            _ => 0,
        },
        up,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use noc_domain::inv::{Container, Guest, Unit, Virt};
    use noc_domain::model::Pm2Proc;

    fn inv(unit_restarts: u32, ctr_restarts: u32) -> Inventory {
        Inventory {
            units: vec![Unit {
                name: "a.service".into(),
                sub: "running".into(),
                active: "active".into(),
                restarts: unit_restarts,
                ..Default::default()
            }],
            containers: Some(vec![Container {
                name: "db".into(),
                state: "running".into(),
                restarts: ctr_restarts,
                ..Default::default()
            }]),
            ..Default::default()
        }
    }

    #[test]
    fn counts_units_containers_and_pm2() {
        let mut t = FlapTracker::default();
        let st = |r| State {
            pm2: vec![Pm2Proc {
                name: "web".into(),
                status: "online".into(),
                restarts: r,
                ..Default::default()
            }],
            ..Default::default()
        };
        observe(&mut t, "h", Some(&st(0)), Some(&inv(0, 0)), 0);
        observe(&mut t, "h", Some(&st(2)), Some(&inv(1, 3)), 60_000);
        let r = t.rates("h", 60_000);
        assert_eq!(r["pm|web"], 2);
        assert_eq!(r["u|a.service"], 1);
        assert_eq!(r["c|db"], 3);
        // a state-only update keeps unit/container history
        observe(&mut t, "h", Some(&st(2)), None, 120_000);
        assert_eq!(t.rates("h", 120_000)["c|db"], 3);
    }

    #[test]
    fn counts_guests_by_their_uptime() {
        let mut t = FlapTracker::default();
        let mut feed = |status: &str, uptime, now| {
            let v = Inventory {
                virt: Some(Virt {
                    guests: vec![Guest {
                        id: 100,
                        name: "web".into(),
                        status: status.into(),
                        uptime,
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                ..Default::default()
            };
            observe(&mut t, "h", None, Some(&v), now);
            t.rates("h", now).get("vm|web").copied().unwrap_or(0)
        };
        assert_eq!(feed("running", 900, 0), 0);
        assert_eq!(feed("running", 900, 30_000), 0, "the same reading again");
        assert_eq!(feed("running", 960, 60_000), 0);
        assert_eq!(
            feed("running", 15, 120_000),
            1,
            "restarted between two looks"
        );
        assert_eq!(feed("stopped", 0, 180_000), 1);
        assert_eq!(feed("", 0, 210_000), 1, "not read");
        assert_eq!(feed("running", 20, 240_000), 2);
        assert_eq!(feed("paused", 50, 300_000), 2);
        assert_eq!(feed("running", 80, 360_000), 2);
    }
}
