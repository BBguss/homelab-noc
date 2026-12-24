//! Windows services from the Service Control Manager, reported as inventory units under
//! the same `units` collector as systemd.
//!
//! A service is *failed* when it is set to start automatically, is stopped, and its last
//! exit code is an error. Exit 0 (stopped cleanly, e.g. a trigger-start service that went
//! idle) and 1077 (`ERROR_SERVICE_NEVER_STARTED`, e.g. a delayed start still pending) are
//! not failures. Stopped services that are not automatic are left out of the list, as
//! there are a hundred or more of them on a stock install.
use super::Outcome;
use noc_domain::inv::Unit;

/// `SERVICE_AUTO_START`.
pub const AUTO_START: u32 = 2;
const ERROR_SERVICE_NEVER_STARTED: u32 = 1077;
/// `ERROR_SERVICE_SPECIFIC_ERROR`: the real code is the service-specific one.
const ERROR_SERVICE_SPECIFIC_ERROR: u32 = 1066;

/// (active, sub) for one service, or `None` when it is left out (stopped, not automatic).
pub fn svc_state(
    state: u32,
    start_type: u32,
    exit_code: u32,
    specific_exit: u32,
) -> Option<(&'static str, String)> {
    Some(match state {
        4 => ("active", "running".into()),
        2 => ("activating", "start-pending".into()),
        3 => ("deactivating", "stop-pending".into()),
        5 => ("active", "continue-pending".into()),
        6 => ("active", "pause-pending".into()),
        7 => ("active", "paused".into()),
        1 if start_type == AUTO_START => match exit_code {
            0 | ERROR_SERVICE_NEVER_STARTED => ("inactive", "dead".into()),
            ERROR_SERVICE_SPECIFIC_ERROR => ("failed", format!("exit-code {specific_exit}")),
            c => ("failed", format!("exit-code {c}")),
        },
        _ => return None,
    })
}

/// Raw SCM rows → units (failed first, then by name).
pub fn to_units(raw: &[(String, String, u32, u32, u32, u32)]) -> Vec<Unit> {
    let mut v: Vec<Unit> = raw
        .iter()
        .filter_map(|(name, display, state, start, exit, specific)| {
            let (active, sub) = svc_state(*state, *start, *exit, *specific)?;
            Some(Unit {
                name: name.clone(),
                desc: display.clone(),
                active: active.into(),
                sub,
                since: 0,
                restarts: 0,
            })
        })
        .collect();
    super::units::sort_units(&mut v);
    v
}

#[cfg(windows)]
pub async fn sample() -> Outcome<Vec<Unit>> {
    let r = tokio::task::spawn_blocking(crate::collect::windows::services).await;
    match r {
        Ok(Ok(list)) => {
            let raw: Vec<_> = list
                .into_iter()
                .map(|s| {
                    (
                        s.name,
                        s.display,
                        s.state,
                        s.start_type,
                        s.exit_code,
                        s.specific_exit,
                    )
                })
                .collect();
            Outcome::Ok(to_units(&raw))
        }
        Ok(Err(e)) => Outcome::Denied(e),
        Err(e) => Outcome::Error(format!("services: {e}")),
    }
}

#[cfg(not(windows))]
pub async fn sample() -> Outcome<Vec<Unit>> {
    Outcome::Absent("services: not supported on this OS".into())
}
