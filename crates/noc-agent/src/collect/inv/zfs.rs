//! ZFS pool health: `zpool list -H -o name,health`, plus `zpool status -x <pool>` text
//! for any pool that is not ONLINE.
use super::{Outcome, exec, on_path};
use noc_domain::inv::Pool;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(15);
const MSG_MAX: usize = 600;

/// `zpool list -H -o name,health` (tab separated). "no pools available" → empty.
pub fn parse_list(s: &str) -> Vec<Pool> {
    s.lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            let name = f.next()?.trim();
            let state = f.next()?.trim();
            (!name.is_empty() && !state.is_empty()).then(|| Pool {
                name: name.to_string(),
                state: state.to_string(),
                msg: String::new(),
            })
        })
        .collect()
}

/// `zpool status -x` text trimmed to about 600 characters.
pub fn trim_status(s: &str) -> String {
    let t = s.trim();
    if t.chars().count() <= MSG_MAX {
        return t.to_string();
    }
    let mut out: String = t.chars().take(MSG_MAX).collect();
    out.push('…');
    out
}

pub async fn sample() -> Outcome<Vec<Pool>> {
    if !on_path("zpool") {
        return Outcome::Absent("zpool not installed".into());
    }
    let list = match exec(TIMEOUT, "zpool", &["list", "-H", "-o", "name,health"], &[]).await {
        Outcome::Ok(s) => s,
        o => return o.map(|_| Vec::new()),
    };
    let mut pools = parse_list(&list);
    for p in pools.iter_mut().filter(|p| p.state != "ONLINE") {
        if let Outcome::Ok(s) = exec(TIMEOUT, "zpool", &["status", "-x", &p.name], &[1]).await {
            p.msg = trim_status(&s);
        }
    }
    Outcome::Ok(pools)
}
