//! `gpulost-<pci address>`: the NVIDIA driver holds a GPU that no longer answers (Xid 79,
//! "fell off the bus"). It just disappears from the GPU list, so the agent reports it apart.
use super::rules::Want;
use crate::model::Metrics;
use crate::severity::Severity;

const PREFIX: &str = "gpulost-";
/// A GPU may be missing for a moment while the driver loads or resets it.
pub const SUSTAIN_GPU_LOST_MS: i64 = 2 * 60_000;

pub(super) fn key(k: &str) -> bool {
    k.starts_with(PREFIX)
}

pub(super) fn check(w: &mut Want, host: &str, m: &Metrics) {
    let Some(lost) = &m.gpus_lost else {
        w.carry(host, key);
        return;
    };
    for g in lost {
        let name = if g.name.is_empty() { "GPU" } else { &g.name };
        w.put(
            host,
            &format!("{PREFIX}{}", g.bus),
            Severity::Warn,
            format!("GPU {} stopped responding", g.bus),
            format!("{name} no longer answers the driver; restart the machine"),
            "",
        )
        .code(
            "gpu.lost",
            [("bus", g.bus.clone()), ("name", g.name.clone())],
        );
    }
}
