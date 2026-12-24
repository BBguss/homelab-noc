//! What the agent can and cannot see on this host: one stable list of collector names for
//! every platform, and why a collector has no data.
//!
//! The reason and tool sent to the hub are derived from the [`Outcome`] message by
//! [`why`], so messages follow these forms: `<tool> not installed`, `<tool>: <error>`,
//! `<tool>: timed out after 10s`, `... not supported ...`; any other `Absent` message means
//! there is nothing to read here.
use super::inv::Outcome;
use noc_domain::inv::CollectorState;
use noc_domain::model::Metrics;

/// Every collector name, on every platform (documented in `docs/architecture.md`).
pub const ALL: [&str; 27] = [
    "backups",
    "certs",
    "cpu_temp",
    "docker",
    "firewall",
    "gpu",
    "hardware",
    "load",
    "log",
    "mem_pressure",
    "mounts",
    "oom",
    "pm2",
    "ports",
    "psi",
    "reach",
    "sessions",
    "smart",
    "syno",
    "tailscale",
    "top_procs",
    "units",
    "updates",
    "ups",
    "virt",
    "wifi",
    "zfs",
];

/// Collectors without a source on `os` (`linux`, `darwin`, `windows`): name and message.
pub fn unsupported(os: &str) -> &'static [(&'static str, &'static str)] {
    match os {
        "darwin" => &[
            (
                "cpu_temp",
                "not supported: macOS gives temperatures only to private interfaces",
            ),
            ("gpu", "not supported on macOS"),
            ("oom", "not supported on macOS"),
            ("psi", "not supported on macOS (see mem_pressure)"),
            ("syno", "not supported on macOS"),
            ("virt", "not supported on macOS"),
            ("wifi", "not supported on macOS"),
        ],
        "windows" => &[
            ("cpu_temp", "not supported on Windows"),
            ("load", "not supported: Windows has no load average"),
            ("mem_pressure", "not supported on Windows"),
            ("oom", "not supported on Windows"),
            ("psi", "not supported on Windows"),
            ("sessions", "not supported on Windows"),
            ("syno", "not supported on Windows"),
            ("virt", "not supported on Windows"),
            ("wifi", "not supported on Windows"),
        ],
        _ => &[("mem_pressure", "not supported on Linux (see psi)")],
    }
}

/// Statuses of the sources behind [`Metrics`], from one sample. Collectors that `os` does
/// not support are left to [`unsupported`].
pub fn from_metrics(os: &str, m: &Metrics) -> Vec<(&'static str, Outcome<()>)> {
    let have = |ok: bool, msg: &str| {
        if ok {
            Outcome::Ok(())
        } else {
            Outcome::Absent(msg.into())
        }
    };
    let mut v = vec![
        (
            "cpu_temp",
            have(m.cpu_temp > 0.0, "no CPU temperature sensor (hwmon)"),
        ),
        ("load", Outcome::Ok(())),
        (
            "mem_pressure",
            if m.mem_pressure.is_empty() {
                Outcome::Error("sysctl: no memory pressure level".into())
            } else {
                Outcome::Ok(())
            },
        ),
        (
            "oom",
            have(
                m.oom_kills.is_some(),
                "not supported by this kernel (no oom_kill in /proc/vmstat)",
            ),
        ),
        (
            "psi",
            have(
                m.psi.is_some(),
                "not supported by this kernel (no /proc/pressure)",
            ),
        ),
        // Collected only while memory is tight; the source itself is always there.
        ("top_procs", Outcome::Ok(())),
        ("wifi", have(m.wifi.is_some(), "no Wi-Fi interface")),
    ];
    let skip = unsupported(os);
    v.retain(|(n, _)| !skip.iter().any(|(s, _)| s == n));
    v
}

/// The program or path a message starts with (`smartctl: exit 1`, `zpool not installed`).
fn tool_of(msg: &str) -> &str {
    let t = msg
        .strip_suffix(" not installed")
        .or_else(|| msg.split_once(": ").map(|(t, _)| t))
        .unwrap_or("");
    if t.contains(char::is_whitespace) {
        ""
    } else {
        t
    }
}

/// `CollectorStatus.reason` and `.tool` for a collector's state and message.
pub fn why(state: &CollectorState, msg: &str) -> (&'static str, String) {
    let reason = match state {
        CollectorState::Ok => return ("", String::new()),
        CollectorState::Denied => "denied",
        CollectorState::Error if msg.contains("timed out") => "timeout",
        CollectorState::Error => "failed",
        CollectorState::Absent if msg.contains("not supported") => {
            return ("unsupported", String::new());
        }
        CollectorState::Absent if msg.ends_with(" not installed") => "not_installed",
        CollectorState::Absent => "not_present",
    };
    (reason, tool_of(msg).to_string())
}
