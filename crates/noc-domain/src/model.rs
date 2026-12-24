//! Wire structs; JSON names match Go v1.1.1 `model.go`.
use serde::Deserializer;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Go marshals nil slices/maps as `null`; accept that as the default value.
fn null_as_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

fn is_zero(v: &f64) -> bool {
    *v == 0.0
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Pressure stall information (Linux `/proc/pressure/*`): share of the last 10 s, in percent,
/// that some (or all) runnable tasks were stalled waiting for the resource.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Psi {
    /// memory `some avg10`
    pub mem_some: f64,
    /// memory `full avg10`: every non-idle task stalled on memory (reclaim/swap thrash)
    pub mem_full: f64,
    /// cpu `some avg10`
    pub cpu_some: f64,
    /// io `some avg10`
    pub io_some: f64,
}

/// One of the processes holding the most memory, sent only while memory is tight.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TopProc {
    pub pid: i32,
    pub name: String,
    pub user: String,
    /// Resident set size, bytes.
    pub rss: u64,
    /// systemd unit (`nmd.service` → `nmd`), user slice (`user-1000`) or container
    /// (`docker:3f2a9c1b7d2e`); empty when unknown.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub unit: String,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Iface {
    pub name: String,
    pub rx: f64,
    pub tx: f64,
    pub up: bool,
    pub kind: String,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Gpu {
    pub index: i32,
    pub name: String,
    pub util: f64,
    pub mem_used: f64,
    pub mem_total: f64,
    pub temp: f64,
    pub power: f64,
}

/// A GPU the driver still holds but that no longer answers (fell off the bus).
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LostGpu {
    /// PCI address, `0000:01:00.0`.
    pub bus: String,
    /// Model, empty when unknown.
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Remote {
    pub addr: String,
    pub n: i32,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Wifi {
    pub iface: String,
    pub quality: f64,
    pub signal: f64,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Metrics {
    pub ts: i64,
    pub cpu: f64,
    pub cores: i32,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub mem_total: u64,
    pub mem_used: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    /// Linux `MemAvailable` (bytes); 0 unknown. `memUsed` is `memTotal - memAvailable` there.
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub mem_available: u64,
    /// Linux `Mlocked` (bytes): pages locked in RAM with mlock(); 0 unknown or none.
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub mlocked: u64,
    /// Linux `Unevictable` (bytes): pages reclaim cannot touch (mlock, ramfs, ...).
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub unevictable: u64,
    /// Linux `Shmem` (bytes): tmpfs and shared memory.
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub shmem: u64,
    /// Linux PSI averages; absent when the kernel has no `/proc/pressure` or on macOS/Windows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psi: Option<Psi>,
    /// Cumulative OOM kills since boot (`/proc/vmstat` `oom_kill`); absent when unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oom_kills: Option<u64>,
    /// Top processes by RSS; only while memory is tight (see the agent), else empty.
    #[serde(
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub top_procs: Vec<TopProc>,
    /// macOS memory pressure level: `normal`, `warn` or `critical`; empty elsewhere.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mem_pressure: String,
    pub disk_total: u64,
    pub disk_used: u64,
    pub uptime: f64,
    pub cpu_temp: f64,
    /// Hottest physical disk, °C (0 unknown); refreshed about once a minute.
    #[serde(skip_serializing_if = "is_zero")]
    pub disk_temp: f64,
    pub net_rx: f64,
    pub net_tx: f64,
    #[serde(deserialize_with = "null_as_default")]
    pub ifaces: Vec<Iface>,
    pub def_iface: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wifi: Option<Wifi>,
    #[serde(deserialize_with = "null_as_default")]
    pub gpus: Vec<Gpu>,
    /// GPUs that stopped responding (Linux, NVIDIA); absent when unknown: not checked yet,
    /// nvidia-smi gave no answer, another OS or an older agent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpus_lost: Option<Vec<LostGpu>>,
    #[serde(deserialize_with = "null_as_default")]
    pub tcp: BTreeMap<String, u32>,
    #[serde(deserialize_with = "null_as_default")]
    pub ssh_conns: Vec<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub remotes: Vec<Remote>,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Pm2Proc {
    pub name: String,
    pub status: String,
    pub pid: i32,
    pub mem: u64,
    pub cpu: f64,
    pub restarts: i32,
    pub since: i64,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TsPeer {
    pub name: String,
    pub ip: String,
    pub os: String,
    pub online: bool,
    pub direct: bool,
    pub relay: String,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Tailscale {
    #[serde(rename = "self")]
    pub self_: String,
    pub ip: String,
    pub online: i32,
    pub total: i32,
    #[serde(deserialize_with = "null_as_default")]
    pub peers: Vec<TsPeer>,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Session {
    pub user: String,
    pub tty: String,
    pub from: String,
    pub since: String,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct State {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    #[serde(deserialize_with = "null_as_default")]
    pub failed_units: Vec<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub pm2: Vec<Pm2Proc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tailscale: Option<Tailscale>,
    #[serde(deserialize_with = "null_as_default")]
    pub sessions: Vec<Session>,
    pub agent_ver: String,
    /// Git commit the agent was built from (12 hex digits, `-dirty` suffix when the tree was
    /// not clean); empty from agents older than this field.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub agent_build: String,
    /// Commit time of `agent_build` (unix ms); 0 unknown.
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub agent_built: i64,
    /// Agent platform: `linux`, `darwin` or `windows`; empty from older agents (Linux).
    pub platform: String,
    /// CPU architecture: `amd64`, `arm64`, ...; empty from older agents.
    pub arch: String,
}
