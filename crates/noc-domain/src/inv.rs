//! Host inventory (phase 3): slower-changing facts the agent reports beside `State`:
//! systemd units and timers, Docker containers, firewall, listening ports, mounts, SMART,
//! package updates, reachability probes, ZFS pools, hardware, plus which collectors ran and how.
//!
//! Sent in `Ingest.inv` only when it changed (or once a minute), and published to the
//! browser separately from the 2 s host updates. Every list defaults to empty and every
//! section is optional, so an older agent (no `inv`) or a host without Docker/ufw/smartctl
//! simply shows nothing for that section.
use serde::{Deserialize, Serialize};

/// How one collector fared on its last run.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CollectorState {
    /// Ran and produced data.
    #[default]
    Ok,
    /// Not applicable here (no Docker socket, no smartctl, ...). Not an error.
    Absent,
    /// The source exists but reading it was refused.
    Denied,
    /// The source exists but the run failed (timeout, parse error, ...).
    Error,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CollectorStatus {
    pub name: String,
    pub state: CollectorState,
    /// Short reason for absent/denied/error; empty when ok.
    pub msg: String,
    /// Machine-readable reason when not ok: `unsupported` (this platform has no such source),
    /// `not_installed` (`tool` is missing), `not_present` (nothing to read here), `denied`,
    /// `timeout`, `failed`. Empty when ok or from an older agent.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    /// The program or path the collector needs, e.g. `smartctl`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tool: String,
    /// Last run that produced data (unix ms); 0 never/unknown.
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub ok_at: i64,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

/// One systemd service unit.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Unit {
    pub name: String,
    pub desc: String,
    /// `active`, `inactive`, `failed`, `activating`, ...
    pub active: String,
    /// `running`, `exited`, `dead`, `auto-restart`, ...
    pub sub: String,
    /// When the unit last changed state (unix ms), 0 if unknown.
    pub since: i64,
    /// systemd `NRestarts` (automatic restarts since the unit was last started by hand).
    pub restarts: u32,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Timer {
    pub name: String,
    /// Unit it activates.
    pub unit: String,
    /// Next elapse (unix ms), 0 if none.
    pub next: i64,
    /// Last trigger (unix ms), 0 if never.
    pub last: i64,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Container {
    pub id: String,
    pub name: String,
    pub image: String,
    /// Docker `State`: running, exited, restarting, paused, created, dead.
    pub state: String,
    /// Docker `Status`, e.g. `Up 4 hours (healthy)`, `Exited (1) 2 days ago`.
    pub status: String,
    /// healthy, unhealthy, starting, or empty when there is no healthcheck.
    pub health: String,
    pub exit_code: i64,
    /// Container `RestartCount`.
    pub restarts: u32,
    /// Last exit was an OOM kill.
    pub oom_killed: bool,
    /// When the container last started (unix ms), 0 if unknown.
    pub started: i64,
    /// When it last exited (unix ms), 0 if it never did or is running.
    pub finished: i64,
    /// CPU % of one core (like `docker stats`), negative when not sampled.
    pub cpu: f64,
    pub mem: u64,
    /// Memory limit in bytes, 0 when unlimited.
    pub mem_limit: u64,
    /// Published ports, e.g. `0.0.0.0:3001->3001/tcp`.
    pub ports: Vec<String>,
    /// Compose project or swarm service, if any.
    pub group: String,
    /// Swarm label `com.docker.swarm.task.name` (`<service>.<slot>.<taskid>`), empty outside
    /// swarm. Older agents omit it; the hub then parses the container name instead.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub swarm_task: String,
}

impl Container {
    /// `(service, slot)` when this is a swarm task container. Slot is the replica number
    /// (replicated) or node id (global). Uses the task label, else `<group>.<slot>.<taskid>`
    /// from the name (works for agents that only send the group).
    pub fn swarm_slot(&self) -> Option<(&str, &str)> {
        let full = if self.swarm_task.is_empty() {
            self.name.as_str()
        } else {
            self.swarm_task.as_str()
        };
        let (rest, task) = full.rsplit_once('.')?;
        let task_ok = task.len() >= 20 && task.bytes().all(|b| b.is_ascii_alphanumeric());
        if !task_ok {
            return None;
        }
        let (svc, slot) = rest.rsplit_once('.')?;
        let slot_ok = !slot.is_empty() && slot.bytes().all(|b| b.is_ascii_alphanumeric());
        if svc.is_empty() || !slot_ok {
            return None;
        }
        if self.swarm_task.is_empty() && self.group != svc {
            return None;
        }
        Some((svc, slot))
    }
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FwRule {
    /// Destination port/proto or `Anywhere`.
    pub to: String,
    /// `ALLOW IN`, `DENY IN`, `REJECT OUT`, `LIMIT IN`, ...
    pub action: String,
    /// Source, e.g. `192.168.1.0/24`, `Anywhere`, `Anywhere on tailscale0`.
    pub from: String,
    pub v6: bool,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct BlockCount {
    /// `tcp/23`, `udp/53`, `icmp`, `22` (nft `th dport`), `tcp/80,443` (a set), or `any`
    /// (a counted drop rule without a destination port match).
    pub port: String,
    pub n: u64,
    /// Most frequent source address for this port; empty when unknown (nft counters).
    #[serde(alias = "top_src")]
    pub top_src: String,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Firewall {
    /// `ufw`, `nftables`, `none`.
    pub kind: String,
    pub active: bool,
    /// Default incoming policy: deny, drop, reject, allow, or empty if unknown.
    pub default_in: String,
    pub default_out: String,
    pub rules: Vec<FwRule>,
    /// nftables: number of rules when they are not translated one by one.
    pub rule_count: u32,
    /// Packets blocked in the last 24 h; negative when not known.
    pub blocked_24h: i64,
    /// Top blocked destination ports (most first, at most 5).
    pub top_blocked: Vec<BlockCount>,
    /// Where `blocked_24h` comes from: `log` (`[UFW BLOCK]` kernel log lines), `counters`
    /// (nftables drop/reject rule counters), or empty when unknown.
    pub blocked_from: String,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Listen {
    /// `tcp` or `udp`.
    pub proto: String,
    pub port: u16,
    /// Bound address: `0.0.0.0`, `::`, `127.0.0.1`, `100.64.80.85`, ...
    pub addr: String,
    /// Program name (`comm`) or empty when not resolved.
    pub prog: String,
    pub pid: i32,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Mount {
    pub path: String,
    pub dev: String,
    pub fs: String,
    pub total: u64,
    pub used: u64,
    /// Network filesystem (nfs, cifs, sshfs ...).
    pub net: bool,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SmartDisk {
    /// `/dev/nvme0`, `/dev/sda`.
    pub dev: String,
    pub model: String,
    pub serial: String,
    /// `ata`, `nvme`, `scsi`, `sat`, ...
    pub kind: String,
    /// smartctl overall-health self-assessment.
    pub passed: bool,
    pub temp: f64,
    pub hours: u64,
    /// ATA reallocated sectors (id 5).
    pub realloc: u64,
    /// ATA current pending sectors (id 197).
    pub pending: u64,
    /// NVMe media and data integrity errors.
    pub media_errors: u64,
    /// NVMe percentage used (wear), negative when not reported.
    pub wear: f64,
    /// ATA offline uncorrectable sectors (id 198).
    pub uncorrect: u64,
    /// NVMe critical warning bit field (0 = fine).
    pub crit_warning: u32,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Updates {
    pub pending: u32,
    pub security: u32,
    pub reboot: bool,
    /// Packages that asked for the reboot (`/var/run/reboot-required.pkgs`).
    pub reboot_pkgs: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Probe {
    /// Stable id: `gateway`, `internet`, `dns`, or `tcp:<host>:<port>`.
    pub id: String,
    /// Human target, e.g. `192.168.1.1`, `1.1.1.1`, `one.one.one.one`, `nas:2049`.
    pub target: String,
    /// `icmp`, `tcp`, `dns`.
    pub kind: String,
    pub ok: bool,
    /// Round trip in ms; negative when it failed.
    pub ms: f64,
    pub err: String,
    /// Consecutive failed runs (0 when the last run was ok).
    pub fails: u32,
    /// What was tried on the last run (the `internet` and `dns` probes try several targets and
    /// fail only when most of them do); empty from older agents and single-target probes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<ProbePath>,
}

/// One target of a multi-target probe.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProbePath {
    pub target: String,
    /// `icmp4`, `icmp6`, `tcp4`, `tcp6`, `https`, `dns`.
    pub kind: String,
    pub ok: bool,
    /// Round trip in ms; negative when it failed.
    pub ms: f64,
    pub err: String,
}

/// Virtual machines and containers of a hypervisor (Proxmox VE).
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Virt {
    /// `pve`.
    pub kind: String,
    pub version: String,
    pub guests: Vec<Guest>,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Guest {
    pub id: u32,
    pub name: String,
    /// `qemu` or `lxc`.
    pub kind: String,
    /// `running`, `stopped`, `paused`, ...
    pub status: String,
    /// Starts with the host (`onboot: 1`); a stopped one of these is a fault.
    pub onboot: bool,
    pub template: bool,
    pub cpus: f64,
    pub mem: u64,
    pub mem_max: u64,
    /// Seconds.
    pub uptime: u64,
    /// Newest vzdump/PBS backup (unix ms); 0 none found.
    pub last_backup: i64,
    /// The newest backup task of this guest failed; empty when it succeeded or is unknown.
    pub backup_err: String,
    /// Covered by an enabled backup job.
    pub backup_job: bool,
}

/// Synology DSM facts.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Syno {
    pub model: String,
    /// `7.2.2-72806 Update 11`.
    pub dsm: String,
    pub volumes: Vec<SynoVolume>,
    pub packages: Vec<SynoPackage>,
    pub backups: Vec<SynoBackup>,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SynoVolume {
    /// `/volume1`.
    pub path: String,
    /// `normal`, `degraded`, `crashed`, `repairing`, ... as DSM reports it.
    pub status: String,
    /// `raid0`, `raid1`, `raid5`, `shr`, `basic`, ...
    pub raid: String,
    pub fs: String,
    pub total: u64,
    pub used: u64,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SynoPackage {
    pub id: String,
    pub name: String,
    pub version: String,
    /// `running`, `stopped`, `broken`.
    pub status: String,
    /// Set to start with DSM; a stopped one of these is worth a look.
    pub enabled: bool,
}

/// One Hyper Backup task.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SynoBackup {
    pub name: String,
    /// `ok`, `failed`, `running`, `never`, `unknown`.
    pub result: String,
    /// Last successful run (unix ms); 0 never/unknown.
    pub last_ok: i64,
    pub last_run: i64,
    pub err: String,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Pool {
    pub name: String,
    /// ONLINE, DEGRADED, FAULTED, ...
    pub state: String,
    /// `zpool status -x` text for an unhealthy pool, trimmed.
    pub msg: String,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Inventory {
    pub collectors: Vec<CollectorStatus>,
    pub units: Vec<Unit>,
    pub timers: Vec<Timer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub containers: Option<Vec<Container>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall: Option<Firewall>,
    pub ports: Vec<Listen>,
    pub mounts: Vec<Mount>,
    pub smart: Vec<SmartDisk>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updates: Option<Updates>,
    pub reach: Vec<Probe>,
    pub pools: Vec<Pool>,
    /// Default IPv4 gateway, if any.
    pub gateway: String,
    /// Addresses per interface (`eth0` → `192.168.1.10/24`), for the Network page.
    pub addrs: Vec<IfAddr>,
    /// Hardware inventory (system, CPU, disks, sensors); absent from older agents.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware: Option<crate::hw::Hardware>,
    /// UPS units (NUT / apcupsd); empty when none is installed.
    pub ups: Vec<crate::ups::Ups>,
    /// Backup targets (`--backup`, `/etc/noc/backups.conf`); absent from older agents.
    pub backups: Vec<BackupStatus>,
    /// TLS endpoints and PEM files (`--cert`, `--cert-file`); absent from older agents.
    pub certs: Vec<CertInfo>,
    /// Hypervisor guests; absent when this host is not a hypervisor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub virt: Option<Virt>,
    /// Synology DSM facts; absent elsewhere.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub syno: Option<Syno>,
}

/// Last-success facts about one configured backup target: the newest mtime among the files
/// its glob matches (no contents are read).
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct BackupStatus {
    pub name: String,
    /// The configured path/glob.
    pub path: String,
    /// Newest mtime among matches (unix ms); 0 when nothing matches.
    pub last: i64,
    /// Size in bytes of that newest match.
    pub size: u64,
    /// How many paths matched.
    pub count: u32,
    /// Allowed age in seconds before the backup counts as stale.
    pub max_age: u64,
}

/// Leaf certificate expiry of one TLS endpoint or PEM file.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CertInfo {
    /// `host:port` or the PEM file path.
    pub target: String,
    /// `tls` or `file`.
    pub kind: String,
    /// Issuer common name (or the whole issuer when it has no CN).
    pub issuer: String,
    pub subject: String,
    /// notAfter (unix ms); 0 when unknown (see `err`).
    pub not_after: i64,
    /// Why the certificate could not be read; empty when ok.
    pub err: String,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct IfAddr {
    pub iface: String,
    pub addr: String,
}

impl Inventory {
    /// Record a collector's outcome, replacing an earlier entry of the same name.
    pub fn set_status(&mut self, name: &str, state: CollectorState, msg: impl Into<String>) {
        let s = CollectorStatus {
            name: name.to_string(),
            state,
            msg: msg.into(),
            ..Default::default()
        };
        match self.collectors.iter_mut().find(|c| c.name == name) {
            Some(c) => *c = s,
            None => {
                self.collectors.push(s);
                self.collectors.sort_by(|a, b| a.name.cmp(&b.name));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_json_is_default_and_round_trips() {
        let v: Inventory = serde_json::from_str("{}").unwrap();
        assert_eq!(v, Inventory::default());
        let j = serde_json::to_string(&v).unwrap();
        assert!(!j.contains("containers"), "{j}");
        let back: Inventory = serde_json::from_str(&j).unwrap();
        assert_eq!(back, v);
    }

    #[test]
    fn set_status_replaces_and_sorts() {
        let mut v = Inventory::default();
        v.set_status("ufw", CollectorState::Ok, "");
        v.set_status("docker", CollectorState::Absent, "no socket");
        v.set_status("ufw", CollectorState::Error, "timeout");
        assert_eq!(v.collectors.len(), 2);
        assert_eq!(v.collectors[0].name, "docker");
        assert_eq!(v.collectors[1].state, CollectorState::Error);
        let j = serde_json::to_string(&v.collectors[0]).unwrap();
        assert!(j.contains("\"absent\""), "{j}");
    }
}
