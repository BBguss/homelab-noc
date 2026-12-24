//! Hardware inventory: system, CPU, memory, GPUs, NICs, physical disks (with SMART and
//! temperature), RAID arrays and sensors. OS-neutral: every agent (Linux, macOS, Windows)
//! fills what it can and leaves the rest empty / `None`.
//!
//! Sent inside [`crate::inv::Inventory::hardware`]. Temperatures are refreshed about once a
//! minute, the rest every few minutes.
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Hardware {
    pub system: HwSystem,
    pub cpu: HwCpu,
    pub mem: HwMem,
    pub gpus: Vec<HwGpu>,
    pub nics: Vec<HwNic>,
    pub disks: Vec<HwDisk>,
    /// Software RAID / pools the disks belong to (md, ZFS).
    pub arrays: Vec<HwArray>,
    pub sensors: Vec<Sensor>,
    /// What could not be read and why, e.g. `dmidecode: needs root (memory slots)`.
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HwSystem {
    pub vendor: String,
    pub product: String,
    pub board: String,
    pub bios: String,
    /// `desktop`, `laptop`, `server`, `nas`, `vm`, ... or empty.
    pub chassis: String,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HwCpu {
    pub model: String,
    pub sockets: u32,
    pub cores: u32,
    pub threads: u32,
    /// Current average clock, MHz (0 unknown).
    pub mhz: f64,
    /// Highest clock, MHz (0 unknown).
    pub max_mhz: f64,
    /// Package temperature, °C.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temp: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HwMem {
    /// Bytes visible to the OS.
    pub total: u64,
    /// Number of memory slots (0 unknown).
    pub slots: u32,
    /// Populated slots (empty when unknown, e.g. not root).
    pub dimms: Vec<Dimm>,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Dimm {
    pub slot: String,
    pub size: u64,
    /// DDR4, DDR5, LPDDR4, ...
    pub kind: String,
    /// MT/s (configured speed when known).
    pub speed: u32,
    pub maker: String,
    pub part: String,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HwGpu {
    pub name: String,
    pub vendor: String,
    /// PCI address, e.g. `0000:01:00.0`.
    pub bus: String,
    pub driver: String,
    /// Bytes of video memory (0 unknown).
    pub vram: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temp: Option<f64>,
    /// Utilisation %.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub util: Option<f64>,
    /// Watts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub power: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub power_limit: Option<f64>,
    /// Fan %.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fan: Option<f64>,
    /// PCIe link, e.g. `gen3 x16`.
    pub link: String,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HwNic {
    pub name: String,
    pub driver: String,
    /// Link speed in Mbit/s; 0 when unknown or down.
    pub speed: u32,
    /// `full`, `half` or empty.
    pub duplex: String,
    pub up: bool,
    pub wireless: bool,
    pub mtu: u32,
}

/// One physical disk.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HwDisk {
    /// Kernel name: `sda`, `nvme0n1`, `sata1`, `mmcblk0`, `disk0`.
    pub name: String,
    pub model: String,
    /// Full serial; the UI shows only the last 4 characters.
    pub serial: String,
    pub firmware: String,
    /// Bytes.
    pub size: u64,
    /// Media: `hdd`, `ssd`, `nvme`, `mmc`, `virtual`, or empty when unknown.
    pub kind: String,
    /// Interface: `sata`, `sas`, `nvme`, `usb`, `mmc`, `virtio`, ...
    pub bus: String,
    /// Spindle speed for HDDs (0 unknown / SSD).
    pub rpm: u32,
    /// °C.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temp: Option<f64>,
    /// SMART overall health: `passed`, `failed`, or empty when unknown.
    pub health: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hours: Option<u64>,
    /// ATA reallocated sectors (id 5).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub realloc: Option<u64>,
    /// ATA current pending sectors (id 197).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending: Option<u64>,
    /// ATA offline uncorrectable sectors (id 198).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uncorrect: Option<u64>,
    /// NVMe media and data integrity errors.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_errors: Option<u64>,
    /// NVMe percentage used (wear), may exceed 100.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wear: Option<f64>,
    /// NVMe available spare %.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spare: Option<f64>,
    /// NVMe critical warning bit field (0 = fine).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crit_warning: Option<u32>,
    /// Where the health data came from: `smartctl`, `nvme`, `sysfs`, ...
    pub source: String,
    /// The disk was spun down at the last check (not woken up to read it).
    pub standby: bool,
    /// Arrays / pools this disk is part of, e.g. `md2`, `tank`.
    pub arrays: Vec<String>,
    /// Mount points backed by this disk (directly or through RAID / LVM).
    pub mounts: Vec<String>,
    /// Why some data is missing, e.g. `SMART needs root`.
    pub note: String,
}

impl HwDisk {
    /// NVMe disks run hotter by design: they get their own thresholds.
    pub fn is_nvme(&self) -> bool {
        self.kind == "nvme" || self.bus == "nvme"
    }

    /// Bad / pending / uncorrectable sectors plus NVMe media errors.
    pub fn bad_sectors(&self) -> u64 {
        [
            self.realloc,
            self.pending,
            self.uncorrect,
            self.media_errors,
        ]
        .iter()
        .map(|v| v.unwrap_or(0))
        .sum()
    }
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HwArray {
    /// `md2`, `tank`.
    pub name: String,
    /// `md` or `zfs`.
    pub kind: String,
    /// `raid0`, `raid1`, `raid5`, `mirror`, ...
    pub level: String,
    /// `active`, `degraded`, `ONLINE`, ...
    pub state: String,
    /// md member status, e.g. `[UUU_]`.
    pub status: String,
    /// Member disks (kernel names).
    pub disks: Vec<String>,
    pub size: u64,
    /// Running md action: `resync`, `recovery`, `reshape`, `check`; empty when idle.
    pub sync: String,
    /// Progress of `sync` in percent; `None` when idle or not reported (e.g. `resync=PENDING`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_pct: Option<f64>,
    /// Estimated minutes until `sync` finishes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_eta_min: Option<f64>,
    /// ZFS: the pool's last scan line (`scrub repaired 0B ... on Sun Nov 8 ...`); empty if none.
    pub last_scrub: String,
}

impl HwArray {
    /// Members in the md status (`[UU_]` is 3), 0 when unknown.
    pub fn slots(&self) -> usize {
        self.status
            .chars()
            .filter(|c| matches!(c, 'U' | '_'))
            .count()
    }
    /// Members that are up (`U`).
    pub fn up(&self) -> usize {
        self.status.chars().filter(|c| *c == 'U').count()
    }
    /// Mirror / parity levels keep data when a member fails; `raid0`, `linear` and a mirror
    /// with a single member do not.
    pub fn redundant(&self) -> bool {
        let l = self.level.as_str();
        if matches!(l, "raid0" | "linear" | "") {
            return false;
        }
        if matches!(l, "raid1" | "mirror") {
            return self.slots().max(self.disks.len()) >= 2;
        }
        true
    }
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Sensor {
    /// Chip / driver: `k10temp`, `coretemp`, `nvme`, `acpitz`, `drivetemp`, `nct6775`.
    pub chip: String,
    /// Sensor label: `Tctl`, `Package id 0`, `Composite`, `temp1`, `fan2`.
    pub label: String,
    /// `temp` (°C), `fan` (rpm) or `volt` (V).
    pub kind: String,
    pub value: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crit: Option<f64>,
    /// What it measures when known: `cpu`, `disk:<name>`, `gpu`, `board`.
    pub role: String,
}

/// Temperature limits (°C) used by the alert rules and mirrored in the web UI.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TempLimits {
    pub warn: f64,
    pub crit: f64,
}

/// HDD / SATA SSD.
pub const DISK_TEMP: TempLimits = TempLimits {
    warn: 50.0,
    crit: 60.0,
};
pub const NVME_TEMP: TempLimits = TempLimits {
    warn: 70.0,
    crit: 80.0,
};
pub const CPU_TEMP: TempLimits = TempLimits {
    warn: 85.0,
    crit: 95.0,
};
pub const GPU_TEMP: TempLimits = TempLimits {
    warn: 80.0,
    crit: 85.0,
};
/// An active temperature alert clears only this far below its threshold (no flapping).
pub const TEMP_HYSTERESIS: f64 = 3.0;

impl Hardware {
    /// The hottest disk and its temperature.
    pub fn hottest_disk(&self) -> Option<(&HwDisk, f64)> {
        self.disks
            .iter()
            .filter_map(|d| d.temp.filter(|t| *t > 0.0).map(|t| (d, t)))
            .max_by(|a, b| a.1.total_cmp(&b.1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_round_trip_and_hottest() {
        let v: Hardware = serde_json::from_str("{}").unwrap();
        assert_eq!(v, Hardware::default());
        assert!(v.hottest_disk().is_none());
        let mut h = Hardware::default();
        h.disks.push(HwDisk {
            name: "sda".into(),
            temp: Some(41.0),
            ..Default::default()
        });
        h.disks.push(HwDisk {
            name: "nvme0n1".into(),
            kind: "nvme".into(),
            temp: Some(55.0),
            ..Default::default()
        });
        let (d, t) = h.hottest_disk().unwrap();
        assert_eq!((d.name.as_str(), t), ("nvme0n1", 55.0));
        assert!(d.is_nvme());
        let j = serde_json::to_string(&h.disks[0]).unwrap();
        assert!(!j.contains("wear") && j.contains("\"temp\":41"), "{j}");
    }
}
