//! Linux `/sys` and `/proc` readers for the hardware collector. Every function takes the
//! filesystem root (`/` live, a temp dir in tests) and never fails: missing files are empty.
use super::parse;
use noc_domain::hw::{HwCpu, HwDisk, HwGpu, HwNic, HwSystem, Sensor};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn read(p: &Path) -> String {
    std::fs::read_to_string(p)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn read_num<T: std::str::FromStr>(p: &Path) -> Option<T> {
    read(p).parse().ok()
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Basename of the target of a symlink (`device/driver` → `nvme`).
fn link_name(p: &Path) -> String {
    std::fs::read_link(p)
        .ok()
        .and_then(|t| t.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_default()
}

/// DMI (x86) or device-tree model (ARM boards).
pub fn system(root: &Path) -> HwSystem {
    let id = root.join("sys/class/dmi/id");
    let g = |f: &str| parse::dmi_clean(&read(&id.join(f)));
    let mut s = HwSystem {
        vendor: g("sys_vendor"),
        product: g("product_name"),
        board: g("board_name"),
        bios: g("bios_version"),
        chassis: read_num::<u32>(&id.join("chassis_type"))
            .map(parse::chassis_kind)
            .unwrap_or("")
            .to_string(),
    };
    let bv = g("board_vendor");
    if !bv.is_empty() && !s.board.is_empty() && !s.board.contains(&bv) && bv != s.vendor {
        s.board = format!("{bv} {}", s.board);
    }
    let low = format!("{} {}", s.vendor, s.product).to_ascii_lowercase();
    if [
        "qemu",
        "kvm",
        "vmware",
        "virtualbox",
        "hyper-v",
        "virtual machine",
        "xen",
    ]
    .iter()
    .any(|k| low.contains(k))
    {
        s.chassis = "vm".into();
    }
    // Some boxes (NAS units included) claim "notebook": believe it only with a battery.
    if s.chassis == "laptop"
        && !names(&root.join("sys/class/power_supply"))
            .iter()
            .any(|n| n.starts_with("BAT"))
    {
        s.chassis = String::new();
    }
    if s.product.is_empty() {
        // `/proc/device-tree/model` ends in NUL.
        s.product = read(&root.join("proc/device-tree/model"))
            .trim_end_matches('\0')
            .to_string();
    }
    s
}

pub fn cpu(root: &Path) -> HwCpu {
    let mut c = parse::parse_cpuinfo(&read(&root.join("proc/cpuinfo")));
    let freq = root.join("sys/devices/system/cpu/cpu0/cpufreq");
    if let Some(k) = read_num::<f64>(&freq.join("cpuinfo_max_freq")) {
        c.max_mhz = (k / 1000.0).round();
    }
    if c.mhz == 0.0
        && let Some(k) = read_num::<f64>(&freq.join("scaling_cur_freq"))
    {
        c.mhz = (k / 1000.0).round();
    }
    c
}

pub fn mem_total(root: &Path) -> u64 {
    read(&root.join("proc/meminfo"))
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok())
        .map_or(0, |kb| kb * 1024)
}

/// Kernel block devices that are not physical disks.
const SKIP_BLOCK: [&str; 13] = [
    "loop", "ram", "zram", "dm-", "md", "sr", "fd", "nbd", "rbd", "zd", "synoboot", "mtdblock",
    "ubi",
];

/// A physical disk found in sysfs plus the block devices stacked on it.
#[derive(Clone, Debug, Default)]
pub struct BlockDisk {
    pub disk: HwDisk,
    /// NVMe controller (`nvme0`) for `nvme0n1`.
    pub ctrl: String,
    /// `maj:min` of the disk, its partitions and every holder above them (md, dm).
    pub devnums: BTreeSet<String>,
    /// Holder names (md2, dm-0, ...) reached from this disk.
    pub holders: BTreeSet<String>,
    /// Every name a mount source may use for this disk: partitions, holders and dm names
    /// (`sata1p3`, `md2`, `dm-6`, `cachedev_2`). Btrfs reports an anonymous `0:N` device in
    /// mountinfo, so mounts are also matched by source name.
    pub names: BTreeSet<String>,
}

impl BlockDisk {
    /// Whether a mountinfo entry (`maj:min`, source) sits on this disk.
    pub fn backs(&self, majmin: &str, source: &str) -> bool {
        if self.devnums.contains(majmin) {
            return true;
        }
        let src = source
            .strip_prefix("/dev/mapper/")
            .or_else(|| source.strip_prefix("/dev/"));
        src.is_some_and(|n| self.names.contains(n))
    }
}

fn holders_rec(root: &Path, name: &str, out: &mut BTreeSet<String>, depth: u32) {
    if depth > 6 {
        return;
    }
    for h in names(&root.join("sys/class/block").join(name).join("holders")) {
        if out.insert(h.clone()) {
            holders_rec(root, &h, out, depth + 1);
        }
    }
}

/// Every physical disk in `/sys/block` with model, size, media and bus from sysfs alone.
pub fn disks(root: &Path) -> Vec<BlockDisk> {
    let blk = root.join("sys/block");
    let mut out = Vec::new();
    for name in names(&blk) {
        if SKIP_BLOCK.iter().any(|p| name.starts_with(p)) {
            continue;
        }
        let d = blk.join(&name);
        let dev = d.join("device");
        if !dev.exists() {
            continue;
        }
        let size = read_num::<u64>(&d.join("size")).unwrap_or(0) * 512;
        if size == 0 {
            continue;
        }
        let real = std::fs::canonicalize(&d)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let rot = read(&d.join("queue/rotational")) == "1";
        let removable = read(&d.join("removable")) == "1";
        let (bus, kind) = if name.starts_with("nvme") {
            ("nvme", "nvme")
        } else if name.starts_with("mmcblk") {
            ("mmc", "mmc")
        } else if name.starts_with("vd") || name.starts_with("xvd") {
            (
                if name.starts_with("vd") {
                    "virtio"
                } else {
                    "xen"
                },
                "virtual",
            )
        } else {
            let bus = if real.contains("/usb") {
                "usb"
            } else if name.starts_with("sata") || real.contains("/ata") {
                "sata"
            } else if real.contains("/host") && real.contains("sas") {
                "sas"
            } else {
                "scsi"
            };
            (bus, if rot { "hdd" } else { "ssd" })
        };
        let mut disk = HwDisk {
            name: name.clone(),
            size,
            kind: kind.into(),
            bus: bus.into(),
            source: "sysfs".into(),
            ..Default::default()
        };
        let mut ctrl = String::new();
        if bus == "nvme" {
            // /sys/block/nvme0n1/device → the controller (`nvme0`).
            ctrl = link_name(&dev);
            if ctrl.is_empty() || !ctrl.starts_with("nvme") {
                ctrl = name.split('n').take(2).collect::<Vec<_>>().join("n");
            }
            disk.model = parse::squash(&read(&dev.join("model")));
            disk.serial = read(&dev.join("serial"));
            disk.firmware = read(&dev.join("firmware_rev"));
        } else if bus == "mmc" {
            disk.model = read(&dev.join("name"));
            disk.serial = read(&dev.join("serial"));
            let t = read(&dev.join("type"));
            if !t.is_empty() {
                disk.bus = format!("mmc ({t})");
            }
        } else {
            let vendor = read(&dev.join("vendor"));
            let model = read(&dev.join("model"));
            disk.model = if vendor.is_empty() || vendor == "ATA" || model.starts_with(&vendor) {
                parse::squash(&model)
            } else {
                parse::squash(&format!("{vendor} {model}"))
            };
            disk.firmware = read(&dev.join("rev"));
            // Synology exposes the serial here; others only through SMART / vpd pages.
            disk.serial = read(&dev.join("syno_disk_serial"));
            if disk.serial.is_empty() {
                disk.serial = read(&dev.join("serial"));
            }
        }
        if removable && bus == "usb" && disk.kind == "hdd" {
            disk.kind = String::new();
        }
        let mut b = BlockDisk {
            disk,
            ctrl,
            ..Default::default()
        };
        let mut parts = vec![name.clone()];
        for p in names(&d) {
            if d.join(&p).join("partition").exists() {
                parts.push(p);
            }
        }
        for p in &parts {
            let pdir = if p == &name { d.clone() } else { d.join(p) };
            let n = read(&pdir.join("dev"));
            if !n.is_empty() {
                b.devnums.insert(n);
            }
            holders_rec(root, p, &mut b.holders, 0);
            b.names.insert(p.clone());
        }
        for h in &b.holders {
            let n = read(&root.join("sys/class/block").join(h).join("dev"));
            if !n.is_empty() {
                b.devnums.insert(n);
            }
            b.names.insert(h.clone());
            let dm = dm_name(root, h);
            if !dm.is_empty() {
                b.names.insert(dm);
            }
        }
        out.push(b);
    }
    out
}

/// Partition name → its disk (`sata1p3` → `sata1`, `nvme0n1p2` → `nvme0n1`).
pub fn part_to_disk(disks: &[BlockDisk], root: &Path, part: &str) -> Option<String> {
    let blk = root.join("sys/block");
    disks
        .iter()
        .find(|b| b.disk.name == part || blk.join(&b.disk.name).join(part).is_dir())
        .map(|b| b.disk.name.clone())
}

/// One sensor value: hwmon temps are millidegrees, voltages millivolts, fans rpm.
fn scale(kind: &str, raw: f64) -> f64 {
    match kind {
        "temp" | "volt" => raw / 1000.0,
        _ => raw,
    }
}

/// All hwmon sensors (temperatures, fans, voltages), labelled. NVMe and drivetemp sensors
/// get `role = disk:<kernel name>`.
pub fn hwmon(root: &Path, disks: &[BlockDisk]) -> Vec<Sensor> {
    let base = root.join("sys/class/hwmon");
    let mut out = Vec::new();
    for hw in names(&base) {
        let dir = base.join(&hw);
        let chip = read(&dir.join("name"));
        if chip.is_empty() {
            continue;
        }
        let disk_role = disk_of_hwmon(&dir, &chip, disks);
        let files = names(&dir);
        let mut idx: BTreeMap<(String, u32), ()> = BTreeMap::new();
        for f in &files {
            let Some(stem) = f.strip_suffix("_input") else {
                continue;
            };
            for (pre, kind) in [("temp", "temp"), ("fan", "fan"), ("in", "volt")] {
                if let Some(n) = stem.strip_prefix(pre).and_then(|n| n.parse::<u32>().ok()) {
                    idx.insert((kind.to_string(), n), ());
                }
            }
        }
        for (kind, n) in idx.keys() {
            let pre = match kind.as_str() {
                "temp" => "temp",
                "fan" => "fan",
                _ => "in",
            };
            let Some(raw) = read_num::<f64>(&dir.join(format!("{pre}{n}_input"))) else {
                continue;
            };
            let value = scale(kind, raw);
            // Unplugged fan headers and absent probes read 0 (or -273 °C).
            if (kind == "fan" && value <= 0.0) || (kind == "temp" && value <= -40.0) {
                continue;
            }
            let label = read(&dir.join(format!("{pre}{n}_label")));
            let label = if label.is_empty() {
                format!("{pre}{n}")
            } else {
                label
            };
            let opt = |suffix: &str| {
                read_num::<f64>(&dir.join(format!("{pre}{n}_{suffix}")))
                    .map(|v| (scale(kind, v) * 10.0).round() / 10.0)
                    .filter(|v| *v > 0.0 && *v < 200.0)
            };
            let role = match &disk_role {
                Some(d) if kind == "temp" => format!("disk:{d}"),
                _ => parse::sensor_role(&chip, &label),
            };
            out.push(Sensor {
                chip: chip.clone(),
                label,
                kind: kind.clone(),
                value: (value * 10.0).round() / 10.0,
                max: if kind == "temp" { opt("max") } else { None },
                crit: if kind == "temp" { opt("crit") } else { None },
                role,
            });
        }
    }
    out
}

/// The disk an `nvme` or `drivetemp` hwmon belongs to.
fn disk_of_hwmon(dir: &Path, chip: &str, disks: &[BlockDisk]) -> Option<String> {
    match chip {
        "nvme" => {
            let ctrl = link_name(&dir.join("device"));
            disks
                .iter()
                .find(|b| !b.ctrl.is_empty() && b.ctrl == ctrl)
                .map(|b| b.disk.name.clone())
        }
        "drivetemp" => names(&dir.join("device/block")).into_iter().next(),
        _ => None,
    }
}

/// Thermal zones (fallback when hwmon has no temperatures).
pub fn thermal_zones(root: &Path) -> Vec<Sensor> {
    let base = root.join("sys/class/thermal");
    names(&base)
        .into_iter()
        .filter(|z| z.starts_with("thermal_zone"))
        .filter_map(|z| {
            let d = base.join(&z);
            let t = read_num::<f64>(&d.join("temp"))? / 1000.0;
            let ty = read(&d.join("type"));
            (t > -40.0).then(|| Sensor {
                chip: ty.clone(),
                label: z.clone(),
                kind: "temp".into(),
                value: (t * 10.0).round() / 10.0,
                role: parse::sensor_role(&ty, ""),
                ..Default::default()
            })
        })
        .collect()
}

/// Physical network interfaces (those with a `device` link), without MAC addresses.
pub fn nics(root: &Path) -> Vec<HwNic> {
    let base = root.join("sys/class/net");
    names(&base)
        .into_iter()
        .filter_map(|n| {
            let d = base.join(&n);
            if !d.join("device").exists() {
                return None;
            }
            let up = read(&d.join("operstate")) == "up";
            Some(HwNic {
                driver: link_name(&d.join("device/driver")),
                speed: if up {
                    read_num::<i64>(&d.join("speed"))
                        .filter(|s| *s > 0)
                        .map_or(0, |s| s as u32)
                } else {
                    0
                },
                duplex: if up {
                    read(&d.join("duplex"))
                        .chars()
                        .filter(|c| c.is_ascii_alphabetic())
                        .collect::<String>()
                        .replace("unknown", "")
                } else {
                    String::new()
                },
                up,
                wireless: d.join("wireless").exists() || d.join("phy80211").exists(),
                mtu: read_num(&d.join("mtu")).unwrap_or(0),
                name: n,
            })
        })
        .collect()
}

/// Display adapters straight from PCI sysfs (when `lspci` is missing).
pub fn pci_gpus(root: &Path) -> Vec<HwGpu> {
    let base = root.join("sys/bus/pci/devices");
    names(&base)
        .into_iter()
        .filter_map(|bus| {
            let d = base.join(&bus);
            let class = read(&d.join("class"));
            if !class.starts_with("0x03") {
                return None;
            }
            let vendor = match read(&d.join("vendor")).as_str() {
                "0x10de" => "NVIDIA",
                "0x1002" => "AMD",
                "0x8086" => "Intel",
                "0x1a03" => "ASPEED",
                _ => "",
            };
            Some(HwGpu {
                name: format!("{vendor} {}", read(&d.join("device")))
                    .trim()
                    .to_string(),
                vendor: vendor.into(),
                bus,
                ..Default::default()
            })
        })
        .collect()
}

/// Driver and (amdgpu) VRAM for a GPU from PCI sysfs.
pub fn gpu_details(root: &Path, g: &mut HwGpu) {
    let d: PathBuf = root.join("sys/bus/pci/devices").join(&g.bus);
    if g.driver.is_empty() {
        g.driver = link_name(&d.join("driver"));
    }
    if g.vram == 0 {
        g.vram = read_num(&d.join("mem_info_vram_total")).unwrap_or(0);
    }
    if g.link.is_empty() {
        let speed = read(&d.join("current_link_speed"));
        let width = read(&d.join("current_link_width"));
        let gen_ = match speed.split_whitespace().next() {
            Some("2.5") => "gen1",
            Some("5.0") | Some("5") => "gen2",
            Some("8.0") | Some("8") => "gen3",
            Some("16.0") | Some("16") => "gen4",
            Some("32.0") | Some("32") => "gen5",
            _ => "",
        };
        if !gen_.is_empty() && !width.is_empty() && width != "0" {
            g.link = format!("{gen_} x{width}");
        }
    }
}

/// Block device `maj:min` → kernel name for md / dm holders (to name arrays and LVM).
pub fn dm_name(root: &Path, holder: &str) -> String {
    read(&root.join("sys/class/block").join(holder).join("dm/name"))
}
