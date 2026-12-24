//! Pure parsers for the hardware collector (text in, structs out; no I/O). Portable: the
//! formats are Linux tools' output, but parsing them works anywhere, so tests run everywhere.
use noc_domain::hw::{Dimm, HwArray, HwCpu, HwGpu, Sensor};
use std::collections::{BTreeMap, BTreeSet};

/// `/proc/cpuinfo`: model, sockets, cores, threads, average current MHz.
pub fn parse_cpuinfo(s: &str) -> HwCpu {
    let mut cpu = HwCpu::default();
    let mut sockets: BTreeSet<String> = BTreeSet::new();
    // physical id → "cpu cores"
    let mut cores_per: BTreeMap<String, u32> = BTreeMap::new();
    let mut cur_phys = String::from("0");
    let (mut mhz_sum, mut mhz_n) = (0.0, 0u32);
    let mut threads = 0u32;
    let mut hw_model = String::new();
    for l in s.lines() {
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        match k {
            "processor" => {
                threads += 1;
                cur_phys = "0".into();
            }
            "model name" | "cpu model" if cpu.model.is_empty() => cpu.model = squash(v),
            // ARM boards: `Hardware : BCM2835`, `Model : Raspberry Pi 4 Model B`.
            "Hardware" | "Model" if hw_model.is_empty() => hw_model = squash(v),
            "physical id" => {
                cur_phys = v.to_string();
                sockets.insert(v.to_string());
            }
            "cpu cores" => {
                if let Ok(n) = v.parse() {
                    cores_per.insert(cur_phys.clone(), n);
                }
            }
            "cpu MHz" => {
                if let Ok(f) = v.parse::<f64>() {
                    mhz_sum += f;
                    mhz_n += 1;
                }
            }
            _ => {}
        }
    }
    if cpu.model.is_empty() {
        cpu.model = hw_model;
    }
    cpu.threads = threads;
    cpu.sockets = sockets.len().max(usize::from(threads > 0)) as u32;
    cpu.cores = if cores_per.is_empty() {
        threads
    } else {
        cores_per.values().sum()
    };
    if mhz_n > 0 {
        cpu.mhz = (mhz_sum / f64::from(mhz_n)).round();
    }
    cpu
}

/// Collapse runs of whitespace (`AMD Ryzen 5  5600G` → `AMD Ryzen 5 5600G`).
pub fn squash(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// DMI placeholder strings that mean "not set".
pub fn dmi_clean(s: &str) -> String {
    let t = squash(s);
    let low = t.to_ascii_lowercase();
    const JUNK: [&str; 9] = [
        "to be filled by o.e.m.",
        "default string",
        "system product name",
        "system manufacturer",
        "not specified",
        "not applicable",
        "none",
        "o.e.m.",
        "unknown",
    ];
    if JUNK.contains(&low.as_str()) || low.chars().all(|c| c == '0' || c == ' ') {
        String::new()
    } else {
        t
    }
}

/// SMBIOS chassis type number → coarse kind.
pub fn chassis_kind(n: u32) -> &'static str {
    match n {
        3..=7 | 13 | 15 | 16 | 24 | 35 | 36 => "desktop",
        8..=10 | 14 | 30..=32 => "laptop",
        17 | 23 | 25 | 28 | 29 => "server",
        _ => "",
    }
}

/// `16 GB`, `16384 MB`, `8192 kB` → bytes; `No Module Installed` → 0.
fn dmi_size(s: &str) -> u64 {
    let mut it = s.split_whitespace();
    let (Some(n), Some(u)) = (it.next(), it.next()) else {
        return 0;
    };
    let Ok(n) = n.parse::<u64>() else { return 0 };
    match u {
        "TB" => n << 40,
        "GB" => n << 30,
        "MB" => n << 20,
        "kB" | "KB" => n << 10,
        _ => 0,
    }
}

/// `dmidecode -t 17`: (number of slots, populated DIMMs).
pub fn parse_dmidecode_mem(s: &str) -> (u32, Vec<Dimm>) {
    let mut slots = 0;
    let mut out = Vec::new();
    for block in s.split("\n\n") {
        if !block.lines().any(|l| l.trim() == "Memory Device") {
            continue;
        }
        slots += 1;
        let mut d = Dimm::default();
        let mut bank = String::new();
        let mut speed = 0;
        let mut conf = 0;
        for l in block.lines() {
            let Some((k, v)) = l.split_once(':') else {
                continue;
            };
            let v = v.trim();
            match k.trim() {
                "Size" => d.size = dmi_size(v),
                "Locator" => d.slot = v.to_string(),
                "Bank Locator" => bank = v.to_string(),
                "Type" => d.kind = dmi_clean(v),
                "Speed" => {
                    speed = v
                        .split_whitespace()
                        .next()
                        .and_then(|x| x.parse().ok())
                        .unwrap_or(0)
                }
                "Configured Memory Speed" | "Configured Clock Speed" => {
                    conf = v
                        .split_whitespace()
                        .next()
                        .and_then(|x| x.parse().ok())
                        .unwrap_or(0)
                }
                "Manufacturer" => d.maker = dmi_clean(v),
                "Part Number" => d.part = dmi_clean(v),
                _ => {}
            }
        }
        if d.size == 0 {
            continue;
        }
        if d.slot.is_empty() {
            d.slot = bank;
        }
        d.speed = if conf > 0 { conf } else { speed };
        out.push(d);
    }
    (slots, out)
}

/// Fields of one `lspci -Dmm -nn` line: quoted strings and bare words.
fn lspci_fields(l: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut q = false;
    for c in l.chars() {
        match c {
            '"' => {
                if q {
                    out.push(std::mem::take(&mut cur));
                }
                q = !q;
            }
            ' ' if !q => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// `GP104 [GeForce GTX 1070] [1b81]` → (`GP104 [GeForce GTX 1070]`, `1b81`).
fn strip_id(s: &str) -> (String, String) {
    if let Some(i) = s.rfind(" [")
        && s.ends_with(']')
    {
        let id = &s[i + 2..s.len() - 1];
        if id.len() == 4 && id.chars().all(|c| c.is_ascii_hexdigit()) {
            return (s[..i].to_string(), id.to_string());
        }
    }
    (s.to_string(), String::new())
}

/// Display adapters from `lspci -Dmm -nn` (class 03xx): bus, vendor, product name.
pub fn parse_lspci_gpus(s: &str) -> Vec<HwGpu> {
    s.lines()
        .filter_map(|l| {
            let f = lspci_fields(l);
            if f.len() < 4 {
                return None;
            }
            let (_, class) = strip_id(&f[1]);
            if !class.starts_with("03") {
                return None;
            }
            let (vendor, _) = strip_id(&f[2]);
            let (dev, _) = strip_id(&f[3]);
            // Prefer the marketing name in brackets: `GP104 [GeForce GTX 1070]`.
            let name = match (dev.find('['), dev.rfind(']')) {
                (Some(a), Some(b)) if b > a => dev[a + 1..b].to_string(),
                _ => dev.clone(),
            };
            let bus = if f[0].matches(':').count() == 1 {
                format!("0000:{}", f[0])
            } else {
                f[0].clone()
            };
            Some(HwGpu {
                name,
                vendor: short_vendor(&vendor),
                bus: bus.to_ascii_lowercase(),
                ..Default::default()
            })
        })
        .collect()
}

fn short_vendor(v: &str) -> String {
    let low = v.to_ascii_lowercase();
    if low.contains("nvidia") {
        "NVIDIA".into()
    } else if low.contains("advanced micro devices")
        || low.starts_with("amd")
        || low.contains("ati ")
    {
        "AMD".into()
    } else if low.starts_with("intel") {
        "Intel".into()
    } else {
        squash(
            v.trim_end_matches(", Inc.")
                .trim_end_matches(" Corporation"),
        )
    }
}

/// Fields asked from `nvidia-smi --format=csv,noheader,nounits`.
pub const NVIDIA_QUERY: &str = "index,name,pci.bus_id,temperature.gpu,utilization.gpu,memory.total,power.draw,power.limit,fan.speed,pcie.link.gen.current,pcie.link.width.current";

/// `nvidia-smi --query-gpu=NVIDIA_QUERY` CSV. `[N/A]` / `[Not Supported]` → None.
pub fn parse_nvidia_hw(csv: &str) -> Vec<HwGpu> {
    let num = |s: &str| {
        let t = s.trim();
        t.parse::<f64>().ok()
    };
    csv.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(',').map(str::trim).collect();
            if f.len() < 11 {
                return None;
            }
            // `00000000:01:00.0` → `0000:01:00.0`.
            let bus = f[2].to_ascii_lowercase();
            let bus = if bus.len() > 12 {
                bus[bus.len() - 12..].to_string()
            } else {
                bus
            };
            let link = match (num(f[9]), num(f[10])) {
                (Some(g), Some(w)) => format!("gen{g} x{w}"),
                _ => String::new(),
            };
            Some(HwGpu {
                name: f[1].to_string(),
                vendor: "NVIDIA".into(),
                bus,
                driver: "nvidia".into(),
                vram: num(f[5]).map_or(0, |m| (m * 1_048_576.0) as u64),
                temp: num(f[3]),
                util: num(f[4]),
                power: num(f[6]),
                power_limit: num(f[7]),
                fan: num(f[8]),
                link,
            })
        })
        .collect()
}

/// md array from `/proc/mdstat`, members still as partitions (`sata1p3`).
pub fn parse_mdstat(s: &str) -> Vec<HwArray> {
    let mut out: Vec<HwArray> = Vec::new();
    for l in s.lines() {
        if let Some((name, rest)) = l.split_once(" : ")
            && name.starts_with("md")
            && !name.contains(' ')
        {
            let mut f = rest.split_whitespace();
            let state = f.next().unwrap_or("").to_string();
            let mut level = String::new();
            let mut disks = Vec::new();
            for w in f {
                if let Some(i) = w.find('[') {
                    let mut dev = w[..i].to_string();
                    if w.ends_with("(F)") {
                        dev.push_str(" (F)");
                    }
                    disks.push(dev);
                } else if level.is_empty() && !w.starts_with('(') {
                    level = w.to_string();
                }
            }
            out.push(HwArray {
                name: name.trim().to_string(),
                kind: "md".into(),
                level,
                state,
                status: String::new(),
                disks,
                size: 0,
                ..Default::default()
            });
            continue;
        }
        // `[==>....]  resync = 12.6% (123/976) finish=100.0min speed=100000K/sec`
        if let Some(a) = out.last_mut()
            && l.trim_start().starts_with('[')
            && let Some((act, pct, eta)) = parse_sync_line(l)
        {
            a.sync = act;
            a.sync_pct = pct;
            a.sync_eta_min = eta;
            continue;
        }
        // Second line: `19511425024 blocks super 1.2 64k chunks [2/2] [UU]`.
        if let Some(a) = out.last_mut()
            && a.size == 0
            && l.contains(" blocks")
        {
            a.size = l
                .split_whitespace()
                .next()
                .and_then(|n| n.parse::<u64>().ok())
                .map_or(0, |b| b * 1024);
            if let Some(st) = l.split_whitespace().last()
                && st.starts_with('[')
                && st.chars().all(|c| matches!(c, '[' | ']' | 'U' | '_'))
            {
                a.status = st.to_string();
            }
        }
    }
    out
}

/// Progress line of `/proc/mdstat`: (action, percent, minutes left).
fn parse_sync_line(l: &str) -> Option<(String, Option<f64>, Option<f64>)> {
    let rest = l.split_once("]")?.1.trim();
    let act = ["resync", "recovery", "reshape", "check"]
        .into_iter()
        .find(|a| rest.starts_with(a))?;
    let after = rest[act.len()..]
        .trim_start()
        .strip_prefix('=')?
        .trim_start();
    let pct = after
        .split('%')
        .next()
        .filter(|_| after.contains('%'))
        .and_then(|n| n.trim().parse::<f64>().ok());
    let eta = rest
        .split_whitespace()
        .find_map(|w| w.strip_prefix("finish="))
        .and_then(|w| w.trim_end_matches("min").parse::<f64>().ok());
    Some((act.to_string(), pct, eta))
}

/// `zpool status`: pool name -> its `scan:` line (scrub result or progress), trimmed.
pub fn parse_zpool_scan(s: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for l in s.lines() {
        let t = l.trim();
        if let Some(p) = t.strip_prefix("pool:") {
            out.push((p.trim().to_string(), String::new()));
        } else if let Some(sc) = t.strip_prefix("scan:")
            && let Some(last) = out.last_mut()
        {
            last.1 = sc.split_whitespace().collect::<Vec<_>>().join(" ");
        }
    }
    out
}

/// `zpool status -LP`: pool name → member device paths (`/dev/sda1`).
pub fn parse_zpool_members(s: &str) -> Vec<(String, String, Vec<String>)> {
    let mut out: Vec<(String, String, Vec<String>)> = Vec::new();
    for l in s.lines() {
        let t = l.trim();
        if let Some(p) = t.strip_prefix("pool:") {
            out.push((p.trim().to_string(), String::new(), Vec::new()));
        } else if let Some(st) = t.strip_prefix("state:") {
            if let Some(last) = out.last_mut() {
                last.1 = st.trim().to_string();
            }
        } else if t.starts_with("/dev/")
            && let Some(last) = out.last_mut()
        {
            last.2
                .push(t.split_whitespace().next().unwrap_or("").to_string());
        }
    }
    out
}

/// `/proc/self/mountinfo` → (maj:min, mount point, fs type, source).
pub fn parse_mountinfo_dev(s: &str) -> Vec<(String, String, String, String)> {
    s.lines()
        .filter_map(|l| {
            let (pre, post) = l.split_once(" - ")?;
            let pf: Vec<&str> = pre.split(' ').collect();
            let qf: Vec<&str> = post.split(' ').collect();
            if pf.len() < 5 || qf.len() < 2 {
                return None;
            }
            Some((
                pf[2].to_string(),
                super::super::mounts::unescape(pf[4]),
                qf[0].to_string(),
                super::super::mounts::unescape(qf[1]),
            ))
        })
        .collect()
}

/// Role of a hwmon / thermal sensor: `cpu`, `gpu`, `board`, `disk:<name>` (set by the
/// caller for nvme/drivetemp), or empty.
pub fn sensor_role(chip: &str, label: &str) -> String {
    let l = label.to_ascii_lowercase();
    match chip {
        "k10temp" | "zenpower" | "coretemp" | "cpu_thermal" | "x86_pkg_temp" | "soc_thermal"
        | "cpu-thermal" => "cpu".into(),
        "amdgpu" | "nouveau" | "radeon" | "i915" | "xe" => "gpu".into(),
        "acpitz" | "pch_cannonlake" | "pch_skylake" | "nct6775" | "nct6798" | "it87"
        | "gigabyte_wmi" | "asus_wmi_sensors" | "asus-ec-sensors" => {
            if l.contains("cpu") {
                "cpu".into()
            } else {
                "board".into()
            }
        }
        _ if chip.starts_with("nct") || chip.starts_with("it8") => "board".into(),
        _ => String::new(),
    }
}

/// CPU package temperature from the sensor list: coretemp `Package id`, k10temp/zenpower
/// `Tdie`/`Tctl`, else the hottest CPU sensor.
pub fn cpu_temp(sensors: &[Sensor]) -> Option<f64> {
    let cpu: Vec<&Sensor> = sensors
        .iter()
        .filter(|s| s.kind == "temp" && s.role == "cpu" && s.value > 0.0)
        .collect();
    for want in ["Package id 0", "Tdie", "Tctl"] {
        if let Some(s) = cpu.iter().find(|s| s.label == want) {
            return Some(s.value);
        }
    }
    cpu.iter().map(|s| s.value).reduce(f64::max)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(dmi_clean(" To Be Filled By O.E.M. "), "");
        assert_eq!(dmi_clean("DS923+"), "DS923+");
        assert_eq!(dmi_size("16 GB"), 16 << 30);
        assert_eq!(dmi_size("No Module Installed"), 0);
        assert_eq!(chassis_kind(3), "desktop");
        assert_eq!(chassis_kind(10), "laptop");
        assert_eq!(chassis_kind(23), "server");
        assert_eq!(
            strip_id("NVIDIA Corporation [10de]").0,
            "NVIDIA Corporation"
        );
    }
}
