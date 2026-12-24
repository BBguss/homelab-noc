//! NVIDIA GPUs from `nvidia-smi`, and on Linux the ones that stopped responding: a GPU that
//! fell off the bus (Xid 79) stays bound to the driver in sysfs but nvidia-smi skips it, so it
//! would just vanish from the list. nvidia-smi may exit with an error and still list the rest.
use super::inv::{Outcome, failure, on_path, output};
use noc_domain::model::{Gpu, LostGpu};
use std::path::Path;
use std::time::Duration;

const SMI: &str = "nvidia-smi";
const ROOT: &str = "/";

/// One run of the GPU collector.
pub struct Reading {
    pub gpus: Vec<Gpu>,
    /// `None`: unknown (see `Metrics.gpus_lost`).
    pub lost: Option<Vec<LostGpu>>,
    pub status: Outcome<()>,
}

/// Go `atof`: trim, parse, 0.0 on error.
fn atof(s: &str) -> f64 {
    s.trim().parse().unwrap_or(0.0)
}

/// A row nvidia-smi printed for a GPU that is gone (`0, [GPU is lost], ...`).
fn lost_row(l: &str) -> bool {
    l.to_ascii_lowercase().contains("gpu is lost")
}

/// CSV rows `index,name,util,mem used,mem total,temp,power[,bus]`.
pub fn parse_nvidia(csv: &str) -> Vec<Gpu> {
    csv.lines()
        .filter(|l| !lost_row(l))
        .filter_map(|l| {
            let f: Vec<&str> = l.split(',').collect();
            if f.len() < 7 {
                return None;
            }
            Some(Gpu {
                index: f[0].trim().parse().unwrap_or(0),
                name: f[1].trim().to_string(),
                util: atof(f[2]),
                mem_used: atof(f[3]),
                mem_total: atof(f[4]),
                temp: atof(f[5]),
                power: atof(f[6]),
            })
        })
        .collect()
}

/// nvidia-smi's `00000000:01:00.0` as sysfs writes it: `0000:01:00.0`.
pub fn pci_address(s: &str) -> Option<String> {
    let (domain, rest) = s.trim().split_once(':')?;
    let domain = u32::from_str_radix(domain, 16).ok()?;
    (rest.len() == 7).then(|| format!("{domain:04x}:{}", rest.to_ascii_lowercase()))
}

/// Addresses of the GPUs that answered. `None` when the output says nothing about which
/// GPUs work: a driver being upgraded, no permission, unreadable rows.
pub fn answering(stdout: &str, stderr: &str) -> Option<Vec<String>> {
    let mut seen = Vec::new();
    for l in stdout.lines().filter(|l| !lost_row(l)) {
        let f: Vec<&str> = l.split(',').collect();
        if f.len() >= 7 {
            seen.push(pci_address(f.get(7)?)?);
        }
    }
    let all = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    let verdict = [
        "unable to determine the device handle",
        "no devices were found",
        "gpu is lost",
    ]
    .iter()
    .any(|m| all.contains(m));
    (verdict || !seen.is_empty()).then_some(seen)
}

/// PCI devices of NVIDIA's display classes (VGA, 3D): address and bound driver.
fn devices(root: &Path) -> Vec<(String, String)> {
    let mut v: Vec<_> = std::fs::read_dir(root.join("sys/bus/pci/devices"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let rd = |f: &str| std::fs::read_to_string(e.path().join(f)).unwrap_or_default();
            let class = rd("class");
            if rd("vendor").trim() != "0x10de"
                || !(class.starts_with("0x0300") || class.starts_with("0x0302"))
            {
                return None;
            }
            let driver = std::fs::read_link(e.path().join("driver"))
                .ok()
                .and_then(|l| Some(l.file_name()?.to_string_lossy().into_owned()))
                .unwrap_or_default();
            Some((e.file_name().to_string_lossy().to_ascii_lowercase(), driver))
        })
        .collect();
    v.sort();
    v
}

/// Addresses held by the `nvidia` driver: not nouveau, not vfio-pci (given to a VM), and none
/// while the driver is unloaded.
pub fn bound(root: &Path) -> Vec<String> {
    devices(root)
        .into_iter()
        .filter(|(_, d)| d == "nvidia")
        .map(|(a, _)| a)
        .collect()
}

/// The `bound` GPUs that are not `answering`, with their model from the driver's /proc files.
/// GPUs excluded by a module option are bound and unlisted on purpose.
pub fn lost(root: &Path, bound: &[String], answering: &[String]) -> Vec<LostGpu> {
    bound
        .iter()
        .filter(|b| !answering.contains(b))
        .filter_map(|bus| {
            let p = root.join("proc/driver/nvidia/gpus").join(bus);
            let info = std::fs::read_to_string(p.join("information")).unwrap_or_default();
            let get = |key: &str| {
                info.lines()
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.trim() == key)
                    .map_or("", |(_, v)| v.trim())
            };
            if get("GPU Excluded") == "Yes" {
                return None;
            }
            let name = Some(get("Model")).filter(|m| !m.eq_ignore_ascii_case("unknown"));
            Some(LostGpu {
                bus: bus.clone(),
                name: name.unwrap_or("").to_string(),
            })
        })
        .collect()
}

/// Judge one finished run; `failed` is its outcome if it listed nothing.
pub fn judge(
    root: &Path,
    bound: &[String],
    stdout: &str,
    stderr: &str,
    failed: Outcome<()>,
) -> Reading {
    let gpus = parse_nvidia(stdout);
    let lost = if bound.is_empty() {
        Some(Vec::new())
    } else {
        answering(stdout, stderr).map(|a| lost(root, bound, &a))
    };
    let gone: Vec<&str> = lost.iter().flatten().map(|g| g.bus.as_str()).collect();
    let status = if !gone.is_empty() {
        Outcome::Error(format!(
            "{SMI}: {} of {} GPUs not responding: {}",
            gone.len(),
            bound.len(),
            gone.join(", ")
        ))
    } else if gpus.is_empty() {
        failed
    } else {
        Outcome::Ok(())
    };
    Reading { gpus, lost, status }
}

/// NVIDIA GPUs. Other makes have no source here.
pub async fn read() -> Reading {
    let root = Path::new(ROOT);
    // Read before nvidia-smi: a driver unloaded in between gives no verdict, not a lost GPU.
    let held = bound(root);
    let none = |status| Reading {
        gpus: Vec::new(),
        lost: (cfg!(target_os = "linux") && held.is_empty()).then(Vec::new),
        status,
    };
    if !on_path(SMI) {
        return none(Outcome::Absent(if devices(root).is_empty() {
            "no NVIDIA GPU".into()
        } else {
            format!("{SMI} not installed")
        }));
    }
    let args = [
        "--query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,pci.bus_id",
        "--format=csv,noheader,nounits",
    ];
    let out = match output(Duration::from_secs(4), SMI, &args).await {
        Ok(o) => o,
        Err(o) => return none(o.status()),
    };
    let failed = if out.status.success() {
        Outcome::Ok(())
    } else {
        failure(SMI, &out).status()
    };
    let mut r = judge(
        root,
        &held,
        &String::from_utf8_lossy(&out.stdout),
        &String::from_utf8_lossy(&out.stderr),
        failed,
    );
    if !cfg!(target_os = "linux") {
        r.lost = None;
    }
    r
}
