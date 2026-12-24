//! Windows hardware that is cheap to read: machine and CPU from the registry, NVIDIA GPUs
//! from nvidia-smi, and the disks smartctl finds when it is installed.
use super::{HwSampler, TIMEOUT, disk_from_smart};
use crate::collect::inv::{Outcome, exec, on_path, smart};
use crate::collect::windows::{mem_total, reg_string};
use noc_domain::hw::Hardware;

const BIOS: &str = r"HARDWARE\DESCRIPTION\System\BIOS";
const CPU0: &str = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0";

pub async fn full(s: &mut HwSampler) -> Hardware {
    let mut hw = Hardware::default();
    let reg = |k: &str, v: &str| {
        reg_string(k, v)
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    hw.system.vendor = reg(BIOS, "SystemManufacturer");
    hw.system.product = reg(BIOS, "SystemProductName");
    hw.system.board = reg(BIOS, "BaseBoardProduct");
    hw.system.bios = reg(BIOS, "BIOSVersion");
    hw.cpu.model = reg(CPU0, "ProcessorNameString");
    hw.cpu.threads = std::thread::available_parallelism().map_or(0, |n| n.get() as u32);
    hw.mem.total = mem_total();
    s.nvidia(&mut hw).await;
    if !on_path("smartctl") {
        hw.notes.push("smartctl not installed (disk health)".into());
        return hw;
    }
    let codes: Vec<i32> = (1..256).collect();
    let devs = match exec(TIMEOUT, "smartctl", &["--scan-open", "-j"], &codes).await {
        Outcome::Ok(j) => smart::parse_scan(&j).unwrap_or_default(),
        o => {
            hw.notes.push(o.state().1);
            Vec::new()
        }
    };
    for dev in devs {
        let name = dev.name.trim_start_matches("/dev/").to_string();
        match s.smartctl(&name, &dev.name, true, false).await {
            Ok(i) => hw.disks.push(disk_from_smart(&name, &i)),
            Err(e) => hw.notes.push(format!("{name}: {e}")),
        }
    }
    hw
}
