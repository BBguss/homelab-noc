//! macOS hardware: sysctl for the machine and CPU, `diskutil` for the physical disks and
//! their SMART verdict, plus smartctl when it is on the service's PATH (temperature, wear,
//! hours). Homebrew's directories are deliberately not searched: they are writable by a
//! normal user and the agent runs as root.
use super::{HwSampler, TIMEOUT, apply_smart};
use crate::collect::darwin::{sysctl, sysctl_string};
use crate::collect::inv::{Outcome, exec, on_path};
use crate::collect::macutil::{parse_diskutil_info, parse_whole_disks};
use noc_domain::hw::Hardware;

const DISKUTIL: &str = "/usr/sbin/diskutil";

pub async fn full(s: &mut HwSampler) -> Hardware {
    let mut hw = Hardware::default();
    let num = |n: &str| sysctl::<u32>(n).unwrap_or(0);
    hw.system.vendor = "Apple".into();
    hw.system.product = sysctl_string("hw.model").unwrap_or_default();
    hw.system.chassis = if hw.system.product.contains("MacBook") {
        "laptop".into()
    } else {
        String::new()
    };
    hw.cpu.model = sysctl_string("machdep.cpu.brand_string").unwrap_or_default();
    hw.cpu.sockets = num("hw.packages");
    hw.cpu.cores = num("hw.physicalcpu");
    hw.cpu.threads = num("hw.logicalcpu");
    hw.mem.total = sysctl::<u64>("hw.memsize").unwrap_or(0);

    let smartctl = on_path("smartctl");
    if !smartctl {
        hw.notes
            .push("smartctl not installed (disk temperature, wear)".into());
    }
    let names = match exec(TIMEOUT, DISKUTIL, &["list", "-plist", "physical"], &[]).await {
        Outcome::Ok(p) => parse_whole_disks(&p),
        o => {
            hw.notes.push(o.state().1);
            Vec::new()
        }
    };
    for n in names {
        let mut d = match exec(TIMEOUT, DISKUTIL, &["info", &n], &[]).await {
            Outcome::Ok(t) => match parse_diskutil_info(&t) {
                Some(d) => d,
                None => continue,
            },
            o => {
                hw.notes.push(o.state().1);
                continue;
            }
        };
        if smartctl {
            match s.smartctl(&n, &format!("/dev/{n}"), true, false).await {
                Ok(i) => apply_smart(&mut d, &i, "smartctl"),
                Err(e) => d.note = e,
            }
        }
        hw.disks.push(d);
    }
    hw
}
