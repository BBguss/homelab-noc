//! Pure rules and parsers for the macOS readers ([`super::darwin`], `inv/hardware/darwin`):
//! memory pressure, `ps` and `diskutil`. They compile everywhere so they are tested on Linux.
use noc_domain::hw::HwDisk;
use noc_domain::model::TopProc;

/// `kern.memorystatus_vm_pressure_level` → `Metrics.mem_pressure`; empty when unknown.
pub fn pressure_level(level: u32) -> &'static str {
    match level {
        1 => "normal",
        2 => "warn",
        4 => "critical",
        _ => "",
    }
}

/// `ps -axo pid=,rss=,user=,comm=`: RSS is in KiB, `comm` is the executable's path (it may
/// contain spaces) of which only the file name is kept.
pub fn parse_ps(out: &str) -> Vec<TopProc> {
    out.lines()
        .filter_map(|l| {
            let (pid, l) = l.trim_start().split_once(char::is_whitespace)?;
            let (rss, l) = l.trim_start().split_once(char::is_whitespace)?;
            let (user, comm) = l.trim_start().split_once(char::is_whitespace)?;
            let rss = rss.parse::<u64>().ok().filter(|r| *r > 0)? * 1024;
            let comm = comm.trim();
            Some(TopProc {
                pid: pid.parse().ok()?,
                name: comm.rsplit('/').next().unwrap_or(comm).to_string(),
                user: user.to_string(),
                rss,
                unit: String::new(),
            })
        })
        .collect()
}

/// Whole disks in `diskutil list -plist physical`: `["disk0", "disk4"]`.
pub fn parse_whole_disks(plist: &str) -> Vec<String> {
    let Some((_, rest)) = plist.split_once("<key>WholeDisks</key>") else {
        return Vec::new();
    };
    let Some((list, _)) = rest.split_once("</array>") else {
        return Vec::new();
    };
    list.split("<string>")
        .skip(1)
        .filter_map(|s| s.split_once("</string>"))
        .map(|(d, _)| d.trim().to_string())
        .filter(|d| d.starts_with("disk"))
        .collect()
}

/// `diskutil info diskN`. Without smartctl this is all macOS tells about a disk: identity
/// and the drive's own SMART verdict, no temperature or wear.
pub fn parse_diskutil_info(text: &str) -> Option<HwDisk> {
    let get = |key: &str| {
        text.lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.trim() == key)
            .map_or("", |(_, v)| v.trim())
    };
    let name = get("Device Identifier");
    if name.is_empty() {
        return None;
    }
    let bus = match get("Protocol") {
        "Apple Fabric" | "PCI-Express" | "NVMe" => "nvme".to_string(),
        p => p.to_ascii_lowercase(),
    };
    let kind = match get("Solid State") {
        _ if bus == "nvme" => "nvme",
        "Yes" => "ssd",
        "No" => "hdd",
        _ => "",
    };
    // `251.0 GB (251000193024 Bytes) (exactly ...)`
    let size = get("Disk Size")
        .split_once('(')
        .and_then(|(_, r)| r.split_whitespace().next()?.parse().ok())
        .unwrap_or(0);
    let (health, note) = match get("SMART Status") {
        "Verified" => ("passed", String::new()),
        "Failing" => ("failed", String::new()),
        "" => ("", "diskutil reports no SMART status".to_string()),
        s => ("", format!("SMART status: {s}")),
    };
    Some(HwDisk {
        name: name.into(),
        model: get("Device / Media Name").into(),
        size,
        kind: kind.into(),
        bus,
        health: health.into(),
        source: if health.is_empty() { "" } else { "diskutil" }.into(),
        note,
        ..Default::default()
    })
}
