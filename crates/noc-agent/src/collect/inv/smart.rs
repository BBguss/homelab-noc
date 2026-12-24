//! Disk health parsers: `smartctl` ≥ 7 JSON (`-j -H -A -i`), `smartctl` 6.x / 7.x text
//! (old NAS firmware ships 6.x without `-j`), and `nvme smart-log` JSON or text (for NVMe disks that
//! an old smartctl cannot read). The hardware collector (`super::hardware`) decides which to run.
use noc_domain::inv::SmartDisk;
use serde_json::Value;

/// One device from `smartctl --scan-open -j`: (`/dev/sda`, `sat`).
#[derive(Clone, Debug, PartialEq)]
pub struct ScanDev {
    pub name: String,
    pub kind: String,
}

/// Devices smartctl could open; entries with an `open_error` are skipped.
pub fn parse_scan(json: &str) -> Option<Vec<ScanDev>> {
    let v: Value = serde_json::from_str(json).ok()?;
    let devs = v.get("devices")?.as_array()?;
    Some(
        devs.iter()
            .filter(|d| d.get("open_error").is_none())
            .filter_map(|d| {
                Some(ScanDev {
                    name: d.get("name")?.as_str()?.to_string(),
                    kind: d
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                })
            })
            .collect(),
    )
}

/// Everything one smartctl / nvme-cli run tells about a disk.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct SmartInfo {
    pub dev: String,
    pub model: String,
    pub serial: String,
    pub firmware: String,
    /// Bytes, 0 unknown.
    pub size: u64,
    /// Some(0) = solid state, Some(n) = HDD at n rpm, None = not reported.
    pub rpm: Option<u32>,
    /// `ata`, `sat`, `nvme`, `scsi`, ...
    pub kind: String,
    /// None when the run had no health verdict.
    pub passed: Option<bool>,
    pub temp: Option<f64>,
    pub hours: Option<u64>,
    pub realloc: Option<u64>,
    pub pending: Option<u64>,
    pub uncorrect: Option<u64>,
    pub media_errors: Option<u64>,
    pub wear: Option<f64>,
    pub spare: Option<f64>,
    pub crit_warning: Option<u32>,
    /// `smartctl -n standby` found the disk spun down and did not wake it.
    pub standby: bool,
}

impl SmartInfo {
    /// Wire form for `Inventory.smart` (the alert rules read it).
    pub fn to_disk(&self) -> SmartDisk {
        SmartDisk {
            dev: self.dev.clone(),
            model: self.model.clone(),
            serial: self.serial.clone(),
            kind: self.kind.clone(),
            passed: self.passed.unwrap_or(true),
            temp: self.temp.unwrap_or(0.0),
            hours: self.hours.unwrap_or(0),
            realloc: self.realloc.unwrap_or(0),
            pending: self.pending.unwrap_or(0),
            media_errors: self.media_errors.unwrap_or(0),
            wear: self.wear.unwrap_or(-1.0),
            uncorrect: self.uncorrect.unwrap_or(0),
            crit_warning: self.crit_warning.unwrap_or(0),
        }
    }

    /// Has health data worth reporting (not just "device opened").
    pub fn has_health(&self) -> bool {
        self.passed.is_some() || self.temp.is_some() || self.hours.is_some()
    }
}

fn ptr_u64(v: &Value, p: &str) -> Option<u64> {
    v.pointer(p)
        .and_then(|x| x.as_u64().or_else(|| x.as_f64().map(|f| f as u64)))
}

/// ATA SSD life attributes whose normalised value is "percent of life left".
const LIFE_LEFT_IDS: [u64; 4] = [177, 202, 231, 233];

/// One device's `smartctl -j -H -A -i` output. `None` unless it is JSON with
/// `smart_status` or `device` (smartctl sets exit-status bits for warnings but still
/// prints valid JSON).
pub fn parse_json(dev: &str, json: &str) -> Option<SmartInfo> {
    let v: Value = serde_json::from_str(json).ok()?;
    if v.get("smart_status").is_none() && v.get("device").is_none() {
        return None;
    }
    let s = |p: &str| {
        v.pointer(p)
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let table = v
        .pointer("/ata_smart_attributes/table")
        .and_then(Value::as_array);
    let attr_row = |id: u64| {
        table.and_then(|t| {
            t.iter()
                .find(|a| a.get("id").and_then(Value::as_u64) == Some(id))
        })
    };
    let attr = |id: u64| attr_row(id).and_then(|a| ptr_u64(a, "/raw/value"));
    let nv = |k: &str| ptr_u64(&v, &format!("/nvme_smart_health_information_log/{k}"));
    let name = s("/device/name");
    let rpm = v
        .get("rotation_rate")
        .and_then(Value::as_u64)
        .map(|r| r as u32);
    let mut wear = v
        .pointer("/nvme_smart_health_information_log/percentage_used")
        .and_then(Value::as_f64);
    if wear.is_none() && rpm.is_none_or(|r| r == 0) {
        wear = LIFE_LEFT_IDS
            .iter()
            .find_map(|id| attr_row(*id).and_then(|a| a.get("value")?.as_u64()))
            .map(|left| 100.0 - left.min(100) as f64);
    }
    let standby = v
        .pointer("/power_mode")
        .and_then(Value::as_str)
        .is_some_and(|m| m.eq_ignore_ascii_case("standby"));
    let size = ptr_u64(&v, "/user_capacity/bytes")
        .or_else(|| ptr_u64(&v, "/nvme_total_capacity"))
        .unwrap_or(0);
    Some(SmartInfo {
        dev: if name.is_empty() {
            dev.to_string()
        } else {
            name
        },
        model: s("/model_name"),
        serial: s("/serial_number"),
        firmware: s("/firmware_version"),
        size,
        rpm,
        kind: s("/device/type"),
        passed: v.pointer("/smart_status/passed").and_then(Value::as_bool),
        temp: v
            .pointer("/temperature/current")
            .and_then(Value::as_f64)
            .or_else(|| attr(194).map(|t| (t & 0xff) as f64)),
        hours: ptr_u64(&v, "/power_on_time/hours"),
        realloc: attr(5),
        pending: attr(197),
        uncorrect: attr(198),
        media_errors: nv("media_errors"),
        wear,
        spare: nv("available_spare").map(|x| x as f64),
        crit_warning: nv("critical_warning").map(|x| x as u32),
        standby,
    })
}

/// Back-compat wrapper: the JSON run as a `SmartDisk`.
pub fn parse_disk(dev: &str, json: &str) -> Option<SmartDisk> {
    parse_json(dev, json).map(|i| i.to_disk())
}

/// `smartctl 6.5 (build date ...)` → (6, 5).
pub fn parse_version(s: &str) -> Option<(u32, u32)> {
    let l = s.lines().find(|l| l.starts_with("smartctl "))?;
    let v = l.split_whitespace().nth(1)?;
    let mut it = v.split('.');
    let major = it.next()?.parse().ok()?;
    let minor = it
        .next()
        .and_then(|m| {
            m.chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
                .parse()
                .ok()
        })
        .unwrap_or(0);
    Some((major, minor))
}

/// First run of digits (commas between digits allowed): `"9,915"` → 9915,
/// `"12394h+05m"` → 12394, `"44 (Min/Max 40/50)"` → 44.
fn lead_u64(s: &str) -> Option<u64> {
    let int: String = s
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == ',')
        .filter(char::is_ascii_digit)
        .collect();
    int.parse().ok()
}

/// `10,000,831,348,736 bytes [10.0 TB]` or `2,000,398,934,016 [2.00 TB]` → bytes.
fn bytes_field(s: &str) -> Option<u64> {
    let n = s.split(['[', 'b']).next()?;
    lead_u64(n).filter(|b| *b > 0)
}

/// Text output of `smartctl -H -A -i` (any version, ATA / SAT / NVMe / SCSI).
/// `None` when the device could not be read at all.
pub fn parse_text(dev: &str, text: &str) -> Option<SmartInfo> {
    let mut i = SmartInfo {
        dev: dev.to_string(),
        ..Default::default()
    };
    let mut in_attrs = false;
    let mut temp_190 = None;
    let mut life_left = None;
    for line in text.lines() {
        let l = line.trim_end();
        if l.contains("Device is in STANDBY") || l.contains("Device is in SLEEP") {
            i.standby = true;
        }
        if l.starts_with("ID#") && l.contains("ATTRIBUTE_NAME") {
            in_attrs = true;
            continue;
        }
        if in_attrs {
            if l.trim().is_empty() {
                in_attrs = false;
                continue;
            }
            let f: Vec<&str> = l.split_whitespace().collect();
            // ID NAME FLAG VALUE WORST THRESH TYPE UPDATED WHEN_FAILED RAW...
            if f.len() >= 10
                && let Ok(id) = f[0].parse::<u64>()
            {
                let raw = f[9..].join(" ");
                let rv = lead_u64(&raw);
                match id {
                    5 => i.realloc = rv,
                    9 => i.hours = rv,
                    194 => i.temp = rv.map(|t| t as f64),
                    190 => temp_190 = rv.map(|t| t as f64),
                    197 => i.pending = rv,
                    198 => i.uncorrect = rv,
                    _ if LIFE_LEFT_IDS.contains(&id) && life_left.is_none() => {
                        life_left = f[3].parse::<u64>().ok();
                    }
                    _ => {}
                }
            }
            continue;
        }
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        match k {
            "Device Model" | "Model Number" | "Product" => {
                if i.model.is_empty() {
                    i.model = v.to_string();
                }
            }
            "Vendor" => {}
            "Serial Number" | "Serial number" => i.serial = v.to_string(),
            "Firmware Version" | "Revision" => i.firmware = v.to_string(),
            "User Capacity" | "Total NVM Capacity" | "Namespace 1 Size/Capacity" => {
                if i.size == 0 {
                    i.size = bytes_field(v).unwrap_or(0);
                }
            }
            "Rotation Rate" => {
                i.rpm = if v.starts_with("Solid State") {
                    Some(0)
                } else {
                    lead_u64(v).map(|r| r as u32)
                };
            }
            "SMART overall-health self-assessment test result" => {
                i.passed = Some(v.starts_with("PASSED"));
            }
            "SMART Health Status" => i.passed = Some(v.starts_with("OK")),
            "Temperature" | "Current Drive Temperature" => {
                i.temp = lead_u64(v).map(|t| t as f64);
            }
            "Power On Hours" | "Accumulated power on time, hours" => i.hours = lead_u64(v),
            "Percentage Used" => i.wear = lead_u64(v).map(|w| w as f64),
            "Available Spare" => i.spare = lead_u64(v).map(|w| w as f64),
            "Media and Data Integrity Errors" => i.media_errors = lead_u64(v),
            "Critical Warning" => {
                i.crit_warning = u32::from_str_radix(v.trim_start_matches("0x"), 16).ok();
            }
            _ => {}
        }
    }
    if i.temp.is_none() {
        i.temp = temp_190;
    }
    if i.wear.is_none() && i.rpm == Some(0) {
        i.wear = life_left.map(|left| 100.0 - left.min(100) as f64);
    }
    if text.contains("NVMe Version") || text.contains("Model Number:") {
        i.kind = "nvme".into();
    }
    (i.has_health() || !i.model.is_empty() || i.standby).then_some(i)
}

/// `nvme smart-log /dev/nvme0 -o json` (nvme-cli 0.9 and later). The temperature is in
/// kelvin; newer versions may print `critical_warning` as an object with a `value`.
pub fn parse_nvme_json(dev: &str, json: &str) -> Option<SmartInfo> {
    let v: Value = serde_json::from_str(json).ok()?;
    let crit = v.get("critical_warning")?;
    let n = |k: &str| ptr_u64(&v, &format!("/{k}"));
    Some(SmartInfo {
        dev: dev.to_string(),
        kind: "nvme".into(),
        crit_warning: crit
            .as_u64()
            .or_else(|| ptr_u64(crit, "/value"))
            .map(|c| c as u32),
        temp: n("temperature")
            .filter(|t| *t > 200)
            .map(|t| t as f64 - 273.0),
        spare: n("avail_spare").map(|x| x as f64),
        wear: n("percent_used").map(|x| x as f64),
        hours: n("power_on_hours"),
        media_errors: n("media_errors"),
        ..Default::default()
    })
}

/// `nvme smart-log /dev/nvme0` text (nvme-cli 1.x and 2.x).
pub fn parse_nvme_log(dev: &str, text: &str) -> Option<SmartInfo> {
    let mut i = SmartInfo {
        dev: dev.to_string(),
        kind: "nvme".into(),
        ..Default::default()
    };
    let mut seen = false;
    for l in text.lines() {
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        match k.as_str() {
            "critical_warning" => {
                seen = true;
                i.crit_warning = if let Some(h) = v.strip_prefix("0x") {
                    u32::from_str_radix(h, 16).ok()
                } else {
                    lead_u64(v).map(|n| n as u32)
                };
            }
            "temperature" | "composite temperature" => {
                // `40 C`, `40 °C (313 K)`, or `313 K` (Kelvin only, some builds).
                let n = lead_u64(v).map(|t| t as f64);
                i.temp = match n {
                    Some(t) if v.trim_start_matches(|c: char| c.is_ascii_digit()).trim() == "K" => {
                        Some(t - 273.0)
                    }
                    other => other,
                };
            }
            "available_spare" | "available spare" => i.spare = lead_u64(v).map(|x| x as f64),
            "percentage_used" | "percentage used" => i.wear = lead_u64(v).map(|x| x as f64),
            "power_on_hours" | "power on hours" => i.hours = lead_u64(v),
            "media_errors" | "media errors" => i.media_errors = lead_u64(v),
            _ => {}
        }
    }
    // nvme-cli has no overall verdict; the critical warning bits stand in for it.
    seen.then_some(i)
}
