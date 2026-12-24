//! Hardware collector parsers, from real NAS captures (smartctl 6.5 text, nvme-cli,
//! mdstat; serials redacted) and synthetic smartctl 7 / tool output.
use noc_agent::collect::inv::hardware::{self, parse};
use noc_agent::collect::inv::smart;
use noc_domain::hw::{Hardware, HwDisk, Sensor};

fn fx(n: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/inv/hardware/{n}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

// ---------- smartctl 6.5 text (Synology /dev/sataN with -d ata) ----------

#[test]
fn smartctl65_text_sata_hdd() {
    let i = smart::parse_text("/dev/sata1", &fx("smartctl65-sata1.txt")).unwrap();
    assert_eq!(i.model, "OOS10000G");
    assert_eq!(i.serial, "REDACTED0001");
    assert_eq!(i.firmware, "OOS1");
    assert_eq!(i.size, 10_000_831_348_736);
    assert_eq!(i.rpm, Some(7200));
    assert_eq!(i.passed, Some(true));
    assert_eq!(i.temp, Some(44.0), "194 raw `44 (0 21 0 0 0)`");
    assert_eq!(i.hours, Some(12394));
    assert_eq!(
        (i.realloc, i.pending, i.uncorrect),
        (Some(0), Some(0), Some(0))
    );
    assert_eq!(i.wear, None, "HDDs have no wear");
    assert!(!i.standby);
    let d = i.to_disk();
    assert!(d.passed);
    assert_eq!(d.wear, -1.0);

    let i3 = smart::parse_text("/dev/sata3", &fx("smartctl65-sata3.txt")).unwrap();
    assert_eq!(i3.model, "ST3000NM0053");
    assert_eq!(i3.temp, Some(46.0));
    assert_eq!(i3.hours, Some(14597));
    assert_eq!(i3.size, 3_000_592_982_016);
}

#[test]
fn smartctl65_cannot_read_nvme() {
    assert!(smart::parse_text("/dev/nvme0", &fx("smartctl65-nvme-fail.txt")).is_none());
    assert!(smart::parse_text("/dev/x", "").is_none());
}

#[test]
fn smartctl_version() {
    assert_eq!(
        smart::parse_version(&fx("smartctl65-sata1.txt")),
        Some((6, 5))
    );
    assert_eq!(
        smart::parse_version("smartctl 7.4 2023-08-01 r5530 [x86_64]"),
        Some((7, 4))
    );
    assert_eq!(smart::parse_version("bash: smartctl: not found"), None);
}

#[test]
fn smartctl7_text_nvme() {
    let i = smart::parse_text("/dev/nvme0", &fx("smartctl7-nvme.txt")).unwrap();
    assert_eq!(i.kind, "nvme");
    assert_eq!(i.model, "Example NVMe SSD 2TB");
    assert_eq!(i.size, 2_000_398_934_016);
    assert_eq!(i.temp, Some(71.0));
    assert_eq!(i.wear, Some(91.0));
    assert_eq!(i.spare, Some(100.0));
    assert_eq!(i.hours, Some(12001));
    assert_eq!(i.media_errors, Some(3));
    assert_eq!(i.crit_warning, Some(4));
}

// ---------- nvme-cli ----------

#[test]
fn nvme_smart_log_from_nas() {
    let i = smart::parse_nvme_log("/dev/nvme0", &fx("nvme-smart-log.txt")).unwrap();
    assert_eq!(i.crit_warning, Some(0));
    assert_eq!(
        i.temp,
        Some(40.0),
        "not the `Temperature Sensor N : 0 C` lines"
    );
    assert_eq!(i.spare, Some(100.0));
    assert_eq!(i.wear, Some(0.0));
    assert_eq!(i.hours, Some(9915));
    assert_eq!(i.media_errors, Some(0));
    assert_eq!(i.passed, None, "nvme-cli has no verdict");
    assert!(i.has_health());
    // nvme-cli 2.x style and Kelvin-only builds.
    let v2 = "critical_warning : 0x1\ntemperature : 45 °C (318 K)\npercentage_used : 3%\npower_on_hours : 1,234\n";
    let i = smart::parse_nvme_log("/dev/nvme1", v2).unwrap();
    assert_eq!(
        (i.crit_warning, i.temp, i.wear, i.hours),
        (Some(1), Some(45.0), Some(3.0), Some(1234))
    );
    let k =
        smart::parse_nvme_log("/dev/nvme1", "critical_warning : 0\ntemperature : 313 K\n").unwrap();
    assert_eq!(k.temp, Some(40.0));
    assert!(smart::parse_nvme_log("/dev/nvme0", "Permission denied").is_none());
}

// ---------- smartctl 7 JSON ----------

#[test]
fn smartctl7_json_hdd_and_ssd_and_nvme() {
    let h = smart::parse_json("/dev/sdb", &fx("smartctl7-hdd.json")).unwrap();
    assert_eq!(h.rpm, Some(7200));
    assert_eq!(h.size, 8_001_563_222_016);
    assert_eq!(h.firmware, "EX01");
    assert_eq!((h.pending, h.uncorrect), (Some(2), Some(1)));
    assert_eq!(h.temp, Some(38.0));
    assert_eq!(h.wear, None);
    let d = h.to_disk();
    assert_eq!((d.pending, d.uncorrect), (2, 1));

    // SATA SSD: Wear_Leveling_Count normalised 92 → 8 % used.
    let s = smart::parse_json(
        "/dev/sda",
        &std::fs::read_to_string(format!(
            "{}/tests/fixtures/inv/smart/ata-ssd.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(s.wear, Some(8.0));
    assert_eq!(s.size, 500_107_862_016);

    let n = smart::parse_json(
        "/dev/nvme0",
        &std::fs::read_to_string(format!(
            "{}/tests/fixtures/inv/smart/nvme.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        (n.wear, n.spare, n.crit_warning),
        (Some(7.0), Some(100.0), Some(0))
    );
    assert_eq!(n.size, 1_000_204_886_016);

    let sb = smart::parse_json("/dev/sdc", &fx("smartctl7-standby.json")).unwrap();
    assert!(sb.standby);
    assert!(!sb.has_health());
}

#[test]
fn apply_smart_merges_and_standby_keeps_old_values() {
    let mut d = HwDisk {
        name: "sata1".into(),
        model: "OOS10000G".into(),
        kind: "hdd".into(),
        bus: "sata".into(),
        source: "sysfs".into(),
        ..Default::default()
    };
    let i = smart::parse_text("/dev/sata1", &fx("smartctl65-sata1.txt")).unwrap();
    hardware::apply_smart(&mut d, &i, "smartctl");
    assert_eq!(d.health, "passed");
    assert_eq!((d.rpm, d.temp, d.hours), (7200, Some(44.0), Some(12394)));
    assert_eq!(d.source, "smartctl");
    let sb = smart::SmartInfo {
        standby: true,
        ..Default::default()
    };
    hardware::apply_smart(&mut d, &sb, "smartctl");
    assert!(d.standby);
    assert_eq!(d.temp, Some(44.0), "last reading kept while spun down");

    // NVMe through nvme-cli: health from the critical warning bits.
    let mut n = HwDisk {
        name: "nvme0n1".into(),
        kind: "nvme".into(),
        bus: "nvme".into(),
        model: "RX7 NVME 512GB".into(),
        ..Default::default()
    };
    let i = smart::parse_nvme_log("/dev/nvme0", &fx("nvme-smart-log.txt")).unwrap();
    hardware::apply_smart(&mut n, &i, "nvme");
    assert_eq!(n.health, "passed");
    assert_eq!(
        n.model, "RX7 NVME 512GB",
        "nvme-cli has no model: sysfs kept"
    );
    assert_eq!(
        (n.temp, n.wear, n.source.as_str()),
        (Some(40.0), Some(0.0), "nvme")
    );

    let hw = Hardware {
        disks: vec![d, n],
        ..Default::default()
    };
    let v = hardware::smart_view(&hw);
    assert_eq!(v.len(), 2);
    assert_eq!(v[1].dev, "/dev/nvme0n1");
    assert_eq!(v[1].kind, "nvme");
    assert_eq!(v[1].wear, 0.0);
    assert_eq!(v[0].wear, -1.0);
}

#[test]
fn mounts_without_nested() {
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(
        hardware::top_mounts(v(&[
            "/volume1/@docker/btrfs",
            "/volume1",
            "/volume1/@docker",
            "/",
            "/boot"
        ])),
        ["/", "/boot", "/volume1"]
    );
}

#[test]
fn smart_types_and_paths() {
    assert_eq!(hardware::smart_types("sata1")[0], "ata");
    assert_eq!(hardware::smart_types("sda"), ["", "sat"]);
    assert_eq!(hardware::smart_path("nvme0n1", "nvme0"), "/dev/nvme0");
    assert_eq!(hardware::smart_path("sata2", ""), "/dev/sata2");
}

// ---------- system / tools ----------

#[test]
fn cpuinfo_sockets_cores_threads() {
    let c = parse::parse_cpuinfo(&fx("cpuinfo-2socket.txt"));
    assert_eq!(c.model, "Intel(R) Xeon(R) CPU E5-2650 v2 @ 2.60GHz");
    assert_eq!((c.sockets, c.cores, c.threads), (2, 4, 4));
    assert_eq!(c.mhz, 2300.0);
    let arm = parse::parse_cpuinfo("processor : 0\nprocessor : 1\nHardware : BCM2835\n");
    assert_eq!(
        (arm.model.as_str(), arm.threads, arm.cores, arm.sockets),
        ("BCM2835", 2, 2, 1)
    );
}

#[test]
fn dmidecode_memory_slots() {
    let (slots, d) = parse::parse_dmidecode_mem(&fx("dmidecode-17.txt"));
    assert_eq!(slots, 3);
    assert_eq!(d.len(), 2);
    assert_eq!(d[0].size, 16 << 30);
    assert_eq!((d[0].kind.as_str(), d[0].speed), ("DDR4", 2933));
    assert_eq!(d[0].part, "EX-16G-3200");
    assert_eq!(
        d[1].speed, 3200,
        "unknown configured speed falls back to Speed"
    );
    assert_eq!(d[1].maker, "", "`Unknown` is not a maker");
}

#[test]
fn lspci_and_nvidia() {
    let g = parse::parse_lspci_gpus(&fx("lspci-mm.txt"));
    assert_eq!(g.len(), 2);
    assert_eq!(g[0].name, "GeForce GTX 1070");
    assert_eq!(
        (g[0].vendor.as_str(), g[0].bus.as_str()),
        ("NVIDIA", "0000:01:00.0")
    );
    assert_eq!(g[1].vendor, "AMD");
    assert_eq!(g[1].name, "Radeon Vega Series / Radeon Vega Mobile Series");
    let n = parse::parse_nvidia_hw(&fx("nvidia-hw.csv"));
    assert_eq!(n.len(), 2);
    assert_eq!(n[0].bus, "0000:01:00.0");
    assert_eq!(n[0].vram, 8 << 30);
    assert_eq!(
        (n[0].temp, n[0].fan, n[0].power_limit),
        (Some(43.0), Some(35.0), Some(230.0))
    );
    assert_eq!(n[0].link, "gen3 x16");
    assert_eq!((n[1].power, n[1].fan), (None, None), "[N/A] is unknown");
}

#[test]
fn mdstat_synology() {
    let a = parse::parse_mdstat(&fx("mdstat-synology.txt"));
    let names: Vec<&str> = a.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, ["md3", "md2", "md4", "md1", "md0"]);
    let md2 = &a[1];
    assert_eq!(
        (md2.level.as_str(), md2.state.as_str()),
        ("raid0", "active")
    );
    assert_eq!(md2.disks, ["sata1p3", "sata2p3"]);
    assert_eq!(md2.status, "[UU]");
    assert_eq!(md2.size, 19_511_425_024 * 1024);
    assert_eq!(a[3].status, "[UUU_]");
    assert_eq!(a[3].disks.len(), 3);
    let f =
        parse::parse_mdstat("md9 : active raid1 sdb1[1](F) sda1[0]\n      100 blocks [2/1] [U_]\n");
    assert_eq!(f[0].disks, ["sdb1 (F)", "sda1"]);
}

#[test]
fn zpool_members_and_mountinfo() {
    let z = parse::parse_zpool_members(
        "  pool: tank\n state: ONLINE\nconfig:\n\n\tNAME          STATE\n\ttank          ONLINE\n\t  mirror-0    ONLINE\n\t    /dev/sda1  ONLINE       0     0     0\n\t    /dev/sdb1  ONLINE       0     0     0\n",
    );
    assert_eq!(
        z,
        [(
            "tank".to_string(),
            "ONLINE".to_string(),
            vec!["/dev/sda1".to_string(), "/dev/sdb1".to_string()]
        )]
    );
    let m = parse::parse_mountinfo_dev(
        "29 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n40 29 0:50 / /my\\040disk rw - zfs tank/data rw\n",
    );
    assert_eq!(
        m[0],
        (
            "259:2".into(),
            "/".into(),
            "ext4".into(),
            "/dev/nvme0n1p2".into()
        )
    );
    assert_eq!(m[1].1, "/my disk");
}

#[test]
fn sensors_cpu_temp_choice() {
    let s = |chip: &str, label: &str, v: f64| Sensor {
        chip: chip.into(),
        label: label.into(),
        kind: "temp".into(),
        value: v,
        role: parse::sensor_role(chip, label),
        ..Default::default()
    };
    assert_eq!(parse::cpu_temp(&[s("k10temp", "Tctl", 70.75)]), Some(70.75));
    assert_eq!(
        parse::cpu_temp(&[
            s("coretemp", "Core 0", 50.0),
            s("coretemp", "Package id 0", 55.0),
            s("acpitz", "temp1", 90.0)
        ]),
        Some(55.0),
        "board sensors are not the CPU"
    );
    assert_eq!(parse::cpu_temp(&[s("acpitz", "temp1", 40.0)]), None);
    assert_eq!(parse::sensor_role("nct6798", "CPUTIN"), "cpu");
    assert_eq!(parse::sensor_role("amdgpu", "edge"), "gpu");
}

// ---------- sysfs (Linux only: symlinks) ----------

#[cfg(target_os = "linux")]
mod fake_sysfs {
    use super::*;
    use noc_agent::collect::inv::hardware::sysfs;
    use std::os::unix::fs::symlink;
    use std::path::Path;

    fn w(root: &Path, p: &str, v: &str) {
        let f = root.join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, v).unwrap();
    }

    /// A Synology-like box: 3 SATA bays, one NVMe, md arrays, a loop device, k10temp.
    fn synology(root: &Path) {
        let dev = "sys/devices/platform/ahci/ata";
        for (i, (model, sectors)) in [
            ("OOS10000G", "19532873728"),
            ("OOS10000G", "19532873728"),
            ("ST3000NM0053", "5860533168"),
        ]
        .iter()
        .enumerate()
        {
            let n = format!("sata{}", i + 1);
            let real = format!("{dev}{}/host/target/block/{n}", i + 1);
            w(root, &format!("{real}/size"), sectors);
            w(root, &format!("{real}/queue/rotational"), "1\n");
            w(
                root,
                &format!("{real}/device/model"),
                &format!("{model}        \n"),
            );
            w(
                root,
                &format!("{real}/device/syno_disk_serial"),
                &format!("REDACTED000{}\n", i + 1),
            );
            w(root, &format!("{real}/dev"), &format!("8:{}\n", i * 16));
            for p in 1..=3 {
                w(root, &format!("{real}/{n}p{p}/partition"), &p.to_string());
                w(
                    root,
                    &format!("{real}/{n}p{p}/dev"),
                    &format!("8:{}\n", i * 16 + p),
                );
                std::fs::create_dir_all(root.join(format!("{real}/{n}p{p}/holders"))).unwrap();
            }
            std::fs::create_dir_all(root.join("sys/block")).unwrap();
            symlink(root.join(&real), root.join(format!("sys/block/{n}"))).unwrap();
            std::fs::create_dir_all(root.join("sys/class/block")).unwrap();
            symlink(root.join(&real), root.join(format!("sys/class/block/{n}"))).unwrap();
            for p in 1..=3 {
                symlink(
                    root.join(format!("{real}/{n}p{p}")),
                    root.join(format!("sys/class/block/{n}p{p}")),
                )
                .unwrap();
            }
        }
        // md2 = raid0 over sata1p3 + sata2p3, holding a dm volume mounted at /volume1.
        let md = "sys/devices/virtual/block/md2";
        w(root, &format!("{md}/dev"), "9:2\n");
        w(root, &format!("{md}/size"), "100\n");
        std::fs::create_dir_all(root.join(format!("{md}/holders"))).unwrap();
        symlink(root.join(md), root.join("sys/block/md2")).unwrap();
        symlink(root.join(md), root.join("sys/class/block/md2")).unwrap();
        let dm = "sys/devices/virtual/block/dm-0";
        w(root, &format!("{dm}/dev"), "253:0\n");
        w(root, &format!("{dm}/dm/name"), "cachedev_0\n");
        std::fs::create_dir_all(root.join(format!("{dm}/holders"))).unwrap();
        symlink(root.join(dm), root.join("sys/class/block/dm-0")).unwrap();
        symlink(
            root.join(md),
            root.join("sys/class/block/sata1p3/holders/md2"),
        )
        .unwrap();
        symlink(
            root.join(md),
            root.join("sys/class/block/sata2p3/holders/md2"),
        )
        .unwrap();
        std::fs::create_dir_all(root.join(format!("{md}/holders"))).unwrap();
        symlink(root.join(dm), root.join(format!("{md}/holders/dm-0"))).unwrap();
        // NVMe: controller nvme0 with namespace nvme0n1.
        let ctrl = "sys/devices/pci0000:00/0000:00:01.3/nvme/nvme0";
        w(
            root,
            &format!("{ctrl}/model"),
            "RX7 NVME 512GB                          \n",
        );
        w(root, &format!("{ctrl}/firmware_rev"), "21A3427A\n");
        w(root, &format!("{ctrl}/serial"), "REDACTED0009\n");
        let ns = format!("{ctrl}/nvme0n1");
        w(root, &format!("{ns}/size"), "1000215216\n");
        w(root, &format!("{ns}/queue/rotational"), "0\n");
        w(root, &format!("{ns}/dev"), "259:0\n");
        symlink(root.join(ctrl), root.join(format!("{ns}/device"))).unwrap();
        symlink(root.join(&ns), root.join("sys/block/nvme0n1")).unwrap();
        symlink(root.join(&ns), root.join("sys/class/block/nvme0n1")).unwrap();
        // Not disks.
        w(root, "sys/devices/virtual/block/loop0/size", "100\n");
        symlink(
            root.join("sys/devices/virtual/block/loop0"),
            root.join("sys/block/loop0"),
        )
        .unwrap();
        let zero = "sys/devices/usb/block/sdq";
        w(root, &format!("{zero}/size"), "0\n");
        w(root, &format!("{zero}/device/model"), "Card Reader\n");
        symlink(root.join(zero), root.join("sys/block/sdq")).unwrap();
        // hwmon: k10temp + the NVMe composite sensor + a fan.
        w(root, "sys/class/hwmon/hwmon0/name", "k10temp\n");
        w(root, "sys/class/hwmon/hwmon0/temp1_input", "70750\n");
        w(root, "sys/class/hwmon/hwmon1/name", "nvme\n");
        w(root, "sys/class/hwmon/hwmon1/temp1_input", "40850\n");
        w(root, "sys/class/hwmon/hwmon1/temp1_label", "Composite\n");
        w(root, "sys/class/hwmon/hwmon1/temp1_crit", "84850\n");
        symlink(root.join(ctrl), root.join("sys/class/hwmon/hwmon1/device")).unwrap();
        w(root, "sys/class/hwmon/hwmon2/name", "nct6775\n");
        w(root, "sys/class/hwmon/hwmon2/fan1_input", "1200\n");
        w(root, "sys/class/hwmon/hwmon2/fan2_input", "0\n");
        w(root, "sys/class/hwmon/hwmon2/in0_input", "1032\n");
        // DMI.
        w(root, "sys/class/dmi/id/sys_vendor", "Synology Inc.\n");
        w(root, "sys/class/dmi/id/product_name", "DS923+\n");
        w(root, "sys/class/dmi/id/chassis_type", "10\n");
        w(root, "sys/class/dmi/id/board_name", "Bilby\n");
        w(root, "sys/class/dmi/id/bios_version", "M.109.00\n");
        // A NIC (physical) and a bridge (virtual).
        w(root, "sys/class/net/eth0/operstate", "up\n");
        w(root, "sys/class/net/eth0/speed", "1000\n");
        w(root, "sys/class/net/eth0/duplex", "full\n");
        w(root, "sys/class/net/eth0/mtu", "1500\n");
        w(root, "sys/drivers/igb/x", "");
        std::fs::create_dir_all(root.join("sys/class/net/eth0/device")).unwrap();
        symlink(
            root.join("sys/drivers/igb"),
            root.join("sys/class/net/eth0/device/driver"),
        )
        .unwrap();
        w(root, "sys/class/net/br0/operstate", "up\n");
    }

    #[test]
    fn synology_disks_holders_sensors() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path();
        synology(root);
        let ds = sysfs::disks(root);
        let names: Vec<&str> = ds.iter().map(|b| b.disk.name.as_str()).collect();
        assert_eq!(
            names,
            ["nvme0n1", "sata1", "sata2", "sata3"],
            "3 HDDs + 1 NVMe"
        );
        let s1 = &ds[1];
        assert_eq!(
            (s1.disk.kind.as_str(), s1.disk.bus.as_str()),
            ("hdd", "sata")
        );
        assert_eq!(s1.disk.model, "OOS10000G");
        assert_eq!(s1.disk.serial, "REDACTED0001");
        assert_eq!(s1.disk.size, 19_532_873_728 * 512);
        assert!(s1.holders.contains("md2") && s1.holders.contains("dm-0"));
        assert!(s1.devnums.contains("253:0") && s1.devnums.contains("8:3"));
        assert!(!ds[3].holders.contains("md2"));
        let n = &ds[0];
        assert_eq!((n.disk.kind.as_str(), n.ctrl.as_str()), ("nvme", "nvme0"));
        assert_eq!(n.disk.model, "RX7 NVME 512GB");
        assert_eq!(n.disk.firmware, "21A3427A");
        assert_eq!(
            sysfs::part_to_disk(&ds, root, "sata2p3").as_deref(),
            Some("sata2")
        );
        assert_eq!(sysfs::part_to_disk(&ds, root, "nope"), None);
        assert_eq!(sysfs::dm_name(root, "dm-0"), "cachedev_0");
        // Btrfs on dm: mountinfo shows `0:35`, the source names the dm device.
        assert!(s1.backs("0:35", "/dev/mapper/cachedev_0"));
        assert!(s1.backs("9:2", "/dev/whatever"));
        assert!(!ds[3].backs("0:35", "/dev/mapper/cachedev_0"));
        assert!(ds[3].backs("1:1", "/dev/sata3p1"));

        let sens = sysfs::hwmon(root, &ds);
        let cpu = sens.iter().find(|s| s.chip == "k10temp").unwrap();
        assert_eq!((cpu.value, cpu.role.as_str()), (70.8, "cpu"));
        let nv = sens.iter().find(|s| s.chip == "nvme").unwrap();
        assert_eq!(
            (nv.role.as_str(), nv.value, nv.crit),
            ("disk:nvme0n1", 40.9, Some(84.9))
        );
        assert_eq!(
            sens.iter().filter(|s| s.kind == "fan").count(),
            1,
            "0 rpm header skipped"
        );
        let v = sens.iter().find(|s| s.kind == "volt").unwrap();
        assert_eq!(v.value, 1.0);
        assert_eq!(parse::cpu_temp(&sens), Some(70.8));

        let sys = sysfs::system(root);
        assert_eq!(
            (sys.vendor.as_str(), sys.product.as_str()),
            ("Synology Inc.", "DS923+")
        );
        let nics = sysfs::nics(root);
        assert_eq!(nics.len(), 1);
        assert_eq!(
            (
                nics[0].name.as_str(),
                nics[0].driver.as_str(),
                nics[0].speed
            ),
            ("eth0", "igb", 1000)
        );
        assert_eq!(nics[0].duplex, "full");
    }
}

#[test]
fn mdstat_sync_progress_and_zpool_scan() {
    let a = parse::parse_mdstat(
        "md5 : active raid1 sdb1[2] sda1[0]\n      976630336 blocks super 1.2 [2/1] [U_]\n      [==>..................]  recovery = 12.6% (123/976) finish=100.5min speed=100000K/sec\nmd6 : active raid1 sdd1[1] sdc1[0]\n      100 blocks [2/2] [UU]\n        resync=PENDING\nmd7 : active raid1 sde1[0]\n      100 blocks [1/1] [U]\n",
    );
    assert_eq!(a[0].sync, "recovery");
    assert_eq!(a[0].sync_pct, Some(12.6));
    assert_eq!(a[0].sync_eta_min, Some(100.5));
    assert_eq!(a[0].status, "[U_]");
    assert!(a[1].sync.is_empty(), "PENDING line has no bracket bar");
    assert!(a[2].sync.is_empty() && a[2].sync_pct.is_none());
    assert!(!a[2].redundant(), "raid1 with one member");
    assert!(a[1].redundant());
    let z = parse::parse_zpool_scan(
        "  pool: tank\n state: ONLINE\n  scan: scrub repaired 0B in 00:01:20 with 0 errors on Sun Nov  8 00:24:01 2026\nconfig:\n",
    );
    assert_eq!(
        z,
        [(
            "tank".to_string(),
            "scrub repaired 0B in 00:01:20 with 0 errors on Sun Nov 8 00:24:01 2026".to_string()
        )]
    );
}

#[test]
fn nas_arrays_redundancy() {
    let a = parse::parse_mdstat(&fx("mdstat-synology.txt"));
    let red: Vec<(&str, bool)> = a.iter().map(|x| (x.name.as_str(), x.redundant())).collect();
    assert_eq!(
        red,
        [
            ("md3", false),
            ("md2", false),
            ("md4", false),
            ("md1", true),
            ("md0", true)
        ]
    );
}

#[test]
fn nvme_smart_log_json() {
    let i = smart::parse_nvme_json("/dev/nvme0", &fx("nvme-smart-log.json")).unwrap();
    assert_eq!(
        (i.temp, i.wear, i.spare, i.hours),
        (Some(40.0), Some(3.0), Some(100.0), Some(10035))
    );
    assert_eq!((i.crit_warning, i.media_errors), (Some(0), Some(0)));
    let d = hardware::disk_from_smart("nvme0n1", &i);
    assert!(d.is_nvme());
    assert_eq!(d.health, "passed");
    // nvme-cli 2.x with verbose output
    let v = r#"{"critical_warning":{"value":4,"available_spare":0},"temperature":330}"#;
    let i = smart::parse_nvme_json("/dev/nvme0", v).unwrap();
    assert_eq!(i.crit_warning, Some(4));
    assert_eq!(hardware::disk_from_smart("nvme0n1", &i).health, "failed");
    assert!(smart::parse_nvme_json("/dev/nvme0", "critical_warning : 0").is_none());
}

#[test]
fn smart_status_says_why_there_is_no_health() {
    use noc_agent::collect::inv::Outcome;
    let disk = |kind: &str, health: &str, note: &str| HwDisk {
        kind: kind.into(),
        health: health.into(),
        note: note.into(),
        ..Default::default()
    };
    let st = |disks: Vec<HwDisk>, notes: &[&str]| {
        hardware::smart_outcome(&Outcome::Ok(Hardware {
            disks,
            notes: notes.iter().map(|n| n.to_string()).collect(),
            ..Default::default()
        }))
    };
    let missing = "smartctl not installed";
    let abs = |m: &str| Outcome::Absent(m.into());
    assert_eq!(
        st(vec![disk("hdd", "", "x"), disk("nvme", "passed", "")], &[]),
        Outcome::Ok(())
    );
    assert_eq!(st(vec![disk("nvme", "", missing)], &[]), abs(missing));
    assert_eq!(
        st(vec![], &["smartctl not installed (disk health)"]),
        abs(missing)
    );
    assert_eq!(
        st(vec![disk("virtual", "", missing)], &[]),
        abs("no disk with SMART")
    );
    assert!(matches!(
        st(vec![disk("ssd", "", "SMART needs root")], &[]),
        Outcome::Denied(_)
    ));
    assert_eq!(
        st(vec![disk("hdd", "", "Unknown USB bridge")], &[]),
        Outcome::Error("smartctl: Unknown USB bridge".into())
    );
    let mut asleep = disk("hdd", "", "");
    asleep.standby = true;
    assert!(matches!(st(vec![asleep], &[]), Outcome::Absent(_)));
}
