//! Parsers for the units, smart, updates, zfs, mounts and reach inventory sources.
use jiff::tz::TimeZone;
use noc_agent::collect::inv::{Outcome, mounts, reach, smart, units, updates, zfs};
use noc_domain::inv::{IfAddr, Probe, ProbePath};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

fn fx(n: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/inv/{n}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

// ---------- units ----------

#[test]
fn units_list_skips_inactive_not_found() {
    let u = units::parse_list_units(&fx("units/list-units.json")).unwrap();
    let names: Vec<&str> = u.iter().map(|u| u.name.as_str()).collect();
    assert!(!names.contains(&"auditd.service"));
    // not-found but failed is still shown.
    assert!(names.contains(&"ghost.service"));
    assert_eq!(u.len(), 6);
    let w = u.iter().find(|u| u.name == "web-app.service").unwrap();
    assert_eq!(w.active, "activating");
    assert_eq!(w.sub, "auto-restart");
    assert_eq!(w.desc, "Example web app");
    assert!(units::parse_list_units("not json").is_none());
}

#[test]
fn units_show_unix_and_merge_and_sort() {
    let tz = TimeZone::UTC;
    let show = units::parse_show(&fx("units/show-unix.txt"), &tz);
    assert_eq!(show.len(), 6);
    assert_eq!(show["web-app.service"], (17, 1_794_917_000_000, 0));
    assert_eq!(show["alsa-state.service"], (0, 0, 0));
    let mut u = units::parse_list_units(&fx("units/list-units.json")).unwrap();
    units::merge_show(&mut u, &show);
    units::sort_units(&mut u);
    assert_eq!(u[0].name, "backup-job.service");
    assert_eq!(u[1].name, "ghost.service");
    assert!(u[2..].iter().all(|u| u.active != "failed"));
    assert!(u[2..].windows(2).all(|w| w[0].name < w[1].name));
    assert_eq!(u[0].since, 1_794_830_400_000);
    let w = u.iter().find(|u| u.name == "web-app.service").unwrap();
    assert_eq!(w.restarts, 17);
}

#[test]
fn units_show_default_format() {
    let show = units::parse_show(&fx("units/show-default.txt"), &TimeZone::UTC);
    // 2026-11-03 11:12:29 UTC
    assert_eq!(show["cron.service"], (2, 1_793_704_349_000, 0));
    assert_eq!(show["alsa-state.service"], (0, 0, 0));
    assert_eq!(
        units::parse_timestamp("@1700000000", &TimeZone::UTC),
        1_700_000_000_000
    );
}

/// `systemctl daemon-reload` moves `StateChangeTimestamp` of running D-Bus activated
/// services (seen on systemd 249) while `ActiveEnterTimestamp` and `NRestarts` stay put.
/// A running unit must report the active-enter time so a reload is not a restart; a failed
/// unit keeps the state-change time.
#[test]
fn units_running_since_is_active_enter_not_reload() {
    let text = "Id=polkit.service\nNRestarts=0\nStateChangeTimestamp=@1796000000\n\
                ActiveEnterTimestamp=@1795900000\n\n\
                Id=bad.service\nNRestarts=3\nStateChangeTimestamp=@1796000100\n\
                ActiveEnterTimestamp=@1795000000\n";
    let show = units::parse_show(text, &TimeZone::UTC);
    assert_eq!(
        show["polkit.service"],
        (0, 1_796_000_000_000, 1_795_900_000_000)
    );
    let unit = |name: &str, active: &str, sub: &str| noc_domain::inv::Unit {
        name: name.into(),
        active: active.into(),
        sub: sub.into(),
        ..Default::default()
    };
    let mut u = vec![
        unit("polkit.service", "active", "running"),
        unit("bad.service", "failed", "failed"),
    ];
    units::merge_show(&mut u, &show);
    assert_eq!(u[0].since, 1_795_900_000_000);
    assert_eq!(u[1].since, 1_796_000_100_000);
    assert_eq!(u[1].restarts, 3);

    // The same unit before and after a reload feeds the flap tracker no restart.
    let mut after = vec![unit("polkit.service", "active", "running")];
    let later = "Id=polkit.service\nNRestarts=0\nStateChangeTimestamp=@1796000700\n\
                 ActiveEnterTimestamp=@1795900000\n";
    units::merge_show(&mut after, &units::parse_show(later, &TimeZone::UTC));
    assert_eq!(after[0].since, u[0].since);
}

#[test]
fn units_timers() {
    let t = units::parse_timers(&fx("units/list-timers.json")).unwrap();
    assert_eq!(t.len(), 3);
    assert_eq!(t[0].name, "apport-autoreport.timer");
    assert_eq!((t[0].next, t[0].last), (0, 0));
    let s = t
        .iter()
        .find(|t| t.name == "sysstat-collect.timer")
        .unwrap();
    assert_eq!(s.unit, "sysstat-collect.service");
    assert_eq!(s.next, 1_794_918_600_000);
    assert_eq!(s.last, 1_794_918_000_022);
}

// ---------- smart ----------

#[test]
fn smart_scan_skips_open_error() {
    let d = smart::parse_scan(&fx("smart/scan.json")).unwrap();
    let names: Vec<&str> = d.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, ["/dev/sda", "/dev/sdb", "/dev/nvme0"]);
    assert_eq!(d[0].kind, "sat");
    assert_eq!(d[2].kind, "nvme");
}

#[test]
fn smart_ata_ssd() {
    let d = smart::parse_disk("/dev/sda", &fx("smart/ata-ssd.json")).unwrap();
    assert_eq!(d.dev, "/dev/sda");
    assert_eq!(d.model, "Example SSD 500GB");
    assert_eq!(d.serial, "SN0000000001");
    assert_eq!(d.kind, "sat");
    assert!(d.passed);
    assert_eq!(d.temp, 34.0);
    assert_eq!(d.hours, 21034);
    assert_eq!((d.realloc, d.pending, d.media_errors), (0, 0, 0));
    assert_eq!(d.wear, 8.0, "Wear_Leveling_Count normalised 92 = 8 % used");
}

#[test]
fn smart_hdd_with_reallocated_sectors() {
    let d = smart::parse_disk("/dev/sdb", &fx("smart/ata-hdd-realloc.json")).unwrap();
    assert!(d.passed);
    assert_eq!(d.realloc, 248);
    assert_eq!(d.pending, 8);
    assert_eq!(d.hours, 51234);
}

#[test]
fn smart_nvme() {
    let d = smart::parse_disk("/dev/nvme0", &fx("smart/nvme.json")).unwrap();
    assert_eq!(d.kind, "nvme");
    assert_eq!(d.wear, 7.0);
    assert_eq!(d.media_errors, 0);
    assert_eq!(d.temp, 41.0);
    assert_eq!(d.hours, 12345);
}

#[test]
fn smart_failing_and_unusable() {
    let d = smart::parse_disk("/dev/sdd", &fx("smart/failing.json")).unwrap();
    assert!(!d.passed);
    assert_eq!(d.realloc, 4080);
    assert_eq!(d.pending, 120);
    assert!(smart::parse_disk("/dev/sdz", &fx("smart/open-failed.json")).is_none());
    assert!(smart::parse_disk("/dev/sdz", "garbage").is_none());
}

// ---------- updates ----------

#[test]
fn updates_apt_check() {
    assert_eq!(updates::parse_apt_check("236;6"), Some((236, 6)));
    assert_eq!(updates::parse_apt_check("0;0\n"), Some((0, 0)));
    assert_eq!(updates::parse_apt_check("E: oops"), None);
}

#[test]
fn updates_file_formats() {
    assert_eq!(
        updates::parse_updates_file(&fx("updates/current.txt")),
        (236, 6)
    );
    assert_eq!(
        updates::parse_updates_file(&fx("updates/older.txt")),
        (14, 3)
    );
    assert_eq!(updates::parse_updates_file(&fx("updates/zero.txt")), (0, 0));
    assert_eq!(updates::parse_updates_file(""), (0, 0));
}

#[test]
fn updates_reboot_pkgs_dedup_and_cap() {
    let p = updates::parse_reboot_pkgs(&fx("updates/reboot-required.pkgs"));
    assert_eq!(p, ["linux-image-6.8.0-90-generic", "linux-base", "libc6"]);
    let many: String = (0..50).map(|i| format!("pkg{i}\n")).collect();
    assert_eq!(updates::parse_reboot_pkgs(&many).len(), 20);
}

// ---------- zfs ----------

#[test]
fn zfs_lists() {
    let p = zfs::parse_list(&fx("zfs/list-healthy.txt"));
    assert_eq!(p.len(), 2);
    assert_eq!(
        (p[0].name.as_str(), p[0].state.as_str()),
        ("tank", "ONLINE")
    );
    let p = zfs::parse_list(&fx("zfs/list-degraded.txt"));
    assert_eq!(p[1].state, "DEGRADED");
    assert!(zfs::parse_list(&fx("zfs/list-none.txt")).is_empty());
}

#[test]
fn zfs_status_trim() {
    let s = zfs::trim_status(&fx("zfs/status-degraded.txt"));
    assert!(s.starts_with("pool: backup"));
    assert!(s.chars().count() <= 601);
    assert!(s.contains("DEGRADED"));
    let long = "x".repeat(2000);
    assert_eq!(zfs::trim_status(&long).chars().count(), 601);
}

// ---------- mounts ----------

#[test]
fn mounts_filter_dedup_escape() {
    let m = mounts::parse_mountinfo(&fx("mounts/mountinfo.txt"));
    let paths: Vec<&str> = m.iter().map(|m| m.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/",
            "/boot/efi",
            "/mnt/My Disk",
            "/mnt/share",
            "/mnt/smb",
            "/srv/data",
            "/srv/pool"
        ]
    );
    let share = m.iter().find(|m| m.path == "/mnt/share").unwrap();
    assert!(share.net);
    assert_eq!(share.fs, "nfs4");
    assert_eq!(share.dev, "192.0.2.10:/volume1/share");
    assert!(m.iter().find(|m| m.path == "/mnt/smb").unwrap().net);
    let root = &m[0];
    assert!(!root.net);
    assert_eq!(
        (root.fs.as_str(), root.dev.as_str()),
        ("ext4", "/dev/nvme0n1p2")
    );
    assert_eq!(m.iter().find(|m| m.path == "/srv/pool").unwrap().fs, "zfs");
}

#[test]
fn mounts_unescape_and_usage() {
    assert_eq!(mounts::unescape(r"/a\040b\011c"), "/a b\tc");
    assert_eq!(mounts::unescape(r"/trailing\04"), r"/trailing\04");
    assert_eq!(mounts::usage(1000, 250, 4096), (4_096_000, 3_072_000));
    assert_eq!(mounts::usage(10, 20, 4096), (40960, 0));
}

#[test]
fn mounts_hung_backoff() {
    let now = Instant::now();
    let mut map = BTreeMap::new();
    map.insert("/mnt/share".to_string(), now);
    assert!(mounts::is_hung(
        &map,
        "/mnt/share",
        now + Duration::from_secs(60)
    ));
    assert!(!mounts::is_hung(
        &map,
        "/mnt/share",
        now + Duration::from_secs(301)
    ));
    assert!(!mounts::is_hung(&map, "/", now));
}

#[test]
fn units_text_from_old_systemd() {
    assert!(units::parse_list_units("  UNIT LOAD").is_none());
    let u = units::parse_list_units_text(&fx("units/list-units-219.txt"));
    let got: Vec<_> = u
        .iter()
        .map(|u| (u.name.as_str(), u.active.as_str(), u.sub.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            ("accountdb-cache.service", "active", "exited"),
            ("archive-logs.service", "inactive", "dead"),
            ("pkg-example.service", "failed", "failed"),
        ]
    );
    assert_eq!(u[1].desc, "Log Archiver and Rotator");
}

// ---------- reach ----------

#[test]
fn reach_gateway() {
    assert_eq!(reach::parse_gateway(&fx("reach/route.txt")), "192.168.1.1");
    assert_eq!(reach::parse_gateway(&fx("reach/route-nodefault.txt")), "");
    assert_eq!(reach::parse_gateway(""), "");
}

#[test]
fn reach_ip_addr() {
    let a = reach::parse_ip_addr(&fx("reach/ip-addr.json"));
    let got: Vec<(&str, &str)> = a
        .iter()
        .map(|a| (a.iface.as_str(), a.addr.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            ("eth0", "192.168.1.10/24"),
            ("docker0", "172.17.0.1/16"),
            ("eth0", "2001:db8::10/64")
        ]
    );
    assert!(reach::parse_ip_addr("nope").is_empty());
}

#[test]
fn reach_ping_parse() {
    assert_eq!(reach::parse_ping(&fx("reach/ping-ok.txt")), Some(1.23));
    assert_eq!(reach::parse_ping(&fx("reach/ping-fail.txt")), None);
    assert_eq!(
        reach::parse_ping("64 bytes from x: icmp_seq=1 time<1 ms"),
        Some(1.0)
    );
}

fn p(id: &str, ok: bool) -> Probe {
    Probe {
        id: id.into(),
        ok,
        ..Default::default()
    }
}

#[test]
fn reach_fails_counter() {
    let mut run1 = vec![
        p("gateway", true),
        p("internet", false),
        p("tcp:nas:2049", false),
    ];
    let m1 = reach::apply_fails(&BTreeMap::new(), &mut run1);
    assert_eq!(run1.iter().map(|p| p.fails).collect::<Vec<_>>(), [0, 1, 1]);
    let mut run2 = vec![
        p("gateway", false),
        p("internet", false),
        p("tcp:nas:2049", true),
    ];
    let m2 = reach::apply_fails(&m1, &mut run2);
    assert_eq!(run2.iter().map(|p| p.fails).collect::<Vec<_>>(), [1, 2, 0]);
    let mut run3 = vec![p("internet", false)];
    let m3 = reach::apply_fails(&m2, &mut run3);
    assert_eq!(run3[0].fails, 3);
    assert_eq!(m3.len(), 1);
}

fn addrs(a: &[&str]) -> Vec<IfAddr> {
    a.iter()
        .map(|a| IfAddr {
            iface: "eth0".into(),
            addr: (*a).into(),
        })
        .collect()
}

#[test]
fn reach_paths_follow_the_address_families() {
    let kinds = |a: &[&str]| {
        reach::internet_paths(&addrs(a))
            .iter()
            .map(|p| p.0)
            .collect::<Vec<_>>()
    };
    let v4 = ["icmp4", "tcp4", "https"];
    assert_eq!(kinds(&["192.0.2.10/24"]), v4);
    // unique local (tailnet) IPv6 is not internet
    assert_eq!(kinds(&["192.0.2.10/24", "fd7a:115c::1/128"]), v4);
    assert_eq!(kinds(&[]), v4, "addresses unknown");
    assert_eq!(
        kinds(&["192.0.2.10/24", "2001:db8::10/64"]),
        ["icmp4", "tcp4", "tcp6", "https"]
    );
    assert_eq!(
        kinds(&["169.254.3.4/16", "2001:db8::10/64"]),
        ["tcp6", "https"]
    );
}

fn path(target: &str, ms: Option<f64>) -> ProbePath {
    ProbePath {
        target: target.into(),
        kind: "tcp4".into(),
        ok: ms.is_some(),
        ms: ms.unwrap_or(-1.0),
        err: if ms.is_some() { "" } else { "timeout" }.into(),
    }
}

#[test]
fn reach_internet_is_up_while_half_of_the_paths_work() {
    let j = |v: &[Option<f64>]| {
        let names = ["a", "b", "c", "d"];
        reach::judge(
            "internet",
            "multi",
            v.iter().zip(names).map(|(m, n)| path(n, *m)).collect(),
        )
    };
    let all = j(&[Some(9.0), Some(4.0), Some(7.0)]);
    assert!(all.ok && all.err.is_empty());
    assert_eq!(all.ms, 4.0);
    // the case behind the false alarms: one target silent, the rest fine
    let one = j(&[None, Some(4.0), Some(7.0)]);
    assert!(one.ok);
    assert_eq!(one.err, "1 of 3 failed: a timeout");
    let half = j(&[None, None, Some(4.0), Some(7.0)]);
    assert!(half.ok);
    assert_eq!(half.paths.len(), 4);
    let most = j(&[None, None, Some(7.0)]);
    assert!(!most.ok);
    assert_eq!(most.ms, 7.0);
    assert_eq!(most.err, "2 of 3 failed: a timeout; b timeout");
    let none = j(&[None, None, None]);
    assert!(!none.ok && none.ms < 0.0);
    assert!(!j(&[]).ok);
}

#[test]
fn reach_dns_tells_resolver_from_no_internet() {
    let dns = |ok| reach::judge("dns", "dns", vec![path("n1", ok), path("n2", ok)]);
    let mut v = vec![p("internet", true), dns(None)];
    reach::explain_dns(&mut v);
    assert_eq!(
        v[1].err,
        "resolver not answering: 2 of 2 failed: n1 timeout; n2 timeout"
    );
    let mut v = vec![p("internet", false), dns(None)];
    reach::explain_dns(&mut v);
    assert!(v[1].err.starts_with("no internet: "), "{}", v[1].err);
    let mut v = vec![p("internet", false), dns(Some(3.0))];
    reach::explain_dns(&mut v);
    assert!(v[1].ok && v[1].err.is_empty());
}

#[test]
fn reach_ping_refused() {
    assert!(reach::ping_refused(
        "ping: socket: Operation not permitted\n"
    ));
    assert!(reach::ping_refused(
        "ping: permission denied (are you root?)\n"
    ));
    assert!(!reach::ping_refused("connect: Network is unreachable\n"));
}

#[test]
fn reach_ip_addr_text_from_dsm() {
    let a = reach::parse_ip_addr_text(&fx("reach/ip-addr-dsm.txt"));
    let got: Vec<(&str, &str)> = a
        .iter()
        .map(|a| (a.iface.as_str(), a.addr.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            ("eth0", "192.0.2.10/24"),
            ("tailscale0", "198.51.100.7/32"),
            ("tun0", "10.8.0.2/32"),
            ("docker0", "172.17.0.1/16"),
            ("eth0", "2001:db8::10/64"),
            ("tailscale0", "fd7a:115c:a1e0::1/128"),
        ]
    );
}

// ---------- live (run as a normal user: cargo test --test inv_misc -- --ignored) ----------

fn tag<T>(o: &Outcome<T>) -> String {
    let (s, m) = o.state();
    format!("{s:?} {m}")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn live_units() {
    let o = units::sample().await;
    println!("units: {}", tag(&o));
    if let Outcome::Ok((u, t)) = o {
        let with_since = u.iter().filter(|u| u.since > 0).count();
        println!(
            "units={} with_since={with_since} timers={}",
            u.len(),
            t.len()
        );
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn live_mounts() {
    let t = Instant::now();
    let o = mounts::sample().await;
    println!("mounts: {} in {:?}", tag(&o), t.elapsed());
    assert!(t.elapsed() < Duration::from_secs(5));
    if let Outcome::Ok(m) = o {
        let net = m.iter().filter(|m| m.net).count();
        let sized = m.iter().filter(|m| m.total > 0).count();
        println!("mounts={} net={net} sized={sized}", m.len());
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn live_updates_smart_zfs() {
    let o = updates::sample().await;
    println!("updates: {}", tag(&o));
    if let Outcome::Ok(u) = o {
        println!(
            "pending={} security={} reboot={} pkgs={}",
            u.pending,
            u.security,
            u.reboot,
            u.reboot_pkgs.len()
        );
    }
    let hw = noc_agent::collect::inv::hardware::HwSampler::new()
        .sample()
        .await;
    println!("hardware: {}", tag(&hw));
    println!("zfs: {}", tag(&zfs::sample().await));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn live_reach() {
    let mut r = reach::Reach::new(vec!["localhost:1".into()]);
    let t = Instant::now();
    let o = r.sample().await;
    println!("reach: {} in {:?}", tag(&o), t.elapsed());
    if let Outcome::Ok((n, probes)) = o {
        println!(
            "gateway_set={} addrs={}",
            !n.gateway.is_empty(),
            n.addrs.len()
        );
        for p in &probes {
            println!("{p:?}");
        }
    }
}
