//! macOS parsers against output captured on a real Mac (macOS 26, arm64), sanitized:
//! addresses moved to documentation ranges, user and host names replaced.
use noc_agent::collect::cmd::parse_who;
use noc_agent::collect::inv::{alf, launchd, lsof, mounts, reach, softwareupdate};
use noc_agent::collect::netstat::{parse_bsd_netstat, parse_route_get};
use noc_agent::collect::tcp::summarize;
use noc_agent::journal::oslog;
use noc_domain::classify::Classifier;
use noc_domain::classify::codes;
use noc_domain::model::Metrics;

fn fx(name: &str) -> String {
    let p = format!(
        "{}/tests/fixtures/darwin/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

fn keep(label: &str, file: &str) -> std::collections::BTreeMap<String, launchd::KeepAlive> {
    [(label.to_string(), launchd::parse_print(&fx(file)))].into()
}

fn job(label: &str, pid: Option<u32>, status: i64) -> launchd::Job {
    launchd::Job {
        label: label.into(),
        pid,
        status,
    }
}

#[test]
fn launchctl_list_reports_third_party_jobs() {
    let jobs = launchd::parse_list(&fx("launchctl_list.txt"));
    assert!(jobs.iter().all(|j| !j.label.starts_with("com.apple.")));
    // Per-connection sshd instances (label.UUID) are left out.
    assert!(
        !jobs
            .iter()
            .any(|j| j.label.starts_with("com.openssh.sshd."))
    );
    let units = launchd::Tracker::default().units(&jobs, &Default::default(), "system");
    let get = |n: &str| units.iter().find(|u| u.name == n).unwrap();
    // Not known to be kept alive: its bad exit stays visible, but it is no failure.
    let nas = get("com.user.mount-nas");
    assert_eq!(
        (nas.active.as_str(), nas.sub.as_str()),
        ("inactive", "exit-code 1")
    );
    assert_eq!(nas.desc, "launchd system");
    // Running with a non-zero last exit: the current run counts.
    let cf = get("com.cloudflare.cloudflared");
    assert_eq!((cf.active.as_str(), cf.sub.as_str()), ("active", "running"));
}

#[test]
fn launchctl_print_tells_kept_alive_from_occasional_jobs() {
    use launchd::parse_print;
    // KeepAlive { SuccessfulExit: false }, in a crash loop.
    let tunnel = parse_print(&fx("launchctl_print_crashloop.txt"));
    assert_eq!(tunnel.successful_exit, Some(false));
    assert!(tunnel.pended && !tunnel.always);
    assert!(tunnel.wants_running(1));
    // KeepAlive: true.
    let daemon = parse_print(&fx("launchctl_print_keepalive.txt"));
    assert!(daemon.always && daemon.wants_running(0));
    // StartInterval; RunAtLoad alone through launchd's helper; plain RunAtLoad.
    for f in ["interval", "login", "runatload"] {
        let k = parse_print(&fx(&format!("launchctl_print_{f}.txt")));
        assert_eq!(k, launchd::KeepAlive::default(), "{f}");
        assert!(!k.wants_running(78), "{f}");
    }
    assert_eq!(parse_print(""), launchd::KeepAlive::default());
}

#[test]
fn keepalive_conditions() {
    let k = launchd::KeepAlive {
        successful_exit: Some(false),
        ..Default::default()
    };
    assert!(k.wants_running(1) && k.wants_running(-11) && !k.wants_running(0));
    let k = launchd::KeepAlive {
        crashed: Some(true),
        ..Default::default()
    };
    assert!(k.wants_running(-11) && !k.wants_running(1) && !k.wants_running(-15));
    // Restart after a clean exit only: a bad exit leaves it down on purpose.
    let k = launchd::KeepAlive {
        successful_exit: Some(true),
        ..Default::default()
    };
    assert!(!k.wants_running(1));
}

#[test]
fn kept_alive_job_fails_after_two_samples_and_stays_failed_in_a_crash_loop() {
    let keep = keep("tunnel", "launchctl_print_crashloop.txt");
    let mut t = launchd::Tracker::default();
    let mut step = |pid, status| {
        let u = t.units(&[job("tunnel", pid, status)], &keep, "gui/501");
        (u[0].active.clone(), u[0].sub.clone())
    };
    let is = |a: &str, b: &str| (a.to_string(), b.to_string());
    assert_eq!(step(Some(10), 0), is("active", "running"));
    assert_eq!(step(None, 1), is("inactive", "exit-code 1"));
    assert_eq!(step(None, 1), is("failed", "exit-code 1"));
    // Caught while a new process was up for a moment.
    assert_eq!(step(Some(20), 1), is("failed", "restarting"));
    assert_eq!(step(None, 1), is("failed", "exit-code 1"));
    // The same process twice: it runs.
    assert_eq!(step(Some(30), 1), is("failed", "restarting"));
    assert_eq!(step(Some(30), 1), is("active", "running"));
    // One restart is not a failure.
    assert_eq!(step(None, 1), is("inactive", "exit-code 1"));
    assert_eq!(step(Some(31), 1), is("active", "running"));
    assert_eq!(step(Some(31), 1), is("active", "running"));
    assert_eq!(step(None, 1).0, "inactive");
}

#[test]
fn occasional_jobs_never_fail() {
    for f in ["interval", "login", "runatload"] {
        let keep = keep("job", &format!("launchctl_print_{f}.txt"));
        let mut t = launchd::Tracker::default();
        for _ in 0..4 {
            let u = t.units(&[job("job", None, 78)], &keep, "system");
            assert_eq!(
                (u[0].active.as_str(), u[0].sub.as_str()),
                ("inactive", "exit-code 78"),
                "{f}"
            );
        }
    }
}

#[test]
fn application_firewall_disabled_with_pf_on() {
    let fw = alf::parse_socketfilterfw(&fx("socketfilterfw.txt"));
    assert_eq!(fw.kind, "alf");
    assert!(!fw.active);
    assert_eq!(fw.default_in, "");
    assert_eq!(fw.rule_count, 8);
    assert_eq!(fw.rules[0].to, "/usr/local/libexec/remotepairingdeviced");
    assert!(fw.rules.iter().all(|r| r.action == "ALLOW IN"));
    assert!(alf::parse_pf_enabled(&fx("pfctl_info.txt")));
    assert!(!alf::parse_pf_enabled("Status: Disabled for 0 days"));
}

#[test]
fn application_firewall_enabled_block_all() {
    let s = "Firewall is enabled. (State = 1)\n\
             Firewall has block all state set to enabled.\n\
             Total number of apps = 1 \n\
             1 : /Applications/Example.app \n\
             \t     (Block incoming connections)\n";
    let fw = alf::parse_socketfilterfw(s);
    assert!(fw.active);
    assert_eq!(fw.default_in, "deny");
    assert_eq!(fw.default_out, "allow");
    assert_eq!(fw.rules[0].action, "DENY IN");
}

#[test]
fn lsof_listeners() {
    let text = format!("{}\n{}", fx("lsof_tcp_F.txt"), fx("lsof_udp_F.txt"));
    let l = lsof::parse_lsof(&text);
    assert!(!l.is_empty());
    let ssh = l
        .iter()
        .find(|x| x.proto == "tcp" && x.port == 22)
        .expect("sshd on 22");
    assert_eq!(ssh.prog, "launchd");
    assert_eq!(ssh.pid, 1);
    assert!(l.iter().any(|x| x.proto == "tcp" && x.port == 5900));
    assert!(l.iter().any(|x| x.proto == "udp"));
    // Connected sockets and ephemeral UDP ports are not listeners.
    assert!(l.iter().all(|x| x.port != 0));
    assert!(
        l.iter()
            .filter(|x| x.proto == "udp")
            .all(|x| x.port < 49152)
    );
    // Wildcards become the unspecified address.
    assert!(l.iter().all(|x| x.addr != "*"));
}

#[test]
fn softwareupdate_counts_same_major_macos_as_security() {
    let u = softwareupdate::parse_softwareupdate(&fx("softwareupdate.txt"), 26);
    assert_eq!(u.pending, 4);
    // macOS Tahoe 26.7.3 (same major) counts, the macOS 27 upgrade does not.
    assert_eq!(u.security, 1);
    assert_eq!(softwareupdate::major_of("26.5"), 26);
    assert_eq!(softwareupdate::major_of(""), 0);
    let none = softwareupdate::parse_softwareupdate(
        "Software Update Tool\n\nFinding available software\n",
        26,
    );
    assert_eq!((none.pending, none.security), (0, 0));
}

#[test]
fn netstat_and_route() {
    let conns = parse_bsd_netstat(&fx("netstat_tcp_W.txt"));
    assert_eq!(conns.len(), 176);
    let mut m = Metrics::default();
    summarize(&conns, &mut m);
    assert_eq!(m.tcp["ESTABLISHED"], 32);
    assert_eq!(m.tcp["LISTEN"], 45);
    assert_eq!(m.tcp["TIME_WAIT"], 96);
    assert!(conns.iter().any(|c| c.local_port == 22
        && c.state == "ESTABLISHED"
        && c.remote.map(|r| r.to_string()) == Some("192.0.2.19".into())));
    assert_eq!(
        parse_route_get(&fx("route_default.txt")),
        ("192.0.2.53".to_string(), "en0".to_string())
    );
    assert_eq!(
        parse_route_get("route: writing to routing socket: not in table"),
        (String::new(), String::new())
    );
    assert_eq!(
        parse_route_get("    gateway: link#12\n  interface: utun3\n"),
        (String::new(), "utun3".to_string())
    );
}

#[test]
fn ifconfig_ping_and_who() {
    let a = reach::parse_ifconfig(&fx("ifconfig.txt"));
    assert!(a.iter().all(|x| !x.iface.starts_with("lo")));
    assert!(
        a.iter()
            .any(|x| x.iface == "en0" && x.addr == "192.0.2.10/24")
    );
    assert!(a.iter().all(|x| !x.addr.starts_with("fe80")));
    // IPv4 first.
    let first_v6 = a.iter().position(|x| x.addr.contains(':'));
    let last_v4 = a.iter().rposition(|x| !x.addr.contains(':'));
    if let (Some(v6), Some(v4)) = (first_v6, last_v4) {
        assert!(v4 < v6);
    }
    assert_eq!(reach::parse_ping(&fx("ping.txt")), Some(67.296));
    let w = parse_who(&fx("who.txt"));
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].user, "alice");
    assert_eq!(w[0].tty, "console");
    assert_eq!(w[0].from, "");
    assert_eq!(w[0].since, "Nov 19 09:33");
    let r = parse_who("alice    ttys001  Nov 19 10:49  (192.0.2.52)\n");
    assert_eq!(
        (r[0].since.as_str(), r[0].from.as_str()),
        ("Nov 19 10:49", "192.0.2.52")
    );
}

/// `mount` output → (path, device, fs) triples, as `getfsstat` gives them.
fn mount_triples(text: &str) -> Vec<(String, String, String)> {
    text.lines()
        .filter_map(|l| {
            let (dev, rest) = l.split_once(" on ")?;
            let (path, opts) = rest.rsplit_once(" (")?;
            let fs = opts.split(',').next()?.trim_end_matches(')');
            Some((path.into(), dev.into(), fs.into()))
        })
        .collect()
}

#[test]
fn darwin_mounts_keep_data_volume_and_external_disks() {
    let m = mounts::filter_darwin(&mount_triples(&fx("mount.txt")));
    let paths: Vec<&str> = m.iter().map(|x| x.path.as_str()).collect();
    assert_eq!(paths, ["/System/Volumes/Data", "/Volumes/SanDisk Ext"]);
    assert!(m.iter().all(|x| !x.net));
    let nfs =
        mounts::filter_darwin(&[("/Volumes/share".into(), "nas:/share".into(), "nfs".into())]);
    assert!(nfs[0].net);
    // APFS: used = total - available (the container's free space is shared).
    assert_eq!(
        mounts::usage_darwin("apfs", 100, 60, 50, 4096),
        (409600, 204800)
    );
}

#[test]
fn oslog_stream_lines_map_to_ssh_events() {
    let text = fx("oslog_stream.ndjson");
    let entries: Vec<_> = text
        .lines()
        .filter_map(|l| oslog::parse_line(l.as_bytes(), 7))
        .collect();
    // Banner and activity events are skipped.
    assert_eq!(entries.len(), 5);
    let e = &entries[0];
    assert_eq!(e.ident, "sshd");
    assert_eq!(e.transport, "oslog");
    assert_eq!(e.priority, 6);
    assert_eq!(
        oslog::parse_ts("2026-11-19 10:49:16.131633+0700"),
        Some(e.ts)
    );
    assert_eq!(e.ts, 1_795_060_156_131);
    assert_eq!(entries[3].priority, 3);
    assert_eq!(entries[4].transport, "kernel");

    let mut c = Classifier::new(jiff::tz::TimeZone::UTC, vec![]);
    let codes_seen: Vec<Option<String>> = entries
        .iter()
        .map(|e| c.classify(e).and_then(|ev| ev.code))
        .collect();
    assert_eq!(codes_seen[0].as_deref(), Some(codes::SSH_LOGIN_OK));
    assert_eq!(codes_seen[1].as_deref(), Some(codes::SSH_INVALID_USER));
    // An informational sshd line is not an event.
    assert_eq!(codes_seen[2], None);
}

#[test]
fn oslog_predicate_is_safe() {
    let p = oslog::predicate(&["myapp".into(), "bad\" OR 1==1".into()]);
    assert!(p.contains(r#"process == "myapp""#));
    assert!(!p.contains("1==1"));
    let args = oslog::log_args(&[]);
    assert_eq!(
        &args[..5],
        ["stream", "--style", "ndjson", "--level", "info"]
    );
    assert_eq!(oslog::priority("Fault"), 3);
    assert_eq!(oslog::priority("Default"), 5);
    assert!(oslog::parse_line(b"Filtering the log data", 0).is_none());
}

#[test]
fn memory_pressure_levels() {
    use noc_agent::collect::macutil::pressure_level;
    assert_eq!(
        [1, 2, 4, 0, 3].map(pressure_level),
        ["normal", "warn", "critical", "", ""]
    );
    let m = Metrics {
        mem_total: 100,
        mem_used: 50,
        mem_pressure: "warn".into(),
        ..Default::default()
    };
    assert!(noc_agent::collect::topproc::wanted(&m));
}

#[test]
fn ps_top_processes() {
    let v = noc_agent::collect::macutil::parse_ps(&fx("ps.txt"));
    let got: Vec<_> = v
        .iter()
        .map(|p| (p.pid, p.name.as_str(), p.user.as_str(), p.rss))
        .collect();
    assert_eq!(
        got,
        [
            (3135, "com.apple.WebKit.WebContent", "alice", 488208 * 1024),
            (37803, "agy", "alice", 160912 * 1024),
            (288, "CloudflareWARP", "root", 151664 * 1024),
            (48087, "mds_stores", "_mds_stores", 46304 * 1024),
        ]
    );
}

#[test]
fn diskutil_disks_and_smart_verdict() {
    use noc_agent::collect::macutil::{parse_diskutil_info, parse_whole_disks};
    assert_eq!(parse_whole_disks(&fx("diskutil_list.plist")), ["disk0"]);
    assert!(parse_whole_disks("").is_empty());
    let text = fx("diskutil_info.txt");
    let d = parse_diskutil_info(&text).unwrap();
    assert_eq!(
        (d.name.as_str(), d.model.as_str(), d.size),
        ("disk0", "APPLE SSD AP0256Q", 251_000_193_024)
    );
    assert!(d.is_nvme());
    assert_eq!(
        (d.health.as_str(), d.source.as_str()),
        ("passed", "diskutil")
    );
    assert_eq!(d.temp, None, "unknown, not 0");
    let bad = parse_diskutil_info(&text.replace("Verified", "Failing")).unwrap();
    assert_eq!(bad.health, "failed");
    let usb = text
        .replace("Apple Fabric", "USB")
        .replace("Verified", "Not Supported");
    let usb = parse_diskutil_info(&usb).unwrap();
    assert_eq!(
        (usb.health.as_str(), usb.kind.as_str(), usb.bus.as_str()),
        ("", "ssd", "usb")
    );
    assert_eq!(usb.note, "SMART status: Not Supported");
    assert!(parse_diskutil_info("Could not find disk: disk9").is_none());
}
