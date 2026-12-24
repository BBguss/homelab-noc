//! Memory-exhaustion collectors: extended meminfo, PSI, vmstat oom_kill, top processes.
use noc_agent::collect::proc::{parse_meminfo, parse_psi, parse_vmstat_oom, psi_from};
use noc_agent::collect::topproc::{
    self, RESCAN_MS, TopProcs, parse_cgroup, parse_passwd, parse_statm, parse_status_uid, top,
};
use noc_domain::model::{Metrics, Psi, TopProc};

fn fx(n: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/fixtures/{n}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

#[test]
fn meminfo_reads_available_mlocked_unevictable_shmem() {
    let mut m = Metrics::default();
    parse_meminfo(&fx("meminfo_full.txt"), &mut m);
    assert_eq!(m.mem_total, 65_536_000 * 1024);
    assert_eq!(m.mem_available, 3_276_800 * 1024);
    assert_eq!(m.mem_used, (65_536_000 - 3_276_800) * 1024);
    assert_eq!(m.mlocked, 12_058_624 * 1024);
    assert_eq!(m.unevictable, 12_058_624 * 1024);
    assert_eq!(m.shmem, 819_200 * 1024);
    assert_eq!(m.swap_used, (2_097_152 - 41_943) * 1024);
    // the old fixture has none of them
    let mut o = Metrics::default();
    parse_meminfo(&fx("meminfo.txt"), &mut o);
    assert_eq!((o.mlocked, o.unevictable, o.shmem), (0, 0, 0));
}

#[test]
fn psi_avg10_some_and_full() {
    assert_eq!(parse_psi(&fx("pressure_memory.txt")), Some((45.12, 34.56)));
    assert_eq!(
        parse_psi("some avg10=1.50 avg60=0 avg300=0 total=1\n"),
        Some((1.5, 0.0))
    );
    assert_eq!(parse_psi(""), None);
    assert_eq!(parse_psi("garbage\n"), None);
    let p = psi_from(
        &fx("pressure_memory.txt"),
        &fx("pressure_cpu.txt"),
        &fx("pressure_io.txt"),
    )
    .unwrap();
    assert_eq!(
        p,
        Psi {
            mem_some: 45.12,
            mem_full: 34.56,
            cpu_some: 3.2,
            io_some: 12.5
        }
    );
    // no memory PSI (kernel without CONFIG_PSI, or psi=0): nothing at all
    assert_eq!(psi_from("", &fx("pressure_cpu.txt"), ""), None);
}

#[test]
fn vmstat_oom_kill_counter() {
    assert_eq!(parse_vmstat_oom(&fx("vmstat.txt")), Some(7));
    assert_eq!(parse_vmstat_oom("nr_free_pages 1\n"), None);
}

#[test]
fn statm_status_passwd() {
    assert_eq!(
        parse_statm("3145728 3145728 1024 10 0 200 0\n", 4096),
        Some(12_884_901_888)
    );
    assert_eq!(parse_statm("", 4096), None);
    assert_eq!(parse_status_uid(&fx("proc_status.txt")), Some(1001));
    assert_eq!(parse_status_uid("Name:\tx\n"), None);
    let u = parse_passwd(&fx("passwd.txt"));
    assert_eq!(u[&1001], "nmd");
    assert_eq!(u[&0], "root");
    assert_eq!(u.len(), 3);
}

#[test]
fn cgroup_to_unit_or_container() {
    let cases = [
        ("0::/system.slice/nmd.service\n", "nmd"),
        (
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/voicestudio.service\n",
            "voicestudio",
        ),
        (
            "0::/user.slice/user-1000.slice/session-4.scope\n",
            "user-1000",
        ),
        (
            "0::/user.slice/user-1000.slice/user@1000.service/init.scope\n",
            "user-1000",
        ),
        (
            "0::/system.slice/docker-3f2a9c1b7d2e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a.scope\n",
            "docker:3f2a9c1b7d2e",
        ),
        (
            "0::/machine.slice/libpod-abcdef0123456789abcdef.scope/container\n",
            "podman:abcdef012345",
        ),
        ("0::/init.scope\n", "init"),
        ("0::/\n", ""),
        ("", ""),
    ];
    for (s, want) in cases {
        assert_eq!(parse_cgroup(s), want, "{s:?}");
    }
    assert_eq!(
        parse_cgroup(&fx("cgroup_v1_docker.txt")),
        "docker:3f2a9c1b7d2e"
    );
}

fn p(pid: i32, rss: u64) -> TopProc {
    TopProc {
        pid,
        name: format!("p{pid}"),
        rss,
        ..Default::default()
    }
}

#[test]
fn top_sorts_by_rss_and_truncates() {
    let v = top(vec![p(1, 10), p(2, 30), p(3, 20), p(4, 30)], 3);
    assert_eq!(v.iter().map(|x| x.pid).collect::<Vec<_>>(), [2, 4, 3]);
}

#[test]
fn top_procs_only_when_tight_and_rate_limited() {
    let fine = Metrics {
        mem_total: 100,
        mem_used: 50,
        ..Default::default()
    };
    let tight = Metrics {
        mem_used: 92,
        ..fine.clone()
    };
    let pressure = Metrics {
        psi: Some(Psi {
            mem_full: 6.0,
            ..Default::default()
        }),
        ..fine.clone()
    };
    assert!(!topproc::wanted(&fine));
    assert!(topproc::wanted(&tight));
    assert!(topproc::wanted(&pressure));

    let mut t = TopProcs::default();
    let mut scans = 0;
    let mut scan = |_: &mut Option<std::collections::HashMap<u32, String>>| {
        scans += 1;
        vec![p(scans, 100)]
    };
    assert!(t.update(0, &fine, &mut scan).is_empty());
    assert_eq!(t.update(1_000, &tight, &mut scan)[0].pid, 1);
    // within 30 s the cached list is re-sent without a scan
    assert_eq!(t.update(20_000, &tight, &mut scan)[0].pid, 1);
    assert_eq!(t.update(1_000 + RESCAN_MS, &tight, &mut scan)[0].pid, 2);
    // memory fine again: nothing attached, and the next tight sample scans at once
    assert!(t.update(40_000, &fine, &mut scan).is_empty());
    assert_eq!(t.update(42_000, &tight, &mut scan)[0].pid, 3);
    assert_eq!(scans, 3);
}
