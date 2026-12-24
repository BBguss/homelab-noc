//! Synology and Proxmox VE sources: parsers against (anonymised) real output, and whole runs
//! against a scratch directory with a fake `synowebapi` / `pvesh`.
use jiff::tz::TimeZone;
use noc_agent::collect::inv::hardware::parse::parse_mdstat;
use noc_agent::collect::inv::{syno, virt};
use noc_domain::inv::CollectorState;
use std::collections::{BTreeMap, HashSet};

fn fx(n: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/inv/{n}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

// ---------- Synology ----------

#[test]
fn dsm_version_old_and_new() {
    assert_eq!(
        syno::dsm_version(&fx("syno/VERSION-7.2.2")),
        "7.2.2-72806 Update 11"
    );
    assert_eq!(syno::dsm_version(&fx("syno/VERSION-6.2.4")), "6.2.4-25556");
    assert_eq!(
        syno::dsm_version("majorversion=\"5\"\nminorversion=\"2\"\nbuildnumber=\"5967\"\n"),
        "5.2-5967"
    );
    assert_eq!(syno::dsm_version("\u{0}garbage"), "");
}

#[test]
fn volume_protection_single_raid0_shr() {
    let md = parse_mdstat(&fx("syno/mdstat"));
    let sp = syno::parse_space_table(&fx("syno/space_table")).unwrap();
    let label = |v: &str| syno::raid_label(&sp[v], &md);
    assert_eq!(label("/volume1"), "raid0");
    assert_eq!(label("/volume2"), "single");
    assert_eq!(label("/volume3"), "single");

    let r = |md: &str, level: &str, disks| syno::PoolRaid {
        md: md.into(),
        level: level.into(),
        disks,
    };
    let of = |v: &[syno::PoolRaid]| syno::raid_label(v, &[]);
    assert_eq!(of(&[r("md2", "raid5", 4)]), "raid5");
    assert_eq!(of(&[r("md2", "raid1", 2)]), "raid1");
    assert_eq!(of(&[r("md2", "raid5", 4), r("md3", "raid1", 2)]), "shr");
    assert_eq!(of(&[r("md2", "raid1", 1), r("md3", "raid1", 2)]), "single");
    assert_eq!(of(&[r("md2", "linear", 3)]), "linear");
    assert_eq!(of(&[r("md2", "basic", 1)]), "single");
    assert_eq!(of(&[]), "");
    // A two-disk mirror that lost a disk is degraded, not a single disk.
    let lost =
        parse_mdstat("md2 : active raid1 sata1p3[0]\n      100 blocks super 1.2 [2/1] [U_]\n");
    assert_eq!(syno::raid_label(&[r("md2", "raid1", 2)], &lost), "raid1");
}

#[test]
fn volume_status_follows_live_arrays() {
    let r = [syno::PoolRaid {
        md: "md2".into(),
        level: "raid1".into(),
        disks: 2,
    }];
    let ok = parse_mdstat(&fx("syno/mdstat"));
    let st = |dsm, md: &str| syno::volume_status(dsm, &r, &parse_mdstat(md), true);
    let lost = "md2 : active raid1 sata1p3[0]\n      100 blocks super 1.2 [2/1] [U_]\n";
    let sync =
        format!("{lost}      [=>....]  recovery = 12.6% (12/100) finish=10.0min speed=1K/sec\n");
    assert_eq!(st(Some("normal"), lost), "degraded");
    assert_eq!(st(Some("normal"), &sync), "repairing");
    assert_eq!(st(Some("crashed"), lost), "crashed");
    // md0/md1 with an empty bay do not matter.
    assert_eq!(syno::volume_status(Some("normal"), &r, &ok, true), "normal");
    assert_eq!(
        syno::volume_status(Some("normal"), &r, &ok, false),
        "unmounted"
    );
    let stripe = "md2 : active raid0 sata1p3[0]\n      100 blocks super 1.2 [2/1] [U_]\n";
    assert_eq!(st(Some("normal"), stripe), "crashed");
}

#[test]
fn packages_status_and_enabled() {
    let p = syno::parse_packages(&fx("syno/packages.json"), |id| id != "DNSServer").unwrap();
    let v: Vec<(&str, &str, bool)> = p
        .iter()
        .map(|p| (p.name.as_str(), p.status.as_str(), p.enabled))
        .collect();
    assert_eq!(
        v,
        [
            ("Container Manager", "broken", true),
            ("DNS Server", "stopped", false),
            ("Git Server", "running", true),
            ("Synology Office", "stopped", true),
        ]
    );
    assert!(syno::parse_packages("Segmentation fault", |_| true).is_err());
    assert!(syno::parse_packages("{\"success\":true,\"data\":{}}", |_| true).is_err());
    let e = syno::parse_packages("{\"success\":false,\"error\":{\"code\":120}}", |_| true);
    assert_eq!(e.unwrap_err(), "DSM error 120");
    // Ids become a path: nothing that could leave the directory.
    let evil = r#"{"success":true,"data":{"packages":[{"id":"../../etc"},{"id":".."}]}}"#;
    assert!(syno::parse_packages(evil, |_| true).unwrap().is_empty());
}

#[test]
fn hyper_backup_results() {
    let tz = TimeZone::fixed(jiff::tz::offset(7));
    let t = |s: &str| {
        let j = format!("{{\"success\":true,\"data\":{{\"task_list\":[{s}]}}}}");
        syno::parse_backups(&j, &tz).unwrap().remove(0)
    };
    let b = t(
        r#"{"name":"nightly","state":"backupable","status":"none","last_bkp_result":"done",
        "last_bkp_time":"2026/12/05 03:00","last_bkp_end_time":"2026/12/05 03:20","last_bkp_success_time":"2026/12/05 03:20"}"#,
    );
    assert_eq!((b.result.as_str(), b.err.as_str()), ("ok", ""));
    assert_eq!(b.last_ok, 1_796_415_600_000);
    assert_eq!(b.last_run, b.last_ok);
    let b = t(
        r#"{"name":"nightly","status":"none","last_bkp_result":"failed","last_bkp_error":"SYNO.X:error:status_no_space",
        "last_bkp_end_time":"2026/12/06 03:20","last_bkp_success_time":"2026/12/05 03:20"}"#,
    );
    assert_eq!(b.result, "failed");
    assert_eq!(b.err, "failed: status_no_space");
    assert!(b.last_run > b.last_ok && b.last_ok > 0);
    let res = |s: &str| t(s).result;
    assert_eq!(
        res(r#"{"status":"backup","last_bkp_result":"done"}"#),
        "running"
    );
    assert_eq!(
        res(r#"{"status":"none","last_bkp_result":"none","last_bkp_time":""}"#),
        "never"
    );
    assert_eq!(
        res(r#"{"status":"none","last_bkp_result":"partial"}"#),
        "failed"
    );
    assert_eq!(
        res(r#"{"state":"error_detect","last_bkp_result":"done"}"#),
        "failed"
    );
    assert_eq!(res(r#"{"name":"x"}"#), "unknown");
    assert!(syno::parse_backups("", &tz).is_err());
    assert!(!syno::has_backup_tasks(
        "[global]\nversion=\"4.1.2-4045\"\n"
    ));
    assert!(syno::has_backup_tasks("[global]\n[task_1]\nname=\"x\"\n"));
}

// ---------- Proxmox VE ----------

#[test]
fn guests_of_this_node_with_odd_names() {
    let g = virt::parse_guests(&fx("virt/resources.json"), "forge").unwrap();
    let ids: Vec<u32> = g.iter().map(|(g, _)| g.id).collect();
    assert_eq!(ids, [100, 101, 200, 400, 1003, 9000]);
    assert_eq!(g[1].0.name, "café \"x\" <b>& [31m;$(id)");
    assert_eq!((g[2].0.kind.as_str(), g[2].0.cpus), ("lxc", 0.5));
    assert_eq!(g[3].0.status, "unknown");
    assert_eq!(g[4].1, "customers");
    assert!(g[5].0.template);
    assert_eq!(virt::parse_guests("ipcc_send_rec[1] failed", "forge"), None);
    assert_eq!(virt::parse_guests("{}", "forge"), None);
}

#[test]
fn huge_guest_list_is_bounded() {
    let one = |i: u32| {
        format!(
            r#"{{"type":"qemu","node":"n","vmid":{i},"name":"{}"}}"#,
            "x".repeat(400)
        )
    };
    let s = (1..=5000).map(one).collect::<Vec<_>>().join(",");
    let g = virt::parse_guests(&format!("[{s}]"), "n").unwrap();
    assert_eq!(g.len(), 2000);
    assert!(g[0].0.name.chars().count() <= 201);
}

#[test]
fn onboot_ignores_snapshots() {
    assert!(virt::parse_onboot("cores: 2\nonboot: 1\nname: x\n"));
    assert!(!virt::parse_onboot("onboot: 0\n"));
    assert!(!virt::parse_onboot(
        "name: x\n\n[before-upgrade]\nonboot: 1\n"
    ));
}

#[test]
fn job_coverage() {
    let jobs = |s: &str| virt::parse_jobs(s, "forge").unwrap();
    let hit = |s: &str, id, pool| virt::covered(&jobs(s), id, pool);
    assert!(jobs("[]").is_empty());
    assert!(hit(r#"[{"id":"a","all":1,"enabled":1}]"#, 100, ""));
    assert!(!hit(r#"[{"id":"a","all":1,"enabled":0}]"#, 100, ""));
    assert!(!hit(r#"[{"all":"1","exclude":"100, 101;102"}]"#, 101, ""));
    assert!(hit(r#"[{"all":"1","exclude":"100,101"}]"#, 1010, ""));
    assert!(hit(r#"[{"vmid":"100,200"}]"#, 200, ""));
    assert!(hit(r#"[{"vmid":200}]"#, 200, ""));
    assert!(!hit(r#"[{"vmid":"100,200"}]"#, 20, ""));
    assert!(hit(r#"[{"pool":"customers"}]"#, 5, "customers"));
    assert!(!hit(r#"[{"pool":"customers"}]"#, 5, ""));
    assert!(!hit(r#"[{"all":1,"node":"forge2"}]"#, 5, ""));
    assert_eq!(
        jobs(r#"[{"all":1}]"#),
        [virt::Cover::AllBut(HashSet::new())]
    );
    assert_eq!(virt::parse_jobs("oops", "forge"), None);
}

#[test]
fn newest_backup_and_storages() {
    let mut m = BTreeMap::new();
    virt::parse_content(&fx("virt/content.json"), &mut m).unwrap();
    assert_eq!(
        m,
        BTreeMap::from([(100, 1_796_439_602_000), (200, 1_796_439_700_000)])
    );
    assert_eq!(virt::parse_content("null", &mut m), None);
    let s = r#"[{"storage":"local","active":1},{"storage":"nas","active":0},{"storage":"../x","active":1}]"#;
    assert_eq!(
        virt::parse_storages(s).unwrap(),
        [("local".to_string(), true), ("nas".to_string(), false)]
    );
}

const UPID: &str = "UPID:forge:000355B3:059650DF:6B1334B2:vzdump::root@pam:";

#[test]
fn vzdump_tasks() {
    let t = virt::parse_task(&format!("{UPID} 6B13351A job errors\n")).unwrap();
    assert_eq!((t.guest, t.status.as_str()), (None, "job errors"));
    let a = virt::parse_task(&format!("{UPID} 1 6B13351A job errors")).unwrap();
    assert_eq!(a, t);
    assert_eq!(virt::parse_task(&format!("{UPID} 0")), None); // running
    assert_eq!(
        virt::parse_task("UPID:x:1:2:3:aptupdate::root@pam: 6B13351A OK"),
        None
    );
    assert_eq!(virt::parse_task("\u{fffd}\u{fffd} x y"), None);

    let log = virt::parse_task_log(fx("virt/task.log").as_bytes());
    assert_eq!(log[&100], Ok(()));
    assert_eq!(log[&101], Err("no space left on device".into()));
    assert_eq!(log[&200], Ok(()));
    let cut = virt::parse_task_log(&b"INFO: Starting Backup of VM 7 (qemu)\n\xff\xfe\n"[..]);
    assert_eq!(cut[&7], Err("interrupted".into()));

    // Newest first: a later success hides the older failure; a task without a log counts by
    // its status.
    let task = |start, guest, status: &str| virt::Task {
        upid: String::new(),
        start,
        guest,
        status: status.into(),
    };
    let m = virt::merge_tasks(&[
        (task(30, Some(101), "OK"), BTreeMap::new()),
        (
            task(20, None, "storage 'nas' is not online"),
            BTreeMap::new(),
        ),
        (task(10, None, "job errors"), log),
    ]);
    assert_eq!(m.guests[&101], (30, None));
    assert_eq!(m.guests[&100], (10, None));
    assert_eq!(m.whole, Some((20, "storage 'nas' is not online".into())));
}

// ---------- whole runs ----------

#[tokio::test]
async fn absent_elsewhere() {
    let d = tempfile::tempdir().unwrap();
    let s = syno::Sampler::at(d.path(), "/nonexistent").sample().await;
    let v = virt::Sampler::at(d.path(), "/nonexistent").sample().await;
    assert!(s.value.is_none() && v.value.is_none());
    for st in [s.status, v.status] {
        assert_eq!(st.state, CollectorState::Absent);
        assert_eq!(st.reason, "not_present");
        assert_eq!(st.ok_at, 0);
    }
}

#[cfg(unix)]
mod fake {
    use super::*;
    use noc_agent::collect::inv::sect;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::Path;
    use std::time::Duration;

    fn put(root: &Path, p: &str, s: &str) {
        let f = root.join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, s).unwrap();
    }

    /// One at a time: a fork in another test while a script is still open for writing would
    /// make running it fail with "text file busy".
    static SCRIPTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn script(root: &Path, body: &str) -> String {
        put(root, "tool", &format!("#!/bin/sh\n{body}\n"));
        let p = root.join("tool");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p.to_string_lossy().into_owned()
    }

    fn nas(root: &Path) {
        put(root, "etc.defaults/VERSION", &fx("syno/VERSION-7.2.2"));
        put(
            root,
            "etc.defaults/synoinfo.conf",
            "upnpmodelname=\"DS923+\"\n",
        );
        put(root, "run/synostorage/volumetab", &fx("syno/volumetab"));
        put(root, "run/space/space_table", &fx("syno/space_table"));
        put(root, "proc/mdstat", &fx("syno/mdstat"));
        put(root, "proc/self/mountinfo", &fx("syno/mountinfo"));
        put(root, "packages.json", &fx("syno/packages.json"));
        put(root, "var/packages/Git/enabled", "");
        for v in ["volume1", "volume2", "volume3"] {
            std::fs::create_dir_all(root.join(v)).unwrap();
        }
    }

    #[tokio::test]
    async fn nas_without_hyper_backup() {
        let _one = SCRIPTS.lock().await;
        let d = tempfile::tempdir().unwrap();
        nas(d.path());
        let tool = script(d.path(), "cat \"${0%/*}/packages.json\"");
        let r = syno::Sampler::at(d.path(), &tool).sample().await;
        assert_eq!(r.status.state, CollectorState::Ok, "{:?}", r.status);
        assert!(r.status.ok_at > 0);
        let s = r.value.unwrap();
        assert_eq!(
            (s.model.as_str(), s.dsm.as_str()),
            ("DS923+", "7.2.2-72806 Update 11")
        );
        let v: Vec<_> = s
            .volumes
            .iter()
            .map(|v| {
                (
                    v.path.as_str(),
                    v.status.as_str(),
                    v.raid.as_str(),
                    v.fs.as_str(),
                )
            })
            .collect();
        assert_eq!(
            v,
            [
                ("/volume1", "normal", "raid0", "btrfs"),
                ("/volume2", "normal", "single", "btrfs"),
                ("/volume3", "normal", "single", "btrfs"),
            ]
        );
        assert!(s.volumes[0].total > 0);
        assert_eq!(s.packages.len(), 4);
        assert!(s.packages.iter().all(|p| p.enabled == (p.id == "Git")));
        assert!(s.backups.is_empty());
    }

    #[tokio::test]
    async fn nas_with_broken_api_keeps_volumes() {
        let _one = SCRIPTS.lock().await;
        let d = tempfile::tempdir().unwrap();
        nas(d.path());
        let tool = script(d.path(), "echo 'garbage {'");
        let r = syno::Sampler::at(d.path(), &tool).sample().await;
        assert_eq!(r.status.state, CollectorState::Error);
        assert_eq!(
            (r.status.reason.as_str(), r.status.tool.as_str()),
            ("failed", "synowebapi")
        );
        assert_eq!(r.value.unwrap().volumes.len(), 3);
    }

    fn pve(root: &Path) {
        std::fs::create_dir_all(root.join("etc/pve/nodes/forge")).unwrap();
        symlink("nodes/forge", root.join("etc/pve/local")).unwrap();
        put(
            root,
            "etc/pve/qemu-server/100.conf",
            "onboot: 1\nname: db\n",
        );
        put(root, "etc/pve/lxc/200.conf", "onboot: 1\n");
        put(root, "resources.json", &fx("virt/resources.json"));
        put(root, "content.json", &fx("virt/content.json"));
    }

    /// `$2` is the API path.
    const PVESH: &str = r#"d=${0%/*}
case "$2" in
/version) echo '{"version":"9.2.31"}';;
/cluster/resources) cat "$d/resources.json";;
/cluster/backup) cat "$d/jobs.json" 2>/dev/null || echo '[]';;
/nodes/localhost/storage) cat "$d/storage.json" 2>/dev/null || echo '[]';;
/nodes/localhost/storage/local/content) cat "$d/content.json";;
*) echo "no such path $2" >&2; exit 2;;
esac"#;

    #[tokio::test]
    async fn pve_without_jobs_or_backups() {
        let _one = SCRIPTS.lock().await;
        let d = tempfile::tempdir().unwrap();
        pve(d.path());
        let tool = script(d.path(), PVESH);
        let r = virt::Sampler::at(d.path(), &tool).sample().await;
        assert_eq!(r.status.state, CollectorState::Ok, "{:?}", r.status);
        let v = r.value.unwrap();
        assert_eq!((v.kind.as_str(), v.version.as_str()), ("pve", "9.2.31"));
        assert_eq!(v.guests.len(), 6);
        assert!(v.guests.iter().all(|g| g.last_backup == 0
            && !g.backup_job
            && g.backup_err.is_empty()
            && g.onboot == matches!(g.id, 100 | 200)));
    }

    #[tokio::test]
    async fn pve_with_backups_failures_and_a_dead_storage() {
        let _one = SCRIPTS.lock().await;
        let d = tempfile::tempdir().unwrap();
        pve(d.path());
        put(
            d.path(),
            "jobs.json",
            r#"[{"id":"j","all":1,"exclude":"9000","enabled":1}]"#,
        );
        put(
            d.path(),
            "storage.json",
            r#"[{"storage":"local","active":1},{"storage":"nas","active":0}]"#,
        );
        // A task from now, so that it is inside the age limit.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let start = format!("{:08X}", now - 600);
        let upid = format!("UPID:forge:000355B3:059650DF:{start}:vzdump::root@pam:");
        let dir = format!("var/log/pve/tasks/{}", &start[7..]);
        put(d.path(), &format!("{dir}/{upid}"), &fx("virt/task.log"));
        put(
            d.path(),
            "var/log/pve/tasks/index",
            &format!("{upid} {now:08X} job errors\n"),
        );
        let tool = script(d.path(), PVESH);
        let r = virt::Sampler::at(d.path(), &tool).sample().await;
        assert_eq!(r.status.state, CollectorState::Error);
        assert_eq!(r.status.msg, "backup storage nas is not available");
        let v = r.value.unwrap();
        let g = |id| v.guests.iter().find(|g| g.id == id).unwrap();
        assert!(g(101).backup_job && !g(9000).backup_job);
        assert_eq!(g(101).backup_err, "no space left on device");
        assert_eq!(g(101).last_backup, 0);
        assert_eq!(g(100).backup_err, "");
        // `nas` could not be listed: the task that just succeeded proves a newer backup.
        assert_eq!(g(100).last_backup, (now as i64 - 600) * 1000);
    }

    #[tokio::test]
    async fn guests_survive_a_failing_pvesh() {
        let _one = SCRIPTS.lock().await;
        let d = tempfile::tempdir().unwrap();
        pve(d.path());
        let tool = script(d.path(), PVESH);
        let mut s = virt::Sampler::at(d.path(), &tool);
        assert!(s.sample().await.value.is_some());
        put(d.path(), "resources.json", "<html>");
        let r = s.sample().await;
        assert_eq!(r.status.state, CollectorState::Error);
        assert_eq!(
            (r.status.reason.as_str(), r.status.tool.as_str()),
            ("failed", "pvesh")
        );
        assert_eq!(r.value.unwrap().guests.len(), 6);
    }

    #[tokio::test]
    async fn run_reports_timeout_denied_huge_and_missing() {
        let _one = SCRIPTS.lock().await;
        let d = tempfile::tempdir().unwrap();
        let t = script(
            d.path(),
            "case $1 in slow) exec sleep 20;; no) echo 'x: Permission denied' >&2; exit 13;; big) exec yes;; bad) exit 3;; esac",
        );
        let go = |a: &'static str, ms| {
            let t = t.clone();
            async move { sect::run(&t, &[a], Duration::from_millis(ms), 1 << 20).await }
        };
        assert_eq!(go("slow", 300).await.unwrap_err().reason, "timeout");
        assert_eq!(go("no", 9000).await.unwrap_err().reason, "denied");
        let big = go("big", 9000).await.unwrap_err();
        assert_eq!(big.reason, "failed");
        assert!(big.msg.contains("more than 1 MB"), "{}", big.msg);
        assert!(go("bad", 9000).await.unwrap_err().msg.contains("exit 3"));
        assert_eq!(go("fine", 9000).await, Ok(String::new()));
        let gone = sect::run("/nonexistent/pvesh", &[], Duration::from_secs(1), 10).await;
        assert_eq!(gone.unwrap_err().reason, "not_installed");
    }
}
