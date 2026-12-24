use noc_domain::autofold::{AutoFold, MAX_KEYS, MIN_REPEATS, Verdict, When, key, norm_cmd};
use noc_domain::classify::codes;
use noc_domain::event::Event;
use noc_domain::severity::{Category, Severity};

const DAY: &str = "2026-12-21";

fn ev(id: &str, ts: i64, code: &str, msg: &str) -> Event {
    Event {
        id: id.into(),
        ts,
        last: ts,
        count: 1,
        host: "forge".into(),
        cat: Category::Sys,
        sev: Severity::Info,
        msg: msg.into(),
        code: Some(code.into()),
        ..Default::default()
    }
}

fn sudo(id: &str, ts: i64, user: &str, target: &str, cmd: &str) -> Event {
    let mut e = ev(id, ts, codes::SUDO_COMMAND, &format!("sudo {user}: {cmd}"));
    e.set_field("user", user);
    e.params.insert("target".into(), target.into());
    e.params.insert("cmd".into(), cmd.into());
    e
}

fn run(f: &mut AutoFold, e: &Event, hour: u8) -> Verdict {
    f.filter(
        e,
        When {
            day: DAY,
            hour,
            now_ms: e.last,
        },
    )
}

fn rolled(v: Verdict) -> Event {
    match v {
        Verdict::Replace(r) => *r,
        v => panic!("{v:?}"),
    }
}

#[test]
fn routine_sudo_folds_with_hours_and_samples() {
    let mut f = AutoFold::default();
    let cmd = |n: u32| format!("/opt/run.sh job /tmp/run-env.K3fIj3f{n} -- start");
    for n in 1..MIN_REPEATS {
        let e = sudo(
            &format!("e{n}"),
            i64::from(n) * 1000,
            "app",
            "root",
            &cmd(n),
        );
        assert_eq!(run(&mut f, &e, 7), Verdict::Pass);
    }
    let a = rolled(run(&mut f, &sudo("e3", 3000, "app", "root", &cmd(3)), 7));
    let b = rolled(run(&mut f, &sudo("e4", 4000, "app", "root", &cmd(4)), 8));
    assert_eq!(a.id, b.id);
    assert!(b.id.starts_with("fold-forge-") && b.id.ends_with(DAY));
    assert_eq!((b.count, b.ts, b.last), (2, 3000, 4000));
    assert_eq!(b.fields["hours"], "7:1 8:1");
    assert_eq!(b.fields["samples"].lines().count(), 2);
}

#[test]
fn new_command_user_pair_failure_and_crit_stay_visible() {
    let mut f = AutoFold::default();
    for n in 0..10 {
        let e = sudo(&format!("e{n}"), n, "app", "root", "/usr/bin/id");
        run(&mut f, &e, 0);
    }
    for (i, e) in [
        sudo("a", 20, "app", "root", "/usr/bin/cat /etc/shadow"),
        sudo("b", 21, "eve", "root", "/usr/bin/id"),
        sudo("c", 22, "app", "db", "/usr/bin/id"),
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(run(&mut f, e, 0), Verdict::Pass, "case {i}");
    }
    for n in 0..10 {
        let mut failed = ev(&format!("f{n}"), 30, codes::SUDO_AUTH_FAILED, "sudo: no");
        assert_eq!(run(&mut f, &failed, 0), Verdict::Pass);
        failed.code = Some(codes::SSH_LOG.into());
        failed.msg = "error: PAM: Authentication failure for root".into();
        assert_eq!(run(&mut f, &failed, 0), Verdict::Pass);
        let mut crit = ev(&format!("c{n}"), 30, codes::KERNEL_LOG, "bad thing");
        crit.sev = Severity::Crit;
        assert_eq!(run(&mut f, &crit, 0), Verdict::Pass);
    }
}

#[test]
fn normalisation_keeps_what_changes_the_meaning() {
    assert_eq!(
        norm_cmd("job 'kbx-tcd97dba432' r1796606821596c /tmp/a.b4d325439b9d.in"),
        "job 'kbx-tc#' r# /tmp/a.#.in"
    );
    assert_ne!(norm_cmd("chmod 4755 /bin/x"), norm_cmd("chmod 755 /bin/x"));
    assert_ne!(
        norm_cmd("sh -c 'backup'"),
        norm_cmd("sh -c 'curl 192.0.2.1'")
    );
    assert_eq!(norm_cmd("/tmp/install.python"), "/tmp/install.python");
}

#[test]
fn firewall_key_is_source_and_service_port() {
    let fw = |src: &str, spt: u32, dpt: u32| {
        ev(
            "x",
            0,
            codes::KERNEL_LOG,
            &format!(
                "[UFW BLOCK] IN=eth0 OUT= SRC={src} DST=192.0.2.9 LEN=373 ID=5 PROTO=UDP SPT={spt} DPT={dpt} LEN=353"
            ),
        )
    };
    assert_eq!(
        key(&fw("192.0.2.1", 1900, 36_611)),
        key(&fw("192.0.2.1", 1900, 50_000))
    );
    assert_ne!(key(&fw("192.0.2.1", 5, 22)), key(&fw("192.0.2.1", 5, 23)));
    assert_ne!(key(&fw("192.0.2.1", 5, 22)), key(&fw("192.0.2.2", 5, 22)));
}

#[test]
fn agent_folded_updates_are_counted_once() {
    let mut f = AutoFold::default();
    let mut e = ev("a", 1000, codes::UNIT_FAILED, "x.service: failed");
    e.set_field("unit", "x.service");
    let mut listed = 0;
    let mut last = None;
    for n in 1..=50 {
        e.count = n;
        e.last = 1000 + i64::from(n) * 3000;
        match run(&mut f, &e, 1) {
            Verdict::Pass => listed = n,
            Verdict::Replace(r) => last = Some(*r),
            Verdict::Drop => panic!("new occurrence dropped"),
        }
    }
    assert_eq!(listed + last.unwrap().count, 50);
    assert_eq!(run(&mut f, &e, 1), Verdict::Drop);
}

#[test]
fn restart_continues_the_day() {
    let mut a = AutoFold::default();
    let mut last = None;
    for n in 0..6 {
        let e = sudo(&format!("e{n}"), n * 1000, "app", "root", "/usr/bin/id");
        if let Verdict::Replace(r) = run(&mut a, &e, 3) {
            last = Some(*r);
        }
    }
    let last = last.unwrap();
    let mut b = AutoFold::default();
    b.restore(&last);
    let r = rolled(run(
        &mut b,
        &sudo("n", 9000, "app", "root", "/usr/bin/id"),
        4,
    ));
    assert_eq!((r.id, r.ts), (last.id, last.ts));
    assert_eq!(r.count, last.count + 1);
    assert_eq!(r.fields["hours"], "3:4 4:1");
}

#[test]
fn memory_is_bounded() {
    let mut f = AutoFold::default();
    for n in 0..MAX_KEYS * 3 {
        let e = sudo(&format!("e{n}"), n as i64, &format!("u{n}x"), "root", "id");
        run(&mut f, &e, 0);
    }
    assert!(f.tracked_len() <= MAX_KEYS);
}
