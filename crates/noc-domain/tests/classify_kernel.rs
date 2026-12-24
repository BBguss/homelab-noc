mod common;
use common::*;
use noc_domain::classify::JournalEntry;
use noc_domain::severity::{Category, Severity};
use noc_domain::timefmt::clock;

#[test]
fn nfs_not_responding_then_ok_records_recovery() {
    let mut c = classifier();
    let down = must_keep(
        &mut c,
        kern(T0, "nfs: server 192.0.2.70 not responding, still trying"),
    );
    assert_eq!(down.cat, Category::Nfs);
    assert_eq!(down.sev, Severity::Crit);
    assert_eq!(down.fields["state"], "down");
    assert_eq!(down.fields["server"], "192.0.2.70");
    let up = must_keep(&mut c, kern(T0 + 8000, "nfs: server 192.0.2.70 OK"));
    assert_eq!(up.cat, Category::Nfs);
    assert_eq!(up.sev, Severity::Notice);
    assert_eq!(up.fields["state"], "recovered");
    assert_eq!(up.fields["down_ms"], "8000");
    assert_eq!(up.fields["server"], "192.0.2.70");
    assert!(up.msg.contains("recovered"), "{}", up.msg);
    assert!(up.msg.contains("8s"), "{}", up.msg);
    assert!(up.msg.contains(&clock(T0, &jkt())), "{}", up.msg);
    assert_eq!(up.fields["since"], "2026-11-14T03:08:42+07:00");
}

#[test]
fn nfs_repeated_not_responding_keeps_first_outage_start() {
    let mut c = classifier();
    must_keep(
        &mut c,
        kern(T0, "nfs: server 10.0.0.1 not responding, still trying"),
    );
    must_keep(
        &mut c,
        kern(T0 + 5000, "nfs: server 10.0.0.1 not responding, timed out"),
    );
    let up = must_keep(&mut c, kern(T0 + 9000, "nfs: server 10.0.0.1 OK"));
    assert_eq!(up.fields["down_ms"], "9000");
    let again = must_keep(&mut c, kern(T0 + 20000, "nfs: server 10.0.0.1 OK"));
    assert!(!again.fields.contains_key("down_ms"));
    assert_eq!(again.fields["state"], "recovered");
}

#[test]
fn lockd_recovery_is_tracked_separately_from_nfs() {
    let mut c = classifier();
    must_keep(
        &mut c,
        kern(T0, "lockd: server 10.0.0.1 not responding, still trying"),
    );
    let nfs_ok = must_keep(&mut c, kern(T0 + 1000, "nfs: server 10.0.0.1 OK"));
    assert!(!nfs_ok.fields.contains_key("down_ms"));
    let up = must_keep(&mut c, kern(T0 + 3000, "lockd: server 10.0.0.1 OK"));
    assert_eq!(up.fields["down_ms"], "3000");
}

#[test]
fn kauditd_suppressed_line_is_dropped() {
    let mut c = classifier();
    must_drop(
        &mut c,
        kern(T0, "kauditd_printk_skb: 94 callbacks suppressed"),
    );
}

#[test]
fn link_down_then_up_records_recovery() {
    let mut c = classifier();
    let down = must_keep(&mut c, kern(T0, "r8169 0000:03:00.0 enp3s0: Link is Down"));
    assert_eq!(down.cat, Category::Net);
    assert_eq!(down.sev, Severity::Warn);
    assert_eq!(down.fields["state"], "down");
    let up = must_keep(
        &mut c,
        JournalEntry {
            ts: T0 + 4000,
            priority: 6,
            ident: String::new(),
            transport: "kernel".into(),
            unit: String::new(),
            msg: "r8169 0000:03:00.0 enp3s0: Link is Up - 1Gbps/Full - flow control rx/tx".into(),
        },
    );
    assert_eq!(up.sev, Severity::Notice);
    assert_eq!(up.fields["state"], "recovered");
    assert_eq!(up.fields["down_ms"], "4000");
    assert_eq!(up.fields["iface"], "enp3s0");
}

#[test]
fn nfs_events_carry_codes() {
    let mut c = classifier();
    let down = must_keep(
        &mut c,
        kern(T0, "nfs: server 192.0.2.7 not responding, still trying"),
    );
    assert_eq!(down.code.as_deref(), Some("nfs.down"));
    assert_eq!(down.params["detail"], "still trying");
    let up = must_keep(&mut c, kern(T0 + 1000, "nfs: server 192.0.2.7 OK"));
    assert_eq!(up.code.as_deref(), Some("nfs.recovered"));
}

#[test]
fn link_events_carry_codes() {
    let mut c = classifier();
    let down = must_keep(&mut c, kern(T0, "e1000 eth0: Link is Down"));
    assert_eq!(down.code.as_deref(), Some("link.down"));
    let up = must_keep(&mut c, kern(T0 + 1, "e1000 eth0: Link is Up"));
    assert_eq!(up.code.as_deref(), Some("link.recovered"));
}

#[test]
fn oom_is_crit_kernel() {
    let mut c = classifier();
    let ev = must_keep(&mut c, kern(T0, "Out of memory: Killed process 42 (x)"));
    assert_eq!(ev.cat, Category::Kernel);
    assert_eq!(ev.sev, Severity::Crit);
    assert_eq!(ev.code.as_deref(), Some("kernel.oom"));
}

#[test]
fn kernel_info_priority_is_dropped() {
    let mut c = classifier();
    let mut e = kern(T0, "random");
    e.priority = 6;
    must_drop(&mut c, e);
}

#[test]
fn outage_table_is_bounded() {
    let mut c = classifier();
    for i in 0..1001 {
        let msg = format!("nfs: server 198.51.100.{i} not responding");
        must_keep(&mut c, kern(T0 + i, &msg));
    }
    assert!(c.open_outages() <= 1000);
    assert_eq!(c.open_outages(), 1);
}

#[test]
fn sys_fallback_prefixes_ident() {
    let mut c = classifier();
    let mut e = kern(T0, "bad");
    e.transport = "journal".into();
    e.ident = "foo".into();
    e.priority = 3;
    let ev = must_keep(&mut c, e);
    assert_eq!(ev.cat, Category::Sys);
    assert_eq!(ev.sev, Severity::Warn);
    assert_eq!(ev.msg, "foo: bad");
    assert_eq!(ev.code.as_deref(), Some("sys.log"));
    assert_eq!(ev.params["ident"], "foo");
}

#[test]
fn macos_memorystatus_kill_is_oom() {
    let mut c = classifier();
    let ev = must_keep(
        &mut c,
        kern(
            T0,
            "memorystatus: killing_specific_process pid 812 [Example] (per-process-limit 3) 1048576KB",
        ),
    );
    assert_eq!(ev.code.as_deref(), Some("kernel.oom"));
}
