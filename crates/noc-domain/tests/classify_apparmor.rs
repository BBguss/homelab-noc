mod common;
use common::*;
use noc_domain::classify::JournalEntry;
use noc_domain::severity::{Category, Severity};

const AVC_MSG: &str = r#"AVC apparmor="DENIED" operation="open" class="file" profile="snap.mission-center.mission-center" name="/proc/1396655/mounts" pid=1396655 comm="data-cache-2" requested_mask="r" denied_mask="r" fsuid=1000 ouid=1000"#;

const USER_AVC_MSG: &str = "USER_AVC pid=929 uid=102 auid=4294967295 ses=4294967295 subj=unconfined msg='apparmor=\"DENIED\" operation=\"dbus_method_call\"  bus=\"system\" path=\"/org/freedesktop/systemd1\" interface=\"org.freedesktop.systemd1.Manager\" member=\"ListUnitFiles\" mask=\"send\" name=\"org.freedesktop.systemd1\" pid=1396655 label=\"snap.mission-center.mission-center\" peer_pid=1 peer_label=\"unconfined\"\n exe=\"/usr/bin/dbus-daemon\" sauid=102 hostname=? addr=? terminal=?'";

fn audit(msg: &str) -> JournalEntry {
    JournalEntry {
        ts: T0,
        priority: 6,
        ident: "audit".into(),
        transport: "audit".into(),
        unit: String::new(),
        msg: msg.into(),
    }
}

#[test]
fn apparmor_denied_from_audit_transport_has_detail() {
    let mut c = classifier();
    let ev = must_keep(&mut c, audit(AVC_MSG));
    assert_eq!(ev.cat, Category::Audit);
    assert_eq!(ev.sev, Severity::Notice);
    for want in [
        "AppArmor DENIED",
        "snap.mission-center.mission-center",
        "open",
        "/proc/1396655/mounts",
        "data-cache-2",
    ] {
        assert!(ev.msg.contains(want), "msg {:?} lacks {want:?}", ev.msg);
    }
    let f = &ev.fields;
    assert_eq!(f["profile"], "snap.mission-center.mission-center");
    assert_eq!(f["operation"], "open");
    assert_eq!(f["target"], "/proc/1396655/mounts");
    assert_eq!(f["comm"], "data-cache-2");
    assert_eq!(f["pid"], "1396655");
    assert_eq!(f["denied_mask"], "r");
}

#[test]
fn apparmor_dbus_denial_names_method_and_keeps_path_in_fields() {
    let mut c = classifier();
    let ev = must_keep(&mut c, audit(USER_AVC_MSG));
    assert!(ev.msg.contains("dbus_method_call"), "{}", ev.msg);
    assert!(
        ev.msg
            .contains("org.freedesktop.systemd1.Manager.ListUnitFiles"),
        "{}",
        ev.msg
    );
    assert!(!ev.msg.contains("path="), "{}", ev.msg);
    assert_eq!(ev.fields["path"], "/org/freedesktop/systemd1");
    assert_eq!(ev.fields["profile"], "snap.mission-center.mission-center");
    assert_eq!(ev.fields["dbus_name"], "org.freedesktop.systemd1");
    assert!(ev.msg.contains("(bus system, mask send)"), "{}", ev.msg);
}

#[test]
fn audit_non_denial_is_dropped() {
    let mut c = classifier();
    must_drop(
        &mut c,
        audit(
            r#"AVC apparmor="STATUS" operation="profile_load" profile="unconfined" name="snap.foo" pid=1 comm="apparmor_parser""#,
        ),
    );
}

#[test]
fn kernel_apparmor_copy_used_only_without_audit_transport() {
    let mut c = classifier();
    let copy = kern(
        T0,
        r#"audit: type=1400 audit(1794600596.954:299107): apparmor="DENIED" operation="open" class="file" profile="snap.x" name="/proc/1/mounts" pid=1 comm="x" requested_mask="r" denied_mask="r" fsuid=1000 ouid=1000"#,
    );
    let ev = must_keep(&mut c, copy.clone());
    assert_eq!(ev.cat, Category::Audit);
    assert_eq!(ev.fields["profile"], "snap.x");
    must_keep(&mut c, audit(AVC_MSG));
    must_drop(&mut c, copy);
    must_drop(
        &mut c,
        kern(
            T0,
            r#"audit: type=1400 audit(1:2): apparmor="STATUS" operation="profile_load" profile="unconfined" name="snap.x""#,
        ),
    );
}

#[test]
fn apparmor_code_is_set() {
    let mut c = classifier();
    let ev = must_keep(&mut c, audit(AVC_MSG));
    assert_eq!(ev.code.as_deref(), Some("apparmor.denied"));
}

#[test]
fn duplicate_keys_first_wins_and_capability_target() {
    let mut c = classifier();
    let ev = must_keep(
        &mut c,
        audit(
            r#"AVC apparmor="DENIED" operation="capable" profile="p1" profile="p2" capname="net_admin" comm="x" denied_mask="r""#,
        ),
    );
    assert_eq!(ev.fields["profile"], "p1");
    assert_eq!(ev.fields["target"], "capability net_admin");
    assert_eq!(
        ev.msg,
        "AppArmor DENIED p1: capable capability net_admin (mask r)"
    );
}
