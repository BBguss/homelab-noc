mod common;
use common::*;
use noc_domain::classify::{Classifier, JournalEntry};
use noc_domain::severity::{Category, Severity};

fn ssh(m: &str) -> JournalEntry {
    JournalEntry {
        ts: T0,
        priority: 6,
        ident: "sshd".into(),
        transport: "syslog".into(),
        unit: "".into(),
        msg: m.into(),
    }
}

fn with_ident(ident: &str, msg: &str) -> JournalEntry {
    JournalEntry {
        ident: ident.into(),
        msg: msg.into(),
        ..ssh("")
    }
}

fn nm(ts: i64, msg: &str) -> JournalEntry {
    JournalEntry {
        ts,
        ..with_ident("NetworkManager", msg)
    }
}

fn wpa(ts: i64, msg: &str) -> JournalEntry {
    JournalEntry {
        ts,
        ..with_ident("wpa_supplicant", msg)
    }
}

#[test]
fn nm_device_disconnected_then_activated_records_recovery() {
    let mut c = classifier();
    let d = must_keep(
        &mut c,
        nm(
            T0,
            "<info>  [1794600522.1] device (wlx1): state change: activated -> disconnected (reason 'none', sys-iface-state: 'managed')",
        ),
    );
    assert_eq!(d.code.as_deref(), Some("nm.device_down"));
    assert_eq!(
        (d.params["from"].as_str(), d.params["to"].as_str()),
        ("activated", "disconnected")
    );
    let up = must_keep(
        &mut c,
        nm(
            T0 + 30000,
            "<info>  [1794600552.1] device (wlx1): state change: secondaries -> activated (reason 'none', sys-iface-state: 'managed')",
        ),
    );
    assert_eq!(up.fields["state"], "recovered");
    assert_eq!(up.fields["down_ms"], "30000");
    assert!(up.msg.contains("30s"), "{}", up.msg);
    assert_eq!(up.code.as_deref(), Some("nm.device_recovered"));
    must_keep(
        &mut c,
        nm(T0, "<info>  [1.1] NetworkManager state is now CONNECTING"),
    );
    let g = must_keep(
        &mut c,
        nm(
            T0 + 2000,
            "<info>  [1.1] NetworkManager state is now CONNECTED_GLOBAL",
        ),
    );
    assert_eq!(g.fields["state"], "recovered");
    assert_eq!(g.fields["down_ms"], "2000");
    assert_eq!(g.code.as_deref(), Some("nm.online"));
    assert_eq!(g.params["nm_state"], "CONNECTED_GLOBAL");
}

#[test]
fn nm_uninteresting_transition_dropped_and_error_kept() {
    let mut c = classifier();
    must_drop(
        &mut c,
        nm(T0, "device (wlx1): state change: prepare -> config"),
    );
    let mut e = nm(T0, "something bad");
    e.priority = 2;
    let ev = must_keep(&mut c, e);
    assert_eq!(
        (ev.sev, ev.code.as_deref()),
        (Severity::Crit, Some("nm.log"))
    );
}

#[test]
fn wpa_disconnected_then_connected_records_recovery() {
    let mut c = classifier();
    let d = must_keep(
        &mut c,
        wpa(
            T0,
            "wlx1: CTRL-EVENT-DISCONNECTED bssid=aa:bb:cc:dd:ee:ff reason=3 locally_generated=1",
        ),
    );
    assert_eq!(d.code.as_deref(), Some("wifi.down"));
    let up = must_keep(
        &mut c,
        wpa(
            T0 + 6000,
            "wlx1: CTRL-EVENT-CONNECTED - Connection to aa:bb:cc:dd:ee:ff completed [id=0 id_str=]",
        ),
    );
    assert_eq!(up.fields["state"], "recovered");
    assert_eq!(up.fields["down_ms"], "6000");
    assert_eq!(up.fields["iface"], "wlx1");
    assert_eq!(up.code.as_deref(), Some("wifi.recovered"));
    must_drop(&mut c, wpa(T0, "wlx1: CTRL-EVENT-SCAN-STARTED"));
}

#[test]
fn ssh_rules() {
    let mut c = classifier();
    let e = must_keep(
        &mut c,
        ssh("Accepted publickey for alice from 192.0.2.20 port 51234 ssh2"),
    );
    assert_eq!(
        (e.cat, e.sev, e.msg.as_str()),
        (
            Category::Ssh,
            Severity::Notice,
            "Login succeeded: alice from 192.0.2.20 (publickey)"
        )
    );
    assert_eq!(e.fields["result"], "ok");
    assert_eq!(e.code.as_deref(), Some("ssh.login_ok"));

    let e = must_keep(
        &mut c,
        ssh("Failed password for invalid user admin from 198.51.100.4 port 22 ssh2"),
    );
    assert_eq!(
        e.msg,
        "Login failed: invalid user admin from 198.51.100.4 (password)"
    );
    assert_eq!(
        (
            e.fields["user"].as_str(),
            e.fields["result"].as_str(),
            e.params["invalid"].as_str()
        ),
        ("admin", "fail", "1")
    );
    assert_eq!(e.code.as_deref(), Some("ssh.login_failed"));

    let e = must_keep(
        &mut c,
        ssh("Failed password for alice from 198.51.100.4 port 22 ssh2"),
    );
    assert_eq!(e.msg, "Login failed: alice from 198.51.100.4 (password)");
    assert!(e.params.is_empty());

    assert_eq!(
        must_keep(&mut c, ssh("Invalid user test from 198.51.100.8 port 4242")).msg,
        "Unknown user: test from 198.51.100.8"
    );

    let raw = "error: maximum authentication attempts exceeded for root from 198.51.100.9 port 1 ssh2 [preauth]";
    let e = must_keep(&mut c, ssh(raw));
    assert_eq!((e.msg.as_str(), e.sev), (raw, Severity::Warn));
    assert_eq!(e.code.as_deref(), Some("ssh.max_auth"));

    let e = must_keep(
        &mut c,
        ssh("Disconnected from user alice 192.0.2.20 port 51234"),
    );
    assert_eq!(e.msg, "Sesi berakhir: alice 192.0.2.20");
    assert_eq!(e.code.as_deref(), Some("ssh.session_closed"));
    let e = must_keep(
        &mut c,
        ssh("Connection closed by authenticating user bob 198.51.100.7 port 9 [preauth]"),
    );
    assert_eq!(e.msg, "Sesi berakhir: bob 198.51.100.7");

    must_drop(
        &mut c,
        ssh("Received disconnect from 198.51.100.4 port 1:11: bye"),
    );
    let mut hi = ssh("fatal: something");
    hi.priority = 2;
    let e = must_keep(&mut c, hi);
    assert_eq!(
        (e.sev, e.code.as_deref()),
        (Severity::Crit, Some("ssh.log"))
    );
}

#[test]
fn sudo_rules() {
    let mut c = classifier();
    let e = must_keep(
        &mut c,
        with_ident(
            "sudo",
            "    alice : TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/ufw status",
        ),
    );
    assert_eq!(
        (e.cat, e.sev, e.msg.as_str()),
        (
            Category::Auth,
            Severity::Info,
            "sudo alice → root: /usr/bin/ufw status"
        )
    );
    assert_eq!(e.fields["user"], "alice");
    assert_eq!(e.code.as_deref(), Some("sudo.command"));
    assert_eq!(
        (e.params["target"].as_str(), e.params["cmd"].as_str()),
        ("root", "/usr/bin/ufw status")
    );

    let long = format!(
        "alice : TTY=pts/1 ; USER=root ; COMMAND=  {}  ",
        "x".repeat(300)
    );
    let e = must_keep(&mut c, with_ident("sudo", &long));
    assert!(
        e.params["cmd"].starts_with("xxx") && e.params["cmd"].chars().count() <= 161,
        "{}",
        e.params["cmd"]
    );

    let e = must_keep(
        &mut c,
        with_ident(
            "sudo",
            "pam_unix(sudo:auth): authentication failure; logname=alice",
        ),
    );
    assert_eq!(
        (e.sev, e.code.as_deref()),
        (Severity::Warn, Some("sudo.auth_failed"))
    );
    must_drop(
        &mut c,
        with_ident("sudo", "pam_unix(sudo:session): session opened"),
    );
}

#[test]
fn extra_ident_arm() {
    let mut c2 = Classifier::new(jkt(), vec!["example-net-watchdog".into()]);
    let e = must_keep(&mut c2, with_ident("example-net-watchdog", "repin bssid"));
    assert_eq!(
        (e.cat, e.sev, e.code.as_deref()),
        (Category::Net, Severity::Notice, Some("ident.log"))
    );
    assert_eq!(e.params["ident"], "example-net-watchdog");
    let mut w = with_ident("example-net-watchdog", "bad");
    w.priority = 4;
    assert_eq!(must_keep(&mut c2, w).sev, Severity::Warn);
    must_drop(
        &mut classifier(),
        with_ident("example-net-watchdog", "repin"),
    );
}

#[test]
fn sys_log_trusts_level_tag_in_text() {
    let mut c = classifier();
    let mut e = with_ident(
        "syno-cloud-syncd",
        "[INFO] worker.cpp(887): Worker (15): HandleError: Successful.",
    );
    e.priority = 3;
    assert!(
        c.classify(&e).is_none(),
        "an [INFO] line sent at err priority is dropped"
    );
    e.msg = "[ERROR] gd-transport.cpp(1): Hit rate limitation.".into();
    let ev = c.classify(&e).expect("an [ERROR] line is kept");
    assert_eq!(ev.sev, Severity::Warn);
    e.msg = "abnormal_login.cpp:120 Failed to get the info".into();
    assert!(c.classify(&e).is_some(), "untagged err lines are kept");
    assert_eq!(noc_domain::classify::msg_level("x [debug] y"), Some(7));
}

#[test]
fn dsm_abnormal_access_is_a_web_access_event() {
    let mut c = classifier();
    let mut e = with_ident(
        "synocgid",
        "session/session.cpp:413 AbnormalAccess:[HomeAdmin] access [SYNO.Storage.CGI.Storage_1_load_info] from [100.64.0.9].",
    );
    e.priority = 3;
    let ev = c.classify(&e).expect("kept");
    assert_eq!(ev.code.as_deref(), Some("web.access"));
    assert_eq!(ev.cat, Category::Auth);
    assert_eq!(ev.sev, Severity::Notice);
    assert_eq!(ev.fields["user"], "HomeAdmin");
    assert_eq!(ev.fields["ip"], "100.64.0.9");
    assert_eq!(ev.fields["api"], "SYNO.Storage.CGI.Storage_1_load_info");
    // Other synocgid errors still take the generic path.
    e.msg = "something else broke".into();
    assert_eq!(c.classify(&e).unwrap().code.as_deref(), Some("sys.log"));
}

#[test]
fn known_noise_is_dropped() {
    let mut c = classifier();
    let mut e = with_ident(
        "synologand",
        "abnormal_login.cpp:112 Failed to get the info whose ip address is [100.64.0.9]",
    );
    e.priority = 3;
    assert!(c.classify(&e).is_none());
    let mut e = with_ident(
        "named",
        "\"2026/11/19 14:52:41.177\"\t\"\"\t\"network\"\t\"ns/interfacemgr\"\t-4\tcreating IPv4 interface lo failed; interface ignored",
    );
    e.priority = 3;
    assert!(c.classify(&e).is_none());
}

#[test]
fn cut_sudo_commands_are_told_apart_by_a_hash() {
    use noc_domain::autofold::key;
    use noc_domain::fold::dedupe_key;
    let mut c = classifier();
    let head = format!("/usr/bin/sh -c '{}", "x".repeat(200));
    let mut run = |tail: &str| {
        let line = format!("app : PWD=/ ; USER=root ; COMMAND={head}{tail}");
        must_keep(&mut c, with_ident("sudo", &line))
    };
    let a = run("; backup --id 1797000001'");
    let same = run("; backup --id 1797999999'");
    let other = run("; curl --password=Sup3rSecret 192.0.2.1'");
    assert_eq!(a.fields["cut"], "1");
    assert!(a.params["cmd"].ends_with('…'));
    assert_eq!(a.fields["cmd_hash"].len(), 16);
    assert_eq!(a.fields["cmd_hash"], same.fields["cmd_hash"]);
    assert_ne!(a.fields["cmd_hash"], other.fields["cmd_hash"]);
    assert!(!format!("{other:?}").contains("Sup3rSecret"));
    assert_eq!(key(&a), key(&same));
    assert_ne!(key(&a), key(&other));
    assert_ne!(
        dedupe_key(&a),
        dedupe_key(&other),
        "the agent's own folding"
    );
    // A whole command carries neither field.
    let short = must_keep(
        &mut c,
        with_ident("sudo", "app : PWD=/ ; USER=root ; COMMAND=/usr/bin/id"),
    );
    assert!(!short.fields.contains_key("cut") && !short.fields.contains_key("cmd_hash"));
}
