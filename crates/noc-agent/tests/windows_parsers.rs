//! Windows parsers against synthetic fixtures shaped like `wevtutil qe ... /f:RenderedXml`
//! output and the registry's `FirewallRules` strings. No real Windows host was involved.
use noc_agent::collect::inv::{winfw, winsvc, winupdate};
use noc_agent::journal::eventlog;
use noc_domain::classify::{Classifier, codes};

fn fx(name: &str) -> String {
    let p = format!(
        "{}/tests/fixtures/windows/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

#[test]
fn event_xml_fields() {
    let xml = fx("events_rendered.xml");
    let evs = eventlog::split_events(&xml);
    assert_eq!(evs.len(), 9);
    let r = eventlog::parse_event(evs[0]).unwrap();
    assert_eq!(r.record_id, 9001);
    assert_eq!(r.event_id, 4624);
    assert_eq!(r.channel, "Security");
    assert_eq!(r.provider, "Microsoft-Windows-Security-Auditing");
    assert_eq!(r.data("LogonType"), "10");
    assert_eq!(r.data("IpAddress"), "192.0.2.52");
    assert_eq!(r.ts_ms, Some(1_795_060_156_131));
    // `<EventID Qualifiers='..'>` and entities.
    let scm = eventlog::parse_event(evs[5]).unwrap();
    assert_eq!(scm.event_id, 7031);
    assert_eq!(scm.level, 2);
    let app = eventlog::parse_event(evs[8]).unwrap();
    assert!(app.message.contains("ntdll.dll & friends"));
    assert_eq!(app.data(""), "example.exe");
    assert!(eventlog::parse_event("<Event><System></System></Event>").is_none());
    assert!(eventlog::parse_event("<Event><System><EventRecordID>x").is_none());
}

#[test]
fn poll_maps_logons_and_errors() {
    let (entries, max) = eventlog::parse_poll(&fx("events_rendered.xml"), 5);
    assert_eq!(max, 51235);
    let msgs: Vec<&str> = entries.iter().map(|e| e.msg.as_str()).collect();
    assert_eq!(
        msgs,
        [
            "Accepted rdp for alice from 192.0.2.52 port 50122",
            "Failed network for invalid user admin from 198.51.100.7 port 34218",
            "Failed rdp for alice from 198.51.100.7 port 34219",
            "The Example Sync Service service terminated unexpectedly.  It has done this 1 time(s).  The following corrective action will be taken in 60000 milliseconds: Restart the service. (event 7031)",
            "Accepted password for bob from 192.0.2.60 port 50000 ssh2",
            "Faulting application name: example.exe, version: 1.0.0.0 (event 1000)",
        ]
    );
    // Network logons (4624 type 3), SYSTEM logons and DCOM 10016 are dropped.
    assert!(entries.iter().all(|e| e.transport == "eventlog"));
    assert_eq!(entries[0].ident, "sshd");
    assert_eq!(entries[3].ident, "Service Control Manager");
    assert_eq!(entries[3].priority, 3);
    assert_eq!(entries[3].unit, "System");

    let mut c = Classifier::new(jiff::tz::TimeZone::UTC, vec![]);
    let evs: Vec<_> = entries.iter().map(|e| c.classify(e)).collect();
    let got: Vec<Option<String>> = evs
        .iter()
        .map(|e| e.as_ref().and_then(|ev| ev.code.clone()))
        .collect();
    assert_eq!(got[0].as_deref(), Some(codes::SSH_LOGIN_OK));
    // Same as OpenSSH's `Failed password for invalid user ...` line on Linux.
    assert_eq!(got[1].as_deref(), Some(codes::SSH_LOGIN_FAILED));
    assert_eq!(evs[1].as_ref().unwrap().params["invalid"], "1");
    assert_eq!(got[2].as_deref(), Some(codes::SSH_LOGIN_FAILED));
    assert_eq!(got[3].as_deref(), Some(codes::SYS_LOG));
    assert_eq!(got[4].as_deref(), Some(codes::SSH_LOGIN_OK));
}

#[test]
fn wevtutil_output_encodings_and_args() {
    let s = "<Event><System><EventRecordID>1</EventRecordID></System></Event>";
    let mut le: Vec<u8> = vec![0xff, 0xfe];
    le.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
    assert_eq!(eventlog::decode_output(&le), s);
    let no_bom: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(eventlog::decode_output(&no_bom), s);
    let mut utf8 = vec![0xef, 0xbb, 0xbf];
    utf8.extend_from_slice(s.as_bytes());
    assert_eq!(eventlog::decode_output(&utf8), s);
    assert_eq!(
        eventlog::query("(Level=1 or Level=2)", 41),
        "*[System[(Level=1 or Level=2) and EventRecordID>41]]"
    );
    assert_eq!(eventlog::query("", 0), "*[System[EventRecordID>0]]");
    let a = eventlog::poll_args("System", "(Level=2)", 7);
    assert_eq!(a[0], "qe");
    assert!(a.contains(&"/f:RenderedXml".to_string()));
    assert_eq!(eventlog::logon_method("10"), "rdp");
    assert_eq!(eventlog::logon_method("?"), "logon");
}

#[test]
fn firewall_rules_and_profiles() {
    let rules: Vec<String> = fx("firewall_rules.txt").lines().map(String::from).collect();
    let on = winfw::Profile {
        enabled: Some(true),
        block_in: Some(true),
    };
    let fw = winfw::build([on, on, on], &rules);
    assert_eq!(fw.kind, "windows");
    assert!(fw.active);
    assert_eq!(fw.default_in, "deny");
    assert_eq!(fw.default_out, "allow");
    // Active inbound rules: everything but the disabled SMB rule, the outbound one and
    // the garbage line.
    assert_eq!(fw.rule_count, 7);
    let listed: Vec<(&str, &str, &str, bool)> = fw
        .rules
        .iter()
        .map(|r| (r.to.as_str(), r.action.as_str(), r.from.as_str(), r.v6))
        .collect();
    assert_eq!(
        listed,
        [
            ("3389/tcp", "ALLOW IN", "Anywhere", false),
            ("22/tcp", "ALLOW IN", "Anywhere", false),
            ("80,443/tcp", "ALLOW IN", "192.0.2.0/24", false),
            ("5353/udp", "DENY IN", "fe80::/64", true),
        ]
    );
}

#[test]
fn firewall_profile_off_and_policy_override() {
    let on = winfw::Profile {
        enabled: Some(true),
        block_in: Some(true),
    };
    let off = winfw::Profile {
        enabled: Some(false),
        block_in: None,
    };
    // Domain off only: still protected, named in the kind.
    let fw = winfw::build([off, on, on], &[]);
    assert!(fw.active);
    assert_eq!(fw.kind, "windows (domain off)");
    // Public off: not protected.
    let fw = winfw::build([on, on, off], &[]);
    assert!(!fw.active);
    assert_eq!(fw.kind, "windows (public off)");
    // Nothing set: Windows defaults (on, block inbound).
    let fw = winfw::build([winfw::Profile::default(); 3], &[]);
    assert!(fw.active);
    assert_eq!(fw.default_in, "deny");
    // All off.
    let fw = winfw::build([off; 3], &[]);
    assert!(!fw.active);
    assert_eq!(fw.default_in, "");
    // One profile allowing inbound by default.
    let allow = winfw::Profile {
        enabled: Some(true),
        block_in: Some(false),
    };
    assert_eq!(winfw::build([on, allow, on], &[]).default_in, "allow");
    // Group Policy wins over the local value.
    let m = winfw::Profile::merge(on, off);
    assert_eq!(m.enabled, Some(true));
    assert_eq!(m.block_in, Some(true));
    let m = winfw::Profile::merge(winfw::Profile::default(), off);
    assert_eq!(m.enabled, Some(false));
}

#[test]
fn firewall_rule_string() {
    let r =
        winfw::parse_rule("v2.30|Action=Block|Active=TRUE|Dir=In|Protocol=17|LPort=*|").unwrap();
    assert!(!r.allow && r.active && r.inbound);
    assert_eq!(r.protocol, Some(17));
    assert_eq!(r.ports, ["*"]);
    assert!(winfw::parse_rule("Action=Allow").is_none());
    let fw = winfw::build(
        [winfw::Profile::default(); 3],
        &["v2.30|Action=Block|Active=TRUE|Dir=In|Protocol=17|LPort=*|".into()],
    );
    assert_eq!(fw.rules[0].to, "any/udp");
    assert_eq!(fw.rules[0].action, "DENY IN");
}

#[test]
fn service_states() {
    use winsvc::AUTO_START;
    const DEMAND: u32 = 3;
    const STOPPED: u32 = 1;
    const RUNNING: u32 = 4;
    assert_eq!(
        winsvc::svc_state(RUNNING, AUTO_START, 0, 0),
        Some(("active", "running".into()))
    );
    // Stopped automatic service with an error exit: failed.
    assert_eq!(
        winsvc::svc_state(STOPPED, AUTO_START, 1067, 0),
        Some(("failed", "exit-code 1067".into()))
    );
    // Service-specific error code.
    assert_eq!(
        winsvc::svc_state(STOPPED, AUTO_START, 1066, 42),
        Some(("failed", "exit-code 42".into()))
    );
    // Clean stop or never started yet: not a failure.
    assert_eq!(
        winsvc::svc_state(STOPPED, AUTO_START, 0, 0).unwrap().0,
        "inactive"
    );
    assert_eq!(
        winsvc::svc_state(STOPPED, AUTO_START, 1077, 0).unwrap().0,
        "inactive"
    );
    // Stopped manual services are left out.
    assert_eq!(winsvc::svc_state(STOPPED, DEMAND, 1067, 0), None);
    assert_eq!(winsvc::svc_state(2, DEMAND, 0, 0).unwrap().0, "activating");

    let raw = vec![
        (
            "Spooler".to_string(),
            "Print Spooler".to_string(),
            RUNNING,
            AUTO_START,
            0,
            0,
        ),
        (
            "ExampleSync".into(),
            "Example Sync Service".into(),
            STOPPED,
            AUTO_START,
            1067,
            0,
        ),
        ("Fax".into(), "Fax".into(), STOPPED, DEMAND, 0, 0),
    ];
    let units = winsvc::to_units(&raw);
    assert_eq!(units.len(), 2);
    assert_eq!(units[0].name, "ExampleSync");
    assert_eq!(units[0].active, "failed");
    assert_eq!(units[0].desc, "Example Sync Service");
    assert_eq!(units[1].name, "Spooler");
}

#[test]
fn update_search_output() {
    assert_eq!(winupdate::parse_search("3;1\r\n"), Some((3, 1)));
    assert_eq!(winupdate::parse_search("WARNING: x\n0;0\n"), Some((0, 0)));
    assert_eq!(winupdate::parse_search("Exception calling Search"), None);
    assert_eq!(winupdate::parse_search(""), None);
}
