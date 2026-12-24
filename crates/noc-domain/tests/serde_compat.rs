use noc_domain::event::Event;
use noc_domain::model::Metrics;

#[test]
fn go_event_line_round_trips() {
    let line = r#"{"id":"host-b-1-1","ts":1,"last":2,"count":3,"host":"host-b","cat":"NFS","sev":"notice","msg":"x","fields":{"state":"pulih"}}"#;
    let ev: Event = serde_json::from_str(line).unwrap();
    let out = serde_json::to_value(&ev).unwrap();
    let want: serde_json::Value = serde_json::from_str(line).unwrap();
    assert_eq!(out, want);
    assert!(out.get("code").is_none() && out.get("params").is_none());
}

#[test]
fn metrics_uses_go_field_names() {
    let v = serde_json::to_value(Metrics::default()).unwrap();
    for k in ["memTotal", "defIface", "sshConns", "cpuTemp"] {
        assert!(v.get(k).is_some(), "missing {k}");
    }
    assert!(v.get("wifi").is_none());
}

#[test]
fn go_null_slices_and_maps_parse_as_empty() {
    use noc_domain::model::State;
    let m: Metrics = serde_json::from_str(
        r#"{"tcp":null,"ifaces":null,"gpus":null,"sshConns":null,"remotes":null}"#,
    )
    .unwrap();
    assert!(m.tcp.is_empty() && m.ifaces.is_empty() && m.ssh_conns.is_empty());
    let s: State =
        serde_json::from_str(r#"{"failedUnits":null,"pm2":null,"sessions":null}"#).unwrap();
    assert!(s.failed_units.is_empty() && s.pm2.is_empty() && s.sessions.is_empty());
    let t: noc_domain::model::Tailscale = serde_json::from_str(r#"{"peers":null}"#).unwrap();
    assert!(t.peers.is_empty());
}

#[test]
fn memory_fields_are_optional_on_the_wire() {
    use noc_domain::model::{Psi, TopProc};
    // an old agent's sample: none of the new fields
    let m: Metrics =
        serde_json::from_str(r#"{"memTotal":100,"memUsed":50,"topProcs":null}"#).unwrap();
    assert_eq!((m.mem_available, m.mlocked, m.oom_kills), (0, 0, None));
    assert!(m.psi.is_none() && m.top_procs.is_empty());
    // a default (macOS/Windows) sample sends none of them either, so old hubs see no change
    let v = serde_json::to_value(Metrics::default()).unwrap();
    for k in [
        "memAvailable",
        "mlocked",
        "unevictable",
        "shmem",
        "psi",
        "oomKills",
        "topProcs",
    ] {
        assert!(v.get(k).is_none(), "{k} sent when empty");
    }
    let full = Metrics {
        mem_available: 7,
        mlocked: 1,
        unevictable: 2,
        shmem: 3,
        psi: Some(Psi {
            mem_some: 1.5,
            mem_full: 0.5,
            cpu_some: 2.0,
            io_some: 3.0,
        }),
        oom_kills: Some(0),
        top_procs: vec![TopProc {
            pid: 1,
            name: "a".into(),
            user: "root".into(),
            rss: 9,
            unit: String::new(),
        }],
        ..Default::default()
    };
    let v = serde_json::to_value(&full).unwrap();
    assert_eq!(v["psi"]["memFull"], 0.5);
    assert_eq!(v["oomKills"], 0);
    assert_eq!(v["topProcs"][0]["rss"], 9);
    assert!(v["topProcs"][0].get("unit").is_none());
    let back: Metrics = serde_json::from_value(v).unwrap();
    assert_eq!(back, full);
}
