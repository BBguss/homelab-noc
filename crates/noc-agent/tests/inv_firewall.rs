use noc_agent::collect::inv::firewall::{
    CounterHistory, Counters, FirewallSampler, HIST_EVERY_MS, count_blocks, nft_block_counters,
    parse_nft, parse_ufw, window_deltas,
};
use noc_domain::inv::{BlockCount, FwRule};

fn fx(n: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/inv/firewall/{n}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn rule(to: &str, action: &str, from: &str, v6: bool) -> FwRule {
    FwRule {
        to: to.into(),
        action: action.into(),
        from: from.into(),
        v6,
    }
}

#[test]
fn ufw_active_status_defaults_and_rules() {
    let fw = parse_ufw(&fx("ufw-active.txt"));
    assert_eq!(fw.kind, "ufw");
    assert!(fw.active);
    assert_eq!(fw.default_in, "deny");
    assert_eq!(fw.default_out, "allow");
    assert_eq!(fw.rule_count, 11);
    assert_eq!(
        fw.rules,
        vec![
            rule("22/tcp", "LIMIT IN", "Anywhere", false),
            rule("80,443/tcp (Nginx Full)", "ALLOW IN", "Anywhere", false),
            rule("5195/tcp", "ALLOW IN", "192.168.1.0/24", false),
            rule("Anywhere on tailscale0", "ALLOW IN", "Anywhere", false),
            rule("23", "DENY IN", "203.0.113.0/24", false),
            rule("8080/tcp on eth0", "ALLOW IN", "192.0.2.10", false),
            rule("25/tcp", "ALLOW OUT", "Anywhere", false),
            rule("22/tcp", "LIMIT IN", "Anywhere", true),
            rule("80,443/tcp (Nginx Full)", "ALLOW IN", "Anywhere", true),
            rule("Anywhere on tailscale0", "ALLOW IN", "Anywhere", true),
            rule("25/tcp", "ALLOW OUT", "Anywhere", true),
        ]
    );
}

#[test]
fn ufw_inactive() {
    let fw = parse_ufw(&fx("ufw-inactive.txt"));
    assert_eq!(fw.kind, "ufw");
    assert!(!fw.active);
    assert!(fw.rules.is_empty());
    assert_eq!(fw.default_in, "");
}

#[test]
fn nft_input_drop_counts_input_hook_rules() {
    let fw = parse_nft(&fx("nft-input-drop.json")).unwrap();
    assert_eq!(fw.kind, "nftables");
    assert!(fw.active);
    assert_eq!(fw.default_in, "drop");
    // 3 in inet filter input + 1 in ip filter INPUT; forward rule not counted.
    assert_eq!(fw.rule_count, 4);
    assert!(fw.rules.is_empty());
    assert_eq!(fw.blocked_24h, -1);
}

#[test]
fn nft_without_input_filter_is_inactive() {
    let fw = parse_nft(&fx("nft-no-input.json")).unwrap();
    assert!(!fw.active);
    assert_eq!(fw.default_in, "");
    assert_eq!(fw.rule_count, 0);
}

#[test]
fn nft_empty_accept_input_is_inactive_allow() {
    let j = r#"{"nftables":[{"chain":{"family":"ip","table":"filter","name":"INPUT","handle":1,"type":"filter","hook":"input","prio":0,"policy":"accept"}}]}"#;
    let fw = parse_nft(j).unwrap();
    assert!(!fw.active);
    assert_eq!(fw.default_in, "allow");
}

#[test]
fn nft_rejects_garbage() {
    assert!(parse_nft("not json").is_err());
    assert!(parse_nft("{}").is_err());
}

#[test]
fn blocks_total_and_top_ports() {
    let log = fx("block.log");
    let (n, top) = count_blocks(log.lines());
    assert_eq!(n, 9, "AUDIT line is not a block");
    let bc = |p: &str, n: u64, s: &str| BlockCount {
        port: p.into(),
        n,
        top_src: s.into(),
    };
    assert_eq!(
        top,
        vec![
            bc("tcp/23", 3, "203.0.113.5"),
            bc("udp/137", 2, "192.0.2.77"),
            bc("icmp", 1, "203.0.113.200"),
            bc("tcp/3389", 1, "198.51.100.9"),
            bc("tcp/445", 1, "198.51.100.9"),
        ]
    );
}

#[test]
fn blocks_empty() {
    let (n, top) = count_blocks(std::iter::empty::<&str>());
    assert_eq!(n, 0);
    assert!(top.is_empty());
}

fn ctr(kv: &[(&str, u64)]) -> Counters {
    kv.iter().map(|(k, v)| (k.to_string(), *v)).collect()
}

#[test]
fn nft_counters_of_input_drop_reject_rules() {
    let c = nft_block_counters(&fx("nft-counters.json"))
        .unwrap()
        .unwrap();
    // accept rule, uncounted drop and forward-path chains are left out; jumps from input count.
    assert_eq!(
        c,
        ctr(&[
            ("any", 7),
            ("tcp/23", 40),
            ("tcp/3389", 123),
            ("tcp/6000-6010", 5),
            ("udp/137,138", 30),
        ])
    );
}

#[test]
fn nft_without_counted_drops_is_unknown() {
    assert_eq!(
        nft_block_counters(&fx("nft-input-drop.json")).unwrap(),
        None
    );
    assert_eq!(nft_block_counters(&fx("nft-no-input.json")).unwrap(), None);
    assert!(nft_block_counters("[]").is_err());
}

#[test]
fn nft_th_dport_without_protocol_and_negation() {
    let j = r#"{"nftables":[
      {"chain":{"family":"ip","table":"t","name":"in","type":"filter","hook":"input","policy":"accept"}},
      {"rule":{"family":"ip","table":"t","chain":"in","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":53}},{"counter":{"packets":4,"bytes":1}},{"drop":null}]}},
      {"rule":{"family":"ip","table":"t","chain":"in","expr":[{"match":{"op":"!=","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"counter":{"packets":6,"bytes":1}},{"reject":null}]}}
    ]}"#;
    assert_eq!(
        nft_block_counters(j).unwrap().unwrap(),
        ctr(&[("53", 4), ("any", 6)])
    );
}

#[test]
fn window_deltas_handle_resets_and_new_ports() {
    let s = [
        ctr(&[("tcp/22", 100), ("any", 5)]),
        ctr(&[("tcp/22", 150), ("any", 5)]),
        // ruleset reloaded: counters restart from 0
        ctr(&[("tcp/22", 20), ("any", 1)]),
    ];
    let cur = ctr(&[("tcp/22", 30), ("any", 4), ("udp/53", 9)]);
    let d = window_deltas(s.iter(), &cur);
    assert_eq!(
        d,
        ctr(&[("tcp/22", 50 + 20 + 10), ("any", 1 + 3), ("udp/53", 9)])
    );
    // A lone baseline: nothing yet.
    assert_eq!(
        window_deltas(std::iter::empty(), &cur),
        ctr(&[("tcp/22", 0), ("any", 0), ("udp/53", 0)])
    );
}

#[test]
fn counter_history_hourly_ring_and_top3() {
    let mut h = CounterHistory::default();
    let t0 = 1_763_380_000_000i64;
    // Agent start: baseline only.
    let (n, top) = h.observe(t0, ctr(&[("tcp/22", 1000)]));
    assert_eq!((n, top.len()), (0, 0));
    // Before an hour has passed: delta since start, no new sample.
    let (n, top) = h.observe(t0 + 60_000, ctr(&[("tcp/22", 1010), ("udp/53", 3)]));
    assert_eq!(n, 13);
    assert_eq!(top[0].port, "tcp/22");
    assert_eq!(top[0].n, 10);
    assert!(top[0].top_src.is_empty());
    // 30 hours of +10/h on tcp/22: the window keeps 24 hourly deltas.
    let mut v = 1010u64;
    let mut last = (0, Vec::new());
    for k in 1..=30i64 {
        v += 10;
        last = h.observe(
            t0 + k * HIST_EVERY_MS,
            ctr(&[("tcp/22", v), ("a", 1), ("b", 2), ("c", 3)]),
        );
    }
    assert_eq!(last.0, 24 * 10);
    assert_eq!(
        last.1.iter().map(|b| b.port.as_str()).collect::<Vec<_>>(),
        ["tcp/22"],
        "ports without a delta in the window are not listed"
    );
    // Top 3 by delta (c, +20, is cut).
    let (_, top) = h.observe(
        t0 + 30 * HIST_EVERY_MS + 1000,
        ctr(&[("tcp/22", v + 1), ("a", 101), ("b", 52), ("c", 23)]),
    );
    assert_eq!(
        top.iter()
            .map(|b| (b.port.as_str(), b.n))
            .collect::<Vec<_>>(),
        [("tcp/22", 241), ("a", 100), ("b", 50)]
    );
}

#[tokio::test]
#[ignore = "live: needs ufw or nft on this host"]
async fn live_sample() {
    let mut s = FirewallSampler::default();
    let o = s.sample().await;
    println!("{:?}", o.state());
    if let Some(fw) = o.ok() {
        println!(
            "kind={} active={} in={} rules={} blocked={}",
            fw.kind, fw.active, fw.default_in, fw.rule_count, fw.blocked_24h
        );
    }
}
