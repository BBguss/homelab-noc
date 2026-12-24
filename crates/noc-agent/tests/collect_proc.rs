use noc_agent::collect::MetricsSampler;
use noc_agent::collect::net::{
    NetSample, iface_kind, parse_default_iface, parse_netdev, parse_wifi,
};
use noc_agent::collect::proc::{
    CpuSample, cpu_percent, parse_cpu, parse_load_uptime, parse_meminfo,
};
use noc_agent::collect::tcp::{parse_proc_addr, tcp_summary};
use noc_domain::model::{Metrics, Remote};
use std::collections::BTreeMap;
use std::net::IpAddr;

fn fx(n: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/fixtures/{n}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

#[test]
fn cpu_takes_first_line_eight_columns_idle_plus_iowait() {
    let s = parse_cpu(&fx("proc_stat.txt"));
    // 100+20+30+400+50+6+7+8 = 621 ; idle = 400+50
    assert_eq!(
        s,
        CpuSample {
            idle: 450,
            total: 621
        }
    );
    assert_eq!(parse_cpu(""), CpuSample::default());
}

#[test]
fn cpu_percent_is_busy_share() {
    let p = CpuSample {
        idle: 100,
        total: 200,
    };
    let c = CpuSample {
        idle: 150,
        total: 300,
    };
    assert_eq!(cpu_percent(p, c), 50.0);
    assert_eq!(cpu_percent(c, c), 0.0);
}

#[test]
fn meminfo_converts_kib_and_derives_used() {
    let mut m = Metrics::default();
    parse_meminfo(&fx("meminfo.txt"), &mut m);
    assert_eq!(m.mem_total, 32_000_000 * 1024);
    assert_eq!(m.mem_used, 12_000_000 * 1024);
    assert_eq!(m.swap_total, 4_000_000 * 1024);
    assert_eq!(m.swap_used, 1_000_000 * 1024);
}

#[test]
fn load_and_uptime() {
    let mut m = Metrics::default();
    parse_load_uptime("0.52 0.40 0.31 1/500 1234\n", "12345.67 9999.00\n", &mut m);
    assert_eq!((m.load1, m.load5, m.load15), (0.52, 0.40, 0.31));
    assert_eq!(m.uptime, 12345.67);
}

#[test]
fn netdev_skips_lo_and_short_lines() {
    let d = parse_netdev(&fx("net_dev.txt"));
    let keys: Vec<_> = d.keys().cloned().collect();
    assert_eq!(keys, ["docker0", "enp3s0"]);
    assert_eq!(
        d["enp3s0"],
        NetSample {
            rx: 1000,
            tx: 2000,
            kind: ""
        }
    );
}

#[test]
fn kinds() {
    assert_eq!(iface_kind("enp3s0"), "phys");
    assert_eq!(iface_kind("wlx1"), "phys");
    assert_eq!(iface_kind("eth0"), "phys");
    assert_eq!(iface_kind("tailscale0"), "tunnel");
    assert_eq!(iface_kind("CloudflareWARP"), "tunnel");
    assert_eq!(iface_kind("docker0"), "virtual");
}

#[test]
fn default_iface_is_lowest_metric() {
    assert_eq!(parse_default_iface(&fx("route.txt")), "enp3s0");
    assert_eq!(parse_default_iface(""), "");
}

#[test]
fn wifi_quality_and_signal() {
    let w = parse_wifi(&fx("wireless.txt")).unwrap();
    assert_eq!(
        (w.iface.as_str(), w.quality, w.signal),
        ("wlx1", 55.0, -62.0)
    );
    assert!(parse_wifi("a\nb\n").is_none());
}

#[test]
fn proc_addr_v4_and_mapped_v6() {
    let (ip, port) = parse_proc_addr("0100007F:0016").unwrap();
    assert_eq!((ip, port), ("127.0.0.1".parse::<IpAddr>().unwrap(), 22));
    let (ip, port) = parse_proc_addr("0000000000000000FFFF00000100007F:0050").unwrap();
    assert_eq!((ip, port), ("127.0.0.1".parse::<IpAddr>().unwrap(), 80));
    let (ip, _) = parse_proc_addr("00000000000000000000000001000000:0001").unwrap();
    assert_eq!(ip, "::1".parse::<IpAddr>().unwrap());
    assert!(parse_proc_addr("zz:0016").is_none());
    assert!(parse_proc_addr("nocolon").is_none());
}

#[test]
fn tcp_summary_counts_remotes_and_ssh() {
    let mut m = Metrics::default();
    tcp_summary(&fx("tcp4.txt"), &fx("tcp6.txt"), &mut m);
    assert_eq!(m.tcp["LISTEN"], 1);
    assert_eq!(m.tcp["ESTABLISHED"], 3);
    assert_eq!(
        m.remotes,
        vec![Remote {
            addr: "203.0.113.5".into(),
            n: 2
        }]
    );
    assert_eq!(m.ssh_conns, vec!["203.0.113.5".to_string()]);
}

#[test]
fn tcp_remotes_top_eight_sorted() {
    let mut rows = String::from("hdr\n");
    for i in 1..=10u32 {
        // 203.0.113.i, little-endian; the i-th host appears i times
        let rem = format!("{:02X}7100CB", i);
        for _ in 0..i {
            rows.push_str(&format!(
                "0: 0100007F:1F90 {rem}:C350 01 0:0 00:0 0 0 0 1 1 0\n"
            ));
        }
    }
    let mut m = Metrics::default();
    tcp_summary(&rows, "", &mut m);
    assert_eq!(m.remotes.len(), 8);
    assert_eq!(
        m.remotes[0],
        Remote {
            addr: "203.0.113.10".into(),
            n: 10
        }
    );
    assert_eq!(m.remotes[7].n, 3);
    assert!(m.ssh_conns.is_empty());
}

#[test]
fn sampler_skips_wrap_virtual_and_sums_phys() {
    let mut s = MetricsSampler::new();
    let mk = |rx, tx| NetSample { rx, tx, kind: "" };
    let mut m = Metrics::default();
    let first: BTreeMap<_, _> = [
        ("enp3s0".to_string(), mk(100, 100)),
        ("wlx1".to_string(), mk(100, 100)),
        ("docker0".to_string(), mk(0, 0)),
        ("tailscale0".to_string(), mk(0, 0)),
    ]
    .into();
    s.update_net(0, first, |_| true, &mut m);
    assert!(m.ifaces.is_empty());
    let second: BTreeMap<_, _> = [
        ("enp3s0".to_string(), mk(300, 500)),
        ("wlx1".to_string(), mk(50, 200)), // rx wrapped -> omitted
        ("docker0".to_string(), mk(10, 10)),
        ("tailscale0".to_string(), mk(20, 40)),
    ]
    .into();
    s.update_net(2000, second, |n| n != "tailscale0", &mut m);
    let names: Vec<_> = m.ifaces.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names, ["enp3s0", "tailscale0"]);
    assert_eq!((m.ifaces[0].rx, m.ifaces[0].tx), (100.0, 200.0));
    assert!(m.ifaces[0].up && !m.ifaces[1].up);
    assert_eq!((m.net_rx, m.net_tx), (100.0, 200.0));
}
