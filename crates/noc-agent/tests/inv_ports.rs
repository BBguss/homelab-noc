use noc_agent::collect::inv::ports::{attach, decode_addr, inode_owners, parse_proc_net, sample};
use noc_domain::inv::Listen;
use std::collections::HashMap;

fn fx(n: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/inv/ports/{n}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn summary(v: &[(Listen, u64)]) -> Vec<(String, u16, String, u64)> {
    v.iter()
        .map(|(l, i)| (l.proto.clone(), l.port, l.addr.clone(), *i))
        .collect()
}

fn t(p: &str, port: u16, a: &str, i: u64) -> (String, u16, String, u64) {
    (p.into(), port, a.into(), i)
}

#[test]
fn decode_v4_v6_and_mapped() {
    assert_eq!(decode_addr("0100007F", false), "127.0.0.1");
    assert_eq!(decode_addr("00000000", false), "0.0.0.0");
    assert_eq!(decode_addr("0A01A8C0", false), "192.168.1.10");
    assert_eq!(decode_addr(&"0".repeat(32), true), "::");
    assert_eq!(decode_addr("00000000000000000000000001000000", true), "::1");
    assert_eq!(
        decode_addr("0000000000000000FFFF0000050200C0", true),
        "192.0.2.5"
    );
    assert_eq!(
        decode_addr("B80D0120000000000000000010000000", true),
        "2001:db8::10"
    );
    assert_eq!(
        decode_addr("0100007F", true),
        "",
        "length must match family"
    );
    assert_eq!(decode_addr("zz00007F", false), "");
}

#[test]
fn tcp_listen_only() {
    let v = parse_proc_net(&fx("tcp"), "tcp", false);
    assert_eq!(
        summary(&v),
        vec![
            t("tcp", 22, "0.0.0.0", 1001),
            t("tcp", 631, "127.0.0.1", 1002),
            t("tcp", 8080, "192.168.1.10", 1003),
            t("tcp", 22, "0.0.0.0", 1005),
        ]
    );
}

#[test]
fn tcp6_listen_with_v4_mapped() {
    let v = parse_proc_net(&fx("tcp6"), "tcp", true);
    assert_eq!(
        summary(&v),
        vec![
            t("tcp", 22, "::", 2001),
            t("tcp", 631, "::1", 2002),
            t("tcp", 3000, "192.0.2.5", 2003),
        ]
    );
}

#[test]
fn udp_unconnected_non_ephemeral() {
    let v = parse_proc_net(&fx("udp"), "udp", false);
    assert_eq!(
        summary(&v),
        vec![
            t("udp", 68, "0.0.0.0", 3001),
            t("udp", 53, "127.0.0.53", 3002)
        ]
    );
    let v6 = parse_proc_net(&fx("udp6"), "udp", true);
    assert_eq!(
        summary(&v6),
        vec![t("udp", 5353, "::", 4001), t("udp", 161, "127.0.0.1", 4002)]
    );
}

#[test]
fn attach_programs_dedupe_and_sort() {
    let mut socks = parse_proc_net(&fx("tcp"), "tcp", false);
    socks.extend(parse_proc_net(&fx("tcp6"), "tcp", true));
    socks.extend(parse_proc_net(&fx("udp"), "udp", false));
    socks.extend(parse_proc_net(&fx("udp6"), "udp", true));
    let owners: HashMap<u64, (i32, String)> = [
        (1005, (10, "sshd".to_string())),
        (2001, (10, "sshd".to_string())),
        (1003, (42, "webapp".to_string())),
        (3002, (7, "resolver".to_string())),
    ]
    .into();
    let out = attach(socks, &owners);
    let got: Vec<(&str, u16, &str, &str, i32)> = out
        .iter()
        .map(|l| {
            (
                l.proto.as_str(),
                l.port,
                l.addr.as_str(),
                l.prog.as_str(),
                l.pid,
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            ("tcp", 22, "0.0.0.0", "sshd", 10),
            ("tcp", 22, "::", "sshd", 10),
            ("tcp", 631, "127.0.0.1", "", 0),
            ("tcp", 631, "::1", "", 0),
            ("tcp", 3000, "192.0.2.5", "", 0),
            ("tcp", 8080, "192.168.1.10", "webapp", 42),
            ("udp", 53, "127.0.0.53", "resolver", 7),
            ("udp", 68, "0.0.0.0", "", 0),
            ("udp", 161, "127.0.0.1", "", 0),
            ("udp", 5353, "::", "", 0),
        ]
    );
}

#[test]
fn attach_caps_at_500() {
    let socks: Vec<(Listen, u64)> = (1..=600u16)
        .map(|p| {
            (
                Listen {
                    proto: "tcp".into(),
                    port: p,
                    addr: "0.0.0.0".into(),
                    ..Default::default()
                },
                0,
            )
        })
        .collect();
    assert_eq!(attach(socks, &HashMap::new()).len(), 500);
}

#[cfg(unix)]
#[test]
fn inode_owners_from_fake_proc() {
    use std::os::unix::fs::symlink;
    let root = std::env::temp_dir().join(format!("noc-fake-proc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let mk = |pid: &str, comm: &str, links: &[(&str, &str)]| {
        let fd = root.join(pid).join("fd");
        std::fs::create_dir_all(&fd).unwrap();
        std::fs::write(root.join(pid).join("comm"), format!("{comm}\n")).unwrap();
        for (n, target) in links {
            symlink(target, fd.join(n)).unwrap();
        }
    };
    mk(
        "100",
        "sshd",
        &[
            ("0", "/dev/null"),
            ("3", "socket:[5001]"),
            ("4", "socket:[5002]"),
        ],
    );
    mk(
        "200",
        "worker",
        &[
            ("3", "socket:[5001]"),
            ("5", "socket:[6001]"),
            ("6", "pipe:[7]"),
        ],
    );
    mk("self", "ignored", &[("3", "socket:[9999]")]);
    // A pid without an fd directory (exited or unreadable) is skipped.
    std::fs::create_dir_all(root.join("300")).unwrap();
    let m = inode_owners(&root);
    std::fs::remove_dir_all(&root).unwrap();
    assert_eq!(m.len(), 3, "{m:?}");
    assert_eq!(m[&5001], (100, "sshd".to_string()), "lowest pid wins");
    assert_eq!(m[&5002], (100, "sshd".to_string()));
    assert_eq!(m[&6001], (200, "worker".to_string()));
}

#[test]
fn inode_owners_missing_root_is_empty() {
    assert!(inode_owners(std::path::Path::new("/nonexistent/noc-proc")).is_empty());
}

#[tokio::test]
#[ignore = "live: reads this host's /proc"]
async fn live_sample() {
    let v = sample().await.ok().expect("ports sample");
    let named = v.iter().filter(|l| !l.prog.is_empty()).count();
    println!("ports: {} ({} with program)", v.len(), named);
    for l in v.iter().filter(|l| !l.prog.is_empty()).take(8) {
        println!("  {} {} {}", l.proto, l.port, l.prog);
    }
    assert!(!v.is_empty());
}
