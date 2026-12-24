//! GPUs that stopped responding: sysfs against real nvidia-smi output.
#![cfg(unix)]
use noc_agent::collect::gpu::{Reading, answering, bound, judge, parse_nvidia, pci_address};
use noc_agent::collect::inv::Outcome;
use std::fs;
use std::path::Path;

fn fx(n: &str) -> String {
    fs::read_to_string(format!(
        "{}/tests/fixtures/gpu/{n}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn device(root: &Path, addr: &str, vendor: &str, class: &str, driver: &str) {
    let d = root.join("sys/bus/pci/devices").join(addr);
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("vendor"), format!("{vendor}\n")).unwrap();
    fs::write(d.join("class"), format!("{class}\n")).unwrap();
    if !driver.is_empty() {
        let target = format!("../../../../bus/pci/drivers/{driver}");
        std::os::unix::fs::symlink(target, d.join("driver")).unwrap();
    }
}

/// Two GTX 1070 with their audio functions, held by `driver`.
fn two(driver: &str) -> tempfile::TempDir {
    let t = tempfile::tempdir().unwrap();
    for a in ["0000:01:00", "0000:04:00"] {
        device(t.path(), &format!("{a}.0"), "0x10de", "0x030000", driver);
        device(
            t.path(),
            &format!("{a}.1"),
            "0x10de",
            "0x040300",
            "snd_hda_intel",
        );
        let p = t.path().join(format!("proc/driver/nvidia/gpus/{a}.0"));
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join("information"), fx("information.txt")).unwrap();
    }
    device(t.path(), "0000:00:02.0", "0x8086", "0x030000", "i915");
    t
}

fn run(root: &Path, out: &str, err: &str) -> Reading {
    let failed = Outcome::Error("nvidia-smi: exit 1: x".into());
    judge(root, &bound(root), out, err, failed)
}

fn buses(r: &Reading) -> Option<Vec<&str>> {
    r.lost
        .as_ref()
        .map(|v| v.iter().map(|g| g.bus.as_str()).collect())
}

#[test]
fn one_of_two_fell_off_the_bus() {
    let t = two("nvidia");
    let r = run(t.path(), &fx("query-lost.out"), &fx("query-lost.err"));
    assert_eq!(r.gpus.len(), 1, "the healthy GPU stays visible");
    assert_eq!((r.gpus[0].index, r.gpus[0].temp), (1, 34.0));
    assert_eq!(buses(&r), Some(vec!["0000:01:00.0"]));
    assert_eq!(r.lost.unwrap()[0].name, "NVIDIA GeForce GTX 1070");
    assert_eq!(
        r.status,
        Outcome::Error("nvidia-smi: 1 of 2 GPUs not responding: 0000:01:00.0".into())
    );
}

#[test]
fn the_only_gpu_is_lost() {
    let t = tempfile::tempdir().unwrap();
    device(t.path(), "0000:01:00.0", "0x10de", "0x030200", "nvidia");
    for (out, err) in [
        ("", fx("query-lost.err").as_str()),
        ("No devices were found\n", ""),
        (
            "0, [GPU is lost], [GPU is lost], [GPU is lost], [GPU is lost], [GPU is lost], [GPU is lost], 00000000:01:00.0\n",
            "",
        ),
    ] {
        let r = run(t.path(), out, err);
        assert_eq!(buses(&r), Some(vec!["0000:01:00.0"]), "{out}{err}");
        assert!(r.gpus.is_empty());
    }
}

#[test]
fn healthy_is_known_to_be_healthy() {
    let t = two("nvidia");
    let both = format!(
        "0, NVIDIA GeForce GTX 1070, 0, 3, 8192, 40, 9.1, 00000000:01:00.0\n{}",
        fx("query-lost.out")
    );
    let r = run(t.path(), &both, "");
    assert_eq!(buses(&r), Some(vec![]));
    assert_eq!((r.gpus.len(), r.status), (2, Outcome::Ok(())));
}

#[test]
fn a_driver_that_is_upgraded_gives_no_verdict() {
    let t = two("nvidia");
    for err in [
        "Failed to initialize NVML: Driver/library version mismatch\n",
        "NVIDIA-SMI has failed because it couldn't communicate with the NVIDIA driver.\n",
        "",
    ] {
        let r = run(t.path(), err, "");
        assert_eq!(buses(&r), None, "{err}");
        assert!(matches!(r.status, Outcome::Error(_)));
    }
}

#[test]
fn only_gpus_held_by_the_nvidia_driver_count() {
    for d in ["vfio-pci", "nouveau", ""] {
        let t = two(d);
        assert!(bound(t.path()).is_empty(), "{d}");
        let r = run(t.path(), "No devices were found\n", "");
        assert_eq!(buses(&r), Some(vec![]), "{d}");
    }
    // one in use here, one given to a VM
    let t = two("nvidia");
    let l = t.path().join("sys/bus/pci/devices/0000:01:00.0/driver");
    fs::remove_file(&l).unwrap();
    std::os::unix::fs::symlink("../drivers/vfio-pci", &l).unwrap();
    let r = run(t.path(), &fx("query-lost.out"), "");
    assert_eq!(buses(&r), Some(vec![]));
    assert_eq!(r.status, Outcome::Ok(()));
}

#[test]
fn an_excluded_gpu_is_not_lost() {
    let t = two("nvidia");
    let info = fx("information.txt").replace("GPU Excluded:\t No", "GPU Excluded:\t Yes");
    let p = t
        .path()
        .join("proc/driver/nvidia/gpus/0000:01:00.0/information");
    fs::write(p, info).unwrap();
    let r = run(t.path(), &fx("query-lost.out"), "");
    assert_eq!(buses(&r), Some(vec![]));
}

#[test]
fn addresses_and_rows() {
    let a = |s| pci_address(s);
    assert_eq!(a("00000000:0A:00.0").as_deref(), Some("0000:0a:00.0"));
    assert_eq!(a(" 00010000:01:00.0").as_deref(), Some("10000:01:00.0"));
    assert_eq!(a("[N/A]"), None);
    // a row without an address is no basis for calling the others lost
    let row = "1, X, 0, 288, 8192, 34, 9.32";
    assert_eq!(parse_nvidia(row).len(), 1);
    assert_eq!(answering(row, ""), None);
}

#[tokio::test]
#[ignore = "live: needs an NVIDIA GPU"]
async fn live_gpu() {
    let r = noc_agent::collect::gpu::read().await;
    println!("{:?}\n{:?}\n{:?}", r.status, r.lost, r.gpus);
}
