//! macOS metrics: sysctl, Mach host statistics and the routing socket's interface list,
//! so a 2 s tick starts no child process. The default interface and the TCP summary
//! (`route -n get default`, `netstat -anW -p tcp`) are refreshed every 10 s.
#![allow(deprecated)] // libc marks the Mach calls as "use the mach2 crate"; they are stable ABI.
use super::macutil::{parse_ps, pressure_level};
use super::netstat::{parse_bsd_netstat, parse_route_get};
use super::proc::CpuSample;
use super::tcp::summarize;
use super::{MetricsSampler, net::NetSample};
use noc_domain::model::Metrics;
use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::mem::{MaybeUninit, size_of};
use std::process::{Command, Stdio};

const SLOW_EVERY_MS: i64 = 10_000;

/// `sysctlbyname` into a plain value.
pub fn sysctl<T: Copy>(name: &str) -> Option<T> {
    let c = CString::new(name).ok()?;
    let mut v = MaybeUninit::<T>::zeroed();
    let mut len = size_of::<T>();
    // SAFETY: the buffer is `len` bytes and the kernel writes at most that many.
    let r = unsafe {
        libc::sysctlbyname(
            c.as_ptr(),
            v.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    // SAFETY: zero-initialised and filled by the kernel; plain-old-data types only.
    (r == 0).then(|| unsafe { v.assume_init() })
}

/// `sysctlbyname` string value (`kern.osproductversion`, ...).
pub fn sysctl_string(name: &str) -> Option<String> {
    let c = CString::new(name).ok()?;
    let mut len = 0usize;
    // SAFETY: size query with a null buffer.
    if unsafe {
        libc::sysctlbyname(
            c.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return None;
    }
    let mut buf = vec![0u8; len];
    // SAFETY: `buf` holds `len` bytes.
    if unsafe {
        libc::sysctlbyname(
            c.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return None;
    }
    buf.truncate(len);
    Some(
        CStr::from_bytes_until_nul(&buf)
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|_| String::from_utf8_lossy(&buf).into_owned()),
    )
}

fn cpu() -> CpuSample {
    let mut info = MaybeUninit::<libc::host_cpu_load_info>::zeroed();
    let mut count = libc::HOST_CPU_LOAD_INFO_COUNT;
    // SAFETY: `info` is a host_cpu_load_info and `count` its size in natural_t units.
    let r = unsafe {
        libc::host_statistics(
            libc::mach_host_self(),
            libc::HOST_CPU_LOAD_INFO,
            info.as_mut_ptr().cast(),
            &mut count,
        )
    };
    if r != libc::KERN_SUCCESS {
        return CpuSample::default();
    }
    // SAFETY: filled by the kernel.
    let t = unsafe { info.assume_init() }.cpu_ticks;
    // user, system, idle, nice
    let total = t.iter().map(|&x| u64::from(x)).sum();
    CpuSample {
        idle: u64::from(t[libc::CPU_STATE_IDLE as usize]),
        total,
    }
}

/// Used memory like Activity Monitor's "Memory Used": app memory (anonymous pages minus
/// purgeable ones) + wired + compressed.
pub fn mem_used(
    page: u64,
    internal: u64,
    purgeable: u64,
    wired: u64,
    compressor: u64,
    total: u64,
) -> u64 {
    (internal.saturating_sub(purgeable) + wired + compressor)
        .saturating_mul(page)
        .min(total)
}

fn memory(m: &mut Metrics) {
    m.mem_total = sysctl::<u64>("hw.memsize").unwrap_or(0);
    let page = sysctl::<u64>("vm.pagesize")
        .or_else(|| sysctl::<u32>("vm.pagesize").map(u64::from))
        .unwrap_or(4096);
    let mut vm = MaybeUninit::<libc::vm_statistics64>::zeroed();
    let mut count = libc::HOST_VM_INFO64_COUNT;
    // SAFETY: `vm` is a vm_statistics64 and `count` its size in integer_t units; older
    // kernels fill fewer fields (the rest stay zero).
    let r = unsafe {
        libc::host_statistics64(
            libc::mach_host_self(),
            libc::HOST_VM_INFO64,
            vm.as_mut_ptr().cast(),
            &mut count,
        )
    };
    if r == libc::KERN_SUCCESS {
        // SAFETY: zero-initialised, filled by the kernel.
        let v = unsafe { vm.assume_init() };
        m.mem_used = mem_used(
            page,
            u64::from(v.internal_page_count),
            u64::from(v.purgeable_count),
            u64::from(v.wire_count),
            u64::from(v.compressor_page_count),
            m.mem_total,
        );
    }
    if let Some(sw) = sysctl::<libc::xsw_usage>("vm.swapusage") {
        m.swap_total = sw.xsu_total;
        m.swap_used = sw.xsu_used;
    }
    m.mem_pressure = sysctl::<u32>("kern.memorystatus_vm_pressure_level")
        .map_or("", pressure_level)
        .into();
}

fn load_uptime(m: &mut Metrics, now_ms: i64) {
    let mut l = [0f64; 3];
    // SAFETY: three doubles.
    if unsafe { libc::getloadavg(l.as_mut_ptr(), 3) } == 3 {
        (m.load1, m.load5, m.load15) = (l[0], l[1], l[2]);
    }
    if let Some(tv) = sysctl::<libc::timeval>("kern.boottime") {
        let boot = tv.tv_sec as f64 + tv.tv_usec as f64 / 1e6;
        m.uptime = (now_ms as f64 / 1000.0 - boot).max(0.0);
    }
}

/// Root disk. On APFS `/` is the sealed system snapshot; the user's data lives on
/// `/System/Volumes/Data`, and all volumes share the container's free space, so "used" is
/// everything that is not available.
fn disk(m: &mut Metrics) {
    for p in ["/System/Volumes/Data", "/"] {
        if let Ok(st) = rustix::fs::statfs(p) {
            let bs = st.f_bsize as u64;
            m.disk_total = st.f_blocks * bs;
            m.disk_used = m.disk_total.saturating_sub(st.f_bavail * bs);
            return;
        }
    }
}

/// Byte counters per interface from `sysctl NET_RT_IFLIST2` (64-bit counters), with
/// whether each one is up. Loopback is skipped.
fn ifaces() -> (BTreeMap<String, NetSample>, BTreeMap<String, bool>) {
    let mut out = BTreeMap::new();
    let mut up = BTreeMap::new();
    let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_IFLIST2, 0];
    let mut len = 0usize;
    // SAFETY: size query.
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            6,
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return (out, up);
    }
    let mut buf = vec![0u8; len + 2048];
    len = buf.len();
    // SAFETY: `buf` holds `len` bytes.
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            6,
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return (out, up);
    }
    buf.truncate(len);
    let mut off = 0usize;
    let hdr = size_of::<libc::if_msghdr2>();
    while off + 4 <= buf.len() {
        let msglen = u16::from_ne_bytes([buf[off], buf[off + 1]]) as usize;
        let ty = buf[off + 3];
        if msglen == 0 {
            break;
        }
        if i32::from(ty) == libc::RTM_IFINFO2 && off + hdr <= buf.len() {
            // SAFETY: bounds checked above; the struct is packed, so read unaligned.
            let h: libc::if_msghdr2 =
                unsafe { std::ptr::read_unaligned(buf[off..].as_ptr().cast()) };
            let flags = h.ifm_flags;
            if flags & libc::IFF_LOOPBACK == 0 {
                let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
                // SAFETY: IF_NAMESIZE buffer as required.
                let p = unsafe { libc::if_indextoname(u32::from(h.ifm_index), name.as_mut_ptr()) };
                if !p.is_null() {
                    // SAFETY: NUL-terminated by if_indextoname.
                    let n = unsafe { CStr::from_ptr(name.as_ptr()) }
                        .to_string_lossy()
                        .into_owned();
                    let d = h.ifm_data;
                    out.insert(
                        n.clone(),
                        NetSample {
                            rx: d.ifi_ibytes,
                            tx: d.ifi_obytes,
                            kind: "",
                        },
                    );
                    up.insert(
                        n,
                        flags & libc::IFF_UP != 0 && flags & libc::IFF_RUNNING != 0,
                    );
                }
            }
        }
        off += msglen;
    }
    (out, up)
}

fn run(prog: &str, args: &[&str]) -> String {
    Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .env("LC_ALL", "C")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

/// Default route via `route -n get default` → (gateway, interface).
pub fn default_route() -> (String, String) {
    parse_route_get(&run("/sbin/route", &["-n", "get", "default"]))
}

fn slow() -> Metrics {
    let mut m = Metrics {
        def_iface: default_route().1,
        ..Metrics::default()
    };
    summarize(
        &parse_bsd_netstat(&run("/usr/sbin/netstat", &["-anW", "-p", "tcp"])),
        &mut m,
    );
    m
}

pub fn sample(s: &mut MetricsSampler, now_ms: i64) -> Metrics {
    let mut m = Metrics {
        ts: now_ms,
        ..Metrics::default()
    };
    let c = cpu();
    m.cpu = super::proc::cpu_percent(s.prev_cpu, c);
    s.prev_cpu = c;
    m.cores = std::thread::available_parallelism().map_or(1, |n| n.get() as i32);
    memory(&mut m);
    load_uptime(&mut m, now_ms);
    disk(&mut m);
    let (cur, up) = ifaces();
    s.update_net(now_ms, cur, |n| up.get(n).copied().unwrap_or(false), &mut m);
    s.slow_fields(now_ms, SLOW_EVERY_MS, &mut m, slow);
    // One `ps` every 30 s, and only while memory is tight.
    m.top_procs = s.top.update(now_ms, &m, |_| {
        let ps = run("/bin/ps", &["-axo", "pid=,rss=,user=,comm="]);
        super::topproc::top(parse_ps(&ps), super::topproc::TOP_N)
    });
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_sample_is_sane() {
        let mut s = MetricsSampler::new();
        let _ = sample(&mut s, 1_000);
        std::thread::sleep(std::time::Duration::from_millis(300));
        let m = sample(&mut s, 1_300);
        assert!(
            m.mem_total > 0 && m.mem_used > 0 && m.mem_used <= m.mem_total,
            "{m:?}"
        );
        assert!(m.disk_total > 0 && m.disk_used <= m.disk_total);
        assert!(m.uptime > 0.0 || m.ts < 10_000);
        assert!(m.cores >= 1 && (0.0..=100.0).contains(&m.cpu));
        assert!(
            !sysctl_string("kern.osproductversion")
                .unwrap_or_default()
                .is_empty()
        );
        let (n, _) = ifaces();
        assert!(!n.is_empty());
        assert!(!m.mem_pressure.is_empty());
    }
}
