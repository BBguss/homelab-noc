//! Real filesystems from `/proc/self/mountinfo`, with usage from `statvfs`.
//!
//! A network mount whose server is gone can block `statvfs` forever, so each stat runs on
//! the blocking pool with a 2 s timeout; a mount that timed out is not stat'ed again for
//! 5 minutes (it reports 0/0 meanwhile).
//!
//! macOS reads `getfsstat` ([`sample_darwin`]) and Windows its drive letters
//! ([`sample_windows`]).
#![cfg_attr(windows, allow(dead_code, unused_imports))]
use super::{Outcome, io_outcome};
use noc_domain::inv::Mount;
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const STAT_TIMEOUT: Duration = Duration::from_secs(2);
const HUNG_BACKOFF: Duration = Duration::from_secs(300);
const SKIP_PREFIXES: &[&str] = &["/proc", "/sys", "/run", "/dev", "/var/lib/docker", "/snap"];
const NET_FS: &[&str] = &["nfs", "nfs4", "cifs", "smb3", "fuse.sshfs"];
const LOCAL_FS: &[&str] = &[
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "ntfs", "ntfs3", "exfat",
];

/// Mounts whose `statvfs` timed out, with when.
static HUNG: Mutex<BTreeMap<String, Instant>> = Mutex::new(BTreeMap::new());
/// Mounts with a `statvfs` thread still running. A hung server keeps that thread blocked,
/// so never start a second one for the same path: at most one stuck thread per mount.
static IN_FLIGHT: Mutex<std::collections::BTreeSet<String>> =
    Mutex::new(std::collections::BTreeSet::new());

fn in_flight() -> std::sync::MutexGuard<'static, std::collections::BTreeSet<String>> {
    IN_FLIGHT.lock().unwrap_or_else(|e| e.into_inner())
}

/// Decode mountinfo octal escapes (`\040` space, `\011` tab, `\012`, `\134`).
pub fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            out.push((b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn under(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|r| r.starts_with('/'))
}

fn keep_fs(fs: &str, path: &str) -> Option<bool> {
    if NET_FS.contains(&fs) {
        Some(true)
    } else if LOCAL_FS.contains(&fs) || (fs == "vfat" && (path == "/boot" || path == "/boot/efi")) {
        Some(false)
    } else {
        None
    }
}

/// Parse mountinfo into the mounts worth showing (usage left at 0), sorted by path.
/// Bind mounts of the same source (same `major:minor` and root) keep only the shortest
/// mount point. A mount of a subdirectory of another listed mount of the same device
/// (`root` strictly below that mount's `root`, as the `ProtectSystem=` sandbox makes of
/// `/etc/ufw` and friends) is the same filesystem and is dropped too. btrfs subvolumes
/// (`/@` and `/@home`) are siblings, not subdirectories, and stay.
pub fn parse_mountinfo(s: &str) -> Vec<Mount> {
    let mut seen: HashMap<(String, String), Mount> = HashMap::new();
    for l in s.lines() {
        let Some((pre, post)) = l.split_once(" - ") else {
            continue;
        };
        let pf: Vec<&str> = pre.split(' ').collect();
        let qf: Vec<&str> = post.split(' ').collect();
        if pf.len() < 5 || qf.len() < 2 {
            continue;
        }
        let (majmin, root, path) = (pf[2], unescape(pf[3]), unescape(pf[4]));
        let fs = qf[0];
        if SKIP_PREFIXES.iter().any(|p| under(&path, p)) {
            continue;
        }
        let Some(net) = keep_fs(fs, &path) else {
            continue;
        };
        let m = Mount {
            path,
            dev: unescape(qf[1]),
            fs: fs.to_string(),
            total: 0,
            used: 0,
            net,
        };
        let key = (majmin.to_string(), root);
        match seen.get(&key) {
            Some(old) if (old.path.len(), &old.path) <= (m.path.len(), &m.path) => {}
            _ => {
                seen.insert(key, m);
            }
        }
    }
    let roots: Vec<(String, String)> = seen.keys().cloned().collect();
    let mut out: Vec<Mount> = seen
        .into_iter()
        .filter(|((dev, root), _)| {
            !roots
                .iter()
                .any(|(d, r)| d == dev && strictly_below(root, r))
        })
        .map(|(_, m)| m)
        .collect();
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Whether `path` is a proper subdirectory of `parent` (both absolute, mountinfo roots).
fn strictly_below(path: &str, parent: &str) -> bool {
    path != parent && (parent == "/" || under(path, parent))
}

/// (total, used) bytes from statvfs fields.
pub fn usage(blocks: u64, bfree: u64, frsize: u64) -> (u64, u64) {
    (
        blocks.saturating_mul(frsize),
        blocks.saturating_sub(bfree).saturating_mul(frsize),
    )
}

/// Whether `path` timed out less than [`HUNG_BACKOFF`] ago (pure over the map).
pub fn is_hung(map: &BTreeMap<String, Instant>, path: &str, now: Instant) -> bool {
    map.get(path)
        .is_some_and(|t| now.saturating_duration_since(*t) < HUNG_BACKOFF)
}

fn hung_lock() -> std::sync::MutexGuard<'static, BTreeMap<String, Instant>> {
    HUNG.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(not(windows))]
pub async fn sample() -> Outcome<Vec<Mount>> {
    let text = match std::fs::read_to_string("/proc/self/mountinfo") {
        Ok(s) => s,
        Err(e) => return io_outcome("/proc/self/mountinfo", &e),
    };
    let mut mounts = parse_mountinfo(&text);
    let now = Instant::now();
    let skip: Vec<bool> = {
        let mut h = hung_lock();
        h.retain(|_, t| now.saturating_duration_since(*t) < HUNG_BACKOFF);
        mounts.iter().map(|m| is_hung(&h, &m.path, now)).collect()
    };
    // Start every stat at once so one hung server costs 2 s in total, not per mount.
    let handles: Vec<_> = mounts
        .iter()
        .zip(&skip)
        .map(|(m, &skip)| {
            if skip || !in_flight().insert(m.path.clone()) {
                return None;
            }
            let p = m.path.clone();
            Some(tokio::task::spawn_blocking(move || {
                let r = rustix::fs::statvfs(p.as_str());
                in_flight().remove(&p);
                r
            }))
        })
        .collect();
    let deadline = tokio::time::Instant::now() + STAT_TIMEOUT;
    for (m, h) in mounts.iter_mut().zip(handles) {
        let Some(h) = h else { continue };
        match tokio::time::timeout_at(deadline, h).await {
            Ok(Ok(Ok(st))) => {
                (m.total, m.used) = usage(st.f_blocks, st.f_bfree, st.f_frsize);
            }
            Ok(_) => {}
            Err(_) => {
                tracing::warn!("statvfs {} timed out; skipping it for 5 min", m.path);
                hung_lock().insert(m.path.clone(), Instant::now());
            }
        }
    }
    Outcome::Ok(mounts)
}

const DARWIN_NET_FS: &[&str] = &[
    "nfs", "smbfs", "afpfs", "webdav", "cifs", "macfuse", "osxfuse",
];
const DARWIN_LOCAL_FS: &[&str] = &["apfs", "hfs", "exfat", "msdos", "ntfs", "ufs"];

/// macOS: the mounts worth showing from (path, device, fs type) triples, usage left at 0.
/// The sealed system snapshot `/` and APFS helper volumes under `/System/Volumes` are
/// left out when the data volume (`/System/Volumes/Data`) is mounted: that one holds the
/// user's files.
pub fn filter_darwin(all: &[(String, String, String)]) -> Vec<Mount> {
    let has_data = all.iter().any(|(p, _, _)| p == "/System/Volumes/Data");
    let mut out: Vec<Mount> = all
        .iter()
        .filter_map(|(path, dev, fs)| {
            let net = if DARWIN_NET_FS.contains(&fs.as_str()) {
                true
            } else if DARWIN_LOCAL_FS.contains(&fs.as_str()) {
                false
            } else {
                return None;
            };
            let system = path.starts_with("/System/Volumes/") && path != "/System/Volumes/Data";
            if (has_data && path == "/") || system || path.starts_with("/Volumes/Recovery") {
                return None;
            }
            Some(Mount {
                path: path.clone(),
                dev: dev.clone(),
                fs: fs.clone(),
                total: 0,
                used: 0,
                net,
            })
        })
        .collect();
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out.dedup_by(|a, b| a.path == b.path);
    out
}

/// (total, used) for a macOS volume. APFS volumes share their container's free space,
/// so "used" there is everything that is not available.
pub fn usage_darwin(fs: &str, blocks: u64, bfree: u64, bavail: u64, bsize: u64) -> (u64, u64) {
    let total = blocks.saturating_mul(bsize);
    if fs == "apfs" {
        (total, total.saturating_sub(bavail.saturating_mul(bsize)))
    } else {
        usage(blocks, bfree, bsize)
    }
}

/// macOS mounts from `getfsstat(MNT_NOWAIT)`, which returns the kernel's cached
/// statistics and so never blocks on a dead network server.
#[cfg(target_os = "macos")]
pub async fn sample_darwin() -> Outcome<Vec<Mount>> {
    fn cstr(b: &[libc::c_char]) -> String {
        let bytes: Vec<u8> = b
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8)
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }
    // SAFETY: a null buffer asks for the count only.
    let n = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if n < 0 {
        return io_outcome("getfsstat", &std::io::Error::last_os_error());
    }
    let cap = n as usize + 8;
    // SAFETY: statfs is plain old data; zeroed is a valid value.
    let mut buf: Vec<libc::statfs> = vec![unsafe { std::mem::zeroed() }; cap];
    let bytes = (cap * std::mem::size_of::<libc::statfs>()) as libc::c_int;
    // SAFETY: `buf` holds `cap` entries (`bytes` bytes).
    let got = unsafe { libc::getfsstat(buf.as_mut_ptr(), bytes, libc::MNT_NOWAIT) };
    if got < 0 {
        return io_outcome("getfsstat", &std::io::Error::last_os_error());
    }
    buf.truncate(got as usize);
    let triples: Vec<(String, String, String)> = buf
        .iter()
        .map(|s| {
            (
                cstr(&s.f_mntonname),
                cstr(&s.f_mntfromname),
                cstr(&s.f_fstypename),
            )
        })
        .collect();
    let mut mounts = filter_darwin(&triples);
    for m in &mut mounts {
        if let Some(s) = buf.iter().find(|s| cstr(&s.f_mntonname) == m.path) {
            (m.total, m.used) = usage_darwin(
                &m.fs,
                s.f_blocks,
                s.f_bfree,
                s.f_bavail,
                u64::from(s.f_bsize),
            );
        }
    }
    Outcome::Ok(mounts)
}

/// Windows fixed and network drives with usage.
#[cfg(windows)]
pub async fn sample_windows() -> Outcome<Vec<Mount>> {
    match tokio::task::spawn_blocking(crate::collect::windows::drives).await {
        Ok(v) => Outcome::Ok(v),
        Err(e) => Outcome::Error(format!("drives: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(s: &str) -> Vec<String> {
        parse_mountinfo(s).into_iter().map(|m| m.path).collect()
    }

    #[test]
    fn protect_system_subdir_binds_are_dropped() {
        let s = "\
29 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
101 29 259:2 /etc/default /etc/default ro,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
102 29 259:2 /etc/dnsmasq.d /etc/dnsmasq.d rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
103 29 259:2 /etc/noc /etc/noc rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
104 29 259:2 /etc/systemd/system /etc/systemd/system rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
105 29 259:1 / /boot/efi rw,relatime shared:7 - vfat /dev/nvme0n1p1 rw
";
        assert_eq!(paths(s), ["/", "/boot/efi"]);
    }

    #[test]
    fn btrfs_subvolumes_stay() {
        let s = "\
29 1 259:2 /@ / rw,relatime - btrfs /dev/nvme0n1p2 rw,subvol=/@
30 29 259:2 /@home /home rw,relatime - btrfs /dev/nvme0n1p2 rw,subvol=/@home
31 29 259:2 /@log /var/log rw,relatime - btrfs /dev/nvme0n1p2 rw,subvol=/@log
";
        assert_eq!(paths(s), ["/", "/home", "/var/log"]);
    }

    #[test]
    fn subdir_bind_below_subvolume_root_is_dropped() {
        let s = "\
29 1 259:2 /@ / rw - btrfs /dev/nvme0n1p2 rw
40 29 259:2 /@/etc/ufw /etc/ufw rw - btrfs /dev/nvme0n1p2 rw
";
        assert_eq!(paths(s), ["/"]);
    }

    #[test]
    fn same_root_binds_keep_shortest_and_other_devices_stay() {
        let s = "\
29 1 8:1 / /data rw - ext4 /dev/sda1 rw
30 29 8:1 / /srv/data rw - ext4 /dev/sda1 rw
31 1 8:17 /x /mnt/x rw - ext4 /dev/sdb1 rw
";
        assert_eq!(paths(s), ["/data", "/mnt/x"]);
    }
}
