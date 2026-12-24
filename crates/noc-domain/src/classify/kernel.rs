//! Kernel-transport rules (NFS/lockd, GPU, OOM, I/O, faults, link, USB).
use super::{Classifier, JournalEntry, codes, sev_from_priority};
use crate::event::Event;
use crate::severity::{Category, Severity};
use regex::Regex;
use std::sync::LazyLock;

static RE_NFS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(nfs|lockd): server (\S+) (OK|not responding(?:, (.+))?)$").unwrap()
});
static RE_LINK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(\S+): (?:link (?:is )?(up|down)|Link is (Up|Down))").unwrap()
});

static RE_OOM_KILL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"Killed process (\d+) \(([^)]*)\)").unwrap());
static RE_RSS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(anon|file|shmem)-rss:\s*(\d+)\s*kB").unwrap());

/// The process the kernel OOM killer killed, from
/// `Out of memory: Killed process 4242 (python3) total-vm:..kB, anon-rss:..kB, file-rss:..kB, ...`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct OomVictim {
    pub pid: i32,
    pub name: String,
    /// anon + file + shmem RSS at the kill, bytes (0 when the line has none).
    pub rss: u64,
    /// A memory cgroup hit its limit (`Memory cgroup out of memory`), not the whole host.
    pub cgroup: bool,
}

/// Victim of an OOM kill line; None for the other lines of an OOM report.
pub fn oom_victim(msg: &str) -> Option<OomVictim> {
    let m = RE_OOM_KILL.captures(msg)?;
    let rss = RE_RSS
        .captures_iter(msg)
        .filter_map(|c| c[2].parse::<u64>().ok())
        .sum::<u64>()
        * 1024;
    Some(OomVictim {
        pid: m[1].parse().unwrap_or(0),
        name: m[2].to_string(),
        rss,
        cgroup: msg.to_lowercase().contains("memory cgroup out of memory"),
    })
}

pub(super) fn classify(c: &mut Classifier, e: &JournalEntry, mut ev: Event) -> Option<Event> {
    let msg = e.msg.as_str();
    ev.cat = Category::Kernel;
    let low = msg.to_lowercase();
    if let Some(m) = RE_NFS.captures(msg) {
        let client = &m[1];
        let server = &m[2];
        let label = client.to_uppercase();
        let key = format!("{client}|{server}");
        ev.cat = Category::Nfs;
        ev.set_field("server", server);
        ev.set_field("client", client);
        if &m[3] == "OK" {
            ev.sev = Severity::Notice;
            ev.msg = format!("{label} server {server} recovered (OK)");
            ev.code = Some(codes::NFS_RECOVERED.into());
            c.outages.up(&mut ev, &key, "not responding", &c.tz);
            return Some(ev);
        }
        ev.sev = Severity::Crit;
        ev.msg = format!("{label} server {server} not responding");
        ev.code = Some(codes::NFS_DOWN.into());
        if let Some(d) = m.get(4).map(|d| d.as_str()).filter(|d| !d.is_empty()) {
            ev.msg.push_str(&format!(" ({d})"));
            ev.params.insert("detail".into(), d.into());
        }
        c.outages.down(&mut ev, &key);
        return Some(ev);
    }
    let code;
    if msg.starts_with("kauditd_printk_skb:") {
        // rate-limit note for audit printk; the records come via _TRANSPORT=audit or the lines below
        return None;
    } else if msg.contains("apparmor=") || msg.starts_with("audit:") {
        if c.audit_seen || !msg.contains("apparmor=\"DENIED\"") {
            return None;
        }
        return super::apparmor::apparmor_event(ev, msg);
    } else if msg.contains("NVRM") || msg.contains("Xid") {
        ev.cat = Category::Gpu;
        ev.sev = Severity::Warn;
        code = codes::GPU_DRIVER;
    } else if low.contains("out of memory")
        || low.contains("oom-kill")
        || msg.contains("Killed process")
        || msg.starts_with("memorystatus: kill")
    {
        ev.sev = Severity::Crit;
        code = codes::KERNEL_OOM;
        if let Some(v) = oom_victim(msg) {
            ev.params.insert("pid".into(), v.pid.to_string());
            ev.params.insert("proc".into(), v.name);
            if v.rss > 0 {
                ev.params.insert("rss".into(), v.rss.to_string());
            }
        }
    } else if low.contains("i/o error")
        || msg.contains("EXT4-fs error")
        || low.contains("not responding")
    {
        ev.sev = Severity::Crit;
        code = codes::KERNEL_IO_ERROR;
    } else if msg.contains("segfault") || low.contains("general protection") {
        ev.sev = Severity::Warn;
        code = codes::KERNEL_FAULT;
    } else if let Some(m) = RE_LINK.captures(msg) {
        let iface = &m[1];
        ev.cat = Category::Net;
        ev.set_field("iface", iface);
        let dir = format!(
            "{}{}",
            m.get(2).map_or("", |x| x.as_str()),
            m.get(3).map_or("", |x| x.as_str())
        );
        let key = format!("link|{iface}");
        if dir.eq_ignore_ascii_case("down") {
            ev.sev = Severity::Warn;
            code = codes::LINK_DOWN;
            c.outages.down(&mut ev, &key);
        } else {
            ev.sev = Severity::Notice;
            code = codes::LINK_RECOVERED;
            c.outages.up(&mut ev, &key, "down", &c.tz);
        }
    } else if low.contains("usb") && low.contains("disconnect") {
        ev.sev = Severity::Info;
        code = codes::USB_DISCONNECT;
    } else if e.priority <= 4 {
        ev.sev = sev_from_priority(e.priority);
        code = codes::KERNEL_LOG;
    } else {
        return None;
    }
    ev.code = Some(code.into());
    Some(ev)
}
