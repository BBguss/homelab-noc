//! sshd and sudo rules.
//!
//! Go's `\S` and `\d` are ASCII-only, so the patterns spell out explicit ASCII classes
//! (Rust's defaults are Unicode-aware); `\S` is `[^\t\n\x0C\r ]`.
use super::{JournalEntry, codes, sev_from_priority};
use crate::autofold::norm_cmd;
use crate::event::Event;
use crate::severity::{Category, Severity};
use crate::timefmt::trunc;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

const S: &str = r"[^\t\n\x0C\r ]";

fn re(p: &str) -> Regex {
    Regex::new(&p.replace(r"\S", S).replace(r"\d", "[0-9]")).unwrap()
}

static RE_ACCEPTED: LazyLock<Regex> =
    LazyLock::new(|| re(r"^Accepted (\S+) for (\S+) from (\S+) port (\d+)"));
static RE_FAILED: LazyLock<Regex> =
    LazyLock::new(|| re(r"^Failed (\S+) for (invalid user )?(\S+) from (\S+) port (\d+)"));
static RE_INVALID: LazyLock<Regex> = LazyLock::new(|| re(r"^Invalid user (\S*) from (\S+)"));
static RE_DISCONNECT: LazyLock<Regex> = LazyLock::new(|| {
    re(r"^(?:Disconnected from user (\S+)|Connection closed by authenticating user (\S+)) (\S+)")
});
static RE_MAX_AUTH: LazyLock<Regex> = LazyLock::new(|| {
    re(r"maximum authentication attempts exceeded for (?:invalid user )?(\S+) from (\S+)")
});
static RE_SUDO_CMD: LazyLock<Regex> =
    LazyLock::new(|| re(r"^[\t\n\x0C\r ]*(\S+) : .*?USER=(\S+) ; COMMAND=(.*)$"));

pub(super) fn classify_ssh(e: &JournalEntry, mut ev: Event) -> Option<Event> {
    let msg = e.msg.as_str();
    ev.cat = Category::Ssh;
    if let Some(m) = RE_ACCEPTED.captures(msg) {
        ev.sev = Severity::Notice;
        ev.msg = format!("Login succeeded: {} from {} ({})", &m[2], &m[3], &m[1]);
        ev.set_field("user", &m[2]);
        ev.set_field("ip", &m[3]);
        ev.set_field("method", &m[1]);
        ev.set_field("result", "ok");
        ev.code = Some(codes::SSH_LOGIN_OK.into());
        return Some(ev);
    }
    if let Some(m) = RE_FAILED.captures(msg) {
        let invalid = m.get(2).map_or("", |x| x.as_str());
        ev.sev = Severity::Warn;
        ev.msg = format!(
            "Login failed: {invalid}{} from {} ({})",
            &m[3], &m[4], &m[1]
        );
        ev.set_field("user", &m[3]);
        ev.set_field("ip", &m[4]);
        ev.set_field("method", &m[1]);
        ev.set_field("result", "fail");
        if !invalid.is_empty() {
            ev.params.insert("invalid".into(), "1".into());
        }
        ev.code = Some(codes::SSH_LOGIN_FAILED.into());
        return Some(ev);
    }
    if let Some(m) = RE_INVALID.captures(msg) {
        ev.sev = Severity::Warn;
        ev.msg = format!("Unknown user: {} from {}", &m[1], &m[2]);
        ev.set_field("user", &m[1]);
        ev.set_field("ip", &m[2]);
        ev.set_field("result", "fail");
        ev.code = Some(codes::SSH_INVALID_USER.into());
        return Some(ev);
    }
    if let Some(m) = RE_MAX_AUTH.captures(msg) {
        ev.sev = Severity::Warn;
        ev.set_field("user", &m[1]);
        ev.set_field("ip", &m[2]);
        ev.set_field("result", "fail");
        ev.code = Some(codes::SSH_MAX_AUTH.into());
        return Some(ev);
    }
    if let Some(m) = RE_DISCONNECT.captures(msg) {
        let user = format!(
            "{}{}",
            m.get(1).map_or("", |x| x.as_str()),
            m.get(2).map_or("", |x| x.as_str())
        );
        ev.sev = Severity::Info;
        ev.msg = format!("Sesi berakhir: {user} {}", &m[3]);
        ev.set_field("user", user);
        ev.set_field("ip", &m[3]);
        ev.code = Some(codes::SSH_SESSION_CLOSED.into());
        return Some(ev);
    }
    if e.priority <= 3 {
        ev.sev = sev_from_priority(e.priority);
        ev.code = Some(codes::SSH_LOG.into());
        return Some(ev);
    }
    None
}

/// Short SHA-256 of the whole command with its changing ids normalised.
fn cmd_hash(full: &str) -> String {
    let d = Sha256::digest(norm_cmd(full).as_bytes());
    d.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

pub(super) fn classify_sudo(e: &JournalEntry, mut ev: Event) -> Option<Event> {
    let msg = e.msg.as_str();
    ev.cat = Category::Auth;
    if let Some(m) = RE_SUDO_CMD.captures(msg) {
        let full = m[3].trim();
        let cmd = trunc(full, 160);
        // The preview alone would make different commands look alike: identify a cut one
        // by a hash of all of it (the hash only; the tail may hold secrets).
        if cmd != full {
            ev.set_field("cut", "1");
            ev.set_field("cmd_hash", cmd_hash(full));
        }
        ev.sev = Severity::Info;
        ev.msg = format!("sudo {} → {}: {cmd}", &m[1], &m[2]);
        ev.set_field("user", &m[1]);
        ev.params.insert("target".into(), m[2].into());
        ev.params.insert("cmd".into(), cmd);
        ev.code = Some(codes::SUDO_COMMAND.into());
        return Some(ev);
    }
    if msg.contains("incorrect password") || msg.contains("authentication failure") {
        ev.sev = Severity::Warn;
        ev.code = Some(codes::SUDO_AUTH_FAILED.into());
        return Some(ev);
    }
    None
}
