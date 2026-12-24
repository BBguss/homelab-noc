//! Web admin panels and chatty daemons that log routine activity at err priority
//! (Synology DSM, BIND).
//!
//! - DSM's `synocgid` logs every API call of a session it finds unusual (`AbnormalAccess`),
//!   e.g. a script that signs in every few seconds: one `web.access` event per user and source
//!   address instead of a warning per call. The hub turns frequent ones into an alert.
//! - Pure noise is dropped: `synologand` failing to geolocate a private address (once per
//!   sign-in) and BIND's interface rescans that cannot bind an address already in use.
use super::{JournalEntry, codes};
use crate::event::Event;
use crate::severity::{Category, Severity};
use regex::Regex;
use std::sync::LazyLock;

static RE_DSM_ACCESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"AbnormalAccess:\[([^\]]*)\] access \[([^\]]*)\] from \[([^\]]*)\]")
        .expect("static regex")
});

/// `Some(result)` when the entry is handled here (`result` `None` drops it), `None` to let the
/// generic rules decide.
pub(super) fn classify(e: &JournalEntry, mut ev: Event) -> Option<Option<Event>> {
    let msg = e.msg.as_str();
    match e.ident.as_str() {
        "synocgid" => {
            let m = RE_DSM_ACCESS.captures(msg)?;
            let (user, api, ip) = (&m[1], &m[2], &m[3]);
            ev.cat = Category::Auth;
            ev.sev = Severity::Notice;
            ev.msg = format!("DSM web access: {user} from {ip} ({api})");
            ev.set_field("service", "DSM");
            ev.set_field("user", user);
            ev.set_field("ip", ip);
            ev.set_field("api", api);
            ev.code = Some(codes::WEB_ACCESS.into());
            Some(Some(ev))
        }
        "synologand" if msg.contains("Failed to get the info whose ip address is") => Some(None),
        "named" if msg.contains("interface") && msg.contains("failed; interface ignored") => {
            Some(None)
        }
        _ => None,
    }
}
