//! Maintenance windows of the hub: start, end, expiry, events and publishing. What the alert
//! engine does with `Hub::maintenance_hosts` is its own business.
use crate::hostrec::HostRec;
use crate::hub::{Hub, warn};
use crate::ports::MaintStore;
use noc_domain::classify::codes;
use noc_domain::event::Fields;
use noc_domain::maintenance::{MaintError, Window, Windows};
use noc_domain::severity::{Category, Severity};
use noc_proto::{HostOut, Maintenance};
use std::collections::BTreeSet;

#[derive(Default)]
pub(crate) struct Maint {
    windows: Windows,
    store: Option<Box<dyn MaintStore>>,
}

fn out(host: &str, w: &Window) -> Maintenance {
    Maintenance {
        host: host.to_string(),
        since: w.since,
        until: w.until,
        by: w.by.clone(),
        reason: w.reason.clone(),
    }
}

impl Hub {
    /// Keep maintenance windows in `store`; loads what it holds.
    pub fn set_maintenance_store(&mut self, store: Box<dyn MaintStore>) {
        match store.load() {
            Ok(w) => self.maint.windows = w,
            Err(e) => warn("load maintenance", &e),
        }
        self.maint.store = Some(store);
    }

    fn maint_save(&self) {
        if let Some(Err(e)) = self
            .maint
            .store
            .as_ref()
            .map(|s| s.save(&self.maint.windows))
        {
            warn("save maintenance", &e);
        }
    }

    /// Hosts in maintenance at `now_ms`.
    pub fn maintenance_hosts(&self, now_ms: i64) -> BTreeSet<String> {
        self.maint.windows.hosts(now_ms)
    }

    /// Running windows, by host.
    pub fn maintenance_list(&self, now_ms: i64) -> Vec<Maintenance> {
        let w = &self.maint.windows;
        w.0.iter()
            .filter(|(h, _)| w.active(h, now_ms).is_some())
            .map(|(h, w)| out(h, w))
            .collect()
    }

    /// Whether the hub has data or an active alert of `host`.
    pub fn knows_host(&self, host: &str) -> bool {
        self.hosts.contains_key(host) || self.active_alerts().values().any(|a| a.host == host)
    }

    /// Names of the hosts on the dashboard.
    pub fn host_names(&self) -> BTreeSet<String> {
        self.hosts.keys().cloned().collect()
    }

    /// Put `host` in maintenance for `minutes`, or change a running window. The caller has
    /// checked that the host exists.
    pub fn maintenance_start(
        &mut self,
        host: &str,
        minutes: i64,
        reason: &str,
        by: &str,
        now_ms: i64,
    ) -> Result<Maintenance, MaintError> {
        let m = out(
            host,
            self.maint
                .windows
                .start(host, minutes, reason, by, now_ms)?,
        );
        self.maint_save();
        let mut p = Fields::new();
        p.insert("host".into(), host.into());
        p.insert("minutes".into(), minutes.to_string());
        p.insert("until".into(), m.until.to_string());
        p.insert("by".into(), by.into());
        p.insert("reason".into(), m.reason.clone());
        let mut msg = format!("Maintenance of {host} started for {minutes} min by {by}");
        if !m.reason.is_empty() {
            msg.push_str(": ");
            msg.push_str(&m.reason);
        }
        self.maint_event(host, codes::MAINT_STARTED, msg, p, now_ms);
        Ok(m)
    }

    /// End the maintenance of `host` now; false when there was none.
    pub fn maintenance_end(&mut self, host: &str, by: &str, now_ms: i64) -> bool {
        self.maintenance_tick(now_ms);
        if self.maint.windows.end(host).is_none() {
            return false;
        }
        self.maint_save();
        let mut p = Fields::new();
        p.insert("host".into(), host.into());
        p.insert("reason".into(), "manual".into());
        p.insert("by".into(), by.into());
        let msg = format!("Maintenance of {host} ended by {by}");
        self.maint_event(host, codes::MAINT_ENDED, msg, p, now_ms);
        true
    }

    /// Remove the windows that ran out.
    pub(crate) fn maintenance_tick(&mut self, now_ms: i64) {
        let gone = self.maint.windows.expire(now_ms);
        if gone.is_empty() {
            return;
        }
        self.maint_save();
        for (host, _) in gone {
            let mut p = Fields::new();
            p.insert("host".into(), host.clone());
            p.insert("reason".into(), "expired".into());
            let msg = format!("Maintenance of {host} ended (time ran out)");
            self.maint_event(&host, codes::MAINT_ENDED, msg, p, now_ms);
        }
    }

    /// The host was removed from the hub.
    pub(crate) fn maintenance_forget(&mut self, host: &str) {
        if self.maint.windows.end(host).is_some() {
            self.maint_save();
        }
    }

    fn maint_event(&mut self, host: &str, code: &str, msg: String, p: Fields, now_ms: i64) {
        self.record_on(host, Category::Sys, Severity::Notice, code, msg, p, now_ms);
        if let Some(rec) = self.hosts.get(host) {
            let o = HostOut {
                inv: None,
                ..self.host_out(rec, now_ms)
            };
            self.publish("host", &o);
        }
    }

    /// `rec` as clients see it, with its maintenance window.
    pub(crate) fn host_out(&self, rec: &HostRec, now_ms: i64) -> HostOut {
        HostOut {
            maintenance: self
                .maint
                .windows
                .active(&rec.name, now_ms)
                .map(|w| out(&rec.name, w)),
            ..rec.out(now_ms)
        }
    }
}
