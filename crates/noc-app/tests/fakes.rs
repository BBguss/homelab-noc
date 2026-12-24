#![allow(dead_code)]
use noc_app::{AlertStore, Bus, DayReader, EventLog, Hub, HubConfig};
use noc_domain::alert::SavedAlert;
use noc_domain::event::Event;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
pub struct MemLog {
    pub all: Arc<Mutex<Vec<Event>>>,
    pub days: Arc<Mutex<BTreeMap<String, Vec<Event>>>>,
    pub pruned: Arc<Mutex<Vec<String>>>,
}

impl DayReader for MemLog {
    fn read_day(&self, day: &str) -> anyhow::Result<Vec<Event>> {
        Ok(self
            .days
            .lock()
            .unwrap()
            .get(day)
            .cloned()
            .unwrap_or_default())
    }
}

impl EventLog for MemLog {
    fn day_reader(&self) -> Arc<dyn DayReader> {
        Arc::new(self.clone())
    }
    fn append(&mut self, ev: &Event, day: &str) -> anyhow::Result<()> {
        self.all.lock().unwrap().push(ev.clone());
        self.days
            .lock()
            .unwrap()
            .entry(day.to_string())
            .or_default()
            .push(ev.clone());
        Ok(())
    }
    fn load_days(&self, days: &[String]) -> anyhow::Result<Vec<Event>> {
        let m = self.days.lock().unwrap();
        Ok(days
            .iter()
            .flat_map(|d| m.get(d).cloned().unwrap_or_default())
            .collect())
    }
    fn read_day(&self, day: &str) -> anyhow::Result<Vec<Event>> {
        Ok(self
            .days
            .lock()
            .unwrap()
            .get(day)
            .cloned()
            .unwrap_or_default())
    }
    fn prune_before(&self, cut_day: &str) -> anyhow::Result<usize> {
        self.pruned.lock().unwrap().push(cut_day.to_string());
        Ok(0)
    }
}

#[derive(Clone, Default)]
pub struct MemAlerts {
    pub saved: Arc<Mutex<Vec<SavedAlert>>>,
    pub saves: Arc<Mutex<usize>>,
}

impl AlertStore for MemAlerts {
    fn save(&self, alerts: &[SavedAlert]) -> anyhow::Result<()> {
        *self.saved.lock().unwrap() = alerts.to_vec();
        *self.saves.lock().unwrap() += 1;
        Ok(())
    }
    fn load(&self) -> anyhow::Result<Vec<SavedAlert>> {
        Ok(self.saved.lock().unwrap().clone())
    }
}

#[derive(Default)]
pub struct RecBus {
    pub msgs: Mutex<Vec<(&'static str, String)>>,
}

impl Bus for RecBus {
    fn publish(&self, kind: &'static str, json: String) {
        self.msgs.lock().unwrap().push((kind, json));
    }
}

impl RecBus {
    pub fn kinds(&self) -> Vec<&'static str> {
        self.msgs.lock().unwrap().iter().map(|m| m.0).collect()
    }
    pub fn count(&self, k: &str) -> usize {
        self.kinds().iter().filter(|x| **x == k).count()
    }
    pub fn clear(&self) {
        self.msgs.lock().unwrap().clear();
    }
}

pub struct Rig {
    pub hub: Hub,
    pub log: MemLog,
    pub alerts: MemAlerts,
    pub bus: Arc<RecBus>,
}

pub fn cfg() -> HubConfig {
    HubConfig {
        ignore_units: Default::default(),
        tz: jiff::tz::TimeZone::get("Asia/Jakarta").unwrap(),
        hostname: "hubhost".into(),
        version: "9.9".into(),
        ..Default::default()
    }
}

pub fn rig_with(log: MemLog, alerts: MemAlerts) -> Rig {
    let bus = Arc::new(RecBus::default());
    let hub = Hub::new(
        cfg(),
        Box::new(log.clone()),
        Box::new(alerts.clone()),
        bus.clone(),
    );
    Rig {
        hub,
        log,
        alerts,
        bus,
    }
}

pub fn rig() -> Rig {
    rig_with(MemLog::default(), MemAlerts::default())
}

#[derive(Clone, Default)]
pub struct MemHosts {
    pub saved: Arc<Mutex<noc_app::Known>>,
    pub saves: Arc<Mutex<usize>>,
}

impl noc_app::HostStore for MemHosts {
    fn save(&self, known: &noc_app::Known) -> anyhow::Result<()> {
        *self.saved.lock().unwrap() = known.clone();
        *self.saves.lock().unwrap() += 1;
        Ok(())
    }
    fn load(&self) -> anyhow::Result<noc_app::Known> {
        Ok(self.saved.lock().unwrap().clone())
    }
}
