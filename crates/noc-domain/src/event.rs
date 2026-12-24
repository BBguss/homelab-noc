use crate::severity::{Category, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub type Fields = BTreeMap<String, String>;

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
pub struct Event {
    #[serde(default)]
    pub id: String,
    pub ts: i64,
    #[serde(default)]
    pub last: i64,
    #[serde(default)]
    pub count: u32,
    #[serde(default)]
    pub host: String,
    pub cat: Category,
    pub sev: Severity,
    pub msg: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: Fields,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: Fields,
}

impl Event {
    pub fn set_field(&mut self, k: impl Into<String>, v: impl Into<String>) {
        self.fields.insert(k.into(), v.into());
    }
}
