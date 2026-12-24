//! `/api/ui/hosts`: per-host display preferences (legend label and colour) kept on the hub so
//! they follow the user across devices and apply to every page, chart and legend.
//!
//! Shape (version 1): `{"version":1,"hosts":{"forge":{"label":"Server forge","color":"#7c5ce0"}}}`.
//! `color` is `#rrggbb` or a palette slot `s1`..`s5`; either field may be missing.
use crate::files::{read_optional, write_private};
use crate::routes::{App, json_response, text, unauthorized};
use axum::Extension;
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const HOSTS_FILE: &str = "ui-hosts.json";
pub const MAX_BODY: usize = 32 << 10;
const MAX_HOSTS: usize = 64;
const MAX_NAME: usize = 64;
const MAX_LABEL: usize = 40;

pub struct HostPrefsStore {
    path: Option<PathBuf>,
    cur: Mutex<Value>,
}

fn empty() -> Value {
    json!({"version": 1, "hosts": {}})
}

impl HostPrefsStore {
    pub fn memory() -> Self {
        Self {
            path: None,
            cur: Mutex::new(empty()),
        }
    }

    /// Load `<dir>/ui-hosts.json`; an invalid file is ignored (logged) and replaced on next save.
    pub fn open(dir: &Path) -> anyhow::Result<Self> {
        let path = dir.join(HOSTS_FILE);
        let cur = match read_optional(&path)? {
            None => empty(),
            Some(b) => serde_json::from_slice::<Value>(&b)
                .ok()
                .and_then(|v| validate(&v).ok())
                .unwrap_or_else(|| {
                    tracing::warn!("{}: invalid host preferences, ignored", path.display());
                    empty()
                }),
        };
        Ok(Self {
            path: Some(path),
            cur: Mutex::new(cur),
        })
    }

    pub fn get(&self) -> Value {
        self.cur.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn put(&self, doc: &Value) -> Result<Value, PutError> {
        let v = validate(doc).map_err(PutError::Invalid)?;
        let mut cur = self.cur.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = &self.path {
            let mut body = serde_json::to_vec_pretty(&v).map_err(|e| PutError::Io(e.into()))?;
            body.push(b'\n');
            write_private(p, &body).map_err(|e| PutError::Io(e.into()))?;
        }
        *cur = v.clone();
        Ok(v)
    }
}

#[derive(Debug)]
pub enum PutError {
    Invalid(String),
    Io(anyhow::Error),
}

fn valid_color(c: &str) -> bool {
    matches!(c, "s1" | "s2" | "s3" | "s4" | "s5")
        || (c.len() == 7 && c.starts_with('#') && c[1..].bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Normalised form: known fields only, label trimmed, colour lower-cased; empty entries dropped.
pub fn validate(doc: &Value) -> Result<Value, String> {
    let m = doc.as_object().ok_or("must be an object")?;
    if m.get("version").and_then(Value::as_u64) != Some(1) {
        return Err("version must be 1".into());
    }
    let hosts = m
        .get("hosts")
        .and_then(Value::as_object)
        .ok_or("hosts must be an object")?;
    if hosts.len() > MAX_HOSTS {
        return Err(format!("at most {MAX_HOSTS} hosts"));
    }
    let mut out = Map::new();
    for (name, p) in hosts {
        if name.is_empty() || name.len() > MAX_NAME || name.chars().any(char::is_control) {
            return Err("bad host name".into());
        }
        let p = p.as_object().ok_or("host entry must be an object")?;
        let mut o = Map::new();
        if let Some(l) = p.get("label").filter(|v| !v.is_null()) {
            let l = l.as_str().ok_or("label must be a string")?.trim();
            if l.chars().count() > MAX_LABEL || l.chars().any(char::is_control) {
                return Err("bad label".into());
            }
            if !l.is_empty() {
                o.insert("label".into(), json!(l));
            }
        }
        if let Some(c) = p.get("color").filter(|v| !v.is_null()) {
            let c = c
                .as_str()
                .ok_or("color must be a string")?
                .to_ascii_lowercase();
            if !c.is_empty() {
                if !valid_color(&c) {
                    return Err("color must be #rrggbb or s1..s5".into());
                }
                o.insert("color".into(), json!(c));
            }
        }
        if !o.is_empty() {
            out.insert(name.clone(), Value::Object(o));
        }
    }
    Ok(json!({"version": 1, "hosts": out}))
}

pub(crate) fn routes() -> Router<App> {
    Router::new().route("/api/ui/hosts", get(view).put(update))
}

async fn view(
    State(a): State<App>,
    h: HeaderMap,
    store: Option<Extension<Arc<HostPrefsStore>>>,
) -> Response {
    if !a.session_ok(&h) {
        return unauthorized();
    }
    let Some(Extension(s)) = store else {
        return text(StatusCode::NOT_FOUND, "host preferences disabled");
    };
    json_response(&s.get())
}

async fn update(
    State(a): State<App>,
    h: HeaderMap,
    store: Option<Extension<Arc<HostPrefsStore>>>,
    body: Body,
) -> Response {
    if !a.admin_ok(&h) {
        return unauthorized();
    }
    let Some(Extension(s)) = store else {
        return text(StatusCode::NOT_FOUND, "host preferences disabled");
    };
    let Ok(bytes) = axum::body::to_bytes(body, MAX_BODY).await else {
        return text(StatusCode::PAYLOAD_TOO_LARGE, "too large");
    };
    let Ok(doc) = serde_json::from_slice::<Value>(&bytes) else {
        return text(StatusCode::BAD_REQUEST, "bad json");
    };
    match tokio::task::spawn_blocking(move || s.put(&doc)).await {
        Ok(Ok(v)) => json_response(&v),
        Ok(Err(PutError::Invalid(e))) => {
            (StatusCode::BAD_REQUEST, format!("{e}\n")).into_response()
        }
        Ok(Err(PutError::Io(e))) => crate::routes::server_error("save host preferences", &e),
        Err(_) => text(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises_and_drops_empty_entries() {
        let v = validate(&json!({"version":1,"hosts":{
            "a":{"label":"  Server A  ","color":"#7C5CE0","x":1},
            "b":{"label":"","color":""},
            "c":{"color":"s3"}}}))
        .unwrap();
        assert_eq!(
            v["hosts"]["a"],
            json!({"label":"Server A","color":"#7c5ce0"})
        );
        assert!(v["hosts"].get("b").is_none());
        assert_eq!(v["hosts"]["c"]["color"], "s3");
    }

    #[test]
    fn rejects_bad_input() {
        for bad in [
            json!([]),
            json!({"version":2,"hosts":{}}),
            json!({"version":1,"hosts":{"a":{"color":"red"}}}),
            json!({"version":1,"hosts":{"a":{"color":"#12345"}}}),
            json!({"version":1,"hosts":{"a":{"label":"x\ny"}}}),
            json!({"version":1,"hosts":{"":{"label":"x"}}}),
            json!({"version":1,"hosts":{"a":{"label":"x".repeat(41)}}}),
        ] {
            assert!(validate(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn file_round_trip_and_bad_file_ignored() {
        let d = tempfile::tempdir().unwrap();
        let s = HostPrefsStore::open(d.path()).unwrap();
        s.put(&json!({"version":1,"hosts":{"a":{"label":"A"}}}))
            .unwrap();
        assert_eq!(
            HostPrefsStore::open(d.path()).unwrap().get()["hosts"]["a"]["label"],
            "A"
        );
        std::fs::write(d.path().join(HOSTS_FILE), b"{nope").unwrap();
        assert_eq!(HostPrefsStore::open(d.path()).unwrap().get(), empty());
    }
}
