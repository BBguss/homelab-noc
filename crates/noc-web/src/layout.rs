//! `/api/ui/layout`: the Overview dashboard layout (widgets, order, sizes, settings), stored on
//! the hub so it follows the user across devices.
//!
//! The document is versioned and validated here only structurally: widget types are owned by the
//! web UI, so an unknown type is kept as is (a newer UI may know it). Shape (version 1):
//! `{"version":1,"widgets":[{"id":"w1","type":"status","w":12,"h":1,"settings":{...}}]}`.
use crate::files::{read_optional, write_private};
use crate::routes::{App, json_response, text, unauthorized};
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// File name in the hub data dir.
pub const LAYOUT_FILE: &str = "ui-layout.json";
/// Newest layout schema version this hub accepts.
pub const LAYOUT_VERSION: u64 = 1;
/// Request body limit for PUT.
pub const MAX_BODY: usize = 32 << 10;
pub const MAX_WIDGETS: usize = 48;
const MAX_ID: usize = 40;
const MAX_COLS: u64 = 12;
const MAX_H: u64 = 4;
const MAX_DEPTH: usize = 4;

/// The stored layout (None until someone saves one: the UI then shows its default).
pub struct LayoutStore {
    path: Option<PathBuf>,
    cur: Mutex<Option<Value>>,
}

impl LayoutStore {
    /// In-memory store (tests, hubs without a data dir).
    pub fn memory() -> LayoutStore {
        LayoutStore {
            path: None,
            cur: Mutex::new(None),
        }
    }

    /// Load `<dir>/ui-layout.json`. A file that no longer validates is ignored (logged), so a bad
    /// file can never break the dashboard; the next save replaces it.
    pub fn open(dir: &Path) -> anyhow::Result<LayoutStore> {
        let path = dir.join(LAYOUT_FILE);
        let cur = match read_optional(&path)? {
            None => None,
            Some(b) => match serde_json::from_slice::<Value>(&b)
                .ok()
                .and_then(|raw| Some((validate(&raw).ok()?, raw)))
            {
                Some((mut v, raw)) => {
                    if let (Value::Object(m), Some(t)) = (&mut v, raw.get("updatedMs")) {
                        m.insert("updatedMs".into(), t.clone());
                    }
                    Some(v)
                }
                None => {
                    tracing::warn!("{}: invalid layout, ignored", path.display());
                    None
                }
            },
        };
        Ok(LayoutStore {
            path: Some(path),
            cur: Mutex::new(cur),
        })
    }

    pub fn get(&self) -> Option<Value> {
        self.cur.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Validate, write atomically (0600) and keep `doc`. Returns the stored document.
    pub fn put(&self, doc: &Value, now_ms: i64) -> Result<Value, PutError> {
        let mut v = validate(doc).map_err(PutError::Invalid)?;
        if let Value::Object(m) = &mut v {
            m.insert("updatedMs".into(), json!(now_ms));
        }
        let mut cur = self.cur.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = &self.path {
            let mut body = serde_json::to_vec_pretty(&v).map_err(|e| PutError::Io(e.into()))?;
            body.push(b'\n');
            write_private(p, &body).map_err(|e| PutError::Io(e.into()))?;
        }
        *cur = Some(v.clone());
        Ok(v)
    }
}

#[derive(Debug)]
pub enum PutError {
    Invalid(String),
    Io(anyhow::Error),
}

fn valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ID
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.')
}

fn depth(v: &Value) -> usize {
    match v {
        Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        Value::Object(m) => 1 + m.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

fn uint(m: &Map<String, Value>, k: &str, lo: u64, hi: u64) -> Result<Option<u64>, String> {
    match m.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => match v.as_u64() {
            Some(n) if (lo..=hi).contains(&n) => Ok(Some(n)),
            _ => Err(format!("{k} must be an integer {lo}..{hi}")),
        },
    }
}

/// Check the document and return its normalised form (known fields only, `updatedMs` dropped).
pub fn validate(doc: &Value) -> Result<Value, String> {
    let m = doc.as_object().ok_or("layout must be an object")?;
    let version = uint(m, "version", 1, LAYOUT_VERSION)?.ok_or("version missing")?;
    let ws = m
        .get("widgets")
        .and_then(Value::as_array)
        .ok_or("widgets must be an array")?;
    if ws.len() > MAX_WIDGETS {
        return Err(format!("at most {MAX_WIDGETS} widgets"));
    }
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(ws.len());
    for (i, w) in ws.iter().enumerate() {
        let w = w
            .as_object()
            .ok_or_else(|| format!("widget {i} must be an object"))?;
        let id = w.get("id").and_then(Value::as_str).unwrap_or("");
        if !valid_ident(id) {
            return Err(format!("widget {i}: bad id"));
        }
        if !seen.insert(id.to_string()) {
            return Err(format!("widget {i}: duplicate id"));
        }
        let ty = w.get("type").and_then(Value::as_str).unwrap_or("");
        if !valid_ident(ty) {
            return Err(format!("widget {i}: bad type"));
        }
        let cols = uint(w, "w", 1, MAX_COLS)
            .map_err(|e| format!("widget {i}: {e}"))?
            .ok_or_else(|| format!("widget {i}: w missing"))?;
        let h = uint(w, "h", 1, MAX_H).map_err(|e| format!("widget {i}: {e}"))?;
        let settings = match w.get("settings") {
            None | Some(Value::Null) => Value::Object(Map::new()),
            Some(s @ Value::Object(_)) if depth(s) <= MAX_DEPTH => s.clone(),
            Some(_) => return Err(format!("widget {i}: settings must be a shallow object")),
        };
        let mut o = Map::new();
        o.insert("id".into(), json!(id));
        o.insert("type".into(), json!(ty));
        o.insert("w".into(), json!(cols));
        if let Some(h) = h {
            o.insert("h".into(), json!(h));
        }
        o.insert("settings".into(), settings);
        out.push(Value::Object(o));
    }
    Ok(json!({ "version": version, "widgets": out }))
}

pub(crate) fn routes() -> Router<App> {
    Router::new().route("/api/ui/layout", get(view).put(update))
}

async fn view(State(a): State<App>, h: HeaderMap) -> Response {
    if !a.session_ok(&h) {
        return unauthorized();
    }
    let Some(s) = a.layout.clone() else {
        return text(StatusCode::NOT_FOUND, "layout storage disabled");
    };
    json_response(&json!({ "layout": s.get() }))
}

async fn update(State(a): State<App>, h: HeaderMap, body: Body) -> Response {
    if !a.admin_ok(&h) {
        return unauthorized();
    }
    let Some(s) = a.layout.clone() else {
        return text(StatusCode::NOT_FOUND, "layout storage disabled");
    };
    let Ok(bytes) = axum::body::to_bytes(body, MAX_BODY).await else {
        return text(StatusCode::PAYLOAD_TOO_LARGE, "too large");
    };
    let Ok(doc) = serde_json::from_slice::<Value>(&bytes) else {
        return text(StatusCode::BAD_REQUEST, "bad json");
    };
    let now = a.now_ms();
    match tokio::task::spawn_blocking(move || s.put(&doc, now)).await {
        Ok(Ok(v)) => {
            tracing::info!("dashboard layout saved");
            json_response(&json!({ "layout": v }))
        }
        Ok(Err(PutError::Invalid(e))) => {
            (StatusCode::BAD_REQUEST, format!("{e}\n")).into_response()
        }
        Ok(Err(PutError::Io(e))) => crate::routes::server_error("save layout", &e),
        Err(_) => text(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc() -> Value {
        json!({"version":1,"widgets":[
            {"id":"w1","type":"status","w":12},
            {"id":"w2","type":"from-the-future","w":4,"h":2,"settings":{"host":"a","x":[1,2]},"junk":true}
        ]})
    }

    #[test]
    fn keeps_unknown_types_and_drops_unknown_fields() {
        let v = validate(&doc()).unwrap();
        assert_eq!(v["widgets"][1]["type"], "from-the-future");
        assert_eq!(v["widgets"][1]["settings"]["x"][1], 2);
        assert!(v["widgets"][1].get("junk").is_none());
        assert_eq!(v["widgets"][0]["settings"], json!({}));
    }

    #[test]
    fn rejects_bad_documents() {
        let bad = [
            json!([]),
            json!({"version":2,"widgets":[]}),
            json!({"version":1}),
            json!({"version":1,"widgets":[{"id":"a b","type":"x","w":1}]}),
            json!({"version":1,"widgets":[{"id":"a","type":"x","w":13}]}),
            json!({"version":1,"widgets":[{"id":"a","type":"x","w":0}]}),
            json!({"version":1,"widgets":[{"id":"a","type":"x","w":2,"h":9}]}),
            json!({"version":1,"widgets":[{"id":"a","type":"x","w":2},{"id":"a","type":"y","w":2}]}),
            json!({"version":1,"widgets":[{"id":"a","type":"x","w":2,"settings":"s"}]}),
            json!({"version":1,"widgets":[{"id":"a","type":"x","w":2,"settings":{"a":{"b":{"c":{"d":{}}}}}}]}),
        ];
        for b in bad {
            assert!(validate(&b).is_err(), "{b}");
        }
        let many: Vec<Value> = (0..=MAX_WIDGETS)
            .map(|i| json!({"id": format!("w{i}"), "type":"x","w":1}))
            .collect();
        assert!(validate(&json!({"version":1,"widgets":many})).is_err());
    }

    #[test]
    fn file_round_trip_and_bad_file_ignored() {
        let d = tempfile::tempdir().unwrap();
        let s = LayoutStore::open(d.path()).unwrap();
        assert!(s.get().is_none());
        let v = s.put(&doc(), 42).unwrap();
        assert_eq!(v["updatedMs"], 42);
        let again = LayoutStore::open(d.path()).unwrap();
        assert_eq!(
            again.get().unwrap()["widgets"][1]["type"],
            "from-the-future"
        );
        std::fs::write(d.path().join(LAYOUT_FILE), b"{nope").unwrap();
        assert!(LayoutStore::open(d.path()).unwrap().get().is_none());
    }
}
