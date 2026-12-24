//! Agent updates on the hub: which build every host runs, whether it can be updated from the
//! dashboard, and `POST /api/agents/update`.
//!
//! The hub only offers files and queues a job. Whether a build may run is decided by the agent
//! against a key on its own disk; what the hub checks here is for a clear answer up front.
use crate::agents::BuildStatus;
use crate::routes::{App, json_response, unauthorized};
use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::post;
use noc_domain::action::{Action, HostCtx, Msg, Plan};
use noc_proto::release::{MAX_SIG_FILE, Manifest, binary_name, sig_name};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;

pub(crate) fn routes() -> Router<App> {
    Router::new().route("/api/agents/update", post(update))
}

#[derive(Serialize, Debug, Clone)]
pub struct HostBuild {
    pub host: String,
    #[serde(flatten)]
    pub build: BuildStatus,
}

/// Compared with the hub: they are released together.
fn status(build: &str, built: i64, hub: (&str, i64)) -> &'static str {
    if build.is_empty() || hub.0.is_empty() {
        "unknown"
    } else if build == hub.0 || built >= hub.1 {
        "current"
    } else {
        "old"
    }
}

/// The signed release for a platform: `Err` says what is missing.
fn release(dir: Option<&Path>, own: Option<&Path>, os: &str, arch: &str) -> Result<Manifest, Msg> {
    let (bin, sig) = (binary_name(os, arch), sig_name(os, arch));
    let none = |what: &str| {
        Msg::new(
            "no_release",
            format!(
                "The hub has no {what}: sign the release and copy it to the hub's download folder"
            ),
        )
        .with("file", what)
    };
    let find = |n: &str| crate::install::resolve(dir, own, n);
    let path = find(&bin).ok_or_else(|| none(&bin))?;
    let sig_path = find(&sig).ok_or_else(|| none(&sig))?;
    let small = |p: &Path| std::fs::metadata(p).is_ok_and(|m| m.len() <= MAX_SIG_FILE as u64);
    let m = Some(&sig_path)
        .filter(|p| small(p))
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| Manifest::parse(&t).ok())
        .map(|(m, _)| m)
        .filter(|m| m.os == os && m.arch == arch)
        .ok_or_else(|| {
            Msg::new(
                "bad_release",
                format!("{sig} on the hub is not valid: sign the release again"),
            )
            .with("file", &sig)
        })?;
    if std::fs::metadata(&path).map(|f| f.len()).ok() != Some(m.size) {
        return Err(Msg::new(
            "bad_release",
            format!("{bin} and {sig} on the hub do not belong together: copy both again"),
        )
        .with("file", &bin));
    }
    Ok(m)
}

/// The build to install on the host with context `ctx`, or why there is none.
fn offer(
    ctx: Option<&HostCtx>,
    release: impl Fn(&str, &str) -> Result<Manifest, Msg>,
) -> Result<Manifest, Msg> {
    let ctx =
        ctx.ok_or_else(|| Msg::new("not_connected", "The agent on this host is not connected"))?;
    let u = ctx.update.as_ref().ok_or_else(|| {
        Msg::new(
            "agent_too_old",
            "This agent cannot update itself yet: run the installer from the Access page once",
        )
    })?;
    if !u.ready {
        return Err(u.reason.clone().unwrap_or_else(|| {
            Msg::new(
                "not_enabled",
                "Updates from the dashboard are off on this host",
            )
        }));
    }
    let m = release(&u.os, &u.arch)?;
    if !u.keys.contains(&m.key) {
        return Err(Msg::new(
            "wrong_key",
            "The release on the hub is signed with a key this host does not trust",
        )
        .with("key", &m.key));
    }
    if m.build == u.build || m.built <= u.built {
        return Err(Msg::new(
            "up_to_date",
            format!("The hub has nothing newer than build {}", u.build),
        )
        .with("build", &u.build));
    }
    Ok(m)
}

/// Build status of every host the hub knows.
pub(crate) async fn host_builds(a: &App) -> Vec<HostBuild> {
    let now = a.now_ms();
    let (hosts, hub) = {
        let h = a.hub();
        let hosts: Vec<(String, String, i64)> = h
            .host_states()
            .map(|(n, s)| {
                let (b, t) =
                    s.map_or_else(Default::default, |s| (s.agent_build.clone(), s.agent_built));
                (n.to_string(), b, t)
            })
            .collect();
        let (b, t) = h.build();
        (hosts, (b.to_string(), t))
    };
    let ctxs: HashMap<String, HostCtx> = hosts
        .iter()
        .filter_map(|(n, ..)| Some((n.clone(), a.cfg.actions.ctx(n, now)?)))
        .collect();
    let (dir, own) = (a.cfg.dl_dir.clone(), a.cfg.agent_binary.clone());
    tokio::task::spawn_blocking(move || {
        hosts
            .into_iter()
            .map(|(host, build, built)| {
                let o = offer(ctxs.get(&host), |os, arch| {
                    release(dir.as_deref(), own.as_deref(), os, arch)
                });
                let status = status(&build, built, (&hub.0, hub.1));
                let (update_to, update_reason) = match o {
                    Ok(m) => (Some(m.build), None),
                    Err(e) => (None, Some(e)),
                };
                HostBuild {
                    host,
                    build: BuildStatus {
                        build,
                        built,
                        status,
                        can_update: update_to.is_some(),
                        update_reason,
                        update_to,
                    },
                }
            })
            .collect()
    })
    .await
    .unwrap_or_default()
}

/// `{"error":{"code":"UPPER_SNAKE","message":"..."}}`
fn api_err(code: StatusCode, m: &Msg) -> Response {
    let mut r = json_response(&serde_json::json!({
        "error": { "code": m.code.to_uppercase(), "message": m.msg, "params": m.params }
    }));
    *r.status_mut() = code;
    r
}

#[derive(Deserialize)]
struct UpdateBody {
    host: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    pin: Option<String>,
}

/// POST /api/agents/update `{host, password?|pin?}` → `{job}`. Same gate as an action run:
/// admin, CSRF header, and the password or PIN unless re-entered in the last 10 minutes (that
/// answer is the one `/api/actions/run` gives).
async fn update(
    State(a): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    body: Body,
) -> Response {
    let Some(sid) = a.admin(&h) else {
        return unauthorized();
    };
    let peer = SocketAddr::new(peer.ip().to_canonical(), peer.port());
    let b: UpdateBody = match axum::body::to_bytes(body, 4096)
        .await
        .map_err(|e| e.to_string())
        .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
    {
        Ok(b) => b,
        Err(e) => return api_err(StatusCode::BAD_REQUEST, &Msg::new("bad_request", e)),
    };
    crate::actions::expire(&a);
    let ctx = a.cfg.actions.ctx(&b.host, a.now_ms());
    let (dir, own) = (a.cfg.dl_dir.clone(), a.cfg.agent_binary.clone());
    let found = tokio::task::spawn_blocking(move || {
        offer(ctx.as_ref(), |os, arch| {
            release(dir.as_deref(), own.as_deref(), os, arch)
        })
    })
    .await
    .unwrap_or_else(|e| Err(Msg::new("internal", e.to_string())));
    let m = match found {
        Ok(m) => m,
        Err(e) => return api_err(StatusCode::CONFLICT, &e),
    };
    if !a.cfg.actions.unlocked(&sid, a.now_ms()) {
        if let Err(r) = crate::authapi::reauth_any(&a, peer, b.password, b.pin).await {
            return *r;
        }
        a.cfg.actions.unlock(&sid, a.now_ms());
    }
    let action = Action::AgentUpdate {
        build: m.build.clone(),
        built: m.built,
    };
    if a.cfg.actions.open_job(&b.host, action.kind()).is_some() {
        return api_err(
            StatusCode::CONFLICT,
            &Msg::new(
                "update_running",
                "An update is already running on this host",
            ),
        );
    }
    let plan = Plan {
        summary: action.summary(),
        fingerprint: m.build,
        ..Default::default()
    };
    let j = crate::actions::queue(&a, &sid, peer, &b.host, action, plan);
    json_response(&serde_json::json!({ "job": j }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use noc_domain::action::UpdateCtx;

    fn m(built: i64) -> Manifest {
        Manifest {
            build: format!("b{built}"),
            built,
            key: "k".into(),
            ..Default::default()
        }
    }

    #[test]
    fn status_against_the_hub() {
        assert_eq!(status("", 0, ("h", 5)), "unknown");
        assert_eq!(status("a", 4, ("", 0)), "unknown");
        assert_eq!(status("h", 5, ("h", 5)), "current");
        assert_eq!(status("a", 4, ("h", 5)), "old");
        assert_eq!(status("a", 6, ("h", 5)), "current", "newer than the hub");
    }

    #[test]
    fn offer_explains_every_no() {
        let code = |c: Option<&HostCtx>, built: i64| {
            offer(c, |_, _| Ok(m(built))).map_or_else(|e| e.code, |m| m.build)
        };
        assert_eq!(code(None, 9), "not_connected");
        let mut c = HostCtx::default();
        assert_eq!(code(Some(&c), 9), "agent_too_old");
        c.update = Some(UpdateCtx {
            reason: Some(Msg::new("no_key", "x")),
            ..Default::default()
        });
        assert_eq!(code(Some(&c), 9), "no_key");
        let u = UpdateCtx {
            ready: true,
            build: "b5".into(),
            built: 5,
            keys: vec!["other".into()],
            ..Default::default()
        };
        c.update = Some(u.clone());
        assert_eq!(code(Some(&c), 9), "wrong_key");
        c.update = Some(UpdateCtx {
            keys: vec!["k".into()],
            ..u
        });
        assert_eq!(code(Some(&c), 5), "up_to_date");
        assert_eq!(code(Some(&c), 4), "up_to_date");
        assert_eq!(code(Some(&c), 9), "b9");
    }
}
