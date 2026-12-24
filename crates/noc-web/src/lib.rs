//! HTTP adapter: allowlist guard, ingest, sign-in (password/PIN, server-side sessions),
//! snapshot/events/SSE, embedded web UI (`web/`).
pub mod actions;
pub mod agents;
mod alertack;
mod assets;
pub mod auth;
mod authapi;
mod files;
mod guard;
pub mod hostprefs;
mod insights;
mod install;
pub mod layout;
mod maint;
mod notify;
mod routes;
mod site;
mod smarthist;
mod sse;
pub mod temphist;
mod update;

pub use routes::{router, router_all, router_full, router_with_notify};
pub use sse::SseBus;

use std::sync::Arc;
use std::time::Duration;

/// Web adapter configuration. `agent_token` is a secret: never log it.
pub struct WebConfig {
    pub allow: Vec<ipnet::IpNet>,
    /// Shared agent token (any host name); per-host tokens live in `agents`.
    pub agent_token: String,
    pub agents: Arc<agents::Registry>,
    /// The hub's own executable, served as the agent for the hub's platform
    /// (`/dl/noc-linux-amd64` on a Linux x86-64 hub) when `dl_dir` has no such file.
    pub agent_binary: Option<std::path::PathBuf>,
    /// Folder with agent downloads served at `/dl/noc-<os>-<arch>` (`noc-darwin-arm64`,
    /// `noc-windows-amd64.exe`, ...). A missing file is a 404 and the Access page hides that OS.
    pub dl_dir: Option<std::path::PathBuf>,
    /// Folder with public pages (`index.html`, ...) for visitors who are not signed in. Without
    /// it, `/` leads to the sign-in page.
    pub site_dir: Option<std::path::PathBuf>,
    /// Admin credentials, sessions and lockout.
    pub auth: Arc<auth::Auth>,
    /// Delay before answering a refused agent enrollment, and each failed sign-in while the
    /// global sign-in backoff is on (1 s in production).
    pub login_fail_delay: Duration,
    /// Host-action job queue (see `actions`).
    pub actions: Arc<actions::Actions>,
}
