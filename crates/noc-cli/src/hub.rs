//! The hub: store + app + web wired together, plus the dashboard sign-in CLI helpers.
use crate::{buildinfo, hostname, now_ms, read_secret};
use anyhow::{Context, bail};
use ipnet::IpNet;
use jiff::tz::TimeZone;
use noc_app::{Bus, Hub, HubConfig};
use noc_store_jsonl::{JsonAlertStore, JsonCapacityStore, JsonlEventLog};
use noc_web::{SseBus, WebConfig};
use std::collections::BTreeSet;
use std::future::IntoFuture;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Who may reach the hub when `--allow` is not given: loopback, RFC 1918, link-local, ULA
/// (Tailscale's IPv6 range is in it) and 100.64.0.0/10 (Tailscale, carrier NAT).
pub(crate) const DEFAULT_ALLOW: &str = "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,100.64.0.0/10,fc00::/7,fe80::/10";

/// Like `read_secret`, but a missing file is `None`.
fn read_optional_secret(path: &Path) -> anyhow::Result<Option<String>> {
    if !path.exists() {
        return Ok(None);
    }
    read_secret(path).map(Some)
}

/// `chown` files written by a root CLI to the data dir's owner, so the hub user can read them.
fn match_dir_owner(dir: &Path, file: &Path) {
    use std::os::unix::fs::MetadataExt;
    let (Ok(d), Ok(f)) = (std::fs::metadata(dir), std::fs::metadata(file)) else {
        return;
    };
    if (d.uid(), d.gid()) != (f.uid(), f.gid())
        && let Err(e) = std::os::unix::fs::chown(file, Some(d.uid()), Some(d.gid()))
    {
        eprintln!("warning: chown {}: {}", file.display(), e.kind());
    }
}

pub(crate) fn reset_password(data: &Path) -> anyhow::Result<()> {
    if !data.is_dir() {
        bail!("data dir {} does not exist", data.display());
    }
    let code = noc_web::auth::reset(data)?;
    match_dir_owner(data, &data.join(noc_web::auth::SETUP_CODE_FILE));
    println!("Dashboard sign-in reset: password, PIN and all sessions are gone.");
    println!("setup code: {code}");
    println!(
        "Restart the hub (e.g. systemctl restart noc-hub), open /login and set a new password."
    );
    Ok(())
}

pub(crate) fn setup_code(data: &Path) -> anyhow::Result<()> {
    use noc_web::auth::SetupStatus;
    match noc_web::auth::setup_status(data)? {
        SetupStatus::Code(c) => {
            println!("{c}");
            Ok(())
        }
        SetupStatus::Configured => {
            bail!("the hub is already set up (forgot the password? run: noc reset-password)")
        }
        SetupStatus::NoCode => bail!(
            "no setup code in {} yet: start the hub first",
            data.display()
        ),
    }
}

/// `:PORT` binds `[::]:PORT`.
fn listen_addr(s: &str) -> String {
    match s.strip_prefix(':') {
        Some(port) => format!("[::]:{port}"),
        None => s.to_string(),
    }
}

fn parse_allow(csv: &str) -> anyhow::Result<Vec<IpNet>> {
    csv.split(',')
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(|c| {
            c.parse::<IpNet>().map_err(|e| {
                anyhow::anyhow!("--allow: bad CIDR {c:?}: {e} (example: 192.168.1.0/24)")
            })
        })
        .collect()
}

fn csv_set(csv: &str) -> BTreeSet<String> {
    csv.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// The hub's bus: SSE fan-out plus alert transitions to the notifier.
struct HubBus {
    sse: Arc<SseBus>,
    notify: Arc<noc_notify::Notifier>,
}

impl Bus for HubBus {
    fn publish(&self, kind: &'static str, json: String) {
        if kind == "event" {
            self.notify.feed_json(&json);
        }
        self.sse.publish(kind, json);
    }
}

pub(crate) struct HubArgs {
    pub listen: String,
    pub data: PathBuf,
    pub agent_token_file: PathBuf,
    pub login_key_file: PathBuf,
    pub allow: String,
    pub ignore_units: String,
    /// Agent downloads (`noc-<os>-<arch>`); default `<data>/dl`.
    pub dl_dir: Option<PathBuf>,
    /// Public pages; default `<data>/site`.
    pub site_dir: Option<PathBuf>,
    pub heartbeat_url: Option<String>,
}

pub(crate) async fn run_hub(a: HubArgs) -> anyhow::Result<()> {
    // Empty = no shared token; the web layer then accepts per-host tokens only.
    let agent_token = read_optional_secret(&a.agent_token_file)?.unwrap_or_default();
    if agent_token.is_empty() {
        tracing::warn!(
            "no shared agent token ({} does not exist): only hosts with their own token can report; add hosts on the Access page",
            a.agent_token_file.display()
        );
    }
    let login_key = read_optional_secret(&a.login_key_file)?;
    let allow = parse_allow(&a.allow)?;
    if a.allow == DEFAULT_ALLOW {
        tracing::info!(
            "open to this machine and private networks ({DEFAULT_ALLOW}); narrow it with --allow"
        );
    } else {
        tracing::info!("open to {}", a.allow);
    }
    let build = buildinfo::own();

    let bus = Arc::new(SseBus::new());
    let tz = TimeZone::system();
    let notify = noc_notify::Notifier::open(
        &a.data,
        tz.clone(),
        Arc::new(now_ms),
        noc_notify::Options::default(),
    );
    let log = JsonlEventLog::new(a.data.clone()).with_context(|| {
        format!(
            "data folder {}: create it and make this user its owner, or pass --data",
            a.data.display()
        )
    })?;
    let store = JsonAlertStore::new(a.data.clone());
    let cfg = HubConfig {
        ignore_units: csv_set(&a.ignore_units),
        tz,
        hostname: hostname(),
        version: build.version.clone(),
        build: build.build.clone(),
        built: build.built,
    };
    let hub = Arc::new(Mutex::new(Hub::new(
        cfg,
        Box::new(log),
        Box::new(store),
        Arc::new(HubBus {
            sse: bus.clone(),
            notify: notify.clone(),
        }),
    )));
    hub.lock()
        .unwrap_or_else(|e| e.into_inner())
        .set_capacity_store(Box::new(JsonCapacityStore::new(a.data.clone())));
    hub.lock()
        .unwrap_or_else(|e| e.into_inner())
        .set_smart_store(Box::new(noc_store_jsonl::JsonSmartStore::new(
            a.data.clone(),
        )));
    hub.lock()
        .unwrap_or_else(|e| e.into_inner())
        .set_ack_store(Box::new(noc_store_jsonl::JsonAckStore::new(a.data.clone())));
    hub.lock()
        .unwrap_or_else(|e| e.into_inner())
        .set_maintenance_store(Box::new(noc_store_jsonl::JsonMaintStore::new(
            a.data.clone(),
        )));
    hub.lock()
        .unwrap_or_else(|e| e.into_inner())
        .set_host_store(Box::new(noc_store_jsonl::JsonHostStore::new(
            a.data.clone(),
        )));
    hub.lock()
        .unwrap_or_else(|e| e.into_inner())
        .start(now_ms());

    let tick = |period: Duration| {
        let mut t = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        t
    };
    if let Some(url) = a.heartbeat_url.clone() {
        let beat = hub.lock().unwrap_or_else(|e| e.into_inner()).eval_beat();
        tokio::spawn(crate::watch::heartbeat(url, beat));
    }
    {
        let hub = hub.clone();
        tokio::spawn(async move {
            let mut t = tick(Duration::from_secs(1));
            loop {
                t.tick().await;
                hub.lock().unwrap_or_else(|e| e.into_inner()).eval(now_ms());
            }
        });
    }
    {
        // The daily summary reads the last 24 h from the day files, once a day: the history is
        // built for that one read, and the hub lock is released before it.
        let h = hub.clone();
        let report: noc_notify::ReportFn = Arc::new(move || {
            let now = now_ms();
            let (days, tz, live) = {
                let h = h.lock().unwrap_or_else(|e| e.into_inner());
                (h.day_reader(), h.tz(), h.live(now))
            };
            noc_app::history::History::new(days, tz)
                .last_day(&live, now)
                .inspect_err(|e| tracing::warn!("daily report: {e:#}"))
                .ok()
        });
        let hub = hub.clone();
        // Acked and muted alerts are left out: a held warn of an alert acked before its delay
        // ran out is dropped. Snoozed ones and hosts in maintenance are marked: their messages
        // wait. The daily summary lists only unhandled alerts.
        let active: noc_notify::ActiveFn = Arc::new(move || {
            let hub = hub.lock().unwrap_or_else(|e| e.into_inner());
            hub.alerts_to_tell(now_ms())
                .into_iter()
                .map(|(a, held)| noc_notify::ActiveRef {
                    id: a.id.clone(),
                    host: a.host.clone(),
                    sev: a.sev,
                    title: a.title.clone(),
                    held,
                })
                .collect()
        });
        tokio::spawn(notify.clone().run(active, Some(report)));
    }
    {
        let bus = bus.clone();
        tokio::spawn(async move {
            let mut t = tick(Duration::from_secs(15));
            loop {
                t.tick().await;
                bus.publish("ping", now_ms().to_string());
            }
        });
    }
    {
        let hub = hub.clone();
        tokio::spawn(async move {
            let mut t = tick(Duration::from_secs(6 * 3600));
            loop {
                t.tick().await;
                hub.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .prune(now_ms());
            }
        });
    }

    let agents = noc_web::agents::Registry::open(&a.data.join("agents.json"))?;
    let has_key = login_key.is_some();
    let auth = noc_web::auth::Auth::open(&a.data, login_key)?;
    if let Some(code) = auth.setup_code() {
        tracing::warn!(
            "dashboard not set up yet: open /login; setup code: {code}{}",
            if has_key {
                " (the old login key works too)"
            } else {
                ""
            }
        );
    }
    let web = Arc::new(WebConfig {
        allow,
        agent_token,
        agents: Arc::new(agents),
        agent_binary: std::env::current_exe().ok(),
        dl_dir: Some(a.dl_dir.clone().unwrap_or_else(|| a.data.join("dl"))),
        site_dir: Some(a.site_dir.clone().unwrap_or_else(|| a.data.join("site"))),
        auth: Arc::new(auth),
        login_fail_delay: Duration::from_secs(1),
        actions: Arc::new(noc_web::actions::Actions::default()),
    });
    let layout = Arc::new(noc_web::layout::LayoutStore::open(&a.data)?);
    let hostprefs = Arc::new(noc_web::hostprefs::HostPrefsStore::open(&a.data)?);
    let temps = Arc::new(noc_web::temphist::TempHistory::open(&a.data)?);
    {
        let (hub, temps) = (hub.clone(), temps.clone());
        tokio::spawn(async move {
            let mut t = tick(Duration::from_secs(60));
            let mut n = 0u32;
            loop {
                t.tick().await;
                let now = now_ms();
                let snap = hub.lock().unwrap_or_else(|e| e.into_inner()).snapshot(now);
                temps.record_snapshot(&snap, now);
                n += 1;
                if n.is_multiple_of(5)
                    && let Err(e) = temps.flush(now)
                {
                    tracing::warn!("temperature history: {e}");
                }
            }
        });
    }
    let app = noc_web::router_all(
        hub.clone(),
        bus,
        web,
        Arc::new(now_ms),
        Some(notify),
        Some(layout),
        Some(temps.clone()),
    )
    .layer(axum::Extension(hostprefs));
    let addr = listen_addr(&a.listen);
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .with_context(|| {
            format!("listen {addr}: is another hub running? Stop it or pass --listen :PORT")
        })?;
    tracing::info!(
        "noc hub {} listening on {addr} (data {})",
        buildinfo::text(&build),
        a.data.display()
    );
    // Open SSE streams never finish, so a graceful drain would hang: stop on the signal.
    let serve = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    );
    tokio::select! {
        r = serve.into_future() => r?,
        _ = shutdown_signal() => {}
    }
    let _ = temps.flush(now_ms());
    hub.lock()
        .unwrap_or_else(|e| e.into_inner())
        .flush_journal(now_ms());
    tracing::info!("noc hub stopped");
    Ok(())
}

/// SIGTERM (systemd stop) or Ctrl-C.
async fn shutdown_signal() {
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listen_colon_port_binds_dual_stack() {
        assert_eq!(listen_addr(":5195"), "[::]:5195");
        assert_eq!(listen_addr("127.0.0.1:1"), "127.0.0.1:1");
    }

    #[test]
    fn default_allow_covers_private_networks_only() {
        let nets = parse_allow(DEFAULT_ALLOW).unwrap();
        let ok = |ip: &str| {
            nets.iter()
                .any(|n| n.contains(&ip.parse::<std::net::IpAddr>().unwrap()))
        };
        for ip in [
            "127.0.0.1",
            "::1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.5",
            "169.254.3.4",
            "100.64.0.1",
            "100.127.255.254",
            "fd7a:115c:a1e0::1",
            "fe80::1",
        ] {
            assert!(ok(ip), "{ip}");
        }
        for ip in [
            "192.0.2.1",
            "172.32.0.1",
            "100.128.0.1",
            "2001:db8::1",
            "192.169.0.1",
        ] {
            assert!(!ok(ip), "{ip}");
        }
        // Nothing the old default let in is shut out now.
        for old in [
            "127.0.0.0/8",
            "::1/128",
            "100.64.0.0/10",
            "fd7a:115c:a1e0::/48",
            "192.168.50.0/24",
        ] {
            let old: IpNet = old.parse().unwrap();
            assert!(nets.iter().any(|n| n.contains(&old)), "{old}");
        }
    }

    #[test]
    fn allow_default_parses_and_bad_cidr_is_named() {
        assert_eq!(parse_allow("127.0.0.0/8, ::1/128,").unwrap().len(), 2);
        let e = parse_allow("1.2.3.4/40").unwrap_err().to_string();
        assert!(e.contains("1.2.3.4/40"), "{e}");
    }

    #[test]
    fn optional_secret_missing_is_none_short_is_error() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("login.key");
        assert!(read_optional_secret(&p).unwrap().is_none());
        std::fs::write(&p, "short").unwrap();
        assert!(read_optional_secret(&p).is_err());
        std::fs::write(&p, "0123456789abcdef").unwrap();
        assert_eq!(
            read_optional_secret(&p).unwrap().as_deref(),
            Some("0123456789abcdef")
        );
    }
}
