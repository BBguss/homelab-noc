//! `noc watch` (run on another machine: tell the owner when a hub stops answering) and the
//! hub's outbound heartbeat for dead-man's-switch services. The rules are in
//! `noc_domain::watch`; docs/watch.md explains the setup.

use anyhow::{Context, bail};
use noc_domain::severity::Severity;
use noc_domain::watch::{Change, Obs, Watch};
use noc_notify::channels::{self, Endpoints};
use noc_notify::message::{Rendered, render};
use noc_notify::{AlertEv, Channel, Kind, Msg, Settings};
use serde::Deserialize;
use std::path::Path;
use std::time::Duration;

pub const DEFAULT_CONFIG: &str = "/etc/noc/watch.json";
const CHECK_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const SEND_RETRIES: u32 = 2;
/// Unsent messages kept for the next round.
const MAX_UNSENT: usize = 50;

fn interval() -> u64 {
    30
}
fn internet() -> Vec<String> {
    ["1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"]
        .map(String::from)
        .to_vec()
}

#[derive(Deserialize)]
struct Target {
    name: String,
    url: String,
}

#[derive(Deserialize)]
struct Config {
    hubs: Vec<Target>,
    #[serde(default = "interval")]
    interval_secs: u64,
    /// `host:port` addresses; if none accepts a connection the watcher is offline itself.
    /// Empty: never assume so.
    #[serde(default = "internet")]
    internet: Vec<String>,
    /// `channels` and `lang`, as in the dashboard's notification settings.
    #[serde(flatten)]
    notify: Settings,
}

/// Read the config. It holds tokens, so a world-accessible file is refused. Errors never
/// quote the contents.
fn load(path: &Path) -> anyhow::Result<Config> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).with_context(|| format!("read {}", path.display()))?;
    if meta.permissions().mode() & 0o007 != 0 {
        bail!(
            "{} is accessible to everyone; run: chmod 600 {}",
            path.display(),
            path.display()
        );
    }
    let raw = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut c: Config = serde_json::from_str(&raw).map_err(|e| {
        anyhow::anyhow!(
            "{}: not a valid watch config (line {}, column {})",
            path.display(),
            e.line(),
            e.column()
        )
    })?;
    let mut n = 0;
    c.notify
        .validate(|| {
            n += 1;
            format!("c{n}")
        })
        .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    if c.hubs.is_empty() || !c.notify.channels.iter().any(|c| c.enabled) {
        bail!(
            "{}: needs at least one hub and one enabled channel",
            path.display()
        );
    }
    for h in &c.hubs {
        if !h.url.starts_with("http://") && !h.url.starts_with("https://") {
            bail!("{}: hub url must be http(s): {}", path.display(), h.name);
        }
    }
    c.interval_secs = c.interval_secs.clamp(5, 600);
    Ok(c)
}

fn now_ms() -> i64 {
    jiff::Timestamp::now().as_millisecond()
}

/// `Ok` when the hub says it is healthy, else why not.
async fn check(url: &str) -> Result<(), String> {
    let url = format!("{}/healthz", url.trim_end_matches('/'));
    let res = channels::http_client()
        .get(url)
        .timeout(CHECK_TIMEOUT)
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                "no answer in time".to_string()
            } else {
                "cannot connect".to_string()
            }
        })?;
    let status = res.status();
    let body = res.text().await.unwrap_or_default();
    match (status.is_success(), body.trim()) {
        (true, "ok") => Ok(()),
        (_, "stalled") => Err("it answers, but its evaluation loop is stuck".into()),
        _ => Err(format!("unexpected answer, HTTP {}", status.as_u16())),
    }
}

async fn online(targets: &[String]) -> bool {
    if targets.is_empty() {
        return true;
    }
    for t in targets {
        let c = tokio::net::TcpStream::connect(t.as_str());
        if matches!(tokio::time::timeout(CONNECT_TIMEOUT, c).await, Ok(Ok(_))) {
            return true;
        }
    }
    false
}

fn message(c: &Change, name: &str, why: &str, lang: noc_notify::Lang, now: i64) -> Rendered {
    let id = lang == noc_notify::Lang::Id;
    let (kind, active_ms, detail) = match c {
        Change::Down { since } => {
            let min = (now - since) / 60_000;
            let detail = if id {
                format!("Gagal diperiksa selama {min} mnt: {why}. Periksa mesin hub.")
            } else {
                format!("Failing for {min} min: {why}. Check the hub's machine.")
            };
            (Kind::Raised, None, detail)
        }
        Change::Recovered { ms } => (Kind::Cleared, Some(*ms), String::new()),
    };
    render(
        &Msg::Alert(AlertEv {
            kind,
            id: format!("hubwatch:{name}"),
            host: name.to_string(),
            sev: Severity::Crit,
            title: if id {
                "Hub NOC tidak menjawab".into()
            } else {
                "NOC hub not answering".into()
            },
            detail,
            ts: now,
            active_ms,
            code: String::new(),
            params: Default::default(),
            persist: String::new(),
        }),
        lang,
    )
}

/// Send to every enabled channel; `Err` lists the channels that failed.
async fn deliver(channels_: &[Channel], r: &Rendered) -> Result<(), Vec<String>> {
    let client = channels::http_client();
    let ep = Endpoints::default();
    let mut failed = Vec::new();
    for c in channels_.iter().filter(|c| c.enabled) {
        let res = channels::send(
            &client,
            &c.kind,
            r,
            &ep,
            SEND_RETRIES,
            Duration::from_secs(3),
        )
        .await;
        if let Err(e) = res {
            failed.push(format!("{}: {e}", c.name));
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(failed)
    }
}

/// `--test`: check every hub once and send a test message on every channel.
async fn test(c: &Config) -> anyhow::Result<()> {
    let mut ok = true;
    for h in &c.hubs {
        match check(&h.url).await {
            Ok(()) => println!("hub {}: ok", h.name),
            Err(e) => {
                ok = false;
                println!("hub {}: {e}", h.name);
            }
        }
    }
    println!(
        "own internet: {}",
        if online(&c.internet).await {
            "ok"
        } else {
            "unreachable"
        }
    );
    match deliver(&c.notify.channels, &render(&Msg::Test, c.notify.lang)).await {
        Ok(()) => println!("test message sent"),
        Err(f) => {
            ok = false;
            for f in f {
                println!("channel {f}");
            }
        }
    }
    if ok { Ok(()) } else { bail!("test failed") }
}

pub async fn run(config: &Path, only_test: bool) -> anyhow::Result<()> {
    let c = load(config)?;
    if only_test {
        return test(&c).await;
    }
    tracing::info!(
        "watching {} hub(s) every {} s",
        c.hubs.len(),
        c.interval_secs
    );
    let mut state: Vec<Watch> = c.hubs.iter().map(|_| Watch::default()).collect();
    // A message that reached no channel in full is tried again next round.
    let mut unsent: Vec<Rendered> = Vec::new();
    let mut tick = tokio::time::interval(Duration::from_secs(c.interval_secs));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        for (h, w) in c.hubs.iter().zip(&mut state) {
            let (obs, why) = match check(&h.url).await {
                Ok(()) => (Obs::Up, String::new()),
                Err(why) if online(&c.internet).await => (Obs::Down, why),
                Err(why) => (Obs::Offline, why),
            };
            let now = now_ms();
            let Some(change) = w.observe(obs, now) else {
                continue;
            };
            tracing::warn!("hub {}: {change:?} {why}", h.name);
            unsent.push(message(&change, &h.name, &why, c.notify.lang, now));
        }
        let mut keep = Vec::new();
        for r in unsent.drain(..) {
            if let Err(failed) = deliver(&c.notify.channels, &r).await {
                for f in &failed {
                    tracing::warn!("send failed, channel {f}");
                }
                // Only when nothing got through, so working channels are not repeated.
                if failed.len() == c.notify.channels.iter().filter(|c| c.enabled).count() {
                    keep.push(r);
                }
            }
        }
        keep.drain(..keep.len().saturating_sub(MAX_UNSENT));
        unsent = keep;
    }
}

/// Call `url` every minute while the hub's evaluation loop is alive. The URL usually holds a
/// secret, so it is never logged.
#[cfg(feature = "hub")]
pub async fn heartbeat(url: String, beat: std::sync::Arc<std::sync::atomic::AtomicI64>) {
    let client = channels::http_client();
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // The first tick is immediate, before the first evaluation.
    tokio::time::sleep(Duration::from_secs(5)).await;
    loop {
        tick.tick().await;
        let last = beat.load(std::sync::atomic::Ordering::Relaxed);
        if !noc_domain::watch::eval_alive(last, now_ms()) {
            tracing::warn!("heartbeat skipped: the evaluation loop is stuck");
            continue;
        }
        match client.get(&url).timeout(CHECK_TIMEOUT).send().await {
            Ok(r) if r.status().is_success() => {}
            Ok(r) => tracing::warn!("heartbeat: HTTP {}", r.status().as_u16()),
            Err(e) => tracing::warn!("heartbeat: {}", e.without_url()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const GOOD: &str = r#"{"hubs":[{"name":"nas","url":"http://192.0.2.1:5195"}],
        "channels":[{"type":"ntfy","topic":"noc-test"}]}"#;

    fn file(dir: &Path, body: &str, mode: u32) -> std::path::PathBuf {
        let p = dir.join("watch.json");
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    #[test]
    fn config_defaults_and_permissions() {
        let d = tempfile::tempdir().unwrap();
        let c = load(&file(d.path(), GOOD, 0o600)).unwrap();
        assert_eq!((c.interval_secs, c.internet.len()), (30, 3));
        let e = load(&file(d.path(), GOOD, 0o644)).err().unwrap();
        assert!(e.to_string().contains("chmod 600"), "{e}");
    }

    #[test]
    fn bad_config_never_echoes_secrets() {
        let d = tempfile::tempdir().unwrap();
        let bad = r#"{"hubs":[],"channels":[{"type":"telegram","bot_token":"123:SECRET" oops"#;
        let e = load(&file(d.path(), bad, 0o600)).err().unwrap();
        assert!(!format!("{e:#}").contains("SECRET"), "{e:#}");
        let none = r#"{"hubs":[{"name":"a","url":"http://192.0.2.1"}],"channels":[]}"#;
        assert!(load(&file(d.path(), none, 0o600)).is_err());
    }

    #[test]
    fn down_and_recovery_messages() {
        let m = message(
            &Change::Down { since: 0 },
            "nas",
            "cannot connect",
            noc_notify::Lang::En,
            150_000,
        );
        assert_eq!(
            m.text,
            "[CRIT] nas: NOC hub not answering\nFailing for 2 min: cannot connect. Check the hub's machine."
        );
        let m = message(
            &Change::Recovered { ms: 600_000 },
            "nas",
            "",
            noc_notify::Lang::Id,
            0,
        );
        assert!(m.text.starts_with("[PULIH] nas") && m.text.ends_with("10 mnt 0 dtk"));
    }
}
