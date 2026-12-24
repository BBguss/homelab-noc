//! `noc`: composition root. Wires the hub (store + app + web) and the agent.
//!
//! The hub is the default `hub` feature; macOS and Windows builds are agent-only
//! (`--no-default-features`).

mod buildinfo;
#[cfg(feature = "hub")]
mod hub;
mod release;
#[cfg(unix)]
mod watch;
#[cfg(windows)]
mod winsvc;

use anyhow::bail;
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::time::Duration;

const MIN_SECRET: usize = 16;

/// Where the installers put the agent token.
#[cfg(windows)]
const DEFAULT_TOKEN: &str = r"C:\ProgramData\noc\agent.token";
#[cfg(not(windows))]
const DEFAULT_TOKEN: &str = "/etc/noc/agent.token";

#[derive(Parser)]
#[command(
    name = "noc",
    about = "lightweight NOC agent + hub",
    disable_version_flag = true
)]
struct Cli {
    /// Print the version
    #[arg(short = 'V', long = "version")]
    version: bool,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the hub (HTTP API, dashboard, event journal)
    #[cfg(feature = "hub")]
    Hub {
        #[arg(long, default_value = ":5195")]
        listen: String,
        #[arg(long, default_value = "/var/lib/noc")]
        data: PathBuf,
        /// Token shared by all agents. Optional: without the file only hosts added on the
        /// Access page (each with its own token) can report
        #[arg(long, default_value = "/etc/noc/agent.token")]
        agent_token_file: PathBuf,
        /// Old shared login key: until a password is set up it also works as the setup code
        /// (a missing file is fine)
        #[arg(long, default_value = "/etc/noc/login.key")]
        login_key_file: PathBuf,
        /// Networks that may reach the hub (comma-separated CIDRs). Default: this machine,
        /// private networks (RFC 1918, ULA), link-local, and 100.64.0.0/10 (Tailscale, CGNAT)
        #[arg(long, default_value = hub::DEFAULT_ALLOW, hide_default_value = true)]
        allow: String,
        #[arg(long, default_value = "motd-news.service")]
        ignore_units: String,
        /// Agent binaries served at /dl/noc-<os>-<arch> (darwin-arm64, darwin-amd64,
        /// windows-amd64.exe, linux-arm64, ...); default <data>/dl. linux-amd64 falls back
        /// to the hub's own binary.
        #[arg(long)]
        dl_dir: Option<PathBuf>,
        /// Folder with public pages (index.html, ...) for visitors who are not signed in;
        /// default <data>/site. Without it they get the sign-in page
        #[arg(long)]
        site_dir: Option<PathBuf>,
        /// URL to call every minute while the hub is healthy (a dead-man's-switch service
        /// that alerts when the calls stop)
        #[arg(long)]
        heartbeat_url: Option<String>,
    },
    /// Run the agent
    Agent {
        #[arg(long, default_value = "http://127.0.0.1:5195")]
        hub: String,
        #[arg(long, default_value = DEFAULT_TOKEN)]
        token_file: PathBuf,
        /// Host name reported to the hub (default: system hostname)
        #[arg(long)]
        host: Option<String>,
        /// Extra log identifier to follow (repeatable): a journald syslog identifier on
        /// Linux, a process name on macOS
        #[arg(long = "journal-ident")]
        journal_ident: Vec<String>,
        /// Extra TCP reachability target `host:port`, probed every 30 s (repeatable)
        #[arg(long = "reach")]
        reach: Vec<String>,
        /// Backup target `name=/path/glob[,max-age=26h]` (repeatable); newest file mtime is
        /// the last success. Also read from /etc/noc/backups.conf (same syntax, per line)
        #[arg(long = "backup")]
        backup: Vec<String>,
        /// TLS certificate expiry target `host:port` (repeatable; chain not verified)
        #[arg(long = "cert")]
        cert: Vec<String>,
        /// PEM certificate file whose expiry to report (repeatable)
        #[arg(long = "cert-file")]
        cert_file: Vec<String>,
        /// Docker Engine socket (the docker collector is skipped when it does not exist)
        #[arg(long, default_value = "/var/run/docker.sock")]
        docker_socket: PathBuf,
        /// Let the dashboard change this host: comma-separated groups (firewall, sharing, all
        /// for those two, update for signed agent updates).
        /// Also read from --actions-file. Off by default
        #[arg(long = "allow-actions", value_delimiter = ',')]
        allow_actions: Vec<String>,
        /// File listing the enabled action groups (re-read on every poll; missing = none)
        #[arg(long, default_value = noc_agent::actions::DEFAULT_ALLOW_FILE)]
        actions_file: PathBuf,
        /// Where the agent keeps the network state it manages (state.json, noc.nft)
        #[arg(long, default_value = noc_agent::actions::DEFAULT_DIR)]
        actions_dir: PathBuf,
        /// Seconds to keep trying to reach the hub after a change before rolling it back
        #[arg(long, default_value_t = 60, hide = true)]
        actions_confirm_secs: u64,
        /// Release key(s) this host trusts for updates from the dashboard (group `update`)
        #[arg(long, default_value = noc_agent::update::DEFAULT_KEY_FILE)]
        update_key_file: PathBuf,
        /// Seconds an updated agent has to reach the hub before the previous one comes back
        #[arg(long, default_value_t = 45, hide = true)]
        update_timeout_secs: u64,
        /// Run under the Windows Service Control Manager (set by install.ps1)
        #[cfg(windows)]
        #[arg(long)]
        windows_service: bool,
    },
    /// Forget the dashboard password, PIN and sessions and print a new setup code
    /// (restart the hub afterwards)
    #[cfg(feature = "hub")]
    ResetPassword {
        #[arg(long, default_value = "/var/lib/noc")]
        data: PathBuf,
    },
    /// Print the setup code of a hub that is not set up yet
    #[cfg(feature = "hub")]
    SetupCode {
        #[arg(long, default_value = "/var/lib/noc")]
        data: PathBuf,
    },
    /// Run on another machine: alert when a hub stops answering (see docs/watch.md)
    #[cfg(unix)]
    Watch {
        /// JSON with the hubs and notification channels; must not be world-readable
        #[arg(long, default_value = watch::DEFAULT_CONFIG)]
        config: PathBuf,
        /// Check the hubs once, send a test message on every channel and exit
        #[arg(long)]
        test: bool,
    },
    /// Print the version and build
    Version,
    /// Make a release key pair for signed agent updates (do this away from the hub)
    Keygen {
        /// Secret key file to create; the public key goes to <out>.pub
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign release binaries: writes noc-<os>-<arch>.sig next to each
    Sign {
        /// Secret key file from `noc keygen`
        #[arg(long)]
        key: PathBuf,
        /// Also sign builds with uncommitted changes
        #[arg(long)]
        allow_dirty: bool,
        #[arg(required = true)]
        binaries: Vec<PathBuf>,
    },
    /// Check release binaries against their signature files
    Verify {
        /// Public key file (<out>.pub)
        #[arg(long)]
        key: PathBuf,
        #[arg(required = true)]
        binaries: Vec<PathBuf>,
    },
    /// Go back to the binary from before the last update (run on the host, as root)
    UpdateRollback {
        /// The installed binary (default: this one)
        #[arg(long)]
        bin: Option<PathBuf>,
    },
    /// Print this machine's hardware inventory as JSON (read-only, for debugging)
    #[command(hide = true)]
    HwDump,
}

/// Read a secret file: trimmed, at least 16 bytes (Go `len(s)`). Errors name the path, never the contents.
fn read_secret(path: &Path) -> anyhow::Result<String> {
    let p = path.display();
    let raw = std::fs::read_to_string(path).map_err(|e| {
        let hint = match e.kind() {
            std::io::ErrorKind::NotFound => {
                ": create it, or name another file with the matching --...-file option"
            }
            std::io::ErrorKind::PermissionDenied => {
                ": let the user this service runs as read it (chown/chgrp, mode 0640)"
            }
            _ => "",
        };
        anyhow::anyhow!("read secret {p}: {}{hint}", e.kind())
    })?;
    let s = raw.trim();
    if s.len() < MIN_SECRET {
        bail!(
            "secret {p} is too short (at least {MIN_SECRET} characters); make a new one: openssl rand -hex 24"
        );
    }
    Ok(s.to_string())
}

fn hostname() -> String {
    noc_agent::platform::hostname()
}

/// The system log reader: `journalctl` (on PATH, else `/usr/bin/journalctl`) on Linux,
/// `/usr/bin/log` on macOS. Windows reads the event log with `wevtutil`.
fn find_journalctl() -> PathBuf {
    if cfg!(target_os = "macos") {
        return PathBuf::from("/usr/bin/log");
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let p = dir.join("journalctl");
            if p.is_file() {
                return p;
            }
        }
    }
    let fallback = PathBuf::from("/usr/bin/journalctl");
    if fallback.is_file() {
        fallback
    } else {
        PathBuf::from("journalctl")
    }
}

fn now_ms() -> i64 {
    jiff::Timestamp::now().as_millisecond()
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

/// Agent command-line options that configure host actions.
struct ActionArgs {
    allow_actions: Vec<String>,
    actions_file: PathBuf,
    actions_dir: PathBuf,
    actions_confirm_secs: u64,
    update_key_file: PathBuf,
    update_timeout_secs: u64,
}

/// Backup and certificate targets.
struct ProbeArgs {
    backup: Vec<String>,
    cert: Vec<String>,
    cert_file: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn agent_config(
    hub: String,
    token_file: &Path,
    host: Option<String>,
    journal_ident: Vec<String>,
    reach: Vec<String>,
    probes: ProbeArgs,
    docker_socket: PathBuf,
    act: ActionArgs,
) -> anyhow::Result<noc_agent::runtime::AgentConfig> {
    let token = read_secret(token_file)?;
    let host = host.unwrap_or_else(hostname);
    let mut actions = noc_agent::actions::Settings::new(&hub, &token, &host);
    actions.flag_groups = noc_domain::action::Group::parse_list(&act.allow_actions.join(","))
        .map_err(|w| anyhow::anyhow!("--allow-actions: unknown group {w:?}"))?;
    actions.allow_file = act.actions_file.to_string_lossy().into_owned();
    actions.dir = act.actions_dir.to_string_lossy().into_owned();
    actions.confirm_timeout = Duration::from_secs(act.actions_confirm_secs.clamp(5, 600));
    actions.update = noc_agent::update::UpdateSettings {
        build: buildinfo::own(),
        exe: std::env::current_exe().unwrap_or_default(),
        args: std::env::args_os().skip(1).collect(),
        key_file: act.update_key_file,
        // The hub gives up on a silent job after 5 minutes.
        trial_timeout: Duration::from_secs(act.update_timeout_secs.clamp(3, 240)),
        ..Default::default()
    };
    actions.read_groups().map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(noc_agent::runtime::AgentConfig {
        hub: hub.trim_end_matches('/').to_string(),
        token,
        host,
        extra_idents: journal_ident,
        journalctl: find_journalctl(),
        reach,
        backups: probes.backup,
        certs: probes.cert,
        cert_files: probes.cert_file,
        docker_socket,
        actions,
    })
}

async fn run(cmd: Cmd) -> anyhow::Result<()> {
    match cmd {
        #[cfg(feature = "hub")]
        Cmd::Hub {
            listen,
            data,
            agent_token_file,
            login_key_file,
            allow,
            ignore_units,
            dl_dir,
            site_dir,
            heartbeat_url,
        } => {
            hub::run_hub(hub::HubArgs {
                heartbeat_url,
                listen,
                data,
                agent_token_file,
                login_key_file,
                allow,
                ignore_units,
                dl_dir,
                site_dir,
            })
            .await
        }
        Cmd::Agent {
            hub,
            token_file,
            host,
            journal_ident,
            reach,
            backup,
            cert,
            cert_file,
            docker_socket,
            allow_actions,
            actions_file,
            actions_dir,
            actions_confirm_secs,
            update_key_file,
            update_timeout_secs,
            ..
        } => {
            let act = ActionArgs {
                allow_actions,
                actions_file,
                actions_dir,
                actions_confirm_secs,
                update_key_file,
                update_timeout_secs,
            };
            let cfg = agent_config(
                hub,
                &token_file,
                host,
                journal_ident,
                reach,
                ProbeArgs {
                    backup,
                    cert,
                    cert_file,
                },
                docker_socket,
                act,
            )?;
            noc_agent::runtime::run_agent(cfg).await
        }
        #[cfg(feature = "hub")]
        Cmd::ResetPassword { data } => hub::reset_password(&data),
        #[cfg(feature = "hub")]
        Cmd::SetupCode { data } => hub::setup_code(&data),
        #[cfg(unix)]
        Cmd::Watch { config, test } => watch::run(&config, test).await,
        Cmd::Version => {
            println!("{}", buildinfo::text(&buildinfo::own()));
            Ok(())
        }
        Cmd::Keygen { out } => release::keygen(&out),
        Cmd::Sign {
            key,
            allow_dirty,
            binaries,
        } => release::sign(&key, &binaries, allow_dirty, now_ms()),
        Cmd::Verify { key, binaries } => release::check(&key, &binaries),
        Cmd::UpdateRollback { bin } => release::rollback(bin),
        Cmd::HwDump => {
            println!(
                "{}",
                noc_agent::collect::inv::hardware::HwSampler::dump().await
            );
            Ok(())
        }
    }
}

fn main() {
    let cli = Cli::parse();
    if cli.version {
        println!("{}", buildinfo::text(&buildinfo::own()));
        return;
    }
    let Some(cmd) = cli.cmd else {
        eprintln!("usage: noc <hub|agent|reset-password|setup-code|version> (see --help)");
        std::process::exit(2);
    };
    #[cfg(windows)]
    if let Cmd::Agent {
        windows_service: true,
        hub,
        token_file,
        host,
        journal_ident,
        reach,
        backup,
        cert,
        cert_file,
        docker_socket,
        allow_actions,
        actions_file,
        actions_dir,
        actions_confirm_secs,
        update_key_file,
        update_timeout_secs,
    } = cmd
    {
        winsvc::init_file_tracing();
        let act = ActionArgs {
            allow_actions,
            actions_file,
            actions_dir,
            actions_confirm_secs,
            update_key_file,
            update_timeout_secs,
        };
        let r = agent_config(
            hub,
            &token_file,
            host,
            journal_ident,
            reach,
            ProbeArgs {
                backup,
                cert,
                cert_file,
            },
            docker_socket,
            act,
        )
        .and_then(winsvc::run);
        if let Err(e) = r {
            tracing::error!("{e:#}");
            eprintln!("error: {e:#}");
            std::process::exit(1);
        }
        return;
    }
    init_tracing();
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: runtime: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = rt.block_on(run(cmd)) {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_secret_trims_and_never_echoes() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("s");
        std::fs::write(&p, "0123456789abcdef\n").unwrap();
        assert_eq!(read_secret(&p).unwrap(), "0123456789abcdef");
        std::fs::write(&p, "hunter2hunter2\n").unwrap();
        let e = read_secret(&p).unwrap_err().to_string();
        assert!(e.contains("too short") && !e.contains("hunter2"), "{e}");
        assert!(read_secret(&d.path().join("missing")).is_err());
    }

    #[test]
    fn read_secret_counts_bytes_like_go() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("s");
        std::fs::write(&p, "é".repeat(8)).unwrap(); // 8 chars, 16 bytes: Go accepts
        assert_eq!(read_secret(&p).unwrap(), "é".repeat(8));
        std::fs::write(&p, "é".repeat(7) + "a").unwrap(); // 15 bytes
        assert!(read_secret(&p).is_err());
    }
}
