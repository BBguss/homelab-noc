# noc-rs architecture (Phase 0)

noc-rs is a Rust port of the Go NOC hub/agent (v1.1.1), wire- and file-compatible with it.
One binary, `noc`, runs as `hub`, `agent` or `version`.

## Crate graph

```
noc-domain <- noc-proto <- noc-app <- noc-store-jsonl
                              ^   <- noc-web
noc-domain, noc-proto <- noc-agent
noc-cli (bin `noc`) -> all of the above
```

## Dependency rule

Dependencies point inward only. `noc-domain` is pure (serde, regex, jiff; no fs, net,
process, tokio or system clock) and is enforced by `scripts/check.sh`. `noc-app` holds the
hub use cases behind ports (`EventLog`, `AlertStore`, `Bus`) and does no I/O itself.
Adapters (`noc-store-jsonl`, `noc-web`) implement or consume those ports and never depend
on each other. `noc-agent` depends only on domain + proto. `noc-cli` is the only
composition root: it picks the adapters, reads secrets, starts the timers and serves HTTP.
Time zones and clocks are always passed in, so replay is deterministic.

## Where the Go files went

| Go file | Rust |
|---|---|
| `model.go` | `noc-domain` (`model`, `event`, `severity`), `noc-proto` (wire envelope) |
| `journal.go` (classify, fold) | `noc-domain` (`classify/*`, `fold`); journald follower in `noc-agent/journal` |
| `hub.go` (alerts, rules) | `noc-domain/alert`; use cases in `noc-app`; persistence in `noc-store-jsonl` |
| `hub.go` (HTTP, session, SSE, guard) | `noc-web` |
| `agent.go`, `collect.go` | `noc-agent` (`runtime`, `outbox`, `sender`, `collect/*`) |
| `main.go` | `noc-cli` |
| `web/` | `web/` (rewritten UI v6, embedded by `noc-web`; see `crates/noc-web/README.md`) |

## Phase-0-only pieces

- `noc-store-jsonl`: the Go-compatible `events-YYYY-MM-DD.jsonl` and `alerts.json` files, and `hosts.json` (known hosts, when each was last heard, and when alerts were raised in the last 24 h).
  Phase 1 replaces it with a SQLite store and imports the JSONL history.

## Host actions (Configure)

The dashboard can change a host's firewall, internet sharing (NAT) and port forwards. Agents
still only connect outbound.

- **Closed, typed set.** `noc_domain::action::Action` (`fw_enable`, `fw_disable`, `fw_default`,
  `fw_add`, `fw_delete`, `share_on`, `share_off`, `forward_add`, `forward_delete`) with
  validated ports, protocols, CIDRs, comments and interface names. Interfaces must be on the
  host. `plan()` turns an action plus the host's `HostCtx` into exact argv steps and file
  writes (never a shell string), the rollback steps, the files to snapshot, the resulting
  rules, notes and an undo action. `guard::check` refuses changes that lock you out: blocking
  SSH or the local hub port, turning on default-deny without an SSH allow, forwarding the SSH
  port, or using the uplink as the LAN.
- **Backends.** If ufw is installed it is used (`ufw allow|deny|reject|limit|prepend|delete`,
  plus `ufw route allow` for sharing and forwards). Otherwise the agent keeps its own
  `table inet noc` in `<actions dir>/noc.nft`, applied atomically with `nft -f`. Sharing and
  forwards always live in that table. They persist through `noc-net.service`,
  `/etc/sysctl.d/90-noc-forward.conf` and, when dnsmasq is installed, the optional
  `/etc/dnsmasq.d/noc-<lan>.conf`. Only Linux is implemented. Other platforms report
  `supported: false` (`noc-agent/src/actions/mod.rs::context`).
- **Channel.** The agent long-polls `POST /api/agent/actions/poll` (`{host, ctx}`; the hub holds
  it for up to 25 s) and posts progress and results to `/api/agent/actions/result`.
- **Preview, confirm, run.** The dashboard calls `POST /api/actions/preview` to get the plan,
  then `POST /api/actions/run` with the plan's fingerprint. `run` needs an admin session, the
  `X-NOC-CSRF` header, and the password (or the PIN from a nearby address) again; that unlocks
  the session for 10 minutes. Jobs are kept in memory. Every request and result is an
  `action.*` event on the target host.
- **Agent safety.** The agent re-plans from its live context and runs only if the fingerprint
  still matches. It snapshots the files the plan touches, runs the steps, then checks that
  SSH and the hub port are still allowed and that the hub confirms an `applied` report within
  60 s. If any of that fails, it restores the snapshot and runs the rollback steps.
- **Opt-in.** Actions are off unless the agent is started with `--allow-actions firewall,sharing`
  or the groups are listed in `/etc/noc/actions.allow`, which is re-read on every poll.
  The agent must run as root. The installed unit has `ProtectSystem=full`, so it also needs a
  drop-in with `ReadWritePaths=-/etc/noc -/etc/ufw -/etc/default -/etc/sysctl.d
  -/etc/dnsmasq.d -/etc/systemd/system`. The Configure section shows the exact command.

## Agent platforms

`noc agent` runs on Linux, macOS (`aarch64`/`x86_64-apple-darwin`) and Windows
(`x86_64-pc-windows-gnu`). The protocol and inventory schema are the same everywhere;
`state.platform` (`linux`/`darwin`/`windows`) and `state.arch` say which one reported.
Platform code is selected with `cfg(target_os)` inside `noc-agent`:

| Concern | Linux | macOS | Windows |
|---|---|---|---|
| Metrics | `/proc`, `/sys` | `sysctl`, mach host stats, `netstat`, `route` | Win32 (`GetSystemTimes`, `GlobalMemoryStatusEx`, IP Helper) |
| Log events | `journalctl -o json` (`journal/follow`) | `log stream --style ndjson` (`journal/oslog`) | `wevtutil` polling (`journal/eventlog`) |
| Services (`units`) | systemd | `launchctl list` + `print` (`inv/launchd`); failed = kept alive but down in two samples | Service Control Manager (`inv/winsvc`) |
| Firewall | ufw / nftables | application firewall + pf (`inv/alf`) | profiles and rules from the registry (`inv/winfw`) |
| Listening ports | `/proc/net` | `lsof` (`inv/lsof`) | IP Helper tables |
| Updates | apt (update-notifier) | `softwareupdate -l`, every 6 h | reboot flags + Update Agent search, every 6 h |

| Hardware, disk health | sysfs, dmidecode, `smartctl`, else `nvme smart-log` (`inv/hardware`) | `sysctl`, `diskutil`; `smartctl` if on PATH (`hardware/darwin`) | registry, `nvidia-smi`; disks only with `smartctl` (`hardware/windows`) |
| Top processes while memory is tight | `/proc` | `ps` | Toolhelp + `K32GetProcessMemoryInfo` |

Log lines from every
platform are mapped onto the same `JournalEntry` and classified by the shared
`noc-domain` classifier, so event codes (`ssh.login_ok`, `unit.failed`, ...) do not
depend on the OS. macOS/Windows services are polled; a change is reported through
`Classifier::service_change`.

Agent-only builds skip the hub: `cargo build -p noc-cli --no-default-features`. On
Windows, `noc agent --windows-service` runs under the Service Control Manager
(`noc-cli/src/winsvc.rs`).

### Collector coverage

Every platform reports the same collector names in `inv.collectors`
(`noc-agent/src/collect/coverage.rs`, `ALL`), each with `state`, `msg`, `reason`, `tool` and
`ok_at` (last run with data, 0 = never). A source that does not exist is reported, not left
out, and its value is never sent as 0. Entries appear as collectors first run (hardware,
updates and similar within a minute or two of the start).

Legend: yes = read; dash = `absent` with reason `unsupported`.

| Name | Linux | macOS | Windows | Source or note |
|---|---|---|---|---|
| `backups`, `certs` | yes | yes | yes | `not_present` without targets |
| `cpu_temp` | yes | - | - | hwmon; Apple silicon gives no die temperature, not even to `powermetrics` |
| `docker` | yes | yes | yes | Engine socket |
| `firewall`, `ports`, `units`, `updates`, `mounts` | yes | yes | yes | see the table above |
| `gpu` | yes | - | yes | `nvidia-smi`; other makes are `not_present`. On Linux a GPU still bound to the `nvidia` driver that `nvidia-smi` does not list is sent in `metrics.gpusLost`: `error` here, alert `gpu.lost` |
| `hardware`, `smart` | yes | yes | yes | `smart` is ok when at least one disk gave its health |
| `load` | yes | yes | - | |
| `log` | yes | yes | yes | ok = the log reader exists; `ok_at` = last entry read |
| `mem_pressure` | - | yes | - | `kern.memorystatus_vm_pressure_level`; Linux has `psi` |
| `oom`, `psi` | yes | - | - | `unsupported` on kernels without them (Synology 4.4) |
| `pm2`, `tailscale` | yes | yes | yes | their CLI |
| `reach` | yes | yes | yes | see below |
| `sessions` | yes | yes | - | `who` |
| `syno`, `virt` | yes | - | - | Synology DSM, Proxmox VE |
| `top_procs` | yes | yes | yes | read only while memory is tight |
| `ups`, `zfs` | yes | yes | yes | `upsc` / `apcaccess`, `zpool` |
| `wifi` | yes | - | - | `/proc/net/wireless` |

`reason` and `tool` are derived from the collector's `Outcome` message, so messages keep to
these forms:

| Outcome and message | `reason` |
|---|---|
| `Absent("... not supported ...")` | `unsupported` |
| `Absent("<tool> not installed")` | `not_installed`, `tool` set |
| `Absent(<anything else>)` | `not_present` |
| `Denied(...)` | `denied` |
| `Error("<tool>: timed out after 10s")` | `timeout` |
| `Error("<tool>: ...")` | `failed` |

### Reachability

Every 30 s, all probes in parallel, under 3 s for a round (`inv/reach`). The `internet` probe
(kind `multi`) tries independent paths, listed in `Probe.paths`:

| Path | Target | When |
|---|---|---|
| `icmp4` (`tcp4` to port 443 when ping is not permitted) | `1.1.1.1`, Cloudflare | host has IPv4 |
| `tcp4` | `8.8.8.8:443`, Google | host has IPv4 |
| `tcp6` | `[2620:fe::fe]:443`, Quad9 | host has a global IPv6 address |
| `https` | `captive.apple.com`, request with a verified certificate | always |

It is `ok` while at least half of the paths work; `ms` is the fastest one and `err` names
the failed ones, also when the probe is ok. The `dns` probe looks up two names; when both
fail, `err` starts with `resolver not answering` if the internet probe works and with
`no internet` if it does not. The gateway and `--reach` targets stay single probes.

## Agent downloads and installers

The hub serves the installers and agent binaries:

- `GET /install.sh`: Linux (systemd) and macOS (LaunchDaemon `local.noc.agent`).
- `GET /install.ps1`: Windows (`C:\Program Files\noc\noc.exe`, service `noc-agent`).
- `GET /dl/noc-<os>-<arch>`: one of `noc-linux-amd64`, `noc-linux-arm64`,
  `noc-darwin-arm64`, `noc-darwin-amd64`, `noc-windows-amd64.exe`.

Binaries are read from the download directory, `noc hub --dl-dir <dir>`, by default
`<data>/dl` (for example `/var/lib/noc/dl`). The hub's own executable also serves its
own platform when that file is missing. A missing binary returns 404, and the Access
page shows install tabs only for the OSes listed in `/api/agents` → `downloads`. Both
installers are idempotent (a re-run without a token updates the binary and keeps the
token) and take `--uninstall` / `-Uninstall`.

## Maintenance, noise score, daily report, incident timeline

**Maintenance.** `noc-domain/maintenance.rs` holds the windows by host (5 minutes to 7 days),
`noc-app/maint.rs` the hub side, `noc-store-jsonl` writes `<data>/maintenance.json` (atomic, 0600).
A window ends by hand, when it runs out (first thing in `Hub::eval`, so also after a restart), or
silently when the host is removed. Start and end are the events `maint.started` and `maint.ended`
(`reason`: `manual` or `expired`) and a `host` update carrying `host.maintenance`. The alert engine
gets the names from `Hub::maintenance_hosts(now)`. The notifier drops transitions marked
`fields.maintenance`, except a clear, which goes to whoever was told about the alert.

**Alert history.** `noc-app/history.rs` answers the other three from the day files:

- `DayReader::scan_day` streams a file and parses only lines that contain a given text (`"alert.`,
  or the host for a timeline) and, for a timeline, whose `ts` is in the window.
- It keeps the `alert.*` records only (a few hundred a day), never the events. A finished day is
  read once; today is read again after 15 s; the noise score is cached for 5 minutes.
- Reads run in `spawn_blocking`. The hub lock is held only to copy the active alerts and host names.
- `noc-domain/alertlog.rs` folds records into episodes (raise to clear). A clear carries how long
  the alert was active, so an alert raised before the first record still has its start; a raise
  that neither cleared nor is active (host removed) counts as raised, with no duration.
- A recurring alert stays raised through quiet times. Durations use `true_ms` of its clear, not
  raise to clear.
- `noc-domain/downtime.rs` tells when hosts were down. A host counts from its own `last_seen`; in a
  shared outage (`hub.link`) until the first update without it in `missing`. A recurring alert counts
  only in its rounds (`alert.suppressed`, reason `recurring`). If the raise is older than the
  report's day, the days since the raise are read too. A host whose return is not in the log does
  not count.
- An alert's own code is the event field `acode` (or `code`); its params are the fields `p.<name>`,
  else the event params without `title`, `detail` and the severity ones. `alert.suppressed` events
  appear in the timeline only. Events from older hubs lack them: `code` is empty and `title`/`detail` are passed through.

| Endpoint | Notes |
|---|---|
| `GET /api/maintenance`, `POST /api/maintenance`, `POST /api/maintenance/end` | POST: session + CSRF. `UNKNOWN_HOST`, `NOT_IN_MAINTENANCE` (404), `BAD_MINUTES`, `BAD_REASON`, `BAD_HOST` (400) |
| `GET /api/noise?days=7` | At most 14 days. Score = raises a day (full at 3) × (40% + 60% × share cleared within 2 min), a third lower once acknowledged. `medianMs`/`maxMs` are `null` when it never cleared; `lastTs` is the start of the newest occurrence |
| `GET /api/report?day=` | Default today, in the hub's zone. Repeats of an id are one row with `times`. `action` = active now, warn or worse, not acknowledged, not in maintenance. A day without a file is 404 `NO_DATA`, never "all quiet" |
| `GET /api/incident?id=&ts=` | `ts` is any moment the alert was active; without it, the newest occurrence. At most 300 items: alerts are kept first, then the worst events nearest the raise |

Errors are `{"error":{"code","message"}}`. The daily notification uses the same report over the
last 24 h.

Measured on 14 real days (27 to 60 MB each, unoptimised build): report of yesterday 0.4 s, 7 days of
noise 1 s, both answered from memory afterwards; peak memory of the process 20 MB.

## When a condition becomes an alert

`noc-domain/alert` works in three steps, all pure:

1. The rules (`rules.rs`, `invrules.rs`, `memrules.rs`, ...) say what holds now, each with
   `code` and `params`; what cannot be read right now is carried, never dropped.
2. `tracker.rs` (one `Tracker`, owned by the hub) adds memory: how long a condition has held,
   hosts that vanish together (`outage`), the first 90 s after a hub start, alerts that keep
   coming back, hosts in maintenance.
3. The difference with the active set gives the transitions. Everything held back is written as
   an `alert.suppressed` event (`suppress.rs`), one folded event per alert and reason. Rounds of
   a recurring alert get one event each, with their own `active_ms`; the final clear has
   `fields.true_ms`, the time the condition really held (`active_ms` includes the quiet times).

`cargo run -p noc-domain --example replay_alerts -- <day files>` estimates what a change of the
timing rules does to a past log.
