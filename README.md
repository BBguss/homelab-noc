# NOC: homelab monitoring that tells you how to fix it

**Self-hosted server monitoring for homelabs.** NOC reads the logs and state of your Linux servers, NAS, Proxmox host, Raspberry Pi, Mac and Windows machines, then writes down in plain sentences what broke, when it came back and what to check. One Rust binary, no cloud account, no database to run.

[Website](https://nouworks.kroombox.online/noc/) | [Quick start](#quick-start) | [What it watches](#what-it-watches) | [Comparison](#noc-prometheus--grafana-or-uptime-kuma) | [FAQ](#faq)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="site/public/img/desk-overview-en-dark.webp">
  <img src="site/public/img/desk-overview-en-light.webp" alt="NOC homelab dashboard: one dead host, a disk with bad sectors and a stopped Docker container, each with what to do">
</picture>

## Raw logs in, plain sentences out

| What the log says | What you read in NOC |
|---|---|
| `kernel: Out of memory: Killed process 48121 (python3)` | **Out of memory: the kernel killed python3.** Find out why memory ran out; add memory or limit the app. |
| `kernel: blk_update_request: I/O error, dev sdb` | **Disk I/O error.** This can mean a failing disk or cable. Check SMART and back up important data soon. |
| `sshd: Invalid user admin from 203.0.113.7` | **Unknown user: admin from 203.0.113.7.** Usually automated scanning. Make sure password login is off and keys are used. |

The explanations come from built-in rules that run on your own machine. There is no AI and no query language to learn.

## Why NOC

- **It says what to do.** Common problems come with an explanation, a suggestion and a command to check.
- **Fewer false alarms.** An alert waits until a problem lasts, repeats are grouped, and an outage that hits several hosts is reported once.
- **A dead host looks dead.** Its last temperature and activity are kept apart, so nobody mistakes them for the current state.
- **Light to run.** One binary per machine. The hub keeps its history in plain files.
- **Your data stays home.** Events and metrics are stored on your hub. No account, no telemetry.
- **Read-only by default.** Agents change nothing until you allow it on that host.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="site/public/img/desk-host-en-dark.webp">
  <img src="site/public/img/desk-host-en-light.webp" alt="A host that stopped reporting: NOC shows it as offline and keeps its last known data separate">
</picture>

## What it watches

| Area | Examples |
|---|---|
| Services | systemd units, Docker containers and PM2 apps that failed, stopped or keep restarting |
| Network | cables, Wi-Fi, gateway, DNS, internet, NFS servers that stop responding |
| Hardware | CPU and disk temperature, memory pressure, NVIDIA GPUs, UPS batteries, SMART disk health |
| Storage | disks filling up and when they will be full, RAID, ZFS |
| Backups | backups that are too old or failed, including Proxmox and Synology jobs |
| Security | firewall off, failed SSH logins, open ports, pending security updates |

Alerts go to **Telegram, Discord, ntfy, email or a webhook**, with quiet hours, a daily summary and a maintenance mode.

| Part | Runs on |
|---|---|
| Hub (dashboard and alerts) | Linux |
| Agent | Linux with systemd (amd64, arm64, Raspberry Pi), Proxmox VE, Synology DSM 7, macOS, Windows |

## Quick start

On a Linux machine that is always on (amd64 or arm64 with systemd, for example a mini PC or a Raspberry Pi):

```sh
curl -fsSL https://github.com/BBguss/homelab-noc/releases/latest/download/install-hub.sh | sudo sh
```

1. Open the address it prints, enter the setup code and choose a password. The hub machine is already being watched.
2. On **Access & agents**, create an install command and run it on the next machine you want to watch.

[The script](deploy/install-hub.sh) checks every download against `SHA256SUMS`. Run it again to update; add `-s -- --uninstall` after `sudo sh` to remove NOC. Single files for Linux, macOS and Windows are on the [releases page](https://github.com/BBguss/homelab-noc/releases/latest). Version 2.0 is in alpha.

### Build from source

You need [Rust](https://rustup.rs) and a C compiler; the web UI has no build step.

```sh
git clone https://github.com/BBguss/homelab-noc.git
cd homelab-noc
cargo build --release -p noc-cli
sudo install -m 0755 target/release/noc /usr/local/bin/noc
sudo noc hub
```

To keep the hub running, use the example unit [`deploy/noc-hub.service`](deploy/noc-hub.service). `scripts/release.sh` builds the files of a release.

The hub hands out its own binary to other Linux machines of the same type. If their system is older than the hub's, build a static one instead: `--target x86_64-unknown-linux-musl`. For an agent without the hub (macOS, Windows, small devices), add `--no-default-features`.

The hub accepts private networks only and uses plain HTTP. Do not forward its port to the internet; use a VPN such as Tailscale or WireGuard, or a tunnel that adds HTTPS.

## NOC, Prometheus + Grafana, or Uptime Kuma?

| | NOC | Prometheus + Grafana | Uptime Kuma |
|---|---|---|---|
| Starts from | events in logs and host state | metrics over time | checks from outside, such as HTTP and ping |
| What you install | one binary on each machine | Prometheus, Grafana and an exporter on each machine | one app on one machine |
| Alert rules | built in | written by you or imported | set per monitor |
| Suggested fixes | yes, for common problems | written by you | no |
| Best for | small homelabs | many servers and fully custom charts | websites and public status pages |

Some people run NOC next to one of the others.

## FAQ

**Is NOC free?** Yes, open source under the MIT license, with no paid version.

**Does my data leave my network?** No. The only outgoing traffic is a small connection check and the notifications you set up yourself.

**Do I need to know Linux well?** You need to open a terminal and paste a command. NOC is made for people who are still learning, too.

**What if the machine running NOC dies?** Run [`noc watch`](docs/watch.md) on another machine. It messages you when the hub goes down and when it is back.

**How many hosts can it watch?** It is designed for small homelabs of about 5 hosts. There is no limit in the code, but larger setups are not the target yet.

## Public front page (optional)

By default `/` leads to the sign-in page. If `<data>/site/index.html` exists (or the folder given with `--site-dir`), visitors who are not signed in see those static pages instead; the dashboard stays at `/login`. The pages of the [NOC website](https://nouworks.kroombox.online/noc/) are in [`site/`](site) and work for this: edit `site/site.config.json`, run `node site/build.mjs` and copy `site/dist/`.

Sign-in is locked per address after 5 failures: 15 minutes at first, then 1, 6 and 24 hours. All internet visitors together get 60 failures an hour; your own network is not held by that. The PIN works only from your own network, also when the hub is behind a Cloudflare tunnel or a reverse proxy on the same machine (the proxy must send `CF-Connecting-IP` or `X-Forwarded-For`).

## Develop

```sh
scripts/check.sh            # format, lints, tests, licences, layers (needs cargo-deny)
(cd web && node --test)     # UI tests
```

- [Architecture](docs/architecture.md)
- [Agent updates from the dashboard](docs/agent-updates.md)
- [Watching the hub from outside](docs/watch.md)
- [UPS](docs/ups.md)
- [Alert codes and HTTP API](docs/alert-codes.md)

## Contact

Questions and security reports: <mbagusburhan20@gmail.com>. Please do not open a public issue for a security problem.

## License

[MIT](LICENSE). Bundled third-party software: [THIRD-PARTY.md](THIRD-PARTY.md).
