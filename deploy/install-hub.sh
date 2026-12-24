#!/bin/sh
# NOC hub installer for Linux with systemd (amd64, arm64).
# Install or update: curl -fsSL https://github.com/BBguss/homelab-noc/releases/latest/download/install-hub.sh | sudo sh
# Uninstall:         ... | sudo sh -s -- --uninstall           (keeps /var/lib/noc and /etc/noc)
#
# Installs /usr/local/bin/noc, the user "noc", and two services: noc-hub (dashboard, port 5195)
# and noc-agent (watches this machine). The agents for other systems go to /var/lib/noc/dl, where
# the hub hands them out. Every download is checked against SHA256SUMS of the same release.
# Everything runs from main() at the end, so a cut-off download does nothing.
set -eu

BASE=${NOC_RELEASE_URL:-https://github.com/BBguss/homelab-noc/releases/latest/download}
BIN=/usr/local/bin/noc
ETC=/etc/noc
DATA=/var/lib/noc
HUB_UNIT=/etc/systemd/system/noc-hub.service
AGENT_UNIT=/etc/systemd/system/noc-agent.service
FILES='noc-linux-amd64 noc-linux-arm64 noc-darwin-amd64 noc-darwin-arm64 noc-windows-amd64.exe'

die() { echo "$*" >&2; exit 1; }

uninstall() {
  [ -f "$HUB_UNIT" ] || die "the NOC hub is not installed here"
  systemctl disable --now noc-agent noc-hub >/dev/null 2>&1 || true
  rm -f "$HUB_UNIT" "$AGENT_UNIT" "$BIN" "$BIN.prev"
  systemctl daemon-reload
  echo "OK: the NOC hub is removed. Your data is still in $DATA and $ETC; delete them if you do not need them."
}

fetch() { # name: download into $tmp and check it
  curl -fsSL --connect-timeout 20 --retry 3 -o "$tmp/$1" "$BASE/$1" || die "download failed: $BASE/$1"
  want=$(awk -v f="$1" '$2 == f || $2 == "*" f { print $1 }' "$tmp/SHA256SUMS")
  [ -n "$want" ] || die "$1 is not listed in SHA256SUMS"
  [ "$(sha256sum "$tmp/$1" | cut -d ' ' -f 1)" = "$want" ] || die "checksum of $1 does not match; nothing was installed"
}

answers() { # the hub's health check
  for _ in $(seq 60); do
    curl -fsS -o /dev/null http://127.0.0.1:5195/healthz 2>/dev/null && return 0
    sleep 1
  done
  return 1
}

units() {
  cat > "$HUB_UNIT" <<EOF
[Unit]
Description=NOC hub (dashboard and alerts) on port 5195
After=network-online.target
Wants=network-online.target

[Service]
User=noc
Group=noc
ExecStart=$BIN hub --listen :5195 --data $DATA --agent-token-file $ETC/agent.token
Restart=always
RestartSec=3
StateDirectory=noc
StateDirectoryMode=0750
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
MemoryMax=256M

[Install]
WantedBy=multi-user.target
EOF
  cat > "$AGENT_UNIT" <<EOF
[Unit]
Description=NOC agent (metrics + journal -> hub)
After=network-online.target noc-hub.service
Wants=network-online.target

[Service]
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=$BIN agent --hub http://127.0.0.1:5195 --token-file $ETC/agent.token
Restart=always
RestartSec=3
NoNewPrivileges=yes
ProtectSystem=full
PrivateTmp=yes
Nice=5
MemoryMax=128M

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "$HUB_UNIT" "$AGENT_UNIT"
}

main() {
  [ "$(uname -s)" = Linux ] || die "the hub runs on Linux; other systems can run the agent"
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "unsupported CPU: $(uname -m) (64-bit x86 or ARM is needed)" ;;
  esac
  [ "$(id -u)" = 0 ] || die "run as root: ... | sudo sh"
  [ -d /run/systemd/system ] || die "systemd is required"
  case "${1:-}" in
    '') ;;
    --uninstall) uninstall; return ;;
    *) die "unknown option: $1" ;;
  esac
  for c in curl sha256sum awk; do command -v "$c" >/dev/null 2>&1 || die "$c is required"; done
  update=0
  if [ -f "$HUB_UNIT" ]; then
    update=1
  elif [ -f "$AGENT_UNIT" ]; then
    die "this machine runs a NOC agent for another hub; remove that agent first"
  elif curl -s -o /dev/null http://127.0.0.1:5195/ 2>/dev/null; then
    die "port 5195 is already in use"
  fi

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp" "$BIN.new"' EXIT
  echo "== download NOC (linux-$arch, and the agents for other systems)"
  curl -fsSL --connect-timeout 20 --retry 3 -o "$tmp/SHA256SUMS" "$BASE/SHA256SUMS" || die "download failed: $BASE/SHA256SUMS"
  for f in $FILES; do fetch "$f"; done
  # Not run from /tmp: it is often mounted noexec.
  install -d -m 0755 /usr/local/bin
  install -m 0755 "$tmp/noc-linux-$arch" "$BIN.new"
  "$BIN.new" version >/dev/null || die "the downloaded binary does not run on this machine"

  if [ "$update" = 0 ]; then
    if ! id noc >/dev/null 2>&1; then
      nologin=$(command -v nologin || echo /bin/false)
      useradd --system --user-group --home-dir "$DATA" --no-create-home --shell "$nologin" noc
    fi
    install -d -m 0755 "$ETC"
    if [ ! -s "$ETC/agent.token" ]; then
      (umask 077; od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > "$ETC/agent.token")
    fi
    chown root:noc "$ETC/agent.token"
    chmod 0640 "$ETC/agent.token"
    install -d -m 0750 -o noc -g noc "$DATA"
    units
  fi
  owner=$(stat -c %U:%G "$DATA")
  install -d -m 0755 -o "${owner%:*}" -g "${owner#*:}" "$DATA/dl"
  for f in $FILES; do
    install -m 0755 -o "${owner%:*}" -g "${owner#*:}" "$tmp/$f" "$DATA/dl/.$f.new"
    mv -f "$DATA/dl/.$f.new" "$DATA/dl/$f"
  done
  if [ -f "$BIN" ]; then cp -p "$BIN" "$BIN.prev"; fi
  mv -f "$BIN.new" "$BIN"

  echo "== start"
  systemctl daemon-reload
  systemctl enable noc-hub >/dev/null 2>&1
  systemctl restart noc-hub
  if ! answers; then
    if [ "$update" = 1 ] && [ -f "$BIN.prev" ]; then
      cp -p "$BIN.prev" "$BIN.new" && mv -f "$BIN.new" "$BIN"
      systemctl restart noc-hub
      die "the new version did not start, so the old one is back; see: journalctl -u noc-hub -n 30"
    fi
    die "noc-hub did not start; see: journalctl -u noc-hub -n 30"
  fi
  if [ -f "$AGENT_UNIT" ]; then
    systemctl enable noc-agent >/dev/null 2>&1
    systemctl restart noc-agent
  fi

  echo
  if [ "$update" = 1 ]; then
    echo "OK: updated to $("$BIN" version)"
    return
  fi
  ip=$(ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1)
  echo "OK: NOC is running and already watches this machine."
  echo "  Open:       http://${ip:-<address of this machine>}:5195/login"
  if [ -s "$DATA/setup-code" ]; then echo "  Setup code: $(cat "$DATA/setup-code")"; fi
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
    echo "  The ufw firewall is on. If the page does not open, allow your network, for example:"
    echo "    sudo ufw allow from 192.168.0.0/16 to any port 5195 proto tcp"
  fi
}

main "$@"
