//! Installers for new hosts, served by the hub with its own URL filled in, and the agent
//! downloads they fetch.
//!
//! - `install.sh` (Linux with systemd, macOS with launchd):
//!   `curl -fsSL http://<hub>/install.sh | sudo sh -s -- --token <enroll token> [--name <host>]`
//! - `install.ps1` (Windows, elevated PowerShell):
//!   `& ([scriptblock]::Create((irm http://<hub>/install.ps1))) -Token <enroll token> [-Name <host>]`
//!
//! Both download the agent for the machine's OS and CPU from `/dl/noc-<os>-<arch>`,
//! exchange the one-time enroll token for a per-host agent token, and install + start the
//! agent as a service (systemd unit, LaunchDaemon, Windows service). Run again without a
//! token they update the binary and keep the token and host name; `--uninstall` /
//! `-Uninstall` removes the agent.

const SH_TEMPLATE: &str = r#"#!/bin/sh
# NOC agent installer for Linux (systemd) and macOS (launchd), served by the hub at @HUB@
# Install:   curl -fsSL @HUB@/install.sh | sudo sh -s -- --token <enroll token> [--name <host name>]
# Update:    curl -fsSL @HUB@/install.sh | sudo sh        (new binary; keeps the token and name)
# Uninstall: curl -fsSL @HUB@/install.sh | sudo sh -s -- --uninstall
# Allow updates from the dashboard: add --update-key <public key printed by `noc keygen`>. The
# agent then installs newer releases signed with that key, and nothing else. Take the key from
# your own copy, not from the hub.
set -eu
HUB='@HUB@'
TOKEN=''
NAME=''
UPDATE_KEY=''
UNINSTALL=0
while [ $# -gt 0 ]; do
  case "$1" in
    --token) TOKEN=${2:-}; shift 2 ;;
    --name) NAME=${2:-}; shift 2 ;;
    --update-key) UPDATE_KEY=${2:-}; [ -n "$UPDATE_KEY" ] || { echo "--update-key needs a key" >&2; exit 2; }; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) echo "unsupported system: $(uname -s)" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "unsupported CPU: $(uname -m)" >&2; exit 1 ;;
esac
[ "$(id -u)" = 0 ] || { echo "run as root: ... | sudo sh -s -- ..." >&2; exit 1; }
if [ -f /etc/systemd/system/noc-hub.service ]; then
  echo "this machine runs the NOC hub; its agent is managed with the hub" >&2; exit 1
fi
ETC=/etc/noc
BIN=/usr/local/bin/noc
LABEL=local.noc.agent
PLIST=/Library/LaunchDaemons/$LABEL.plist
UNIT=/etc/systemd/system/noc-agent.service
DROPIN=$UNIT.d/update.conf
LOG=/var/log/noc-agent.log

stop_agent() {
  if [ "$os" = darwin ]; then
    launchctl bootout system/$LABEL 2>/dev/null || true
  else
    systemctl disable --now noc-agent >/dev/null 2>&1 || true
  fi
}

if [ "$UNINSTALL" = 1 ]; then
  stop_agent
  rm -f "$PLIST" /etc/newsyslog.d/noc-agent.conf "$UNIT" "$BIN" "$BIN.prev" "$ETC/agent.token" "$ETC/agent.host" \
    "$ETC/update.pub" "$DROPIN" "${BIN%/*}/.noc.update.json" "${BIN%/*}/.noc.new" "${BIN%/*}/.noc.trial"
  rmdir "$UNIT.d" 2>/dev/null || true
  [ "$os" = linux ] && systemctl daemon-reload 2>/dev/null || true
  rmdir "$ETC" 2>/dev/null || true
  echo "OK: the NOC agent is removed. Revoke this host on the Access page to drop its token on the hub."
  exit 0
fi

# Host name: --name, else the one saved by an earlier install, else the short host name.
if [ -z "$NAME" ] && [ -f "$ETC/agent.host" ]; then NAME=$(cat "$ETC/agent.host"); fi
if [ -z "$NAME" ] && [ -f "$UNIT" ]; then NAME=$(sed -n 's/.*--host \([^ ]*\).*/\1/p' "$UNIT" | head -n 1); fi
if [ -z "$NAME" ]; then NAME=$(hostname -s 2>/dev/null || hostname); fi
case "$NAME" in ''|-*|.*|*[!A-Za-z0-9._-]*) echo "bad host name '$NAME' (pass --name)" >&2; exit 2 ;; esac
[ ${#NAME} -le 64 ] || { echo "host name too long (pass --name)" >&2; exit 2; }
if [ -n "$TOKEN" ]; then
  case "${TOKEN#nocj_}" in ''|*[!0-9a-f]*) echo "malformed --token (copy the command from the Access page)" >&2; exit 2 ;; esac
  [ "${TOKEN#nocj_}" != "$TOKEN" ] || { echo "malformed --token" >&2; exit 2; }
elif [ ! -s "$ETC/agent.token" ]; then
  echo "missing --token (copy the command from the Access page)" >&2; exit 2
fi
if [ -n "$UPDATE_KEY" ]; then
  k=${UPDATE_KEY#nocpk1_}
  case "$k" in *[!0-9a-f]*) k='' ;; esac
  if [ "$k" = "$UPDATE_KEY" ] || [ ${#k} -ne 64 ]; then
    echo "malformed --update-key (it is nocpk1_ and 64 hex digits, printed by: noc keygen)" >&2; exit 2
  fi
fi
command -v curl >/dev/null 2>&1 || { echo "curl is required" >&2; exit 1; }
if [ "$os" = linux ]; then
  command -v systemctl >/dev/null 2>&1 || { echo "systemd is required" >&2; exit 1; }
fi

tmp=$(mktemp -d)
# The binary is staged next to its final place: /tmp is often mounted noexec (e.g. Synology DSM).
install -d -m 0755 /usr/local/bin
new=/usr/local/bin/.noc.new.$$
trap 'rm -rf "$tmp" "$new"' EXIT
echo "== download agent ($os-$arch) from $HUB"
code=$(curl -sS -o "$new" -w '%{http_code}' "$HUB/dl/noc-$os-$arch") || code=000
if [ "$code" = 404 ]; then
  echo "this hub has no agent for $os-$arch (put noc-$os-$arch in the hub's download folder)" >&2; exit 1
elif [ "$code" != 200 ]; then
  echo "download failed (HTTP $code)" >&2; exit 1
fi
chmod 0755 "$new"
"$new" version >/dev/null || { echo "the downloaded agent does not run on this machine" >&2; exit 1; }

if [ -n "$TOKEN" ]; then
  echo "== enroll as $NAME"
  code=$(printf '{"token":"%s","host":"%s"}' "$TOKEN" "$NAME" \
    | curl -sS -o "$tmp/tok" -w '%{http_code}' -H 'Content-Type: application/json' --data-binary @- "$HUB/api/agent/enroll") || code=000
  if [ "$code" != 200 ]; then
    echo "enroll failed (HTTP $code): the token was used or expired. Make a new one on the Access page." >&2
    exit 1
  fi
else
  echo "== update $NAME (keeping its token)"
fi
# Before the agent stops: on a full disk this fails and the old agent keeps running.
if [ -f "$BIN" ]; then cp -p "$BIN" "$BIN.prev"; fi

stop_agent
install -d -m 0755 "$ETC"
[ -n "$TOKEN" ] && install -m 0600 "$tmp/tok" "$ETC/agent.token"
printf '%s\n' "$NAME" > "$tmp/host"
install -m 0644 "$tmp/host" "$ETC/agent.host"
mv -f "$new" "$BIN"
rm -f "${BIN%/*}/.noc.update.json"
if [ -n "$UPDATE_KEY" ]; then
  printf '%s\n' "$UPDATE_KEY" > "$tmp/key"
  install -m 0644 "$tmp/key" "$ETC/update.pub"
  if ! sed 's/#.*//' "$ETC/actions.allow" 2>/dev/null | grep -qw update; then
    printf '\nupdate\n' >> "$ETC/actions.allow"
    chmod 0644 "$ETC/actions.allow"
  fi
  echo "== updates from the dashboard are on (signed releases only)"
fi

if [ "$os" = darwin ]; then
  cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$BIN</string><string>agent</string>
    <string>--hub</string><string>$HUB</string>
    <string>--token-file</string><string>$ETC/agent.token</string>
    <string>--host</string><string>$NAME</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict><key>PATH</key><string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>ProcessType</key><string>Background</string>
  <key>LowPriorityIO</key><true/>
  <key>StandardOutPath</key><string>$LOG</string>
  <key>StandardErrorPath</key><string>$LOG</string>
</dict>
</plist>
EOF
  chmod 0644 "$PLIST"
  chown root:wheel "$PLIST"
  # Rotate the log at 1 MB, keep 3.
  if [ -d /etc/newsyslog.d ]; then
    echo "$LOG 644 3 1024 * J" > /etc/newsyslog.d/noc-agent.conf
  fi
  launchctl bootstrap system "$PLIST"
  launchctl enable system/$LABEL 2>/dev/null || true
  sleep 2
  if launchctl print system/$LABEL 2>/dev/null | grep -q 'state = running'; then
    echo "OK: $NAME now reports to $HUB. It shows up on the dashboard within a few seconds."
  else
    echo "noc-agent did not start; see: tail -n 30 $LOG" >&2
    exit 1
  fi
  exit 0
fi

cat > "$UNIT" <<EOF
[Unit]
Description=NOC agent (metrics + journal -> hub)
After=network-online.target
Wants=network-online.target

[Service]
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=$BIN agent --hub $HUB --token-file $ETC/agent.token --host $NAME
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
chmod 0644 "$UNIT"
if [ -f "$ETC/update.pub" ]; then
  # The unit keeps /usr read-only; an update has to replace the binary. The old option name
  # works on every systemd version (Synology DSM has 219).
  install -d -m 0755 "$UNIT.d"
  printf '[Service]\nReadWriteDirectories=-%s\n' "${BIN%/*}" > "$DROPIN"
  chmod 0644 "$DROPIN"
fi
systemctl daemon-reload
systemctl enable noc-agent >/dev/null 2>&1
systemctl restart noc-agent
sleep 2
if systemctl is-active --quiet noc-agent; then
  echo "OK: $NAME now reports to $HUB. It shows up on the dashboard within a few seconds."
else
  echo "noc-agent did not start; see: journalctl -u noc-agent -n 30" >&2
  exit 1
fi
"#;

const PS1_TEMPLATE: &str = r#"# NOC agent installer for Windows, served by the hub at @HUB@
# Run in an elevated PowerShell (Run as administrator):
#   Install:   & ([scriptblock]::Create((irm @HUB@/install.ps1))) -Token <enroll token> [-Name <host name>]
#   Update:    & ([scriptblock]::Create((irm @HUB@/install.ps1)))      (new binary; keeps the token and name)
#   Uninstall: & ([scriptblock]::Create((irm @HUB@/install.ps1))) -Uninstall
param([string]$Token = '', [string]$Name = '', [switch]$Uninstall)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Hub = '@HUB@'
$Svc = 'noc-agent'
$Dir = Join-Path $env:ProgramFiles 'NOC'
$Exe = Join-Path $Dir 'noc.exe'
$Data = Join-Path $env:ProgramData 'noc'
$TokFile = Join-Path $Data 'agent.token'
$HostFile = Join-Path $Data 'agent.host'
$SvcKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$Svc"

function Fail([string]$Msg) { Write-Host $Msg -ForegroundColor Red; throw $Msg }

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Fail 'run this in an elevated PowerShell (Run as administrator)'
}
if (-not [Environment]::Is64BitOperatingSystem) { Fail 'a 64-bit Windows is required' }

$existing = Get-Service -Name $Svc -ErrorAction SilentlyContinue
function Stop-Agent {
  if ($existing -and $existing.Status -ne 'Stopped') { Stop-Service -Name $Svc -Force }
}

if ($Uninstall) {
  Stop-Agent
  if ($existing) { sc.exe delete $Svc | Out-Null }
  Remove-Item -Recurse -Force $Dir, $Data -ErrorAction SilentlyContinue
  Write-Host 'OK: the NOC agent is removed. Revoke this host on the Access page to drop its token on the hub.'
  return
}

# Host name: -Name, else the one saved by an earlier install, else this machine's.
if (-not $Name -and (Test-Path $HostFile)) { $Name = (Get-Content -Raw $HostFile).Trim() }
if (-not $Name) { $Name = [System.Net.Dns]::GetHostName() }
if ($Name -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$') { Fail "bad host name '$Name' (pass -Name)" }
if ($Token) {
  if ($Token -notmatch '^nocj_[0-9a-f]+$') { Fail 'malformed -Token (copy the command from the Access page)' }
} elseif (-not (Test-Path $TokFile)) {
  Fail 'missing -Token (copy the command from the Access page)'
}

New-Item -ItemType Directory -Force -Path $Dir, $Data | Out-Null
# Only SYSTEM and Administrators may read the token (and the log).
icacls $Data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

# Staged with an .exe name: PowerShell only runs executables by their extension.
$new = Join-Path $Dir 'noc.new.exe'
Write-Host "== download agent (windows-amd64) from $Hub"
try {
  Invoke-WebRequest -UseBasicParsing -Uri "$Hub/dl/noc-windows-amd64.exe" -OutFile $new
} catch {
  Fail "download failed: $($_.Exception.Message) (does the hub have noc-windows-amd64.exe in its download folder?)"
}
& $new version | Out-Null
if ($LASTEXITCODE -ne 0) { Remove-Item -Force $new; Fail 'the downloaded agent does not run on this machine' }

if ($Token) {
  Write-Host "== enroll as $Name"
  $body = @{ token = $Token; host = $Name } | ConvertTo-Json -Compress
  try {
    $r = Invoke-WebRequest -UseBasicParsing -Method Post -Uri "$Hub/api/agent/enroll" -ContentType 'application/json' -Body $body
  } catch {
    Remove-Item -Force $new
    Fail 'enroll failed: the token was used or expired. Make a new one on the Access page.'
  }
  $tok = if ($r.Content -is [byte[]]) { [Text.Encoding]::ASCII.GetString($r.Content) } else { [string]$r.Content }
} else {
  Write-Host "== update $Name (keeping its token)"
}

Stop-Agent
if ($Token) { Set-Content -NoNewline -Encoding ascii -Path $TokFile -Value $tok.Trim() }
Set-Content -NoNewline -Encoding ascii -Path $HostFile -Value $Name
Move-Item -Force $new $Exe

$bin = "`"$Exe`" agent --windows-service --hub $Hub --token-file `"$TokFile`" --host $Name"
if ($existing) {
  Set-ItemProperty -Path $SvcKey -Name ImagePath -Value $bin
  Set-Service -Name $Svc -StartupType Automatic
} else {
  New-Service -Name $Svc -BinaryPathName $bin -DisplayName 'NOC agent' -StartupType Automatic `
    -Description "Reports metrics, inventory and events to the NOC hub at $Hub" | Out-Null
}
# Restart after a crash: 5 s, 5 s, then 30 s; reset the count after a day.
sc.exe failure $Svc reset= 86400 actions= restart/5000/restart/5000/restart/30000 | Out-Null
Start-Service -Name $Svc
Start-Sleep -Seconds 3
if ((Get-Service -Name $Svc).Status -eq 'Running') {
  Write-Host "OK: $Name now reports to $Hub. It shows up on the dashboard within a few seconds."
} else {
  Fail "noc-agent did not start; see $Data\agent.log"
}
"#;

/// Download names the hub may serve, Go-style `noc-<os>-<arch>`.
pub const DOWNLOADS: &[&str] = &[
    "noc-linux-amd64",
    "noc-linux-arm64",
    "noc-darwin-arm64",
    "noc-darwin-amd64",
    "noc-windows-amd64.exe",
];

/// The download name of the running hub's own binary, which serves as that platform's
/// agent when the download folder has none.
pub fn own_download() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "noc-linux-amd64",
        ("linux", "aarch64") => "noc-linux-arm64",
        ("macos", "aarch64") => "noc-darwin-arm64",
        ("macos", "x86_64") => "noc-darwin-amd64",
        ("windows", "x86_64") => "noc-windows-amd64.exe",
        _ => "",
    }
}

/// `noc-<os>-<arch>.sig` of a known download.
fn is_sig(name: &str) -> bool {
    name.strip_suffix(".sig").is_some_and(|n| {
        DOWNLOADS
            .iter()
            .any(|d| d.strip_suffix(".exe").unwrap_or(d) == n)
    })
}

/// The file behind `/dl/<name>`: `<dl_dir>/<name>`, else the hub's own executable for its
/// platform; `None` for unknown names and missing files.
pub fn resolve(
    dl_dir: Option<&std::path::Path>,
    own: Option<&std::path::Path>,
    name: &str,
) -> Option<std::path::PathBuf> {
    if is_sig(name) {
        return dl_dir.map(|d| d.join(name)).filter(|p| p.is_file());
    }
    if !DOWNLOADS.contains(&name) {
        return None;
    }
    if let Some(p) = dl_dir.map(|d| d.join(name)).filter(|p| p.is_file()) {
        return Some(p);
    }
    own.filter(|_| name == own_download())
        .filter(|p| p.is_file())
        .map(std::path::Path::to_path_buf)
}

/// Download names that resolve to a file, in [`DOWNLOADS`] order.
pub fn available(dl_dir: Option<&std::path::Path>, own: Option<&std::path::Path>) -> Vec<String> {
    DOWNLOADS
        .iter()
        .filter(|n| resolve(dl_dir, own, n).is_some())
        .map(|n| n.to_string())
        .collect()
}

/// `Host` header values the script may embed: host name / IPv4 / [IPv6], optional port.
pub fn valid_authority(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 255
        && h.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b':' | b'[' | b']'))
}

/// `install.sh` for a hub reachable at `http://<authority>` (caller validates the authority).
pub fn script(authority: &str) -> String {
    SH_TEMPLATE.replace("@HUB@", &format!("http://{authority}"))
}

/// `install.ps1` for a hub reachable at `http://<authority>`.
pub fn script_ps1(authority: &str) -> String {
    PS1_TEMPLATE.replace("@HUB@", &format!("http://{authority}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_filter() {
        for ok in ["192.0.2.10:5195", "noc.lan", "[fd7a::1]:5195"] {
            assert!(valid_authority(ok), "{ok}");
        }
        for bad in ["", "a b", "x';rm -rf /;'", "h/p", "a$b", "a`b`"] {
            assert!(!valid_authority(bad), "{bad}");
        }
    }

    #[test]
    fn script_fills_hub() {
        let s = script("10.0.0.1:5195");
        assert!(s.starts_with("#!/bin/sh"));
        assert!(s.contains("HUB='http://10.0.0.1:5195'"));
        assert!(!s.contains("@HUB@"));
        // Never exec from the temp dir (noexec /tmp on NAS systems).
        assert!(!s.contains("\"$tmp/noc\""));
        // Per-OS download, launchd on macOS, idempotent update and uninstall.
        assert!(s.contains("$HUB/dl/noc-$os-$arch"));
        assert!(s.contains("/Library/LaunchDaemons/$LABEL.plist"));
        assert!(s.contains("<key>KeepAlive</key><true/>"));
        assert!(s.contains("--uninstall"));
        assert!(s.contains("keeping its token"));
    }

    /// Runs the script with its paths moved into a temp dir and `systemctl`, `id` and `curl`
    /// replaced by stubs.
    #[cfg(target_os = "linux")]
    #[test]
    fn update_key_opts_the_host_in() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = |s: &str| d.path().join(s);
        let bin = p("stubs");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(p("etc/systemd/system")).unwrap();
        for (n, body) in [
            ("systemctl", "exit 0"),
            ("id", "echo 0"),
            ("sleep", "exit 0"),
            // curl -sS -o FILE -w ... URL
            (
                "curl",
                "printf '#!/bin/sh\\nexit 0\\n' > \"$3\"; printf 200",
            ),
        ] {
            std::fs::write(bin.join(n), format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(bin.join(n), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let root = d.path().to_str().unwrap();
        let s = script("192.0.2.1:5195")
            .replace("/etc/", &format!("{root}/etc/"))
            .replace("ETC=/etc/noc", &format!("ETC={root}/etc/noc"))
            .replace("/usr/local/bin/", &format!("{root}/bin/"))
            .replace("0755 /usr/local/bin\n", &format!("0755 {root}/bin\n"));
        std::fs::write(p("install.sh"), s).unwrap();
        let path = format!("{}:/usr/bin:/bin", bin.display());
        let run = |args: &[&str]| {
            let o = std::process::Command::new("sh")
                .arg(p("install.sh"))
                .args(args)
                .env("PATH", &path)
                .output()
                .unwrap();
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            (o.status.success(), text)
        };
        let read = |s: &str| std::fs::read_to_string(p(s)).unwrap_or_default();
        let tok = ["--token", "nocj_ab12", "--name", "pi"];
        let key = format!("nocpk1_{}", "ab".repeat(32));

        for bad in ["", "nocpk1_12", "x", &"ab".repeat(32)] {
            let (ok, out) = run(&[&tok[..], &["--update-key", bad]].concat());
            assert!(!ok && out.contains("--update-key"), "{bad}: {out}");
        }
        let (ok, out) = run(&tok);
        assert!(ok, "{out}");
        assert!(!p("etc/noc/update.pub").exists(), "never on by itself");
        assert!(!p("etc/systemd/system/noc-agent.service.d").exists());

        std::fs::write(p("etc/noc/actions.allow"), "firewall # no update yet").unwrap();
        for _ in 0..2 {
            let (ok, out) = run(&["--update-key", &key]);
            assert!(ok, "{out}");
        }
        assert_eq!(read("etc/noc/update.pub").trim(), key);
        let groups = noc_domain::action::Group::parse_list(&read("etc/noc/actions.allow"));
        assert_eq!(groups.unwrap().len(), 2, "added once, firewall kept");
        assert_eq!(
            read("etc/systemd/system/noc-agent.service.d/update.conf"),
            format!("[Service]\nReadWriteDirectories=-{root}/bin\n")
        );
        // A plain re-run keeps the key.
        assert!(run(&[]).0);
        assert_eq!(read("etc/noc/update.pub").trim(), key);
        assert!(run(&["--uninstall"]).0);
        assert!(!p("etc/noc/update.pub").exists() && !p("bin/noc").exists());
        assert!(!p("etc/systemd/system/noc-agent.service.d").exists());
    }

    #[test]
    fn ps1_fills_hub() {
        let s = script_ps1("10.0.0.1:5195");
        assert!(s.contains("$Hub = 'http://10.0.0.1:5195'"));
        assert!(!s.contains("@HUB@"));
        assert!(s.contains("param([string]$Token = '', [string]$Name = '', [switch]$Uninstall)"));
        assert!(s.contains("/dl/noc-windows-amd64.exe"));
        assert!(s.contains("--windows-service"));
        // No `exit`: the script runs inside the user's shell and must not close it.
        assert!(!s.lines().any(|l| l.trim_start().starts_with("exit")));
    }

    #[test]
    fn downloads_resolve_from_dir_or_own_binary() {
        let d = std::env::temp_dir().join(format!("noc-dl-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("noc-darwin-arm64"), b"x").unwrap();
        std::fs::write(d.join("noc-evil"), b"x").unwrap();
        std::fs::write(d.join("noc-windows-amd64.sig"), b"x").unwrap();
        assert!(resolve(Some(&d), None, "noc-windows-amd64.sig").is_some());
        assert!(resolve(Some(&d), None, "noc-darwin-arm64.sig").is_none());
        assert!(resolve(Some(&d), None, "noc-evil.sig").is_none());
        let own = d.join("own");
        std::fs::write(&own, b"x").unwrap();
        assert!(resolve(Some(&d), None, "noc-darwin-arm64").is_some());
        assert!(resolve(Some(&d), None, "noc-evil").is_none());
        assert!(resolve(Some(&d), None, "../own").is_none());
        assert!(resolve(Some(&d), None, "noc-windows-amd64.exe").is_none());
        let own_name = own_download();
        if !own_name.is_empty() {
            assert_eq!(resolve(Some(&d), Some(&own), own_name), Some(own.clone()));
        }
        let av = available(Some(&d), Some(&own));
        assert!(av.contains(&"noc-darwin-arm64".to_string()));
        assert!(!av.contains(&"noc-darwin-amd64".to_string()));
        assert!(available(None, None).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }
}
