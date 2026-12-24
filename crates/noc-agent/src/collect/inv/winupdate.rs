//! Windows Update: a reboot that is waiting (registry flags, cheap) and the pending update
//! count from the Windows Update Agent COM API. The search can take minutes and contacts
//! Microsoft, so the runtime runs it every 6 h on its own task.
use super::Outcome;
use noc_domain::inv::Updates;

/// PowerShell for the search; prints `pending;security` (Security Updates category or an
/// MSRC severity counts as security).
pub const SEARCH_PS: &str = "$ErrorActionPreference='Stop';\
$r=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0 and Type=''Software''');\
$s=0;foreach($u in $r.Updates){if($u.MsrcSeverity -or ($u.Categories|Where-Object{$_.Name -eq 'Security Updates'})){$s++}};\
Write-Output (\"{0};{1}\" -f $r.Updates.Count,$s)";

/// Registry keys whose presence means a reboot is pending.
pub const REBOOT_KEYS: &[&str] = &[
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
];

/// The search's `pending;security` line (the last such line wins).
pub fn parse_search(out: &str) -> Option<(u32, u32)> {
    out.lines().rev().find_map(|l| {
        let (p, s) = l.trim().split_once(';')?;
        Some((p.trim().parse().ok()?, s.trim().parse().ok()?))
    })
}

#[cfg(windows)]
pub async fn sample() -> Outcome<Updates> {
    use super::exec;
    use std::time::Duration;
    let reboot = REBOOT_KEYS
        .iter()
        .any(|k| crate::collect::windows::reg_key_exists(k));
    let out = exec(
        Duration::from_secs(900),
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", SEARCH_PS],
        &[],
    )
    .await;
    match out {
        Outcome::Ok(s) => match parse_search(&s) {
            Some((pending, security)) => Outcome::Ok(Updates {
                pending,
                security,
                reboot,
                reboot_pkgs: Vec::new(),
            }),
            None => Outcome::Error("Windows Update search: no result".into()),
        },
        o => o.map(|_| unreachable!()),
    }
}

#[cfg(not(windows))]
pub async fn sample() -> Outcome<Updates> {
    Outcome::Absent("updates: not supported on this OS".into())
}
