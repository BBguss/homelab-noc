//! Helpers for collectors made of several independent sections (Synology, Proxmox VE): a
//! section that fails adds a [`Fault`] and keeps its last good data, the others still report.
use super::on_path;
use noc_domain::inv::{CollectorState, CollectorStatus};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

const MSG_MAX: usize = 300;

/// Why one section could not be read.
#[derive(Clone, Debug, PartialEq)]
pub struct Fault {
    /// `not_present`, `not_installed`, `denied`, `timeout`, `failed` (see [`CollectorStatus`]).
    pub reason: &'static str,
    pub tool: String,
    pub msg: String,
}

impl Fault {
    pub fn new(reason: &'static str, tool: impl Into<String>, msg: impl Into<String>) -> Self {
        Self {
            reason,
            tool: tool.into(),
            msg: msg.into(),
        }
    }

    pub fn failed(tool: impl Into<String>, msg: impl Into<String>) -> Self {
        Self::new("failed", tool, msg)
    }

    pub fn io(path: &str, e: &std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::NotFound => {
                Self::new("not_present", path, format!("{path}: not found"))
            }
            std::io::ErrorKind::PermissionDenied => {
                Self::new("denied", path, format!("{path}: permission denied"))
            }
            _ => Self::failed(path, format!("{path}: {e}")),
        }
    }
}

/// What a sectioned collector reports: the data (with last good sections kept) and its status.
#[derive(Clone, Debug, PartialEq)]
pub struct Reading<T> {
    /// `None` when there is nothing to show (source absent, or nothing was ever read).
    pub value: Option<T>,
    pub status: CollectorStatus,
}

impl<T> Reading<T> {
    /// The source does not exist on this host.
    pub fn absent(name: &str, f: Fault) -> Self {
        Self {
            value: None,
            status: CollectorStatus {
                state: CollectorState::Absent,
                ..status(name, &[f], 0)
            },
        }
    }
}

/// Status of a run with these faults (none: ok). The first fault gives `reason` and `tool`.
pub fn status(name: &str, faults: &[Fault], ok_at: i64) -> CollectorStatus {
    let Some(first) = faults.first() else {
        return CollectorStatus {
            name: name.into(),
            ok_at,
            ..Default::default()
        };
    };
    let all: Vec<&str> = faults.iter().map(|f| f.msg.as_str()).collect();
    CollectorStatus {
        name: name.into(),
        state: if first.reason == "denied" {
            CollectorState::Denied
        } else {
            CollectorState::Error
        },
        msg: clip(&all.join("; "), MSG_MAX),
        reason: first.reason.into(),
        tool: first.tool.clone(),
        ok_at,
    }
}

/// At most `max` characters, control characters replaced by spaces, trimmed.
pub fn clip(s: &str, max: usize) -> String {
    let t = s.trim();
    let mut out: String = t
        .chars()
        .take(max)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if t.chars().nth(max).is_some() {
        out.push('…');
    }
    out
}

/// Read at most `cap` bytes; `true` when there was more.
async fn read_capped(r: impl AsyncRead + Unpin, cap: usize) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    r.take(cap as u64 + 1).read_to_end(&mut buf).await?;
    let more = buf.len() > cap;
    buf.truncate(cap);
    Ok((buf, more))
}

/// Run `prog args` and return its stdout. The child is killed on timeout and when it prints
/// more than `cap` bytes.
pub async fn run(
    prog: &str,
    args: &[&str],
    timeout: Duration,
    cap: usize,
) -> Result<String, Fault> {
    let tool = Path::new(prog)
        .file_name()
        .map_or_else(|| prog.to_string(), |n| n.to_string_lossy().into_owned());
    let missing = if prog.contains('/') {
        !Path::new(prog).is_file()
    } else {
        !on_path(prog)
    };
    if missing {
        return Err(Fault::new(
            "not_installed",
            &tool,
            format!("{tool} not installed"),
        ));
    }
    let mut child = tokio::process::Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("LC_ALL", "C")
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| Fault::io(prog, &e))?;
    let (Some(out), Some(err)) = (child.stdout.take(), child.stderr.take()) else {
        return Err(Fault::failed(&tool, format!("{tool}: no output pipe")));
    };
    let work = async {
        let (o, e) = tokio::join!(read_capped(out, cap), read_capped(err, 64 << 10));
        let (o, more) = o?;
        if more {
            return Ok((None, o, Vec::new()));
        }
        let st = child.wait().await?;
        std::io::Result::Ok((Some(st), o, e.map(|x| x.0).unwrap_or_default()))
    };
    let what = args.iter().find(|a| a.starts_with('/')).unwrap_or(&"");
    let label = format!("{tool} {what}");
    let label = label.trim_end();
    match tokio::time::timeout(timeout, work).await {
        Err(_) => Err(Fault::new(
            "timeout",
            &tool,
            format!("{label}: timed out after {}s", timeout.as_secs()),
        )),
        Ok(Err(e)) => Err(Fault::failed(&tool, format!("{label}: {e}"))),
        Ok(Ok((None, ..))) => Err(Fault::failed(
            &tool,
            format!("{label}: more than {} MB of output", cap >> 20),
        )),
        Ok(Ok((Some(st), o, _))) if st.success() => Ok(String::from_utf8_lossy(&o).into_owned()),
        Ok(Ok((Some(st), _, e))) => {
            let e = String::from_utf8_lossy(&e);
            let low = e.to_ascii_lowercase();
            let denied = [
                "permission denied",
                "must be root",
                "run as root",
                "operation not permitted",
            ]
            .iter()
            .any(|p| low.contains(p));
            let line = e.lines().rfind(|l| !l.trim().is_empty()).unwrap_or("");
            Err(Fault::new(
                if denied { "denied" } else { "failed" },
                &tool,
                format!(
                    "{label}: exit {}: {}",
                    st.code().unwrap_or(-1),
                    clip(line, 160)
                ),
            ))
        }
    }
}
