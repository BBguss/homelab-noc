use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use noc_domain::classify::JournalEntry;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::Command;

use super::parse::parse_line;

const MAX_LINE: u64 = 1024 * 1024;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// Runs `cmd args`, feeding parsed entries to `on_entry`; restarts after `restart_delay`
/// whenever the process fails to spawn or exits. Never returns.
pub async fn follow(
    cmd: PathBuf,
    args: Vec<String>,
    on_entry: impl FnMut(JournalEntry) + Send,
    restart_delay: Duration,
) {
    follow_from(cmd, None, args, on_entry, restart_delay).await
}

/// [`follow`], with other arguments for the first start (to catch up on missed entries).
pub async fn follow_from(
    cmd: PathBuf,
    first: Option<Vec<String>>,
    args: Vec<String>,
    on_entry: impl FnMut(JournalEntry) + Send,
    restart_delay: Duration,
) {
    follow_loop(cmd, first, args, parse_line, on_entry, restart_delay).await
}

/// [`follow`] with another line format (macOS `log stream --style ndjson`).
pub async fn follow_with(
    cmd: PathBuf,
    args: Vec<String>,
    parse: fn(&[u8], i64) -> Option<JournalEntry>,
    on_entry: impl FnMut(JournalEntry) + Send,
    restart_delay: Duration,
) {
    follow_loop(cmd, None, args, parse, on_entry, restart_delay).await
}

async fn follow_loop(
    cmd: PathBuf,
    mut first: Option<Vec<String>>,
    args: Vec<String>,
    parse: fn(&[u8], i64) -> Option<JournalEntry>,
    mut on_entry: impl FnMut(JournalEntry) + Send,
    restart_delay: Duration,
) {
    let what = cmd
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    loop {
        match Command::new(&cmd)
            .args(first.take().as_ref().unwrap_or(&args))
            .stdout(Stdio::piped())
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .spawn()
        {
            Err(e) => tracing::warn!("{what}: {e}"),
            Ok(mut child) => {
                if let Some(out) = child.stdout.take() {
                    let mut rd = BufReader::new(out);
                    let mut buf = Vec::new();
                    loop {
                        buf.clear();
                        // Like Go's Scanner, a line over the limit ends the stream.
                        match (&mut rd)
                            .take(MAX_LINE + 1)
                            .read_until(b'\n', &mut buf)
                            .await
                        {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                        if buf.last() == Some(&b'\n') {
                            buf.pop();
                            if buf.last() == Some(&b'\r') {
                                buf.pop();
                            }
                        } else if buf.len() as u64 > MAX_LINE {
                            tracing::warn!("{what}: line exceeds {MAX_LINE} bytes");
                            break;
                        }
                        if let Some(e) = parse(&buf, now_ms()) {
                            on_entry(e);
                        }
                    }
                }
                let _ = child.kill().await;
                let _ = child.wait().await;
                tracing::warn!("{what} exited, restarting");
            }
        }
        tokio::time::sleep(restart_delay).await;
    }
}
