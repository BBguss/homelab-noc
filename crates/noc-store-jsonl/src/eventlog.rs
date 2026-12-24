use anyhow::{Context, bail};
use noc_app::{DayReader, EventLog, LineFilter};
use noc_domain::event::Event;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Longest line read back (Go: `bufio.Scanner` buffer cap of 1 MiB).
/// Deliberate divergence from Go: an over-long line is skipped on its own,
/// whereas Go's scanner errors out and abandons the rest of the file.
const MAX_LINE: usize = 1024 * 1024;

/// `events-YYYY-MM-DD.jsonl` files in one directory; the last line per id wins.
pub struct JsonlEventLog {
    dir: PathBuf,
    cur: Option<(String, File)>,
}

fn valid_day(day: &str) -> bool {
    let b = day.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                *c == b'-'
            } else {
                c.is_ascii_digit()
            }
        })
}

impl JsonlEventLog {
    pub fn new(dir: PathBuf) -> anyhow::Result<Self> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o750)
            .create(&dir)
            .with_context(|| format!("create {}", dir.display()))?;
        Ok(JsonlEventLog { dir, cur: None })
    }

    /// Like `read_day`, also reporting how many lines were skipped.
    pub fn read_day_counted(&self, day: &str) -> anyhow::Result<(Vec<Event>, Skipped)> {
        read_day_in(&self.dir, day)
    }

    fn day_path(&self, day: &str) -> anyhow::Result<PathBuf> {
        day_path_in(&self.dir, day)
    }
}

fn day_path_in(dir: &Path, day: &str) -> anyhow::Result<PathBuf> {
    if !valid_day(day) {
        bail!("invalid day {day:?}, want YYYY-MM-DD");
    }
    Ok(dir.join(format!("events-{day}.jsonl")))
}

fn read_day_in(dir: &Path, day: &str) -> anyhow::Result<(Vec<Event>, Skipped)> {
    let (mut all, mut idx) = (Vec::new(), HashMap::new());
    let skipped = read_file(&day_path_in(dir, day)?, false, &mut all, &mut idx)?;
    Ok((all, skipped))
}

/// Lock-free reader over the same directory; a line still being appended
/// is skipped as unparseable, like Go's reader.
struct JsonlDayReader {
    dir: PathBuf,
}

impl DayReader for JsonlDayReader {
    fn read_day(&self, day: &str) -> anyhow::Result<Vec<Event>> {
        Ok(read_day_in(&self.dir, day)?.0)
    }

    /// Streams the file; only lines that pass the filter are parsed.
    fn scan_day(
        &self,
        day: &str,
        filter: &LineFilter,
        each: &mut dyn FnMut(Event),
    ) -> anyhow::Result<bool> {
        let path = day_path_in(&self.dir, day)?;
        let f = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e).with_context(|| format!("open {}", path.display())),
        };
        let find = memchr::memmem::Finder::new(filter.contains);
        let mut r = BufReader::with_capacity(256 * 1024, f);
        let mut buf = Vec::new();
        while let Some(fits) =
            next_line(&mut r, &mut buf).with_context(|| format!("read {}", path.display()))?
        {
            if !fits
                || find.find(&buf).is_none()
                || filter
                    .ts
                    .is_some_and(|(a, b)| line_ts(&buf).is_some_and(|t| t < a || t > b))
            {
                continue;
            }
            if let Ok(ev) = serde_json::from_slice::<Event>(&buf) {
                each(ev);
            }
        }
        Ok(true)
    }
}

/// `ts` of a serialized event without parsing it. The first `"ts":` is the key: quotes inside
/// a value (the id before it) are escaped.
fn line_ts(line: &[u8]) -> Option<i64> {
    const KEY: &[u8] = b"\"ts\":";
    let rest = &line[memchr::memmem::find(line, KEY)? + KEY.len()..];
    let n = rest
        .iter()
        .position(|c| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    std::str::from_utf8(&rest[..n]).ok()?.parse().ok()
}

/// Read the next line (without the newline) into `buf`; `Some(false)` when it
/// exceeds `MAX_LINE` (rest of the line is discarded), `None` at EOF.
fn next_line<R: BufRead>(r: &mut R, buf: &mut Vec<u8>) -> std::io::Result<Option<bool>> {
    buf.clear();
    let n = r
        .by_ref()
        .take(MAX_LINE as u64 + 1)
        .read_until(b'\n', buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        return Ok(Some(true));
    }
    if buf.len() <= MAX_LINE {
        return Ok(Some(true)); // last line without a trailing newline
    }
    // Over the limit: drop the remainder of this line.
    loop {
        let (skip, done) = {
            let chunk = r.fill_buf()?;
            if chunk.is_empty() {
                (0, true)
            } else if let Some(i) = chunk.iter().position(|b| *b == b'\n') {
                (i + 1, true)
            } else {
                (chunk.len(), false)
            }
        };
        r.consume(skip);
        if done {
            break;
        }
    }
    Ok(Some(false))
}

/// Lines skipped while reading one file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Skipped {
    /// Not valid JSON for an `Event` (includes blank lines).
    pub parse_errors: usize,
    /// Longer than 1 MiB.
    pub oversize: usize,
}

impl Skipped {
    pub fn total(&self) -> usize {
        self.parse_errors + self.oversize
    }
}

/// Fold one file into `all`/`idx` (last line per id wins, first-seen order).
fn read_file(
    path: &Path,
    require_id: bool,
    all: &mut Vec<Event>,
    idx: &mut HashMap<String, usize>,
) -> anyhow::Result<Skipped> {
    let mut skipped = Skipped::default();
    let f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(skipped),
        Err(e) => return Err(e).with_context(|| format!("open {}", path.display())),
    };
    let mut r = BufReader::new(f);
    let mut buf = Vec::new();
    while let Some(fits) =
        next_line(&mut r, &mut buf).with_context(|| format!("read {}", path.display()))?
    {
        if !fits {
            skipped.oversize += 1;
            continue;
        }
        let Ok(ev) = serde_json::from_slice::<Event>(&buf) else {
            skipped.parse_errors += 1;
            continue;
        };
        if require_id && ev.id.is_empty() {
            continue;
        }
        match idx.get(&ev.id) {
            Some(&i) => all[i] = ev,
            None => {
                idx.insert(ev.id.clone(), all.len());
                all.push(ev);
            }
        }
    }
    if skipped.total() > 0 {
        tracing::warn!(
            "{}: skipped {} unparseable and {} oversize line(s)",
            path.display(),
            skipped.parse_errors,
            skipped.oversize
        );
    }
    Ok(skipped)
}

impl EventLog for JsonlEventLog {
    fn append(&mut self, ev: &Event, day: &str) -> anyhow::Result<()> {
        if self.cur.as_ref().is_none_or(|(d, _)| d != day) {
            let path = self.day_path(day)?;
            self.cur = None; // closes the previous day's handle
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o640)
                .open(&path)
                .with_context(|| format!("open {}", path.display()))?;
            self.cur = Some((day.to_string(), f));
        }
        let mut b = serde_json::to_vec(ev)?;
        b.push(b'\n');
        if let Some((_, f)) = self.cur.as_mut() {
            f.write_all(&b).context("append event")?;
        }
        Ok(())
    }

    /// Days in the given order; ids missing are skipped like Go `loadEvents`.
    fn load_days(&self, days: &[String]) -> anyhow::Result<Vec<Event>> {
        let (mut all, mut idx) = (Vec::new(), HashMap::new());
        for d in days {
            read_file(&self.day_path(d)?, true, &mut all, &mut idx)?;
        }
        Ok(all)
    }

    fn read_day(&self, day: &str) -> anyhow::Result<Vec<Event>> {
        Ok(self.read_day_counted(day)?.0)
    }

    fn day_reader(&self) -> Arc<dyn DayReader> {
        Arc::new(JsonlDayReader {
            dir: self.dir.clone(),
        })
    }

    fn prune_before(&self, cut_day: &str) -> anyhow::Result<usize> {
        let mut n = 0;
        for ent in std::fs::read_dir(&self.dir)? {
            let ent = ent?;
            let name = ent.file_name();
            let Some(day) = name
                .to_str()
                .and_then(|s| s.strip_prefix("events-"))
                .and_then(|s| s.strip_suffix(".jsonl"))
            else {
                continue;
            };
            if day < cut_day {
                match std::fs::remove_file(ent.path()) {
                    Ok(()) => n += 1,
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => tracing::warn!("prune {}: {e}", ent.path().display()),
                }
            }
        }
        Ok(n)
    }
}
