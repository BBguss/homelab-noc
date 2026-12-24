//! Replay one day of an event journal (read-only) through the hub's folding and journaling,
//! and report what would have been written: `replay <events-YYYY-MM-DD.jsonl> <empty out dir>`.

#[cfg(not(feature = "hub"))]
fn main() {}

#[cfg(feature = "hub")]
fn main() -> anyhow::Result<()> {
    use noc_app::{Bus, Hub, HubConfig};
    use noc_domain::event::Event;
    use noc_store_jsonl::{JsonAlertStore, JsonlEventLog};
    use std::collections::HashMap;
    use std::io::BufRead;
    use std::path::PathBuf;

    struct Silent;
    impl Bus for Silent {
        fn publish(&self, _: &'static str, _: String) {}
    }

    let mut args = std::env::args().skip(1);
    let (Some(input), Some(out)) = (args.next(), args.next()) else {
        anyhow::bail!("usage: replay <events file> <empty out dir>");
    };
    let out = PathBuf::from(out);
    if out.exists() && std::fs::read_dir(&out)?.next().is_some() {
        anyhow::bail!("out dir is not empty");
    }
    std::fs::create_dir_all(&out)?;
    let mut hub = Hub::new(
        HubConfig {
            ignore_units: Default::default(),
            tz: jiff::tz::TimeZone::system(),
            hostname: "replay".into(),
            version: "replay".into(),
            ..Default::default()
        },
        Box::new(JsonlEventLog::new(out.clone())?),
        Box::new(JsonAlertStore::new(out.clone())),
        std::sync::Arc::new(Silent),
    );
    let (mut now, mut ticked, mut read) = (0i64, 0i64, (0usize, 0usize));
    for line in std::io::BufReader::new(std::fs::File::open(&input)?).lines() {
        let line = line?;
        let Ok(ev) = serde_json::from_str::<Event>(&line) else {
            continue;
        };
        read = (read.0 + 1, read.1 + line.len() + 1);
        now = now.max(ev.last.max(ev.ts));
        if now - ticked >= 1000 {
            hub.eval(now);
            ticked = now;
        }
        hub.feed_event(ev, now);
    }
    hub.flush_journal(now);

    let (mut lines, mut bytes) = (0usize, 0usize);
    let mut by: HashMap<(String, bool), (usize, usize)> = HashMap::new();
    for f in std::fs::read_dir(&out)? {
        let p = f?.path();
        if p.extension().is_none_or(|e| e != "jsonl") {
            continue;
        }
        for line in std::io::BufReader::new(std::fs::File::open(p)?).lines() {
            let line = line?;
            let ev: Event = serde_json::from_str(&line)?;
            let n = line.len() + 1;
            lines += 1;
            bytes += n;
            let code = ev.code.unwrap_or_else(|| "-".into());
            let s = by.entry((code, ev.id.starts_with("fold-"))).or_default();
            *s = (s.0 + 1, s.1 + n);
        }
    }
    println!("read    {} lines, {} bytes", read.0, read.1);
    println!("written {lines} lines, {bytes} bytes");
    let mut top: Vec<_> = by.into_iter().collect();
    top.sort_by_key(|(_, v)| std::cmp::Reverse(v.1));
    for ((code, folded), (n, b)) in top.into_iter().take(10) {
        let kind = if folded { " (folded)" } else { "" };
        println!("  {b:>10} B {n:>7} lines  {code}{kind}");
    }
    Ok(())
}
