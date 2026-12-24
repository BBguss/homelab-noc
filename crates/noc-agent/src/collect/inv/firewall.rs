//! Firewall state: `ufw status verbose` when ufw is installed, else `nft -j list ruleset`,
//! plus blocked-packet counts: for ufw from the kernel journal (`[UFW BLOCK]` lines), for
//! nftables from the packet counters of drop/reject rules in input chains.
//!
//! Read-only: only status/list commands are run.
use super::{Outcome, exec, now_ms};
use noc_domain::inv::{BlockCount, Firewall, FwRule};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

/// How often the (comparatively expensive) journal scan runs; cached in between.
const BLOCK_EVERY: Duration = Duration::from_secs(600);
/// Stop counting after this many log lines.
pub const MAX_BLOCK_LINES: usize = 200_000;
/// nft counter samples are kept this far apart...
pub const HIST_EVERY_MS: i64 = 3_600_000;
/// ...and this many of them (24 h of hourly deltas).
pub const HIST_LEN: usize = 25;
/// Ports listed in `top_blocked` from nft counters.
pub const TOP_COUNTED: usize = 3;

/// Cumulative per-port counts of nft drop/reject rule counters.
pub type Counters = BTreeMap<String, u64>;

#[derive(Default)]
pub struct FirewallSampler {
    blocks: Option<(i64, Vec<BlockCount>)>,
    blocks_at: Option<Instant>,
    hist: CounterHistory,
}

impl FirewallSampler {
    pub async fn sample(&mut self) -> Outcome<Firewall> {
        let (mut fw, counters) = match ufw_or_nft().await {
            Outcome::Ok(v) => v,
            Outcome::Absent(m) => return Outcome::Absent(m),
            Outcome::Denied(m) => return Outcome::Denied(m),
            Outcome::Error(m) => return Outcome::Error(m),
        };
        fw.blocked_24h = -1;
        if fw.kind == "ufw" {
            if fw.active {
                let (n, top) = self.blocks().await;
                fw.blocked_24h = n;
                fw.top_blocked = top;
            }
        } else if let Some(c) = counters {
            let (n, top) = self.hist.observe(now_ms(), c);
            fw.blocked_24h = n;
            fw.top_blocked = top;
        }
        if fw.blocked_24h >= 0 {
            fw.blocked_from = if fw.kind == "ufw" { "log" } else { "counters" }.into();
        }
        Outcome::Ok(fw)
    }

    async fn blocks(&mut self) -> (i64, Vec<BlockCount>) {
        let fresh = self.blocks_at.is_some_and(|t| t.elapsed() < BLOCK_EVERY);
        if !fresh || self.blocks.is_none() {
            let lines = MAX_BLOCK_LINES.to_string();
            let out = exec(
                Duration::from_secs(10),
                "journalctl",
                &[
                    "-k",
                    "--since=-24h",
                    "--no-pager",
                    "-o",
                    "cat",
                    "-n",
                    &lines,
                    "--grep=UFW BLOCK",
                ],
                // journalctl exits 1 when --grep matched nothing.
                &[1],
            )
            .await;
            self.blocks = Some(match out {
                Outcome::Ok(s) => count_blocks(s.lines()),
                _ => (-1, Vec::new()),
            });
            self.blocks_at = Some(Instant::now());
        }
        self.blocks.clone().unwrap_or((-1, Vec::new()))
    }
}

/// The firewall and, for nftables, its drop/reject counters (`None` when no such rule
/// has a counter).
async fn ufw_or_nft() -> Outcome<(Firewall, Option<Counters>)> {
    let t = Duration::from_secs(5);
    match exec(t, "ufw", &["status", "verbose"], &[]).await {
        Outcome::Absent(_) => {}
        Outcome::Ok(s) => {
            let fw = parse_ufw(&s);
            if fw.active {
                return Outcome::Ok((fw, None));
            }
            // ufw installed but off: a hand-written nftables ruleset may still filter input.
            if let Outcome::Ok(Ok(nft)) = nft(t).await
                && nft.0.active
            {
                return Outcome::Ok(nft);
            }
            return Outcome::Ok((fw, None));
        }
        Outcome::Denied(m) => return Outcome::Denied(m),
        Outcome::Error(m) => {
            if m.to_ascii_lowercase().contains("root") {
                return Outcome::Denied(m);
            }
            return Outcome::Error(m);
        }
    }
    match nft(t).await {
        Outcome::Ok(Ok(fw)) => Outcome::Ok(fw),
        Outcome::Ok(Err(e)) => Outcome::Error(format!("nft: {e}")),
        Outcome::Absent(_) => Outcome::Absent("ufw/nft not installed".into()),
        Outcome::Denied(m) => Outcome::Denied(m),
        Outcome::Error(m) => Outcome::Error(m),
    }
}

async fn nft(t: Duration) -> Outcome<anyhow::Result<(Firewall, Option<Counters>)>> {
    exec(t, "nft", &["-j", "list", "ruleset"], &[])
        .await
        .map(|s| Ok((parse_nft(&s)?, nft_block_counters(&s)?)))
}

const ACTIONS: [&str; 4] = ["ALLOW", "DENY", "REJECT", "LIMIT"];
const DIRS: [&str; 3] = ["IN", "OUT", "FWD"];

/// Parse `ufw status verbose` output.
pub fn parse_ufw(s: &str) -> Firewall {
    let mut fw = Firewall {
        kind: "ufw".into(),
        ..Default::default()
    };
    let mut in_table = false;
    for line in s.lines() {
        let l = line.trim();
        if let Some(v) = l.strip_prefix("Status:") {
            fw.active = v.trim() == "active";
        } else if let Some(v) = l.strip_prefix("Default:") {
            for part in v.split(',') {
                let mut it = part.split_whitespace();
                let (Some(pol), Some(dir)) = (it.next(), it.next()) else {
                    continue;
                };
                match dir {
                    "(incoming)" => fw.default_in = pol.to_string(),
                    "(outgoing)" => fw.default_out = pol.to_string(),
                    _ => {}
                }
            }
        } else if l.starts_with("--") {
            in_table = true;
        } else if in_table
            && !l.is_empty()
            && let Some(r) = parse_ufw_rule(l)
        {
            fw.rules.push(r);
        }
    }
    fw.rule_count = fw.rules.len() as u32;
    fw
}

/// One rules-table row. Columns are padded but may touch (`... on tailscale0 ALLOW IN`),
/// so the action keyword is located by token rather than by column width.
fn parse_ufw_rule(l: &str) -> Option<FwRule> {
    let body = match l.find(" #") {
        Some(i) => &l[..i],
        None => l,
    };
    let toks: Vec<&str> = body.split_whitespace().collect();
    let ai = toks.iter().position(|t| ACTIONS.contains(t))?;
    let mut action = toks[ai].to_string();
    let mut fi = ai + 1;
    if let Some(d) = toks.get(fi).filter(|d| DIRS.contains(d)) {
        action = format!("{action} {d}");
        fi += 1;
    }
    let mut v6 = false;
    let mut side = |ts: &[&str]| -> String {
        ts.iter()
            .filter(|t| {
                let is6 = **t == "(v6)";
                v6 |= is6;
                !is6
            })
            .copied()
            .collect::<Vec<_>>()
            .join(" ")
    };
    let to = side(&toks[..ai]);
    let from = side(&toks[fi..]);
    if to.is_empty() {
        return None;
    }
    Some(FwRule {
        to,
        action,
        from,
        v6,
    })
}

/// Parse `nft -j list ruleset`. Rules are counted, not translated.
pub fn parse_nft(s: &str) -> anyhow::Result<Firewall> {
    let v: serde_json::Value = serde_json::from_str(s)?;
    let items = v
        .get("nftables")
        .and_then(|x| x.as_array())
        .ok_or_else(|| anyhow::anyhow!("no nftables array"))?;
    let key = |o: &serde_json::Value| {
        let g = |k: &str| o.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        (g("family"), g("table"), g("chain"), g("name"))
    };
    // (family, table, name) → policy of each input-hook filter base chain.
    let mut inputs: HashMap<(String, String, String), String> = HashMap::new();
    for it in items {
        let Some(c) = it.get("chain") else { continue };
        let hook = c.get("hook").and_then(|x| x.as_str());
        let ty = c.get("type").and_then(|x| x.as_str()).unwrap_or("filter");
        if hook == Some("input") && ty == "filter" {
            let (f, t, _, n) = key(c);
            let pol = c.get("policy").and_then(|x| x.as_str()).unwrap_or("accept");
            inputs.insert((f, t, n), pol.to_string());
        }
    }
    let mut rule_count = 0u32;
    for it in items {
        let Some(r) = it.get("rule") else { continue };
        let (f, t, c, _) = key(r);
        if inputs.contains_key(&(f, t, c)) {
            rule_count += 1;
        }
    }
    let drops = inputs.values().any(|p| p == "drop");
    let active = drops || rule_count > 0;
    let default_in = if inputs.is_empty() {
        String::new()
    } else if drops {
        "drop".into()
    } else {
        "allow".into()
    };
    Ok(Firewall {
        kind: "nftables".into(),
        active,
        default_in,
        default_out: String::new(),
        rules: Vec::new(),
        rule_count,
        blocked_24h: -1,
        top_blocked: Vec::new(),
        blocked_from: String::new(),
    })
}

type ChainKey = (String, String, String);

fn s_of<'a>(o: &'a Value, k: &str) -> &'a str {
    o.get(k).and_then(Value::as_str).unwrap_or("")
}

/// Per destination port, the summed packet counters of drop/reject rules that carry a
/// `counter` statement, in input-hook filter chains and the regular chains only they jump
/// to (`forward` and other hooks are not counted). Keys: `tcp/22`, `udp/53`, `22` (`th
/// dport` without a protocol match), `tcp/80,443` (a set), `any` (no destination port).
/// `None` when no drop/reject rule has a counter.
pub fn nft_block_counters(s: &str) -> anyhow::Result<Option<Counters>> {
    let v: Value = serde_json::from_str(s)?;
    let items = v
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("no nftables array"))?;
    let ck = |o: &Value, name: &str| -> ChainKey {
        (
            s_of(o, "family").to_owned(),
            s_of(o, "table").to_owned(),
            s_of(o, name).to_owned(),
        )
    };
    // Base chains by hook, jump edges, named counters.
    let mut input: Vec<ChainKey> = Vec::new();
    let mut other: Vec<ChainKey> = Vec::new();
    let mut edges: HashMap<ChainKey, Vec<ChainKey>> = HashMap::new();
    let mut named: HashMap<ChainKey, u64> = HashMap::new();
    for it in items {
        if let Some(c) = it.get("chain") {
            match c.get("hook").and_then(Value::as_str) {
                Some("input")
                    if c.get("type").and_then(Value::as_str).unwrap_or("filter") == "filter" =>
                {
                    input.push(ck(c, "name"))
                }
                Some(_) => other.push(ck(c, "name")),
                None => {}
            }
        } else if let Some(r) = it.get("rule") {
            let from = ck(r, "chain");
            for e in r
                .get("expr")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                for verb in ["jump", "goto"] {
                    if let Some(t) = e
                        .get(verb)
                        .and_then(|j| j.get("target"))
                        .and_then(Value::as_str)
                    {
                        let to = (from.0.clone(), from.1.clone(), t.to_owned());
                        edges.entry(from.clone()).or_default().push(to);
                    }
                }
            }
        } else if let Some(c) = it.get("counter")
            && let Some(n) = c.get("packets").and_then(Value::as_u64)
        {
            named.insert(ck(c, "name"), n);
        }
    }
    let reach = |roots: &[ChainKey]| -> HashSet<ChainKey> {
        let mut seen: HashSet<ChainKey> = roots.iter().cloned().collect();
        let mut todo: Vec<ChainKey> = roots.to_vec();
        while let Some(c) = todo.pop() {
            for n in edges.get(&c).into_iter().flatten() {
                if seen.insert(n.clone()) {
                    todo.push(n.clone());
                }
            }
        }
        seen
    };
    let from_other = reach(&other);
    let counted: HashSet<ChainKey> = reach(&input)
        .into_iter()
        .filter(|c| input.contains(c) || !from_other.contains(c))
        .collect();

    let mut out: Option<Counters> = None;
    for it in items {
        let Some(r) = it.get("rule") else { continue };
        if !counted.contains(&ck(r, "chain")) {
            continue;
        }
        let Some(expr) = r.get("expr").and_then(Value::as_array) else {
            continue;
        };
        let blocks = expr
            .iter()
            .any(|e| e.get("drop").is_some() || e.get("reject").is_some());
        if !blocks {
            continue;
        }
        let packets = expr.iter().find_map(|e| match e.get("counter")? {
            Value::Object(o) => o.get("packets").and_then(Value::as_u64),
            Value::String(name) => named
                .get(&(
                    s_of(r, "family").to_owned(),
                    s_of(r, "table").to_owned(),
                    name.clone(),
                ))
                .copied(),
            _ => None,
        });
        let Some(n) = packets else { continue };
        *out.get_or_insert_with(Counters::new)
            .entry(dport_key(expr))
            .or_default() += n;
    }
    Ok(out)
}

/// The destination port a rule matches, as a [`Counters`] key.
fn dport_key(expr: &[Value]) -> String {
    let mut l4: Option<String> = None;
    let mut port: Option<(String, String)> = None;
    for e in expr {
        let Some(m) = e.get("match") else { continue };
        let op = m.get("op").and_then(Value::as_str).unwrap_or("==");
        let left = m.get("left").unwrap_or(&Value::Null);
        let right = m.get("right").unwrap_or(&Value::Null);
        if let Some(p) = left.get("payload")
            && s_of(p, "field") == "dport"
        {
            if !matches!(op, "==" | "in") {
                return "any".into();
            }
            port = Some((s_of(p, "protocol").to_owned(), port_list(right)));
        } else if left
            .get("meta")
            .is_some_and(|m| s_of(m, "key") == "l4proto")
            && matches!(op, "==" | "in")
            && let Some(p) = right.as_str()
        {
            l4 = Some(p.to_owned());
        }
    }
    match port {
        Some((_, ports)) if ports.is_empty() => "any".into(),
        Some((proto, ports)) => {
            let proto = if proto == "th" {
                l4.unwrap_or_default()
            } else {
                proto
            };
            if proto.is_empty() {
                ports
            } else {
                format!("{proto}/{ports}")
            }
        }
        None => "any".into(),
    }
}

/// `22`, `{"set":[80,443]}`, `{"range":[1000,2000]}`, `"@named_set"` → `22`, `80,443`,
/// `1000-2000`, `@named_set`.
fn port_list(v: &Value) -> String {
    match v {
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Object(o) => {
            if let Some(Value::Array(r)) = o.get("range")
                && r.len() == 2
            {
                format!("{}-{}", port_list(&r[0]), port_list(&r[1]))
            } else if let Some(Value::Array(a)) = o.get("set") {
                a.iter()
                    .map(port_list)
                    .filter(|p| !p.is_empty())
                    .collect::<Vec<_>>()
                    .join(",")
            } else {
                String::new()
            }
        }
        Value::Array(a) => a.iter().map(port_list).collect::<Vec<_>>().join(","),
        _ => String::new(),
    }
}

/// Hourly samples of cumulative [`Counters`], turned into 24 h block counts.
#[derive(Default)]
pub struct CounterHistory {
    samples: VecDeque<(i64, Counters)>,
}

impl CounterHistory {
    /// Record `cur` (kept as a sample when the last one is at least an hour old, at most
    /// [`HIST_LEN`] kept) and return the packets blocked since the oldest sample — the
    /// last 24 h (up to 25 h between hourly samples), or since the agent started — with
    /// the top [`TOP_COUNTED`] ports.
    pub fn observe(&mut self, now_ms: i64, cur: Counters) -> (i64, Vec<BlockCount>) {
        if self
            .samples
            .back()
            .is_none_or(|(t, _)| now_ms - t >= HIST_EVERY_MS)
        {
            self.samples.push_back((now_ms, cur.clone()));
            while self.samples.len() > HIST_LEN {
                self.samples.pop_front();
            }
        }
        let deltas = window_deltas(self.samples.iter().map(|(_, c)| c), &cur);
        let total = deltas.values().sum::<u64>().min(i64::MAX as u64) as i64;
        let mut top: Vec<BlockCount> = deltas
            .into_iter()
            .filter(|(_, n)| *n > 0)
            .map(|(port, n)| BlockCount {
                port,
                n,
                top_src: String::new(),
            })
            .collect();
        top.sort_by(|a, b| b.n.cmp(&a.n).then_with(|| a.port.cmp(&b.port)));
        top.truncate(TOP_COUNTED);
        (total, top)
    }
}

/// Per port, the sum of positive deltas over consecutive `samples` followed by `cur`. A
/// decrease means the counter was reset (ruleset reloaded), so the new value is the delta;
/// a port missing from the earlier sample counts from 0. The first sample is the baseline.
pub fn window_deltas<'a>(
    samples: impl IntoIterator<Item = &'a Counters>,
    cur: &'a Counters,
) -> Counters {
    let mut out = Counters::new();
    let mut prev: Option<&Counters> = None;
    for s in samples.into_iter().chain(std::iter::once(cur)) {
        if let Some(p) = prev {
            for (port, &c) in s {
                let before = p.get(port).copied().unwrap_or(0);
                let d = if c >= before { c - before } else { c };
                *out.entry(port.clone()).or_default() += d;
            }
        }
        prev = Some(s);
    }
    // Ports present now but without any delta still show up (as 0).
    for port in cur.keys() {
        out.entry(port.clone()).or_default();
    }
    out
}

fn field<'a>(l: &'a str, k: &str) -> Option<&'a str> {
    l.split_whitespace().find_map(|t| t.strip_prefix(k))
}

/// Count `[UFW BLOCK]` kernel log lines: total and the top 5 `proto/dport` (or bare
/// `icmp`, ... for port-less protocols) with the most frequent source of each.
/// At most [`MAX_BLOCK_LINES`] lines are counted.
pub fn count_blocks<I, S>(lines: I) -> (i64, Vec<BlockCount>)
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut total = 0i64;
    let mut per: HashMap<String, (u64, HashMap<String, u64>)> = HashMap::new();
    for l in lines {
        let l = l.as_ref();
        if !l.contains("UFW BLOCK") {
            continue;
        }
        total += 1;
        let proto = field(l, "PROTO=").unwrap_or("?").to_ascii_lowercase();
        let port = match field(l, "DPT=") {
            Some(p) => format!("{proto}/{p}"),
            None => proto,
        };
        let e = per.entry(port).or_default();
        e.0 += 1;
        if let Some(src) = field(l, "SRC=") {
            *e.1.entry(src.to_string()).or_default() += 1;
        }
        if total as usize >= MAX_BLOCK_LINES {
            break;
        }
    }
    let mut top: Vec<BlockCount> = per
        .into_iter()
        .map(|(port, (n, srcs))| {
            let top_src = srcs
                .into_iter()
                .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
                .map(|(s, _)| s)
                .unwrap_or_default();
            BlockCount { port, n, top_src }
        })
        .collect();
    top.sort_by(|a, b| b.n.cmp(&a.n).then_with(|| a.port.cmp(&b.port)));
    top.truncate(5);
    (total, top)
}
