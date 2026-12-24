//! Backup health: for each configured target the newest mtime among the files its glob
//! matches. Targets come from `--backup name=/path/glob[,max-age=26h]` (repeatable) and
//! `/etc/noc/backups.conf` (same syntax, one per line, `#` comments, re-read every cycle;
//! missing file = none). Only `stat` is used: no file contents are read, and nothing is
//! walked below the glob. `*` and `?` match inside one path segment.
use super::Outcome;
use noc_domain::inv::BackupStatus;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DEFAULT_CONF: &str = "/etc/noc/backups.conf";
/// A nightly job plus slack.
pub const DEFAULT_MAX_AGE: Duration = Duration::from_secs(26 * 3600);
/// Safety cap on the paths considered per glob.
const MAX_MATCHES: usize = 20_000;

#[derive(Clone, Debug, PartialEq)]
pub struct Target {
    pub name: String,
    pub pattern: String,
    pub max_age: Duration,
}

/// `90`, `90s`, `15m`, `26h`, `2d` (bare numbers are seconds).
pub fn parse_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    let (num, mul) = match s.chars().last()? {
        's' => (&s[..s.len() - 1], 1),
        'm' => (&s[..s.len() - 1], 60),
        'h' => (&s[..s.len() - 1], 3600),
        'd' => (&s[..s.len() - 1], 86_400),
        c if c.is_ascii_digit() => (s, 1),
        _ => return None,
    };
    let n: u64 = num.trim().parse().ok()?;
    (n > 0).then(|| Duration::from_secs(n.saturating_mul(mul)))
}

/// `name=/path/glob[,max-age=26h]`.
pub fn parse_spec(spec: &str) -> Result<Target, String> {
    let spec = spec.trim();
    let (name, rest) = spec
        .split_once('=')
        .ok_or_else(|| format!("{spec:?}: expected name=/path"))?;
    let name = name.trim();
    if name.is_empty() || name.contains(char::is_whitespace) || name.contains('/') {
        return Err(format!("{spec:?}: bad name"));
    }
    let (path, max_age) = match rest.rsplit_once(",max-age=") {
        Some((p, a)) => (
            p,
            parse_duration(a).ok_or_else(|| format!("{spec:?}: bad max-age {a:?}"))?,
        ),
        None => (rest, DEFAULT_MAX_AGE),
    };
    let path = path.trim();
    if path.is_empty() {
        return Err(format!("{spec:?}: empty path"));
    }
    Ok(Target {
        name: name.to_string(),
        pattern: path.to_string(),
        max_age,
    })
}

/// Specs from the file text: blank lines and `#` comments skipped.
pub fn parse_conf(text: &str) -> Vec<Result<Target, String>> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(parse_spec)
        .collect()
}

/// `*` (any run) and `?` (one char) against one path segment.
pub fn wild_match(pat: &str, name: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let n: Vec<char> = name.chars().collect();
    let (mut pi, mut ni) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) && p[pi] != '*' {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Existing paths matching `pattern`. Wildcards only expand one directory level per
/// segment; hidden entries match only a pattern that starts with a dot.
pub fn expand(pattern: &str) -> Vec<PathBuf> {
    let mut cur: Vec<PathBuf> = vec![PathBuf::new()];
    for c in Path::new(pattern).components() {
        let seg = match c {
            Component::Normal(s) => s.to_string_lossy().into_owned(),
            other => {
                for p in &mut cur {
                    p.push(other.as_os_str());
                }
                continue;
            }
        };
        if !seg.contains(['*', '?']) {
            for p in &mut cur {
                p.push(&seg);
            }
            continue;
        }
        let mut next = Vec::new();
        for base in &cur {
            let dir = if base.as_os_str().is_empty() {
                Path::new(".")
            } else {
                base.as_path()
            };
            let Ok(rd) = std::fs::read_dir(dir) else {
                continue;
            };
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') && !seg.starts_with('.') {
                    continue;
                }
                if wild_match(&seg, &name) {
                    next.push(base.join(&name));
                    if next.len() >= MAX_MATCHES {
                        break;
                    }
                }
            }
        }
        cur = next;
    }
    cur.retain(|p| std::fs::metadata(p).is_ok());
    cur
}

fn ms(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// Newest match of one target; `last == 0` when nothing matches.
pub fn status(t: &Target) -> BackupStatus {
    let mut s = BackupStatus {
        name: t.name.clone(),
        path: t.pattern.clone(),
        max_age: t.max_age.as_secs(),
        ..Default::default()
    };
    for p in expand(&t.pattern) {
        let Ok(m) = std::fs::metadata(&p) else {
            continue;
        };
        let Ok(mt) = m.modified() else {
            continue;
        };
        s.count += 1;
        if ms(mt) >= s.last {
            s.last = ms(mt);
            s.size = if m.is_file() { m.len() } else { 0 };
        }
    }
    s
}

/// CLI specs first, then the file's; a later duplicate name is dropped. Bad specs come
/// back as messages.
pub fn load(cli: &[String], conf: &Path) -> (Vec<Target>, Vec<String>) {
    let mut specs: Vec<Result<Target, String>> = cli.iter().map(|s| parse_spec(s)).collect();
    if let Ok(text) = std::fs::read_to_string(conf) {
        specs.extend(parse_conf(&text));
    }
    let (mut out, mut errs): (Vec<Target>, Vec<String>) = (Vec::new(), Vec::new());
    for s in specs {
        match s {
            Ok(t) if out.iter().any(|o| o.name == t.name) => {
                errs.push(format!("duplicate backup name {:?}", t.name))
            }
            Ok(t) => out.push(t),
            Err(e) => errs.push(e),
        }
    }
    (out, errs)
}

pub struct Backups {
    pub cli: Vec<String>,
    pub conf: PathBuf,
}

impl Backups {
    pub fn new(cli: Vec<String>) -> Self {
        Backups {
            cli,
            conf: PathBuf::from(DEFAULT_CONF),
        }
    }

    pub async fn sample(&self) -> Outcome<Vec<BackupStatus>> {
        let (cli, conf) = (self.cli.clone(), self.conf.clone());
        match tokio::task::spawn_blocking(move || {
            let (targets, errs) = load(&cli, &conf);
            if targets.is_empty() {
                return match errs.first() {
                    Some(e) => Outcome::Error(e.clone()),
                    None => Outcome::Absent(format!(
                        "no backup targets (--backup or {})",
                        conf.display()
                    )),
                };
            }
            Outcome::Ok(targets.iter().map(status).collect())
        })
        .await
        {
            Ok(o) => o,
            Err(e) => Outcome::Error(format!("backups: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("26h"), Some(Duration::from_secs(93_600)));
        assert_eq!(parse_duration("2d"), Some(Duration::from_secs(172_800)));
        assert_eq!(parse_duration("15m"), Some(Duration::from_secs(900)));
        assert_eq!(parse_duration("90"), Some(Duration::from_secs(90)));
        assert_eq!(parse_duration("0h"), None);
        assert_eq!(parse_duration("x"), None);
        assert_eq!(parse_duration(""), None);
    }

    #[test]
    fn specs() {
        let t = parse_spec("db=/b/db-*.sql.gz,max-age=30h").unwrap();
        assert_eq!(t.name, "db");
        assert_eq!(t.pattern, "/b/db-*.sql.gz");
        assert_eq!(t.max_age, Duration::from_secs(30 * 3600));
        let d = parse_spec(" nas = /mnt/x/* ").unwrap();
        assert_eq!(d.max_age, DEFAULT_MAX_AGE);
        assert_eq!(d.pattern, "/mnt/x/*");
        assert!(parse_spec("nope").is_err());
        assert!(parse_spec("=/x").is_err());
        assert!(parse_spec("a=").is_err());
        assert!(parse_spec("a=/x,max-age=soon").is_err());
        assert!(parse_spec("a/b=/x").is_err());
    }

    #[test]
    fn conf_skips_comments() {
        let v = parse_conf("# c\n\na=/x\n  b=/y,max-age=1d\nbad\n");
        assert_eq!(v.len(), 3);
        assert!(v[0].is_ok() && v[1].is_ok() && v[2].is_err());
    }

    #[test]
    fn wildcards() {
        assert!(wild_match("*.tar", "a.tar"));
        assert!(wild_match("db-????.gz", "db-2026.gz"));
        assert!(!wild_match("db-????.gz", "db-26.gz"));
        assert!(wild_match("*", ""));
        assert!(wild_match("a*b*c", "aXXbYYc"));
        assert!(!wild_match("a*b", "abc"));
    }

    fn touch(p: &Path, body: &str, secs_ago: u64) {
        std::fs::write(p, body).unwrap();
        let f = std::fs::File::options().write(true).open(p).unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(secs_ago))
            .unwrap();
    }

    #[test]
    fn newest_match_wins() {
        let d = tempfile::tempdir().unwrap();
        touch(&d.path().join("b-1.tar"), "aaaa", 7200);
        touch(&d.path().join("b-2.tar"), "bbbbbb", 60);
        touch(&d.path().join("other.txt"), "z", 5);
        touch(&d.path().join(".b-3.tar"), "z", 1);
        std::fs::create_dir(d.path().join("sub")).unwrap();
        touch(&d.path().join("sub").join("b-9.tar"), "z", 1);
        let t = Target {
            name: "x".into(),
            pattern: format!("{}/b-*.tar", d.path().display()),
            max_age: DEFAULT_MAX_AGE,
        };
        let s = status(&t);
        assert_eq!(s.count, 2);
        assert_eq!(s.size, 6);
        let age = ms(SystemTime::now()) - s.last;
        assert!((55_000..70_000).contains(&age), "{age}");
        // Wildcard directory level: one hop only.
        let t = Target {
            pattern: format!("{}/*/b-*.tar", d.path().display()),
            ..t
        };
        assert_eq!(status(&t).count, 1);
    }

    #[test]
    fn no_match_is_zero() {
        let d = tempfile::tempdir().unwrap();
        let s = status(&Target {
            name: "n".into(),
            pattern: format!("{}/none-*", d.path().display()),
            max_age: DEFAULT_MAX_AGE,
        });
        assert_eq!((s.last, s.count), (0, 0));
        let s = status(&Target {
            name: "n".into(),
            pattern: "/definitely/not/here/*".into(),
            max_age: DEFAULT_MAX_AGE,
        });
        assert_eq!(s.last, 0);
    }

    #[test]
    fn load_merges_cli_and_file() {
        let d = tempfile::tempdir().unwrap();
        let conf = d.path().join("backups.conf");
        std::fs::write(&conf, "a=/f\nb=/g,max-age=2d\nbroken\n").unwrap();
        let (t, e) = load(&["a=/cli".into()], &conf);
        assert_eq!(t.len(), 2);
        assert_eq!(t[0].pattern, "/cli");
        assert_eq!(e.len(), 2, "{e:?}");
        let (t, e) = load(&[], &d.path().join("missing.conf"));
        assert!(t.is_empty() && e.is_empty());
    }
}
