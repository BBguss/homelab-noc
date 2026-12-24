//! Message text (en/id). Short: severity, host, title, detail; cleared adds the duration.
use crate::config::Lang;
use crate::policy::{ActiveRef, AlertEv, Kind, Msg};
use noc_domain::report::{Item, Report};
use noc_domain::severity::Severity;
use serde_json::{Value, json};

/// Lines per list in the daily summary.
const MAX_LINES: usize = 10;

/// A message ready for any channel.
#[derive(Clone, Debug, PartialEq)]
pub struct Rendered {
    /// One line: chat preview, ntfy title, e-mail subject.
    pub title: String,
    /// Full text (title line first).
    pub text: String,
    /// Severity for priorities/colours.
    pub sev: Severity,
    /// `raised|escalated|cleared|suppressed|summary|test`.
    pub kind: &'static str,
    /// Webhook JSON body.
    pub json: Value,
}

fn sev_label(s: Severity, l: Lang) -> &'static str {
    match (s, l) {
        (Severity::Crit, Lang::En) => "CRIT",
        (Severity::Warn, Lang::En) => "WARN",
        (Severity::Notice, Lang::En) => "NOTICE",
        (Severity::Info, Lang::En) => "INFO",
        (Severity::Crit, Lang::Id) => "KRITIS",
        (Severity::Warn, Lang::Id) => "PERINGATAN",
        (Severity::Notice, Lang::Id) => "PEMBERITAHUAN",
        (Severity::Info, Lang::Id) => "INFO",
    }
}

/// "45s", "3m 10s", "2h 5m", "1d 3h" (id: "45 dtk", "3 mnt 10 dtk", "2 jam 5 mnt", "1 hari 3 jam").
pub fn duration(ms: i64, l: Lang) -> String {
    let s = ms.max(0) / 1000;
    let (d, h, m, sec) = (s / 86_400, s % 86_400 / 3600, s % 3600 / 60, s % 60);
    let u = match l {
        Lang::En => ["d", "h", "m", "s", ""],
        Lang::Id => [" hari", " jam", " mnt", " dtk", ""],
    };
    if d > 0 {
        format!("{d}{} {h}{}", u[0], u[1])
    } else if h > 0 {
        format!("{h}{} {m}{}", u[1], u[2])
    } else if m > 0 {
        format!("{m}{} {sec}{}", u[2], u[3])
    } else {
        format!("{sec}{}", u[3])
    }
}

fn alert_text(e: &AlertEv, l: Lang) -> (String, String) {
    let tag = match (e.kind, l) {
        (Kind::Cleared, Lang::En) => "RESOLVED".to_string(),
        (Kind::Cleared, Lang::Id) => "PULIH".to_string(),
        _ => sev_label(e.sev, l).to_string(),
    };
    let (what, detail) = match l {
        Lang::En => None,
        Lang::Id => crate::text_id::alert(&e.code, &e.params),
    }
    .unwrap_or_else(|| (e.title.clone(), e.detail.clone()));
    let mut title = format!("[{tag}] {}: {what}", e.host);
    if e.kind == Kind::Escalated {
        title.push_str(match l {
            Lang::En => " (escalated)",
            Lang::Id => " (memburuk)",
        });
    }
    title.push_str(match (e.persist.as_str(), l) {
        ("", _) => "",
        ("grew", Lang::En) => " (more hosts affected)",
        ("grew", Lang::Id) => " (host yang terdampak bertambah)",
        ("again", Lang::En) => " (is back)",
        ("again", Lang::Id) => " (terjadi lagi)",
        (_, Lang::En) => " (keeps recurring, now lasting)",
        (_, Lang::Id) => " (berulang, kali ini tidak kunjung pulih)",
    });
    let mut text = title.clone();
    if !detail.is_empty() {
        text.push('\n');
        text.push_str(&detail);
    }
    if e.kind == Kind::Cleared
        && let Some(ms) = e.active_ms
    {
        text.push('\n');
        text.push_str(&match l {
            Lang::En => format!("Was active for {}", duration(ms, l)),
            Lang::Id => format!("Aktif selama {}", duration(ms, l)),
        });
    }
    (title, text)
}

/// `head (n):` and a line per entry, at most `MAX_LINES`.
fn list(head: &str, lines: Vec<String>, out: &mut String) {
    if lines.is_empty() {
        return;
    }
    out.push_str(&format!("\n{head} ({}):", lines.len()));
    for l in lines.iter().take(MAX_LINES) {
        out.push_str("\n- ");
        out.push_str(l);
    }
    if lines.len() > MAX_LINES {
        out.push_str(&format!("\n- … +{}", lines.len() - MAX_LINES));
    }
}

/// Needs action, broke (with how it ended), recovered from before, quiet hosts. An alert that
/// needs action is not repeated under "broke".
fn report_text(r: &Report, l: Lang, out: &mut String) {
    let (action, broke, back, quiet, none) = match l {
        Lang::En => (
            "Needs action",
            "Broke",
            "Recovered from earlier",
            "All quiet",
            "Nothing needs action.",
        ),
        Lang::Id => (
            "Perlu ditindak",
            "Bermasalah",
            "Pulih dari masalah sebelumnya",
            "Tanpa masalah",
            "Tidak ada yang perlu ditindak.",
        ),
    };
    let name = |i: &Item| format!("[{}] {}: {}", sev_label(i.sev, l), i.host, i.title);
    let recovered = |i: &Item| {
        let d = duration(i.active_ms.unwrap_or(0), l);
        match l {
            Lang::En => format!("recovered after {d}"),
            Lang::Id => format!("pulih setelah {d}"),
        }
    };
    if r.action.is_empty() {
        out.push('\n');
        out.push_str(none);
    }
    list(action, r.action.iter().map(name).collect(), out);
    let lines = r
        .broke
        .iter()
        .filter(|b| !r.action.iter().any(|a| a.id == b.id))
        .map(|b| {
            let times = if b.times > 1 {
                format!(" ({}×)", b.times)
            } else {
                String::new()
            };
            match r.recovered.iter().find(|x| x.id == b.id) {
                Some(x) => format!("{}{times}, {}", name(b), recovered(x)),
                None => format!("{}{times}", name(b)),
            }
        })
        .collect();
    list(broke, lines, out);
    let lines = r
        .recovered
        .iter()
        .filter(|x| !r.broke.iter().any(|b| b.id == x.id))
        .map(|x| format!("{}, {}", name(x), recovered(x)))
        .collect();
    list(back, lines, out);
    if !r.quiet.is_empty() {
        out.push_str(&format!("\n{quiet}: {}", r.quiet.join(", ")));
    }
}

/// The active alerts alone, when there is no report.
fn active_text(active: &[ActiveRef], l: Lang, out: &mut String) {
    if active.is_empty() {
        out.push_str(match l {
            Lang::En => "\nNo active alerts.",
            Lang::Id => "\nTidak ada alert aktif.",
        });
    }
    let head = match l {
        Lang::En => "Active now",
        Lang::Id => "Aktif sekarang",
    };
    let line = |a: &ActiveRef| format!("[{}] {}: {}", sev_label(a.sev, l), a.host, a.title);
    list(head, active.iter().map(line).collect(), out);
}

pub fn render(msg: &Msg, l: Lang) -> Rendered {
    match msg {
        Msg::Alert(e) => {
            let (title, text) = alert_text(e, l);
            Rendered {
                json: json!({
                    "kind": e.kind.as_str(),
                    "alert": e.id,
                    "host": e.host,
                    "sev": e.sev.as_str(),
                    "title": e.title,
                    "detail": e.detail,
                    "code": e.code,
                    "params": e.params,
                    "ts": e.ts,
                    "active_ms": e.active_ms,
                    "text": text,
                }),
                title,
                text,
                sev: if e.kind == Kind::Cleared {
                    Severity::Notice
                } else {
                    e.sev
                },
                kind: e.kind.as_str(),
            }
        }
        Msg::Suppressed(n) => {
            let text = match l {
                Lang::En => format!("{n} notifications suppressed (rate limit)"),
                Lang::Id => format!("{n} notifikasi ditahan (batas laju)"),
            };
            Rendered {
                json: json!({"kind": "suppressed", "count": n, "text": text}),
                title: text.clone(),
                text,
                sev: Severity::Notice,
                kind: "suppressed",
            }
        }
        Msg::Summary(s) => {
            let title = match l {
                Lang::En => "NOC daily summary".to_string(),
                Lang::Id => "Ringkasan harian NOC".to_string(),
            };
            let mut text = title.clone();
            if let Some(r) = &s.report {
                report_text(r, l, &mut text);
            }
            text.push('\n');
            text.push_str(&match l {
                Lang::En => format!("Last 24 h: {} raised, {} resolved", s.raised, s.cleared),
                Lang::Id => format!("24 jam terakhir: {} muncul, {} pulih", s.raised, s.cleared),
            });
            if s.quiet > 0 {
                text.push_str(&match l {
                    Lang::En => format!(", {} held during quiet hours", s.quiet),
                    Lang::Id => format!(", {} ditahan saat jam tenang", s.quiet),
                });
            }
            if s.report.is_none() {
                active_text(&s.active, l, &mut text);
            }
            let sev = s
                .active
                .iter()
                .map(|a| a.sev)
                .max()
                .unwrap_or(Severity::Info);
            Rendered {
                json: json!({
                    "kind": "summary",
                    "raised": s.raised,
                    "cleared": s.cleared,
                    "quiet": s.quiet,
                    "active": s.active,
                    "report": s.report,
                    "text": text,
                }),
                title,
                text,
                sev,
                kind: "summary",
            }
        }
        Msg::Test => {
            let text = match l {
                Lang::En => "NOC test message: this channel works.".to_string(),
                Lang::Id => "Pesan uji NOC: channel ini berfungsi.".to_string(),
            };
            Rendered {
                json: json!({"kind": "test", "text": text}),
                title: text.clone(),
                text,
                sev: Severity::Info,
                kind: "test",
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Summary;

    fn e(kind: Kind) -> AlertEv {
        AlertEv {
            kind,
            id: "disk:host1:/".into(),
            host: "host1".into(),
            sev: Severity::Crit,
            title: "Disk / 97%".into(),
            detail: "97% used".into(),
            ts: 1,
            active_ms: (kind == Kind::Cleared).then_some(3_900_000),
            code: String::new(),
            params: Default::default(),
            persist: String::new(),
        }
    }

    #[test]
    fn alert_texts() {
        let r = render(&Msg::Alert(e(Kind::Raised)), Lang::En);
        assert_eq!(r.text, "[CRIT] host1: Disk / 97%\n97% used");
        assert_eq!(r.title, "[CRIT] host1: Disk / 97%");
        let r = render(&Msg::Alert(e(Kind::Cleared)), Lang::En);
        assert_eq!(
            r.text,
            "[RESOLVED] host1: Disk / 97%\n97% used\nWas active for 1h 5m"
        );
        assert_eq!(r.json["active_ms"], 3_900_000);
        let r = render(&Msg::Alert(e(Kind::Cleared)), Lang::Id);
        assert!(
            r.text.starts_with("[PULIH] host1") && r.text.ends_with("Aktif selama 1 jam 5 mnt")
        );
        let r = render(&Msg::Alert(e(Kind::Escalated)), Lang::Id);
        assert_eq!(r.title, "[KRITIS] host1: Disk / 97% (memburuk)");
    }

    #[test]
    fn durations() {
        assert_eq!(duration(8_000, Lang::En), "8s");
        assert_eq!(duration(190_000, Lang::En), "3m 10s");
        assert_eq!(duration(90_000_000, Lang::Id), "1 hari 1 jam");
    }

    #[test]
    fn summary_text() {
        let s = Summary {
            raised: 3,
            cleared: 2,
            quiet: 1,
            active: vec![ActiveRef {
                id: "x".into(),
                host: "host1".into(),
                sev: Severity::Warn,
                title: "Load high".into(),
                held: false,
            }],
            report: None,
        };
        let r = render(&Msg::Summary(s.clone()), Lang::En);
        assert_eq!(
            r.text,
            "NOC daily summary\nLast 24 h: 3 raised, 2 resolved, 1 held during quiet hours\nActive now (1):\n- [WARN] host1: Load high"
        );
        let r = render(
            &Msg::Summary(Summary {
                active: vec![],
                quiet: 0,
                ..s
            }),
            Lang::Id,
        );
        assert!(
            r.text
                .ends_with("24 jam terakhir: 3 muncul, 2 pulih\nTidak ada alert aktif.")
        );
    }

    fn it(host: &str, title: &str, sev: Severity, times: u32, active_ms: Option<i64>) -> Item {
        Item {
            id: format!("{host}/{title}"),
            host: host.into(),
            title: title.into(),
            sev,
            times,
            active_ms,
            ..Default::default()
        }
    }

    fn with_report(report: Report) -> Msg {
        Msg::Summary(Summary {
            raised: 7,
            cleared: 6,
            quiet: 0,
            active: vec![],
            report: Some(report),
        })
    }

    #[test]
    fn summary_with_report() {
        use Severity::{Crit, Warn};
        let r = Report {
            action: vec![it("nas", "Disk / 91%", Warn, 1, None)],
            broke: vec![
                it("pi", "Internet down", Crit, 5, None),
                it("nas", "Disk / 91%", Warn, 1, None),
            ],
            recovered: vec![
                it("pi", "Internet down", Crit, 5, Some(600_000)),
                it("mini", "Load high", Warn, 1, Some(7_200_000)),
            ],
            quiet: vec!["forge".into(), "hub".into()],
            ..Default::default()
        };
        assert_eq!(
            render(&with_report(r.clone()), Lang::En).text,
            "NOC daily summary\nNeeds action (1):\n- [WARN] nas: Disk / 91%\nBroke (1):\n- [CRIT] pi: Internet down (5×), recovered after 10m 0s\nRecovered from earlier (1):\n- [WARN] mini: Load high, recovered after 2h 0m\nAll quiet: forge, hub\nLast 24 h: 7 raised, 6 resolved"
        );
        assert_eq!(
            render(&with_report(r), Lang::Id).text,
            "Ringkasan harian NOC\nPerlu ditindak (1):\n- [PERINGATAN] nas: Disk / 91%\nBermasalah (1):\n- [KRITIS] pi: Internet down (5×), pulih setelah 10 mnt 0 dtk\nPulih dari masalah sebelumnya (1):\n- [PERINGATAN] mini: Load high, pulih setelah 2 jam 0 mnt\nTanpa masalah: forge, hub\n24 jam terakhir: 7 muncul, 6 pulih"
        );
    }

    #[test]
    fn summary_says_when_nothing_needs_action_and_stays_short() {
        let broke = (0..40)
            .map(|i| it("pi", &format!("t{i}"), Severity::Warn, 1, None))
            .collect();
        let r = with_report(Report {
            broke,
            ..Default::default()
        });
        let en = render(&r, Lang::En).text;
        assert!(en.starts_with("NOC daily summary\nNothing needs action.\nBroke (40):"));
        assert!(en.contains("\n- … +30\n"), "{en}");
        assert_eq!(en.lines().count(), 15);
        let id = render(&r, Lang::Id).text;
        assert!(id.contains("\nTidak ada yang perlu ditindak.\n"));
    }
}
