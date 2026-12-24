use jiff::tz::TimeZone;
use noc_agent::journal::parse_line;
use noc_agent::outbox::Outbox;
use noc_domain::classify::Classifier;
use noc_domain::fold::Folder;
use serde_json::Value;

fn jkt() -> TimeZone {
    TimeZone::get("Asia/Jakarta").unwrap()
}

#[test]
fn replay_matches_go_golden() {
    let require = std::env::var("NOC_REQUIRE_PARITY").as_deref() == Ok("1");
    let (Ok(replay), Ok(golden)) = (std::env::var("NOC_REPLAY"), std::env::var("NOC_GOLDEN"))
    else {
        assert!(
            !require,
            "NOC_REQUIRE_PARITY=1 but NOC_REPLAY / NOC_GOLDEN are not set"
        );
        eprintln!("NOC_REPLAY / NOC_GOLDEN not set, skipping");
        return;
    };
    for p in [&replay, &golden] {
        assert!(
            std::path::Path::new(p).is_file() || !require,
            "NOC_REQUIRE_PARITY=1 but {p} is missing"
        );
    }
    let input = std::fs::read(&replay).expect("read NOC_REPLAY");
    // Host and extra identifier of the private capture; the golden contains them.
    let private = |k: &str| std::env::var(k).unwrap_or_default();
    let mut classifier = Classifier::new(jkt(), vec![private("NOC_REPLAY_IDENT")]);
    let mut folder = Folder::new(private("NOC_REPLAY_HOST"));
    let mut outbox = Outbox::new();
    for line in input.split(|b| *b == b'\n') {
        if line.is_empty() {
            continue;
        }
        if let Some(entry) = parse_line(line, 0)
            && let Some(ev) = classifier.classify(&entry)
        {
            let now = ev.ts;
            outbox.enqueue(folder.emit(ev, now));
        }
    }
    let got: Vec<Value> = outbox
        .queue()
        .iter()
        .map(|e| {
            let mut v = serde_json::to_value(e).unwrap();
            let o = v.as_object_mut().unwrap();
            o.remove("code");
            o.remove("params");
            // Texts were rewritten in English after the Go version; the golden has the old ones.
            o.remove("msg");
            v
        })
        .collect();
    let want: Vec<Value> = std::fs::read_to_string(&golden)
        .expect("read NOC_GOLDEN")
        .lines()
        .map(|l| {
            let mut v: Value = serde_json::from_str(l).unwrap();
            v.as_object_mut().unwrap().remove("msg");
            for (old, new) in [("pulih", "recovered"), ("gagal", "failed")] {
                if v["fields"]["state"] == old {
                    v["fields"]["state"] = new.into();
                }
            }
            v
        })
        .collect();
    for (i, (g, w)) in got.iter().zip(&want).enumerate() {
        assert_eq!(g, w, "event {i} differs\n rust: {g}\n go:   {w}");
    }
    assert_eq!(got.len(), want.len(), "event count differs");
    assert!(!want.is_empty(), "golden file is empty");
    eprintln!("replay parity: {} events match the Go golden", want.len());
}
