use noc_domain::event::{Event, Fields};
use noc_domain::fold::{FOLD_WINDOW_MS, Folder, dedupe_key};
use noc_domain::severity::{Category, Severity};

const T0: i64 = 1794600522000;

fn fields(kv: &[(&str, &str)]) -> Fields {
    kv.iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn ev(cat: Category, ts: i64, msg: &str, f: Fields) -> Event {
    Event {
        ts,
        last: ts,
        count: 1,
        cat,
        sev: Severity::Notice,
        msg: msg.into(),
        fields: f,
        ..Default::default()
    }
}

#[test]
fn emit_fold_keeps_latest_detail_and_accumulates_downtime() {
    let mut fo = Folder::new("host-b".into());
    let rec = |ts: i64, down: &str, msg: &str| {
        ev(
            Category::Nfs,
            ts,
            msg,
            fields(&[
                ("server", "192.0.2.1"),
                ("state", "recovered"),
                ("down_ms", down),
            ]),
        )
    };
    fo.emit(
        rec(
            T0,
            "3000",
            "NFS server 192.0.2.1 recovered · not responding 3s (since 03:08:39)",
        ),
        T0,
    );
    let e = fo.emit(
        rec(
            T0 + 5000,
            "8000",
            "NFS server 192.0.2.1 recovered · not responding 8s (since 03:08:39)",
        ),
        T0 + 5000,
    );
    assert_eq!((e.count, e.ts, e.last), (2, T0, T0 + 5000));
    assert_eq!(e.fields["down_ms"], "8000");
    assert_eq!(e.fields["down_total_ms"], "11000");
    assert_eq!(e.fields["down_max_ms"], "8000");
    assert_eq!(
        e.msg,
        "NFS server 192.0.2.1 recovered · not responding 8s (since 03:08:39) · total 11s"
    );
    assert_eq!(fo.tracked_len(), 1);
}

#[test]
fn emit_fold_without_downtime_keeps_latest_message() {
    let mut fo = Folder::new("host-a".into());
    let first = fo.emit(
        ev(
            Category::Audit,
            T0,
            "AppArmor DENIED p: open /proc/1/mounts",
            fields(&[("pid", "1")]),
        ),
        T0,
    );
    let e = fo.emit(
        ev(
            Category::Audit,
            T0 + 1,
            "AppArmor DENIED p: open /proc/2/mounts",
            fields(&[("pid", "2")]),
        ),
        T0 + 1,
    );
    assert_eq!(e.id, first.id);
    assert_eq!(e.count, 2);
    assert_eq!(e.msg, "AppArmor DENIED p: open /proc/2/mounts");
    assert_eq!(e.fields["pid"], "2");
    assert!(!e.fields.contains_key("down_total_ms"));
}

#[test]
fn third_fold_accumulates_from_latest_state() {
    let mut fo = Folder::new("h".into());
    let rec = |ts, d: &str| ev(Category::Nfs, ts, "x", fields(&[("down_ms", d)]));
    fo.emit(rec(T0, "1000"), T0);
    fo.emit(rec(T0 + 1, "2000"), T0 + 1);
    let e = fo.emit(rec(T0 + 2, "500"), T0 + 2);
    assert_eq!(e.count, 3);
    assert_eq!(e.fields["down_total_ms"], "3500");
    assert_eq!(e.fields["down_max_ms"], "2000");
}

#[test]
fn dedupe_key_normalizes_numbers_and_hex() {
    let a = ev(
        Category::Kernel,
        T0,
        "NVRM: Xid 79 at 0xdeadbeef",
        Fields::new(),
    );
    let b = ev(
        Category::Kernel,
        T0,
        "NVRM: Xid 13 at 0xcafe0000",
        Fields::new(),
    );
    assert_eq!(dedupe_key(&a), dedupe_key(&b));
    assert_eq!(dedupe_key(&a), "KERNEL|notice|NVRM: Xid # at #x#");
}

#[test]
fn fold_window_is_by_entry_time() {
    let mut fo = Folder::new("h".into());
    let a = fo.emit(ev(Category::Sys, T0, "same", Fields::new()), T0);
    let b = fo.emit(
        ev(Category::Sys, T0 + FOLD_WINDOW_MS, "same", Fields::new()),
        T0 + FOLD_WINDOW_MS,
    );
    assert_ne!(a.id, b.id);
    assert_eq!(b.count, 1);
}

#[test]
fn ids_are_host_ts_seq() {
    let mut fo = Folder::new("host-b".into());
    let a = fo.emit(ev(Category::Sys, T0, "a", Fields::new()), T0);
    let b = fo.emit(ev(Category::Sys, T0, "b", Fields::new()), T0);
    assert_eq!(a.id, format!("host-b-{T0}-1"));
    assert_eq!(b.id, format!("host-b-{T0}-2"));
    assert_eq!(a.host, "host-b");
}

#[test]
fn stale_entries_are_pruned_over_500() {
    let mut fo = Folder::new("h".into());
    for i in 0..500 {
        fo.emit(
            ev(
                Category::Sys,
                T0,
                &format!("m{}", "x".repeat(i + 1)),
                Fields::new(),
            ),
            T0,
        );
    }
    assert_eq!(fo.tracked_len(), 500);
    let later = T0 + FOLD_WINDOW_MS + 1;
    fo.emit(ev(Category::Sys, later, "fresh", Fields::new()), later);
    assert_eq!(fo.tracked_len(), 1);
}

fn sys_log(ident: &str, ts: i64, msg: &str) -> Event {
    let mut e = ev(Category::Sys, ts, &format!("{ident}: {msg}"), Fields::new());
    e.sev = Severity::Warn;
    e.code = Some("sys.log".into());
    e.params.insert("ident".into(), ident.into());
    e
}

#[test]
fn a_program_flooding_distinct_messages_folds_into_one_burst_event() {
    use noc_domain::fold::BURST_MAX;
    let mut fo = Folder::new("nas".into());
    let mut ids = std::collections::BTreeSet::new();
    for i in 0..50 {
        let msg = format!(
            "upload /volume1/www/app-{}/node_modules/x",
            [
                "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p",
                "q", "r", "s", "t", "u", "v", "w", "x", "y", "z", "aa", "ab", "ac", "ad", "ae",
                "af", "ag", "ah", "ai", "aj", "ak", "al", "am", "an", "ao", "ap", "aq", "ar", "as",
                "at", "au", "av", "aw", "ax"
            ][i]
        );
        let out = fo.emit(
            sys_log("cloud-syncd", T0 + i as i64 * 100, &msg),
            T0 + i as i64 * 100,
        );
        ids.insert(out.id.clone());
        if i as u32 >= BURST_MAX {
            assert_eq!(out.code.as_deref(), Some("log.burst"));
            assert!(
                out.msg
                    .starts_with("cloud-syncd: many different messages; last: upload"),
                "{}",
                out.msg
            );
            assert_eq!(out.count, i as u32 - BURST_MAX + 1);
        }
    }
    assert_eq!(
        ids.len(),
        BURST_MAX as usize + 1,
        "first {BURST_MAX} alone, the rest in one"
    );
    // Another program is not affected.
    let other = fo.emit(sys_log("smbd", T0 + 5000, "share gone"), T0 + 5000);
    assert_eq!(other.code.as_deref(), Some("sys.log"));
    // After a quiet window the budget is back.
    let later = T0 + 5000 + FOLD_WINDOW_MS + 1;
    let e = fo.emit(sys_log("cloud-syncd", later, "fresh problem"), later);
    assert_eq!(e.code.as_deref(), Some("sys.log"));
}
