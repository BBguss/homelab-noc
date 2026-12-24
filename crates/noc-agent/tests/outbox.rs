use noc_agent::outbox::{MAX_QUEUE, Outbox, QUIET_EVERY_MS, StateGate};
use noc_domain::event::Event;
use noc_domain::fold::Folder;
use noc_domain::model::State;
use noc_domain::severity::{Category, Severity};

const T0: i64 = 1_794_600_000_000;

fn ev(ts: i64, cat: Category, sev: Severity, msg: &str, state: Option<&str>) -> Event {
    let mut e = Event {
        ts,
        last: ts,
        count: 1,
        cat,
        sev,
        msg: msg.into(),
        ..Default::default()
    };
    if let Some(s) = state {
        e.set_field("state", s);
    }
    e
}

fn push(o: &mut Outbox, now: i64) -> Vec<Event> {
    let sent = o.pending(now);
    o.ack(&sent, now);
    sent
}

fn emit(f: &mut Folder, o: &mut Outbox, e: Event, now: i64) {
    o.enqueue(f.emit(e, now));
}

#[test]
fn push_holds_quiet_repeats_but_sends_first_occurrence() {
    let mut f = Folder::new("host-b".into());
    let mut o = Outbox::new();
    let audit = |ts| {
        ev(
            ts,
            Category::Audit,
            Severity::Notice,
            "AppArmor DENIED p: open /proc/1/mounts",
            None,
        )
    };
    emit(&mut f, &mut o, audit(T0), T0);
    let s0 = push(&mut o, T0);
    emit(&mut f, &mut o, audit(T0 + 1000), T0 + 1000);
    let s1 = push(&mut o, T0 + 1000);
    assert_eq!((s0.len(), s1.len()), (1, 0));
    assert_eq!(o.queue().len(), 1);
    assert_eq!(o.queue()[0].count, 2);
    let s2 = push(&mut o, T0 + QUIET_EVERY_MS);
    assert_eq!(s2.len(), 1);
    assert_eq!(s2[0].count, 2);
    assert!(o.queue().is_empty());
}

#[test]
fn push_sends_recovery_and_warn_repeats_immediately() {
    let mut f = Folder::new("host-b".into());
    let mut o = Outbox::new();
    let rec = |ts| {
        ev(
            ts,
            Category::Nfs,
            Severity::Notice,
            "NFS server 10.0.0.1 pulih (OK)",
            Some("pulih"),
        )
    };
    let fail = |ts| {
        ev(
            ts,
            Category::Ssh,
            Severity::Warn,
            "Login gagal: root dari 1.2.3.4 (password)",
            None,
        )
    };
    emit(&mut f, &mut o, rec(T0), T0);
    emit(&mut f, &mut o, fail(T0), T0);
    push(&mut o, T0);
    emit(&mut f, &mut o, rec(T0 + 1000), T0 + 1000);
    emit(&mut f, &mut o, fail(T0 + 1000), T0 + 1000);
    assert_eq!(push(&mut o, T0 + 1000).len(), 2);
}

#[test]
fn queue_is_capped_at_2000() {
    let mut o = Outbox::new();
    for i in 1..=2005 {
        let mut e = ev(T0, Category::Ssh, Severity::Info, "x", None);
        e.id = format!("id{i}");
        o.enqueue(e);
    }
    assert_eq!(o.queue().len(), MAX_QUEUE);
    assert_eq!(o.queue()[0].id, "id6");
}

#[test]
fn event_updated_during_send_stays_queued() {
    let mut o = Outbox::new();
    let mut e = ev(T0, Category::Ssh, Severity::Warn, "x", None);
    e.id = "a".into();
    o.enqueue(e.clone());
    let sent = o.pending(T0);
    assert_eq!(sent[0].count, 1);
    e.count = 2;
    o.enqueue(e);
    o.ack(&sent, T0);
    assert_eq!(o.queue().len(), 1);
    assert_eq!(o.queue()[0].count, 2);
}

#[test]
fn state_gate_resends_after_a_minute() {
    let mut g = StateGate::new();
    let st = State::default();
    assert!(g.should_send(&st, T0));
    g.mark_sent(st.clone(), T0);
    assert!(!g.should_send(&st, T0 + 60_000));
    assert!(g.should_send(&st, T0 + 60_001));
    let changed = State {
        hostname: "other".into(),
        ..State::default()
    };
    assert!(g.should_send(&changed, T0 + 1));
}
