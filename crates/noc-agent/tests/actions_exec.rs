//! The action executor against a fake system: snapshot, apply, verify, roll back.
use noc_agent::actions::exec::execute;
use noc_agent::actions::sys::{RunOut, Sys};
use noc_domain::action::{Msg, Plan, Step};
use noc_proto::actions::JobState;
use std::collections::BTreeMap;
use std::io;
use std::sync::Mutex;

#[derive(Default)]
struct Fake {
    files: Mutex<BTreeMap<String, (Vec<u8>, u32)>>,
    ran: Mutex<Vec<String>>,
    /// argv[0] values that exit 1.
    fail: Vec<String>,
}

impl Sys for Fake {
    async fn run(&self, argv: &[String], input: Option<&str>) -> RunOut {
        let mut line = argv.join(" ");
        if let Some(i) = input {
            line.push_str(&format!(" <<{}", i.lines().count()));
        }
        self.ran.lock().unwrap().push(line);
        let fails = self
            .fail
            .iter()
            .any(|f| argv.join(" ").contains(f.as_str()));
        RunOut {
            code: Some(if fails { 1 } else { 0 }),
            out: if fails { "boom".into() } else { String::new() },
        }
    }
    fn read(&self, path: &str) -> io::Result<Option<(Vec<u8>, u32)>> {
        Ok(self.files.lock().unwrap().get(path).cloned())
    }
    fn write(&self, path: &str, data: &[u8], mode: u32) -> io::Result<()> {
        self.files
            .lock()
            .unwrap()
            .insert(path.into(), (data.to_vec(), mode));
        Ok(())
    }
    fn remove(&self, path: &str) -> io::Result<()> {
        self.files.lock().unwrap().remove(path);
        Ok(())
    }
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

fn plan() -> Plan {
    Plan {
        steps: vec![
            Step::Write {
                path: "/x/noc.nft".into(),
                content: "new".into(),
                mode: 0o600,
            },
            Step::Run {
                argv: s(&["nft", "-f", "/x/noc.nft"]),
                check: true,
            },
            Step::Remove {
                path: "/x/old.conf".into(),
            },
            Step::Run {
                argv: s(&["systemctl", "enable", "noc-net.service"]),
                check: true,
            },
        ],
        rollback: vec![Step::Input {
            argv: s(&["nft", "-f", "-"]),
            input: "old\nscript\n".into(),
        }],
        snapshot: s(&["/x/noc.nft", "/x/old.conf", "/x/state.json"]),
        ..Default::default()
    }
}

fn seeded(fail: &[&str]) -> Fake {
    let f = Fake {
        fail: s(fail),
        ..Default::default()
    };
    f.write("/x/noc.nft", b"old", 0o600).unwrap();
    f.write("/x/old.conf", b"conf", 0o644).unwrap();
    f
}

fn state() -> Option<(String, Vec<u8>)> {
    Some(("/x/state.json".into(), b"{\"new\":1}".to_vec()))
}

#[tokio::test]
async fn success_keeps_changes() {
    let f = seeded(&[]);
    let o = execute(&f, &plan(), state(), || async { Ok(()) }).await;
    assert_eq!(o.state, JobState::Done, "{o:?}");
    let files = f.files.lock().unwrap();
    assert_eq!(files["/x/noc.nft"].0, b"new");
    assert!(!files.contains_key("/x/old.conf"));
    assert_eq!(files["/x/state.json"].0, b"{\"new\":1}");
    assert!(o.output.contains("$ nft -f /x/noc.nft"));
    assert_eq!(
        *f.ran.lock().unwrap(),
        vec!["nft -f /x/noc.nft", "systemctl enable noc-net.service"]
    );
}

#[tokio::test]
async fn failing_step_restores_snapshot_and_runs_rollback() {
    let f = seeded(&["systemctl"]);
    let o = execute(&f, &plan(), state(), || async { Ok(()) }).await;
    assert_eq!(o.state, JobState::Failed);
    let m = o.msg.unwrap();
    assert_eq!(m.code, "step_failed");
    assert_eq!(m.params["step"], "systemctl enable noc-net.service");
    let files = f.files.lock().unwrap();
    assert_eq!(files["/x/noc.nft"], (b"old".to_vec(), 0o600));
    assert_eq!(files["/x/old.conf"], (b"conf".to_vec(), 0o644));
    assert!(!files.contains_key("/x/state.json"), "did not exist before");
    let ran = f.ran.lock().unwrap();
    assert_eq!(
        ran.last().unwrap(),
        "nft -f - <<2",
        "rollback re-applies the old table"
    );
    assert!(o.output.contains("== rolling back") && o.output.contains("boom"));
}

#[tokio::test]
async fn failed_verification_rolls_back() {
    let f = seeded(&[]);
    let o = execute(&f, &plan(), state(), || async {
        Err(Msg::new("hub_unreachable", "hub gone"))
    })
    .await;
    assert_eq!(o.state, JobState::RolledBack);
    assert_eq!(o.msg.unwrap().code, "hub_unreachable");
    assert_eq!(f.files.lock().unwrap()["/x/noc.nft"].0, b"old");
    assert!(f.ran.lock().unwrap().iter().any(|l| l == "nft -f - <<2"));
}

#[tokio::test]
async fn unchecked_step_failure_is_tolerated() {
    let f = seeded(&["disable"]);
    let mut p = plan();
    p.steps.insert(
        0,
        Step::Run {
            argv: s(&["systemctl", "disable", "x"]),
            check: false,
        },
    );
    let o = execute(&f, &p, None, || async { Ok(()) }).await;
    assert_eq!(o.state, JobState::Done);
}
