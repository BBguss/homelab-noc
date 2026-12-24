//! Run a plan safely: snapshot the files it touches, run its steps, verify (SSH still allowed,
//! hub still reachable), and restore the snapshot plus run the plan's rollback steps when a
//! step fails or the verification does not pass.
use super::sys::Sys;
use noc_domain::action::{Msg, Plan, Step};
use noc_proto::actions::JobState;
use std::future::Future;

/// Keep this much of the combined output (the tail).
pub const MAX_OUTPUT: usize = 4000;

#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub state: JobState,
    pub output: String,
    pub msg: Option<Msg>,
}

struct Log(String);

impl Log {
    fn line(&mut self, s: &str) {
        self.0.push_str(s);
        if !s.ends_with('\n') {
            self.0.push('\n');
        }
    }
    fn tail(self) -> String {
        let s = self.0;
        if s.len() <= MAX_OUTPUT {
            return s;
        }
        let mut i = s.len() - MAX_OUTPUT;
        while !s.is_char_boundary(i) {
            i += 1;
        }
        format!("…{}", &s[i..])
    }
}

type Snapshot = Vec<(String, Option<(Vec<u8>, u32)>)>;

async fn run_step<S: Sys>(sys: &S, step: &Step, log: &mut Log) -> Result<(), String> {
    log.line(&format!("$ {}", step.line()));
    match step {
        Step::Run { argv, check } => {
            let o = sys.run(argv, None).await;
            if !o.out.trim().is_empty() {
                log.line(o.out.trim_end());
            }
            if *check && !o.ok() {
                return Err(match o.code {
                    Some(c) => format!("exit {c}"),
                    None => "did not finish".into(),
                });
            }
            Ok(())
        }
        Step::Input { argv, input } => {
            let o = sys.run(argv, Some(input)).await;
            if !o.out.trim().is_empty() {
                log.line(o.out.trim_end());
            }
            if o.ok() {
                Ok(())
            } else {
                Err(format!("exit {:?}", o.code))
            }
        }
        Step::Write {
            path,
            content,
            mode,
        } => sys
            .write(path, content.as_bytes(), *mode)
            .map_err(|e| e.to_string()),
        Step::Remove { path } => sys.remove(path).map_err(|e| e.to_string()),
    }
}

async fn rollback<S: Sys>(sys: &S, plan: &Plan, snap: &Snapshot, log: &mut Log) {
    log.line("== rolling back");
    for (path, before) in snap {
        let r = match before {
            Some((data, mode)) => sys.write(path, data, *mode),
            None => sys.remove(path),
        };
        if let Err(e) = r {
            log.line(&format!("restore {path}: {e}"));
        }
    }
    for s in &plan.rollback {
        if let Err(e) = run_step(sys, s, log).await {
            log.line(&format!("(ignored: {e})"));
        }
    }
}

/// Execute `plan`. `state` is `(path, json)` of the managed state to save with it.
/// `verify` runs after the steps: `Err` (blocked SSH, unreachable hub) rolls everything back.
pub async fn execute<S, V, F>(
    sys: &S,
    plan: &Plan,
    state: Option<(String, Vec<u8>)>,
    verify: V,
) -> Outcome
where
    S: Sys,
    V: FnOnce() -> F,
    F: Future<Output = Result<(), Msg>>,
{
    let mut log = Log(String::new());
    let mut snap: Snapshot = Vec::new();
    for p in &plan.snapshot {
        match sys.read(p) {
            Ok(v) => snap.push((p.clone(), v)),
            Err(e) => {
                return Outcome {
                    state: JobState::Failed,
                    output: String::new(),
                    msg: Some(
                        Msg::new(
                            "snapshot",
                            format!("cannot save {p} before changing it: {e}"),
                        )
                        .with("path", p),
                    ),
                };
            }
        }
    }
    if let Some((path, json)) = &state
        && let Err(e) = sys.write(path, json, 0o600)
    {
        return Outcome {
            state: JobState::Failed,
            output: String::new(),
            msg: Some(Msg::new("state", format!("cannot write {path}: {e}")).with("path", path)),
        };
    }
    for s in &plan.steps {
        if let Err(e) = run_step(sys, s, &mut log).await {
            let line = s.line();
            rollback(sys, plan, &snap, &mut log).await;
            return Outcome {
                state: JobState::Failed,
                output: log.tail(),
                msg: Some(
                    Msg::new(
                        "step_failed",
                        format!("{line}: {e}; changes were rolled back"),
                    )
                    .with("step", line)
                    .with("err", e),
                ),
            };
        }
    }
    if let Err(m) = verify().await {
        log.line(&format!("verify: {m}"));
        rollback(sys, plan, &snap, &mut log).await;
        return Outcome {
            state: JobState::RolledBack,
            output: log.tail(),
            msg: Some(m),
        };
    }
    Outcome {
        state: JobState::Done,
        output: log.tail(),
        msg: None,
    }
}
