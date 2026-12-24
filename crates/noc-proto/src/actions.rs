//! Host-action command channel. Agents keep connecting outbound only: they long-poll
//! `POST /api/agent/actions/poll` (body [`Poll`]; answer [`Job`] or 204 when nothing is
//! queued) and report progress with `POST /api/agent/actions/result` (body [`Report`]).
use noc_domain::action::{Action, HostCtx, Msg};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Poll {
    pub host: String,
    pub ctx: HostCtx,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Job {
    pub id: String,
    pub action: Action,
    /// Fingerprint of the plan the admin confirmed; the agent runs only an identical plan.
    pub fingerprint: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    /// Queued on the hub, not picked up yet.
    #[default]
    Pending,
    /// Handed to the agent.
    Running,
    /// Applied; the agent is confirming it can still reach the hub.
    Applied,
    Done,
    Failed,
    /// Applied, then undone because the hub was unreachable afterwards (or a step failed).
    RolledBack,
    /// Not run: not enabled, unsafe, or the host changed since the preview.
    Refused,
    /// The agent never answered.
    Lost,
}

impl JobState {
    pub fn is_final(self) -> bool {
        !matches!(
            self,
            JobState::Pending | JobState::Running | JobState::Applied
        )
    }
    pub fn as_str(self) -> &'static str {
        match self {
            JobState::Pending => "pending",
            JobState::Running => "running",
            JobState::Applied => "applied",
            JobState::Done => "done",
            JobState::Failed => "failed",
            JobState::RolledBack => "rolled_back",
            JobState::Refused => "refused",
            JobState::Lost => "lost",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub host: String,
    pub id: String,
    pub state: JobState,
    /// Combined program output (trimmed by the agent).
    pub output: String,
    /// Why it was refused / failed / rolled back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub msg: Option<Msg>,
}
