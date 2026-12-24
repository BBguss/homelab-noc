//! Host actions: the closed set of changes the hub may ask an agent to make (firewall,
//! internet sharing, port forwards), their validation, the anti-lockout guard, and the exact
//! plan (argument vectors and files) each one runs. Pure: the agent executes plans.
pub mod ctx;
pub mod guard;
pub mod nft;
pub mod plan;
mod types;
pub mod ufw;

pub use ctx::{Backend, Bins, HostCtx, IfaceInfo, Managed, NftFw, UpdateCtx};
pub use plan::{Plan, Step, plan};
pub use types::*;
