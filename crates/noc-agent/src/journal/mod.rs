//! journald adapter: line parsing and a self-restarting `journalctl` follower; the same
//! follower runs macOS `log stream` ([`oslog`]).

pub mod eventlog;
mod follow;
pub mod oslog;
mod parse;

pub use follow::{follow, follow_from, follow_with};
pub use parse::{journal_args, parse_line, since};
