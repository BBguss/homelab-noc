//! Alert notifications: pure send policy, message text, channel senders, encrypted settings
//! store and the running notifier task. See README.md.
pub mod channels;
pub mod config;
pub mod message;
pub mod policy;
pub mod service;
pub mod store;
mod text_id;

pub use config::{Channel, ChannelKind, Lang, Settings};
pub use policy::{ActiveRef, AlertEv, Kind, Msg, Policy};
pub use service::{ActiveFn, Clock, Notifier, Options, ReportFn};
