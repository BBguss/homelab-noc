use serde::{Deserialize, Serialize};

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Info,
    Notice,
    Warn,
    Crit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Category {
    Ssh,
    Auth,
    Kernel,
    Nfs,
    Audit,
    Gpu,
    Net,
    Svc,
    Docker,
    #[default]
    Sys,
    Alert,
}

impl Severity {
    /// The serialized (wire) form, e.g. `"notice"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Notice => "notice",
            Severity::Warn => "warn",
            Severity::Crit => "crit",
        }
    }
}

impl Category {
    /// The serialized (wire) form, e.g. `"NFS"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Ssh => "SSH",
            Category::Auth => "AUTH",
            Category::Kernel => "KERNEL",
            Category::Nfs => "NFS",
            Category::Audit => "AUDIT",
            Category::Gpu => "GPU",
            Category::Net => "NET",
            Category::Svc => "SVC",
            Category::Docker => "DOCKER",
            Category::Sys => "SYS",
            Category::Alert => "ALERT",
        }
    }
}
