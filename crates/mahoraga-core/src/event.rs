//! Normalized events and findings shared by every detector.

use std::fmt;

/// Threat severity. Ordered so comparisons work (`Critical > High > ...`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Evidence weight. Tuned so one Critical, or a High plus a Medium, reaches containment.
    pub fn weight(self) -> u32 {
        match self {
            Severity::Info => 0,
            Severity::Low => 1,
            Severity::Medium => 3,
            Severity::High => 7,
            Severity::Critical => 15,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        })
    }
}

/// A single detection result. `title` identifies the *kind* of finding (used for de-duplication
/// in the evidence ledger); `detail` is the human-readable specifics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub severity: Severity,
    pub title: String,
    pub detail: String,
}

impl Finding {
    pub fn new(severity: Severity, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Finding {
            severity,
            title: title.into(),
            detail: detail.into(),
        }
    }
}

/// Filesystem operation observed by a native agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileOp {
    Create,
    Modify,
    Rename,
    Delete,
}

/// A normalized filesystem event.
#[derive(Debug, Clone)]
pub struct FileEvent {
    pub path: String,
    pub op: FileOp,
    /// Shannon entropy of the written content (0.0–8.0) if the agent measured it.
    pub entropy: Option<f32>,
    /// Whether the file extension changed (a ransomware tell).
    pub ext_changed: bool,
}

/// A normalized process-execution event.
#[derive(Debug, Clone)]
pub struct ProcessEvent {
    pub pid: u32,
    pub name: String,
    pub parent: String,
    pub exe_path: String,
    pub cmdline: String,
    /// Effective / real user id, for privilege-escalation checks.
    pub euid: u32,
    pub ruid: u32,
}

/// A normalized outbound network event.
#[derive(Debug, Clone)]
pub struct NetworkEvent {
    pub pid: u32,
    pub exe: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub ts_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_orders_and_weights() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert_eq!(Severity::Critical.weight(), 15);
        assert_eq!(Severity::Info.weight(), 0);
        assert_eq!(Severity::High.to_string(), "high");
    }
}
