//! The event-source abstraction every collector implements.

use mahoraga_core::{FileEvent, NetworkEvent, ProcessEvent};

/// A normalized event produced by a collector, tagged by kind.
#[derive(Debug, Clone)]
pub enum AgentEvent {
    File(FileEvent),
    Process(ProcessEvent),
    Network(NetworkEvent),
}

/// A source of normalized events (a telemetry collector).
///
/// `poll` is called on each agent tick with a monotonic `now_ms`, so timing stays
/// deterministic and testable. A source returns the events observed since the last poll.
pub trait Source {
    fn poll(&mut self, now_ms: u64) -> Vec<AgentEvent>;
    /// Short, stable identifier used to label decisions (e.g. `"linux-proc"`).
    fn name(&self) -> &'static str;
}
