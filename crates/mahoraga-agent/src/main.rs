//! `mahoraga-agent` runnable: a minimal observation-only endpoint agent for Linux.
//!
//! Usage:
//!     mahoraga-agent [WATCHED_DIR ...]
//!
//! It polls new processes and established TCP connections from `/proc`, and (if directories are
//! given) watches them for file changes, running everything through `mahoraga-core`. Per ADR-005
//! it is observation-only: it prints what it would do, and never kills, quarantines, or bans.

use std::thread;
use std::time::{Duration, Instant};

use mahoraga_agent::fs_poll::DirWatcher;
use mahoraga_agent::linux::{NetCollector, ProcCollector};
use mahoraga_agent::{ActionSink, Agent, DecisionRecord};
use mahoraga_core::Mode;

struct PrintSink;

impl ActionSink for PrintSink {
    fn handle(&mut self, record: &DecisionRecord) {
        println!(
            "[{}] {} ({}) score={} -> {:?}",
            record.source,
            record.finding.title,
            record.finding.severity,
            record.score,
            record.decision
        );
        if !record.finding.detail.is_empty() {
            println!("      {}", record.finding.detail);
        }
    }
}

fn main() {
    // ADR-005: start observation-only. Enforcement is enabled deliberately, later.
    let mut agent = Agent::new(Mode::ObservationOnly);
    agent.add_source(Box::new(ProcCollector::new()));
    agent.add_source(Box::new(NetCollector::new()));

    let watched: Vec<String> = std::env::args().skip(1).collect();
    if !watched.is_empty() {
        println!("watching directories: {}", watched.join(", "));
        agent.add_source(Box::new(DirWatcher::new(watched)));
    }

    println!("mahoraga-agent: observation-only. Press Ctrl-C to stop.");
    let start = Instant::now();
    let mut sink = PrintSink;
    loop {
        let now_ms = start.elapsed().as_millis() as u64;
        agent.tick(now_ms, &mut sink);
        thread::sleep(Duration::from_secs(2));
    }
}
