//! `mahoraga-agent` runnable: a minimal observation-only endpoint agent for Linux.
//!
//! Usage:
//!     mahoraga-agent [WATCHED_DIR ...]
//!
//! It polls new processes and established TCP connections from `/proc`, and (if directories are
//! given) watches them for file changes, running everything through `mahoraga-core`. Per ADR-005
//! it is observation-only: it prints what it would do, and never kills, quarantines, or bans.
//!
//! If the `MAHORAGA_EXPORT` environment variable names a path, the agent writes its findings
//! there each tick as a `mahoraga.export/1` feed, which the dashboard and the Tempest project
//! can read.

use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use mahoraga_agent::export::Exporter;
use mahoraga_agent::fs_poll::DirWatcher;
use mahoraga_agent::linux::{NetCollector, ProcCollector};
use mahoraga_agent::{Agent, LogSink};
use mahoraga_core::Mode;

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

    let export_path = std::env::var_os("MAHORAGA_EXPORT").map(PathBuf::from);
    let mut exporter = Exporter::new("observation");
    if let Some(p) = &export_path {
        println!("writing mahoraga.export/1 feed to {}", p.display());
    }

    println!("mahoraga-agent: observation-only. Press Ctrl-C to stop.");
    let start = Instant::now();
    // The sink is unused output here; we report from tick()'s return value instead.
    let mut sink = LogSink::default();
    loop {
        let now_ms = start.elapsed().as_millis() as u64;
        let decisions = agent.tick(now_ms, &mut sink);
        sink.records.clear(); // the exporter owns history; keep the sink from growing
        for d in &decisions {
            println!(
                "[{}] {} ({}) score={} -> {:?}",
                d.source, d.finding.title, d.finding.severity, d.score, d.decision
            );
            if !d.finding.detail.is_empty() {
                println!("      {}", d.finding.detail);
            }
            exporter.record(d);
        }
        if let Some(p) = &export_path {
            if let Err(e) = exporter.write(p) {
                eprintln!("mahoraga-agent: could not write export feed: {e}");
            }
        }
        thread::sleep(Duration::from_secs(2));
    }
}
