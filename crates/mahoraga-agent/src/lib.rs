//! `mahoraga-agent` — the endpoint agent.
//!
//! It turns real OS telemetry into the normalized events `mahoraga-core` consumes
//! ([`mahoraga_core::FileEvent`] / [`ProcessEvent`](mahoraga_core::ProcessEvent) /
//! [`NetworkEvent`](mahoraga_core::NetworkEvent)) and runs them through the deterministic
//! engine.
//!
//! Collectors implement the [`Source`] trait. This crate ships portable, std-only Linux
//! sources (reading `/proc` and polling watched directories) that need no root and no kernel
//! modules — honest telemetry that works today. Kernel-level backends (fanotify, eBPF, and the
//! Windows/macOS equivalents) plug in behind the same [`Source`] trait later (ADR-002).
//!
//! Per ADR-005 the [`Agent`] defaults to observation-only: it detects, scores, and reports,
//! but does not enforce until a capability has earned it.

pub mod agent;
pub mod export;
pub mod fs_poll;
pub mod linux;
pub mod source;

pub use agent::{ActionSink, Agent, DecisionRecord, LogSink};
pub use export::Exporter;
pub use source::{AgentEvent, Source};
