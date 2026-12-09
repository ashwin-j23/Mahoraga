//! `mahoraga-core` — the shared, offline, deterministic detection & policy engine.
//!
//! Design constraints (see `docs/decisions/architecture-decisions.md`):
//!   * ADR-003 local-first: no network, no system clock — the caller supplies a monotonic
//!     `now_ms`, so every decision is reproducible from the recorded evidence.
//!   * ADR-004 AI never enforces: this crate has no AI; it is pure deterministic logic.
//!   * ADR-005 observation-only: [`policy::Mode::ObservationOnly`] can never `Contain`.
//!   * Evidence-based: a containment-level decision needs *several distinct* signals, not one
//!     alert repeated (see [`evidence::Evidence`]).
//!
//! The crate is a layered detector set feeding one evidence ledger and one policy:
//! signatures, ransomware behaviour, process lineage, persistence, fileless execution, and
//! network/C2 heuristics.

pub mod engine;
pub mod event;
pub mod evidence;
pub mod fileless;
pub mod lineage;
pub mod network;
pub mod persistence;
pub mod policy;
pub mod ransomware;
pub mod signature;

pub use engine::{Engine, Outcome};
pub use event::{FileEvent, FileOp, Finding, NetworkEvent, ProcessEvent, Severity};
pub use policy::{Decision, Mode, Policy};
