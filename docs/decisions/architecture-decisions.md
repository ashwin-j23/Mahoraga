# MAHORAGA — Architecture Decision Record

Authoritative record of locked decisions. Entries ADR-001…010 are **final** (ratified 2026-12-09).
Supplementary entries (ADR-011+) capture supporting choices; each is a proposal until a small
proof-of-concept confirms it, after which we lock dependencies.

---

## Final product decisions

| Decision | Final choice |
|---|---|
| Product name | MAHORAGA |
| Distribution | Open-source initially |
| Future | Commercial potential |
| AI architecture | Hybrid: local + optional cloud |
| Development host | Arch Linux |
| Testing order | Linux → Windows → macOS |
| Core language | Rust |
| Interface | React + TypeScript |
| Desktop framework | Tauri |
| Local database | SQLite |

---

## Ratified ADRs (final)

| ADR | Decision | Status |
|---|---|---|
| ADR-001 | Rust for the shared security engine | Accepted |
| ADR-002 | Separate native protection adapters per OS | Accepted |
| ADR-003 | Local-first detection and enforcement | Accepted |
| ADR-004 | AI analysis cannot directly execute security actions | Accepted |
| ADR-005 | Observation-only mode for initial development | Accepted |
| ADR-006 | Signed rules and updates | Accepted |
| ADR-007 | SQLite for local security records | Accepted |
| ADR-008 | Least privilege and isolated services | Accepted |
| ADR-009 | Human-approved detection rule changes | Accepted |
| ADR-010 | Automated security and regression testing | Accepted |

### ADR-001 — Rust for the shared security engine
Memory safety and performance for a privileged, long-running security product. Core + agent in Rust;
C/C++ bindings only where a native API requires them.

### ADR-002 — Separate native protection adapters per OS
No single cross-platform API covers Linux/Windows/macOS security interfaces. One shared engine; native
adapters (Linux fanotify+eBPF, Windows ETW+Minifilter+WFP, macOS Endpoint Security+Network Extension)
feeding a normalized event bus.

### ADR-003 — Local-first detection and enforcement
Core protection and enforcement run locally and work with no network. Cloud/intel are enhancements,
never prerequisites.

### ADR-004 — AI analysis cannot directly execute security actions
AI explains, correlates, and **proposes** rules; it cannot deploy rules or run commands. Consistent with
the hybrid local+optional-cloud AI choice: local models by default, cloud optional and still advisory.
The AI layer sits outside the enforcement trust boundary.

### ADR-005 — Observation-only mode for initial development
During early development the agent **observes and logs** (and alerts) but does **not** enforce
(no kill/quarantine/isolate) by default. Enforcement is enabled deliberately, per capability, after its
detection accuracy and false-positive rate are measured. This protects developers' own machines and
builds confidence before the engine is trusted to act.

### ADR-006 — Signed rules and updates
All rule sets and software updates are signed with authenticated metadata and rolled out in validated
stages. Unsigned, tampered, or rolled-back updates are rejected.

### ADR-007 — SQLite for local security records
Local security database is SQLite, with integrity checks and an audit log. Event serialization on the
bus uses Protocol Buffers.

### ADR-008 — Least privilege and isolated services
Each service holds only the privileges it needs; components are isolated so a compromise of one does not
grant the whole agent's authority.

### ADR-009 — Human-approved detection rule changes
Every new or modified detection rule — including any AI-proposed rule — is reviewed and approved by a
human before it enters the signed update pipeline.

### ADR-010 — Automated security and regression testing
Security and regression tests run automatically in CI. Every fixed bug gets a regression test; security
tests (tamper, malformed input, bypass, privilege) gate merges. No green build without them.

---

## Supplementary ADRs

### ADR-011 — Integrate established detection engines first
Integrate **YARA** (signatures), **ClamAV** (scanning), and **Suricata** (network) rather than writing a
new signature engine from scratch; build our own detection *logic* around them. _Status: Proposed (PoC)._

### ADR-012 — Dashboard: React + TypeScript on Tauri
Target desktop app is React+TS in Tauri (per the final decisions). The current dependency-free Python
standard-library web panel stays as the reference UX until the Tauri app reaches parity. _Status: Accepted._

### ADR-013 — Keep the Python prototype as reference, do not delete it
The working Linux Python daemon (`mahoraga/`) de-risks detection/response logic and feeds the Tempest
project via the `mahoraga.export/1` contract. It remains the reference implementation and test oracle
while the Rust engine is built. _Status: Accepted._
