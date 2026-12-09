# MAHORAGA — PROJECT STATUS

> Single source of truth for actual progress. Every contributor and AI assistant reads this
> **before** assuming any work is done. We do not mark something complete until it passes its
> tests and a security review. We never invent results, never skip a failed test, and never
> record a phase as done to look impressive.

_Last updated: 2026-12-09_

---

## Final decisions (locked 2026-12-09)

| Decision | Choice |
|---|---|
| Product name | MAHORAGA |
| Distribution | Open-source initially (commercial potential later) |
| Core language | Rust |
| Interface / desktop | React + TypeScript on Tauri |
| Local database | SQLite |
| AI architecture | Hybrid: local + optional cloud (advisory only) |
| Development host | Arch Linux |
| Testing order | Linux → Windows → macOS |

Ratified decisions ADR-001…010 are in [`docs/decisions/architecture-decisions.md`](docs/decisions/architecture-decisions.md).
Notable principle: **ADR-005 — early development runs observation-only** (observe/log/alert, no
enforcement) until each capability's accuracy and false-positive rate are measured.

---

## 0. One-paragraph reality check

MAHORAGA's **target** is a cross-platform (Linux/Windows/macOS) endpoint security product with
one shared detection/policy engine in **Rust** and native OS integrations (fanotify+eBPF, ETW+Minifilter+WFP,
Endpoint Security+Network Extension), a **React+Tauri** dashboard, signed updates, and an AI layer
that is strictly advisory. **What exists today is a working Linux prototype written in Python** — a
single-file daemon plus a standard-library web control panel — that we use to de-risk the detection
and response logic before we commit to the Rust architecture. The prototype is real and tested, but it
is **not** the target architecture. This file keeps those two things from being confused.

---

## 1. What actually exists today (verified)

**Location:** `mahoraga/` (Python 3.14, Linux). Prototype / reference implementation.

| Area | State | Evidence |
|---|---|---|
| File scanning (hash + EICAR + external engine hook) | Working (prototype) | `mahoraga/tests.py`, `mahoraga/selftest.py` |
| Real-time file watching + quarantine (recoverable) | Working (prototype) | selftest quarantines & restores EICAR |
| Process/EDR heuristics (miner, office→LOLBIN, browser→child, LPE, library-injection) | Working (prototype) | detection unit tests |
| Ransomware signals (canary files, mass-modification) | Working (prototype) | tests |
| Network heuristics (suspicious ports, threat-intel lookup, C2 patterns) | Working (prototype) | tests |
| Response engine ("the brain": evidence score → alert/kill/quarantine/ban/isolate) | Working (prototype) | tests |
| Self-protection / tamper-awareness (`OWN_PATHS`, `is_own_path`) | Working (prototype) | self-quarantine regression tests |
| Alerting (ntfy / Discord / Slack-webhook / Telegram / desktop) with **truthful delivery status** | Working (prototype) | `test_push_returns_per_channel_delivery_results` |
| Local control dashboard (localhost, token, strict CSP) — full control panel | Working (prototype) | dashboard tests |
| Versioned export feed (`mahoraga.export/1`) + Tempest integration (web + CLI overview) | Working (prototype) | export tests; Tempest `tempest/integrations/mahoraga.py` |
| Test suite | **72 unit/integration tests + 10/10 selftest, green** | `python tests.py`, `python selftest.py` |

**Honest limitations of the prototype:** Linux-only; userspace (polling / library APIs, **not** eBPF/fanotify
kernel enforcement); Python (not the chosen Rust core); AI explanation is a thin layer, not the designed
advisory pipeline; updates are **not** signed; no Tauri packaging; rootkit/firmware coverage is minimal.

---

## 2. Target architecture (not yet built)

See [`docs/architecture/system-architecture.md`](docs/architecture/system-architecture.md) and
[`docs/architecture/platform-architecture.md`](docs/architecture/platform-architecture.md).

One shared Rust engine; three native agents; normalized event bus → detection → policy → correlation →
allow/alert/contain → security DB → dashboard; AI layer isolated from enforcement.

---

## 3. Roadmap status

Legend: ✅ done & tested · 🟡 prototyped in Python (needs Rust reimplementation) · ⬜ not started

| Phase | Target | Status | Notes |
|---|---|---|---|
| 1 | Architecture & engineering foundation | 🟡 | Doc set done. Rust workspace **builds & tests green** (24 tests, rustfmt + clippy clean, rustc 1.100.1). CI authored; not yet run on a GitHub runner. |
| 2 | Core engine (Rust workspace, event bus) | 🟡 | `crates/mahoraga-core` + `crates/mahoraga-agent` compile; **47 tests pass** (36 core + 11 agent). Detectors: signatures, ransomware, process lineage, **persistence**, **fileless execution**, network/C2. Agent emits the `mahoraga.export/1` feed (`MAHORAGA_EXPORT=<path>`). Native fanotify/eBPF backend + wiring to the live daemon still ⬜. |
| 3 | Malware scanning (hashing, YARA, ClamAV) | 🟡 | Hash + external-engine hook prototyped; YARA/ClamAV crates ⬜. |
| 4 | Real-time protection (fs/download/USB/process) | 🟡 | `mahoraga-agent` collects new processes + established TCP from `/proc` and polls watched dirs (userspace, no root, observation-only). fanotify/eBPF, USB, download-scan ⬜. |
| 5 | Behavioural detection | 🟡 | Heuristics prototyped in Python. |
| 6 | Ransomware protection | 🟡 | Canary + mass-modification prototyped. |
| 7 | Network protection (DNS, Suricata) | 🟡 | Port/intel heuristics prototyped; Suricata/DNS ⬜. |
| 8 | Rootkit & system integrity | ⬜ | Minimal; needs real design. |
| 9 | Quarantine & response | 🟡 | Recoverable quarantine + response prototyped. |
| 10 | AI intelligence (advisory, human-reviewed) | 🟡 | Thin explanation layer only. |
| 11 | Dashboard & cross-platform (React+Tauri) | 🟡 | Stdlib web panel works; React/Tauri + Win/macOS ⬜. |
| 12 | Security validation & release (signed installers) | ⬜ | EICAR tested; adversarial/perf/pentest/signing ⬜. |

---

## 4. Phase 1 acceptance criteria

- [x] Product requirements documented → [`docs/security/security-requirements.md`](docs/security/security-requirements.md)
- [x] System architecture documented → [`docs/architecture/system-architecture.md`](docs/architecture/system-architecture.md)
- [x] Platform-specific architecture documented → [`docs/architecture/platform-architecture.md`](docs/architecture/platform-architecture.md)
- [x] Threat model drafted → [`docs/security/threat-model.md`](docs/security/threat-model.md)
- [x] Security requirements established → [`docs/security/security-requirements.md`](docs/security/security-requirements.md)
- [x] Secure-development standard written → [`docs/security/secure-development.md`](docs/security/secure-development.md)
- [x] Architecture decisions recorded → [`docs/decisions/architecture-decisions.md`](docs/decisions/architecture-decisions.md)
- [x] Rust workspace **builds & tests green** — `mahoraga-core` + `mahoraga-agent`, **47 tests** pass, rustfmt + clippy clean (verified 2026-12-09, rustc 1.100.1)
- [~] CI pipeline **authored** (`.github/workflows/ci.yml`) — not yet run on a GitHub runner
- [ ] Dependency & license review process — drafted in secure-development.md; tooling not wired
- [x] Unit-test framework for the Rust core — tests written in every module + engine (run `cargo test`)

**Phase 1 is NOT complete** until the four unchecked items above are done.

---

## 5. Feature checklist (target vs prototype)

| Capability | Target | Prototype today |
|---|---|---|
| Real-time malware protection | required | 🟡 yes (Linux, userspace) |
| Ransomware protection | required | 🟡 yes |
| Payload / exploit behaviour detection | required | 🟡 yes |
| Network intrusion detection | required | 🟡 partial |
| Rootkit detection | required | ⬜ minimal |
| USB & download scanning | required | ⬜ not yet |
| AI-assisted threat analysis (advisory) | required | 🟡 thin |
| Automatic threat quarantine | required | 🟡 yes (recoverable) |

---

## 6. Non-negotiable rules (apply to every human and AI contributor)

1. Never invent successful test results.
2. Never skip or hide a failed test.
3. Never suppress security warnings to make a build pass.
4. Never change production security policy without review.
5. Never add an unreviewed dependency.
6. Every feature needs tests, docs, and a security review.
7. Protection must work offline; AI is never the only detector and never enforces.
8. Keep this file truthful and current.
