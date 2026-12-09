# MAHORAGA — Product & Security Requirements

_Status: Phase-1. Requirements are the contract each phase is tested against._

## 1. Product requirements

| ID | Requirement | Priority |
|---|---|---|
| MAH-001 | Cross-platform architecture (Linux/Windows/macOS) | Critical |
| MAH-002 | Real-time threat monitoring | Critical |
| MAH-003 | Malware scanning | Critical |
| MAH-004 | Secure, recoverable quarantine | Critical |
| MAH-005 | Ransomware detection | Critical |
| MAH-006 | Behavioural analysis | High |
| MAH-007 | Network threat detection | High |
| MAH-008 | Rootkit detection | High |
| MAH-009 | AI threat analysis (advisory, human-reviewed) | High |
| MAH-010 | Security dashboard | Medium |
| MAH-011 | Signed updates | Critical |
| MAH-012 | Tamper protection | Critical |

## 2. Non-functional requirements

- **Offline-first:** core protection works with no network. (AI/intel are enhancements.)
- **Determinism:** enforcement decisions are reproducible from recorded evidence.
- **Least privilege:** each service holds only the privileges it needs.
- **Recoverability:** any containment action (quarantine, isolate, ban) is reversible.
- **Auditability:** every privileged action is logged with who/what/when.
- **Measured quality:** detection coverage, false-positive rate, CPU/memory, and recovery
  reliability are measured and tracked, not asserted.

## 3. Acceptance-test expectations (per requirement)

- MAH-003 scanning: EICAR detected; known-bad hash detected; clean corpus → **zero** false positives.
- MAH-004 quarantine: sample is isolated, non-executable, and restores byte-identical.
- MAH-005 ransomware: mass-modification / canary tripwire raises containment within a bounded window.
- MAH-009 AI: produces an explanation referencing the evidence; proposes rules **only** for human review;
  never enforces.
- MAH-011 updates: unsigned, rolled-back, or tampered update is rejected.
- MAH-012 tamper: attempts to stop/blind the agent are detected and logged.

## 4. What the current prototype already satisfies (verified)

- MAH-002/003/004/005/006 at prototype level on Linux (see `mahoraga/tests.py`, `selftest.py`).
- MAH-010 dashboard (localhost, token, strict CSP).
- Truthful alerting and self-protection regression tests.

**Not yet satisfied:** MAH-001 (Linux-only prototype), MAH-008 (minimal), MAH-011, MAH-012 (kernel-level).
See [PROJECT_STATUS.md](../../PROJECT_STATUS.md).
