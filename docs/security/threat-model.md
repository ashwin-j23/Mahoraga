# MAHORAGA — Threat Model

_Status: Phase-1 draft, to be reviewed each phase. A security product must resist attackers who target
the antivirus itself._

## 1. Method

Primary framework: **STRIDE**. We also maintain attack trees and abuse cases for the highest-risk
subsystems: the privileged agent, the update service, quarantine storage, and the AI integration.

## 2. Assets

- The protected endpoint and its data.
- The MAHORAGA agent and its privileges.
- Detection rules and signatures.
- The quarantine store (contains live malicious samples).
- The security database and audit log.
- The update channel and signing keys.

## 3. Trust boundaries

- Kernel/OS security APIs ↔ userspace agent.
- Agent ↔ local IPC clients (dashboard, CLI).
- Endpoint ↔ update server.
- Enforcement layer ↔ **AI layer** (AI is outside the enforcement trust boundary; advisory only).

## 4. STRIDE

| Category | Example | Required defence |
|---|---|---|
| Spoofing | Fake MAHORAGA update | Signature verification of updates/metadata |
| Tampering | Modified detection rules / binaries | Integrity verification, signed rules |
| Repudiation | Unrecorded security action | Audit logging of every privileged action |
| Information disclosure | Leaked quarantine files | Restricted storage, access control |
| Denial of service | Agent crash / event flooding | Resource limits, health monitoring, safe recovery |
| Elevation of privilege | Exploiting the privileged agent | Least privilege, service separation, isolation |

## 5. Attacker goals vs countermeasures

| Risk | Countermeasure |
|---|---|
| Agent termination | Tamper detection + protected service configuration |
| Malicious updates | Signed updates + authenticated metadata |
| Quarantine tampering | Restricted storage + integrity verification |
| Privilege escalation via agent | Minimal privileges + separated services |
| False positives (self-DoS of the user) | Confidence thresholds + recoverable quarantine |
| AI hallucination | Evidence-based analysis; no enforcement authority |
| Database manipulation | Access control, integrity checks, audit logs |
| Supply-chain attacks | Dependency review, SBOM, reproducible builds |
| Detection bypass | Independent monitoring layers + coverage tests |
| Service crash | Health monitoring + safe recovery |

## 6. Abuse cases to expand (per phase)

- Privileged agent: attacker with local user privileges attempts to disable, blind, or hijack the agent.
- Update service: attacker attempts to deliver an unsigned/rolled-back/partial rule set.
- Quarantine: attacker attempts to read, execute, or escape a quarantined sample.
- AI integration: attacker attempts prompt-injection via sample content to influence a proposed rule
  (mitigated because AI cannot enforce and a human reviews every rule).

## 7. Stated limitations (we measure, we don't promise)

- No product guarantees detection of every zero-day.
- Rootkit/firmware-level threats may evade detection.
- Encrypted traffic limits network visibility.
- We publish measured detection coverage, false-positive rate, resource usage, and recovery
  reliability rather than impossible guarantees.

## 8. Prototype-specific notes (today)

The Python prototype already implements **self-protection** (`OWN_PATHS` / `is_own_path`) so it does not
quarantine or kill itself, **recoverable quarantine**, **evidence-scored** response, and **truthful alert
delivery** (no "sent" without a confirmed channel result). It does **not** yet have signed updates,
integrity-verified quarantine storage, or kernel-level tamper protection — those arrive with the Rust
agent (Phases 9, 12).
