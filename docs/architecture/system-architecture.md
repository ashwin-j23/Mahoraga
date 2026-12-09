# MAHORAGA — System Architecture

_Status: Phase-1 design. Target architecture; see [PROJECT_STATUS.md](../../PROJECT_STATUS.md) for
what is actually built today (a Python Linux prototype)._

## 1. Design goal

One **shared security engine**, three **native OS protection layers**. We do not pretend a single
cross-platform file API covers Linux, Windows and macOS — each OS has its own security interfaces,
permissions and limits, so each gets a native agent that normalizes events onto a common bus.

## 2. Core principles

1. Protection must work without internet access.
2. AI must never be the only detection mechanism, and must never enforce.
3. A detection must be backed by evidence.
4. Quarantine must be recoverable.
5. Every privileged operation must be controlled and least-privilege.
6. Updates must be authenticated and verifiable.
7. False positives are tested as seriously as detections.
8. No feature is complete until it passes security and regression tests.

## 3. High-level flow

```
                 MAHORAGA PLATFORM
                         |
          +--------------+--------------+
          |              |              |
       Linux          Windows         macOS
       Agent           Agent          Agent
          |              |              |
          +--------------+--------------+
                         |
               NORMALIZED EVENT BUS          (Protocol Buffers)
                         |
          +--------------+--------------+
          |              |              |
      File Scanner   Behaviour      Network
          |          Detection      Detection
          +--------------+--------------+
                         |
                 POLICY ENGINE               (deterministic, offline-capable)
                         |
               THREAT CORRELATION
                         |
           +-------------+-------------+
           |             |             |
         Allow         Alert         Contain
           +-------------+-------------+
                         |
                 SECURITY DATABASE           (SQLite, integrity-checked)
                         |
                MAHORAGA DASHBOARD           (React + Tauri)
                         |
                AI ANALYSIS LAYER            (advisory only, isolated)
```

**Key separation:** the AI layer can analyse evidence, suggest rules and explain incidents, but it
**cannot** deploy rules or run commands on endpoints. Enforcement is deterministic and reviewable.

## 4. Shared engine responsibilities

| Engine | Responsibility |
|---|---|
| File Scanner | Inspect files and executable content |
| Signature Engine | Match known malware patterns (YARA) |
| Behaviour Engine | Identify suspicious activity sequences |
| Ransomware Engine | Detect destructive / mass-encryption file activity |
| Exploit Detection | Identify suspicious execution patterns |
| Process Intelligence | Evaluate process relationships / lineage |
| Network Intelligence | Analyse suspicious connections, DNS, C2 |
| Rootkit Detection | Inspect system integrity and hidden components |
| Threat Intelligence | Manage verified indicators (hashes, IPs) |
| AI Analysis | Explain and correlate evidence (advisory) |
| Response Engine | Execute approved containment actions |

## 5. Internal components (crates / services)

`mahoraga-core` (shared detection+policy), `mahoraga-agent` (endpoint agent), `mahoraga-linux` /
`mahoraga-windows` / `mahoraga-macos` (native integrations), `mahoraga-scanner`, `mahoraga-behavior`,
`mahoraga-network`, `mahoraga-quarantine`, `mahoraga-ai`, `mahoraga-api`, `mahoraga-dashboard`,
`mahoraga-updater`.

> Built so far: `mahoraga-core` (deterministic detection + policy engine) and `mahoraga-agent`
> (portable Linux telemetry collectors behind a `Source` trait, feeding the engine,
> observation-only). The remaining crates are **planned**, not created — per our rules we do not
> scaffold empty modules; each is added when its phase starts and its acceptance tests are defined.

## 6. Adaptive defense (controlled, not self-rewriting)

1. Agent observes unusual activity → 2. Behaviour engine collects events → 3. Detection evaluates
evidence → 4. Policy decides if containment is justified → 5. Response isolates the process where
supported → 6. Quarantine preserves samples safely → 7. AI drafts an incident explanation →
8. A **human reviewer** validates any proposed rule → 9. The rule enters the **signed** update
pipeline → 10. Other installs receive it after validation and staged rollout.

This is controlled adaptive defense — not an AI that edits its own enforcement engine.

## 7. Current prototype vs this design

The Python prototype in `mahoraga/` already implements the engine *logic* for scanning, behaviour,
ransomware, network heuristics, response and recoverable quarantine, plus a localhost dashboard and the
`mahoraga.export/1` feed consumed by the Tempest project. It runs as one userspace process on Linux and
is the reference we port from — it is **not** the Rust engine or the native agents described above.
