# MAHORAGA — Secure Development Standard

_Status: Phase-1. Applies to every contributor, human or AI._

## 1. Golden rules

1. Never invent successful test results.
2. Never skip or hide a failed test.
3. Never suppress security warnings to make a build pass.
4. Never modify production security policy without review.
5. Never introduce an unreviewed dependency.
6. Every feature needs tests, documentation, and a security review.
7. Core protection must work offline; AI never enforces and is never the sole detector.
8. No feature is "done" until it passes security + regression tests, and PROJECT_STATUS.md is updated.

## 1b. Observation-only during early development (ADR-005)

Until a capability's detection accuracy and false-positive rate are measured, it runs
**observation-only**: it observes, logs, and may alert, but it does **not** enforce (no kill, quarantine,
isolate, or ban) by default. Enforcement is switched on deliberately, one capability at a time, after it
passes its accuracy and false-positive tests. This protects developers' own machines and earns trust
before the engine is allowed to act. (The Python prototype already offers an `alert-only` mode alongside
`auto`; the Rust build defaults to observation-only first.)

## 2. Change workflow

1. Open an issue describing the behaviour and its acceptance test.
2. Branch; implement with tests alongside the code.
3. Run the full test suite locally; paste real output in the PR (never paraphrase a pass).
4. Security review for anything touching: privileges, quarantine, updates, IPC, parsing untrusted
   input, or the AI boundary.
5. Update PROJECT_STATUS.md and relevant docs in the same PR.

## 3. Dependency & license review

- Every new dependency is reviewed for maintenance, license compatibility, and attack surface.
- Maintain an **SBOM**; aim for reproducible builds.
- Pin versions; review transitive additions.

## 4. Testing taxonomy

- `tests/unit` — pure logic.
- `tests/integration` — components together (e.g. scan → quarantine → restore).
- `tests/security` — adversarial: tamper attempts, malformed input, bypass, privilege checks.
- `tests/performance` — CPU/memory/latency budgets.
- `tests/regression` — every fixed bug gets a test so it cannot return.

## 5. Safe malware testing

- Use **EICAR** and controlled behaviour simulators only.
- Run unknown/live samples **only** in isolated VMs, never on a workstation.
- Quarantined samples are stored non-executable with restricted access.

## 6. AI-assistant conduct (all assistants on this repo)

- Read PROJECT_STATUS.md before claiming any work is done.
- Report failures honestly; show real command output.
- Do not mark a phase complete to look productive.
- Do not weaken a security check to pass a test or a scan.

## 7. Prototype testing today

The Python prototype runs `python tests.py` (72 unit/integration tests) and `python selftest.py`
(10 end-to-end checks). Keep both green; add a regression test for every bug fixed.
