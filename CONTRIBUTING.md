# Contributing to MAHORAGA

Thank you for helping build MAHORAGA. This is a security product, so the bar for correctness and
honesty is high. **Read [`PROJECT_STATUS.md`](PROJECT_STATUS.md) first** — it is the source of truth for
what is actually built.

## Ground rules (non-negotiable)

1. Never invent successful test results.
2. Never skip or hide a failed test.
3. Never suppress a security warning to make a build pass.
4. Never change production security policy without review.
5. Never add an unreviewed dependency.
6. Every feature needs tests, documentation, and a security review.
7. Core protection must work offline; AI never enforces and is never the sole detector.
8. Nothing is "done" until its tests pass and PROJECT_STATUS.md is updated.

These apply to human and AI contributors equally. See
[`docs/security/secure-development.md`](docs/security/secure-development.md).

## Milestone-based development

We develop phase by phase (see the roadmap in PROJECT_STATUS.md). A phase starts only after the previous
one passes its acceptance tests. We do **not** scaffold empty modules to look impressive — a crate is
created when its phase begins and its acceptance tests are defined.

## Working on the current prototype

The reference implementation lives in [`mahoraga/`](mahoraga/) (Python, Linux).

```bash
cd mahoraga
python tests.py       # 72 unit/integration tests — keep green
python selftest.py    # 10 end-to-end checks — keep green
```

Add a regression test for every bug you fix. Paste real test output in your PR.

## Pull requests

- One focused change per PR; describe the behaviour and its acceptance test.
- Include real test output (not a paraphrased "passes").
- Request a security review for anything touching privileges, quarantine, updates, IPC, untrusted-input
  parsing, or the AI boundary.
- Update docs and PROJECT_STATUS.md in the same PR.

## Safe testing

Use EICAR and controlled simulators only. Never test unknown payloads on your main computer — use an
isolated VM.
