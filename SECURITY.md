# Security Policy

MAHORAGA is endpoint-security software. We treat its own security as seriously as the threats it detects.

## Reporting a vulnerability

Please report suspected vulnerabilities privately to the maintainers rather than opening a public issue.
Include: affected component, version/commit, reproduction steps, and impact. We aim to acknowledge
reports promptly and will coordinate a fix and disclosure timeline with you.

Do not include live malware in a report. Use EICAR or a described behaviour; if a real sample is
essential, arrange secure, isolated transfer first.

## Scope

- The agent and its privileged operations.
- Quarantine storage and restore.
- The update/rule-distribution channel and signing.
- Local IPC (dashboard/CLI) and the dashboard's auth, CSP, and input validation.
- The AI boundary (AI must never enforce).

## Our security commitments

See [`docs/security/threat-model.md`](docs/security/threat-model.md),
[`docs/security/security-requirements.md`](docs/security/security-requirements.md), and
[`docs/security/secure-development.md`](docs/security/secure-development.md). In short:

- Protection works offline; AI is advisory only.
- Detections are evidence-based; containment is recoverable.
- Privileged actions are least-privilege and audit-logged.
- Updates are signed and verifiable.
- We measure detection coverage and false-positive rates; we make no promise of 100% detection.

## Safe testing

Use EICAR and controlled behaviour simulators. Run unknown samples only in isolated VMs, never on a
workstation. See the secure-development standard for details.
