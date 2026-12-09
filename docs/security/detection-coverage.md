# MAHORAGA — Detection Coverage

_How MAHORAGA defends against each attack class, and — honestly — where coverage is partial or
missing. No product stops every attack; the strategy is **layered defense**: several independent
detectors feeding one evidence ledger, so an attack that slips past one layer is caught by another._

Legend: ✅ core engine (Rust, tested) · 🟡 Python prototype (Linux) · ⬜ planned · ⚠️ inherent limit

| Attack class | How MAHORAGA detects it | Layer(s) | Status |
|---|---|---|---|
| Known malware (files) | Hash blocklist + byte-pattern signatures (EICAR shipped); YARA/ClamAV later | signature | ✅ core · 🟡 proto |
| Unknown/heuristic malware | Behaviour + lineage + evidence correlation (not signatures alone) | lineage, evidence | ✅ core · 🟡 proto |
| Ransomware | Mass file modification + high-entropy writes with extension flips | ransomware | ✅ core · 🟡 proto |
| Macro / document exploits | Office app spawning a shell/script tool | lineage | ✅ core · 🟡 proto |
| Drive-by / browser exploits | Browser spawning a shell/script tool | lineage | ✅ core · 🟡 proto |
| Living-off-the-land (LOLBins) | Suspicious parent→child of curl/powershell/certutil/etc. | lineage | ✅ core · 🟡 proto |
| Privilege escalation | Root euid from a non-root user running from an untrusted path | lineage | ✅ core · 🟡 proto |
| Cryptominers | Known miner names/commands + suspicious-port traffic | lineage, network | 🟡 proto |
| C2 / backdoors | Suspicious ports + steady beaconing interval detection | network | ✅ core · 🟡 proto |
| Network intrusion | Port/connection heuristics now; Suricata integration later | network | 🟡 proto · ⬜ Suricata |
| DNS abuse / tunneling | DNS request monitoring | network | ⬜ planned |
| Persistence (autostart, cron, services) | Startup/persistence inspection | behaviour | ⬜ planned |
| Fileless / in-memory | Process behaviour + lineage (no file to scan) | lineage, behaviour | 🟡 partial |
| USB / removable media | Mount + on-insert scan | realtime | ⬜ planned |
| Malicious downloads | Scan-on-write for downloaded files | realtime | ⬜ planned |
| Rootkits | System-integrity / hidden-component checks | integrity | ⬜ minimal ⚠️ |
| Firmware / supply-chain implants | Out of scope for host agent | — | ⚠️ not covered |
| Encrypted-traffic threats | Metadata/beaconing only (no payload) | network | ⚠️ limited |
| Zero-day exploits | Behavioural signals may catch effects, not the exploit itself | behaviour | ⚠️ best-effort |
| Tampering with MAHORAGA | Self-protection (prototype) → signed binaries + tamper detection | self-protect | 🟡 proto · ⬜ Rust |

## Why "powerful" means layered, not absolute

- **Independent layers:** a sample can evade signatures yet be caught when its *process* spawns a
  shell, or when its *network* traffic beacons. Each layer is a separate chance to catch the attack.
- **Evidence over hair-triggers:** containment needs several *distinct* signals (see
  `evidence.rs`), which is what keeps a powerful detector from becoming a false-positive machine —
  the hardest part of a real antivirus.
- **Observation-first (ADR-005):** new detectors run observe-only until their false-positive rate is
  measured, so adding power never silently starts breaking the user's machine.
- **Honest limits (⚠️):** rootkits/firmware, encrypted payloads, and true zero-days cannot be
  promised. We measure and publish coverage and false-positive rates instead of guaranteeing 100%.

## Roadmap to close the ⬜ gaps

DNS/Suricata (Phase 7), persistence & fileless depth (Phase 5/8), USB & download scanning and
rootkit/system-integrity (Phase 4/8), signed updates + kernel-level tamper protection (Phase 9/12).
Each lands with its own tests and a coverage update here.
