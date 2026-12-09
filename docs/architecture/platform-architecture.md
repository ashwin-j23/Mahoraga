# MAHORAGA — Platform-Specific Architecture

_Status: Phase-1 design. Only the Linux prototype (userspace, Python) exists today; the native
engines below are the target. See [PROJECT_STATUS.md](../../PROJECT_STATUS.md)._

We cannot use one universal monitoring API across operating systems. Each OS gets a native agent that
emits events onto the shared normalized bus.

## Linux engine (development host)

- Rust security agent (userspace service).
- **fanotify** for filesystem events and selected access-permission decisions.
- **eBPF** for selected process/system behaviour telemetry.
- **Linux Audit** integration.
- **ClamAV** and **YARA** scanning integrations.
- Network monitoring via supported Linux networking interfaces.

> fanotify monitors filesystem activity and can make some access decisions, but has **coverage limits**
> — we supplement it (eBPF, audit) rather than assume it sees every operation.
> Reference: Linux `fanotify` documentation (kernel.org).

**Status:** the Rust `mahoraga-agent` crate now ships portable, std-only Linux collectors —
new processes and established TCP connections from `/proc`, plus directory polling for file
changes — behind the `Source` trait, running observation-only (ADR-005). fanotify + eBPF become a
native backend behind that same trait in Phase 4. (The Python prototype uses similar userspace
watching and `psutil`-style inspection.)

## Windows engine

- Rust user-mode security service.
- **ETW** for system/process telemetry.
- **Minifilter** driver for filesystem protection.
- **Windows Filtering Platform (WFP)** for network filtering.
- Windows security-event integration.
- Signed driver + installer pipeline.

> Minifilter supports filesystem monitoring/filtering including AV use cases; WFP provides network
> filtering. References: Microsoft Learn — File System Minifilter Drivers; Windows Filtering Platform.
> Kernel-mode components require code signing.

## macOS engine

- Rust user-mode security agent.
- **Endpoint Security framework** for observing/authorizing selected security events.
- **Network Extension** for network protection.
- **System Extensions** for privileged capabilities.
- Native installer, signing, **notarization**, and Apple-approved **entitlements**.

> Some Endpoint Security / Network Extension capabilities require Apple-granted entitlements and must
> run on a supported Mac. References: Apple Developer — Endpoint Security; System Extensions; Network Extension.

## Cross-platform constraints to respect

- Kernel-mode and privileged extensions on Windows/macOS require signing / platform approval.
- Encrypted-traffic inspection has inherent visibility limits.
- AV products can conflict; we test coexistence.
- Rootkit/firmware-level threats are not universally detectable.

## Official references (primary, not AI-assumed)

1. Apple Endpoint Security documentation
2. Apple System Extensions
3. Microsoft File System Minifilter Drivers
4. Windows Filtering Platform
5. YARA documentation
6. Linux fanotify documentation
