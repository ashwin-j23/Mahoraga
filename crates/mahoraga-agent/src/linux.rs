//! Linux `/proc` collectors: processes and established TCP connections.
//!
//! The parsers are pure functions (unit-tested on sample text); the collectors are thin
//! wrappers that read `/proc` and call them. No root required — `comm`/`stat`/`status` are
//! world-readable; `exe`/`cmdline` for other users may be empty, which we tolerate.

use std::collections::HashSet;
use std::fs;

use mahoraga_core::{NetworkEvent, ProcessEvent};

use crate::source::{AgentEvent, Source};

// ----------------------------------------------------------------------------- parsers (pure)

/// Parse the `Uid:` line of `/proc/<pid>/status` into `(real_uid, effective_uid)`.
pub fn parse_status_uids(status: &str) -> Option<(u32, u32)> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut it = rest.split_whitespace();
            let ruid = it.next()?.parse().ok()?;
            let euid = it.next()?.parse().ok()?;
            return Some((ruid, euid));
        }
    }
    None
}

/// Parse the parent pid from `/proc/<pid>/stat`.
///
/// The second field (`comm`) is wrapped in parentheses and may itself contain spaces or
/// parentheses, so we scan past the final `)` before splitting.
pub fn parse_stat_ppid(stat: &str) -> Option<u32> {
    let close = stat.rfind(')')?;
    let after = &stat[close + 1..];
    // After ')': state(0) ppid(1) ...
    after.split_whitespace().nth(1)?.parse().ok()
}

/// Parse one `/proc/net/tcp` line into `(remote_ip, remote_port)` for ESTABLISHED (`st == 01`)
/// IPv4 entries. Returns `None` for other states or malformed lines.
pub fn parse_net_tcp_line(line: &str) -> Option<(String, u16)> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    let rem = cols.get(2)?; // sl local_address rem_address st ...
    let st = cols.get(3)?;
    if *st != "01" {
        return None;
    }
    let (addr_hex, port_hex) = rem.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = parse_hex_ipv4(addr_hex)?;
    Some((ip, port))
}

/// `/proc` stores the IPv4 address as a little-endian hex word.
fn parse_hex_ipv4(h: &str) -> Option<String> {
    if h.len() != 8 {
        return None;
    }
    let byte = |i: usize| u8::from_str_radix(&h[i..i + 2], 16).ok();
    let (b0, b1, b2, b3) = (byte(0)?, byte(2)?, byte(4)?, byte(6)?);
    Some(format!("{b3}.{b2}.{b1}.{b0}"))
}

// -------------------------------------------------------------------------------- collectors

/// Emits a [`ProcessEvent`] the first time it sees each pid.
#[derive(Default)]
pub struct ProcCollector {
    seen: HashSet<u32>,
}

impl ProcCollector {
    pub fn new() -> Self {
        ProcCollector::default()
    }

    fn collect(&mut self) -> Vec<ProcessEvent> {
        let mut events = Vec::new();
        let dir = match fs::read_dir("/proc") {
            Ok(d) => d,
            Err(_) => return events,
        };
        let mut current = HashSet::new();
        for entry in dir.flatten() {
            let fname = entry.file_name();
            let pid: u32 = match fname.to_string_lossy().parse() {
                Ok(p) => p,
                Err(_) => continue,
            };
            current.insert(pid);
            if self.seen.contains(&pid) {
                continue;
            }
            if let Some(ev) = read_process(pid) {
                events.push(ev);
            }
        }
        self.seen = current;
        events
    }
}

fn read_process(pid: u32) -> Option<ProcessEvent> {
    let base = format!("/proc/{pid}");
    let name = fs::read_to_string(format!("{base}/comm"))
        .ok()?
        .trim()
        .to_string();
    let status = fs::read_to_string(format!("{base}/status")).ok()?;
    let (ruid, euid) = parse_status_uids(&status).unwrap_or((0, 0));
    let stat = fs::read_to_string(format!("{base}/stat")).ok()?;
    let ppid = parse_stat_ppid(&stat).unwrap_or(0);
    let parent = fs::read_to_string(format!("/proc/{ppid}/comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let exe_path = fs::read_link(format!("{base}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let cmdline = fs::read(format!("{base}/cmdline"))
        .map(|b| {
            String::from_utf8_lossy(&b)
                .replace('\0', " ")
                .trim()
                .to_string()
        })
        .unwrap_or_default();
    Some(ProcessEvent {
        pid,
        name,
        parent,
        exe_path,
        cmdline,
        euid,
        ruid,
    })
}

impl Source for ProcCollector {
    fn poll(&mut self, _now_ms: u64) -> Vec<AgentEvent> {
        self.collect()
            .into_iter()
            .map(AgentEvent::Process)
            .collect()
    }
    fn name(&self) -> &'static str {
        "linux-proc"
    }
}

/// Emits a [`NetworkEvent`] the first time it sees each established `remote_ip:port`.
///
/// (Polling `/proc/net/tcp` reliably catches "connection to a suspicious port"; steady-interval
/// C2 beaconing is better caught by an eBPF backend, which is future work.)
#[derive(Default)]
pub struct NetCollector {
    seen: HashSet<String>,
}

impl NetCollector {
    pub fn new() -> Self {
        NetCollector::default()
    }
}

impl Source for NetCollector {
    fn poll(&mut self, now_ms: u64) -> Vec<AgentEvent> {
        let mut out = Vec::new();
        let content = match fs::read_to_string("/proc/net/tcp") {
            Ok(c) => c,
            Err(_) => return out,
        };
        for line in content.lines().skip(1) {
            if let Some((ip, port)) = parse_net_tcp_line(line) {
                let key = format!("{ip}:{port}");
                if self.seen.insert(key) {
                    out.push(AgentEvent::Network(NetworkEvent {
                        pid: 0,
                        exe: String::new(),
                        remote_ip: ip,
                        remote_port: port,
                        ts_ms: now_ms,
                    }));
                }
            }
        }
        out
    }
    fn name(&self) -> &'static str {
        "linux-net"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_uids() {
        let status = "Name:\tbash\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\n";
        assert_eq!(parse_status_uids(status), Some((1000, 1000)));
        assert_eq!(parse_status_uids("no uid line"), None);
    }

    #[test]
    fn parses_ppid_even_with_parens_in_comm() {
        assert_eq!(parse_stat_ppid("1234 (bash) S 42 1234 1234 0"), Some(42));
        assert_eq!(parse_stat_ppid("9 (weird )(name) S 7 9 9"), Some(7));
    }

    #[test]
    fn parses_established_ipv4_and_skips_others() {
        // remote 0101A8C0:01BB  -> 192.168.1.1:443, state 01 = ESTABLISHED
        let line = "   1: 0100007F:1F90 0101A8C0:01BB 01 00000000:00000000 00:0 0 0 1 2";
        assert_eq!(
            parse_net_tcp_line(line),
            Some(("192.168.1.1".to_string(), 443))
        );
        // state 0A = LISTEN -> ignored
        let listen = "   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:0 0 0 1 2";
        assert_eq!(parse_net_tcp_line(listen), None);
    }
}
