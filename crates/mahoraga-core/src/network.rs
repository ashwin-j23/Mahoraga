//! Network detector: suspicious ports and steady command-and-control (C2) beaconing.

use std::collections::HashMap;

use crate::event::{Finding, NetworkEvent, Severity};

pub struct NetworkDetector {
    bad_ports: Vec<u16>,
    seen: HashMap<String, Vec<u64>>,
    beacon_min: usize,
    beacon_tolerance_ms: u64,
}

impl NetworkDetector {
    pub fn new() -> Self {
        NetworkDetector {
            bad_ports: vec![4444, 5555, 1337, 31337, 6666, 6667, 3333, 14444, 45700],
            seen: HashMap::new(),
            beacon_min: 4,
            beacon_tolerance_ms: 1_500,
        }
    }

    pub fn observe(&mut self, ev: &NetworkEvent) -> Option<Finding> {
        if self.bad_ports.contains(&ev.remote_port) {
            return Some(Finding::new(
                Severity::High,
                "Connection to a suspicious port",
                format!(
                    "{} -> {}:{} (common for backdoors / miners)",
                    ev.exe, ev.remote_ip, ev.remote_port
                ),
            ));
        }

        let beacon_min = self.beacon_min;
        let tolerance = self.beacon_tolerance_ms;
        let times = self.seen.entry(ev.remote_ip.clone()).or_default();
        times.push(ev.ts_ms);
        if times.len() > 32 {
            let drop = times.len() - 32;
            times.drain(0..drop);
        }
        if times.len() >= beacon_min {
            let n = times.len();
            let mut intervals: Vec<u64> = Vec::with_capacity(n - 1);
            for i in 1..n {
                intervals.push(times[i].saturating_sub(times[i - 1]));
            }
            let divisor = intervals.len().max(1) as u64;
            let avg = intervals.iter().sum::<u64>() / divisor;
            if avg > 0 && intervals.iter().all(|d| d.abs_diff(avg) <= tolerance) {
                return Some(Finding::new(
                    Severity::High,
                    "Possible C2 beaconing",
                    format!(
                        "{} contacts {} on a steady ~{} ms interval",
                        ev.exe, ev.remote_ip, avg
                    ),
                ));
            }
        }
        None
    }
}

impl Default for NetworkDetector {
    fn default() -> Self {
        NetworkDetector::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(ip: &str, port: u16, ts: u64) -> NetworkEvent {
        NetworkEvent {
            pid: 1,
            exe: "proc".to_string(),
            remote_ip: ip.to_string(),
            remote_port: port,
            ts_ms: ts,
        }
    }

    #[test]
    fn suspicious_port_flagged_immediately() {
        let mut d = NetworkDetector::new();
        assert!(d.observe(&conn("10.0.0.5", 4444, 0)).is_some());
    }

    #[test]
    fn steady_beaconing_detected() {
        let mut d = NetworkDetector::new();
        let mut last = None;
        for i in 0..5 {
            last = d.observe(&conn("203.0.113.9", 443, i * 1000));
        }
        assert!(
            last.is_some(),
            "regular interval traffic should look like C2"
        );
    }

    #[test]
    fn irregular_traffic_not_flagged() {
        let mut d = NetworkDetector::new();
        for ts in [0u64, 100, 5_000, 5_050, 40_000] {
            assert!(d.observe(&conn("198.51.100.2", 443, ts)).is_none());
        }
    }
}
