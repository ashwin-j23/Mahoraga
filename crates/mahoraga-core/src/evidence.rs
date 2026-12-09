//! Sliding-window evidence ledger.
//!
//! Each distinct finding *title* counts once (at its strongest severity). One program loading
//! 50 libraries is one kind of evidence, not 50 — so containment requires several *different*
//! signals, never the same alert repeated. This is what keeps the policy from over-reacting.

use std::collections::HashMap;

use crate::event::{Finding, Severity};

pub struct Evidence {
    window_ms: u64,
    items: HashMap<String, Vec<(u64, Severity, String)>>,
}

impl Evidence {
    pub fn new(window_ms: u64) -> Self {
        Evidence {
            window_ms,
            items: HashMap::new(),
        }
    }

    /// Record a finding under a correlation key (e.g. a pid, a path, a remote IP).
    pub fn add(&mut self, key: &str, now_ms: u64, finding: &Finding) {
        let window = self.window_ms;
        let entry = self.items.entry(key.to_string()).or_default();
        entry.push((now_ms, finding.severity, finding.title.clone()));
        entry.retain(|(t, _, _)| now_ms.saturating_sub(*t) <= window);
    }

    /// Current score for a key: sum of the strongest weight per distinct finding title.
    pub fn score(&self, key: &str, now_ms: u64) -> u32 {
        let entry = match self.items.get(key) {
            Some(e) => e,
            None => return 0,
        };
        let mut by_title: HashMap<&str, Severity> = HashMap::new();
        for (t, sev, title) in entry.iter() {
            if now_ms.saturating_sub(*t) > self.window_ms {
                continue;
            }
            let slot = by_title.entry(title.as_str()).or_insert(Severity::Info);
            if *sev > *slot {
                *slot = *sev;
            }
        }
        by_title.values().map(|s| s.weight()).sum()
    }

    /// Distinct finding titles currently on record for a key (sorted, de-duplicated).
    pub fn reasons(&self, key: &str) -> Vec<String> {
        match self.items.get(key) {
            Some(e) => {
                let mut v: Vec<String> = e.iter().map(|(_, _, t)| t.clone()).collect();
                v.sort();
                v.dedup();
                v
            }
            None => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(sev: Severity, title: &str) -> Finding {
        Finding::new(sev, title, "")
    }

    #[test]
    fn repeated_same_finding_counts_once() {
        let mut e = Evidence::new(10_000);
        for i in 0..50 {
            e.add(
                "p1",
                1000 + i,
                &f(Severity::Medium, "code loaded from an unusual place"),
            );
        }
        // 50 identical findings => one Medium (weight 3), not 150.
        assert_eq!(e.score("p1", 1100), 3);
    }

    #[test]
    fn distinct_findings_accumulate() {
        let mut e = Evidence::new(10_000);
        e.add("p1", 1000, &f(Severity::High, "suspicious port"));
        e.add("p1", 1001, &f(Severity::Medium, "unusual library"));
        assert_eq!(e.score("p1", 1002), 7 + 3);
    }

    #[test]
    fn old_evidence_expires() {
        let mut e = Evidence::new(1_000);
        e.add("p1", 0, &f(Severity::Critical, "miner"));
        assert_eq!(e.score("p1", 500), 15);
        assert_eq!(
            e.score("p1", 2_000),
            0,
            "evidence past the window must not count"
        );
    }

    #[test]
    fn unknown_key_scores_zero() {
        let e = Evidence::new(1_000);
        assert_eq!(e.score("nope", 0), 0);
        assert!(e.reasons("nope").is_empty());
    }
}
