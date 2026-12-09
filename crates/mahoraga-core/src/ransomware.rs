//! Ransomware behaviour detector: bulk file changes + high-entropy writes with extension flips.

use crate::event::{FileEvent, FileOp, Finding, Severity};

pub struct RansomwareDetector {
    window_ms: u64,
    mass_threshold: usize,
    recent: Vec<(u64, String)>,
}

impl RansomwareDetector {
    pub fn new(window_ms: u64, mass_threshold: usize) -> Self {
        RansomwareDetector {
            window_ms,
            mass_threshold,
            recent: Vec::new(),
        }
    }

    pub fn observe(&mut self, ev: &FileEvent, now_ms: u64) -> Option<Finding> {
        if matches!(ev.op, FileOp::Modify | FileOp::Rename) {
            self.recent.push((now_ms, ev.path.clone()));
        }
        let window = self.window_ms;
        self.recent
            .retain(|(t, _)| now_ms.saturating_sub(*t) <= window);

        // Strong single-event signal: encrypted-looking content written under a new extension.
        if let Some(entropy) = ev.entropy {
            if entropy >= 7.5 && ev.ext_changed {
                return Some(Finding::new(
                    Severity::High,
                    "Suspicious encryption write",
                    format!("high-entropy write with changed extension: {}", ev.path),
                ));
            }
        }

        let mut distinct: Vec<&String> = self.recent.iter().map(|(_, p)| p).collect();
        distinct.sort();
        distinct.dedup();
        if distinct.len() >= self.mass_threshold {
            return Some(Finding::new(
                Severity::Critical,
                "Mass file modification",
                format!(
                    "{} distinct files changed within {} ms",
                    distinct.len(),
                    self.window_ms
                ),
            ));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn modify(path: &str) -> FileEvent {
        FileEvent {
            path: path.to_string(),
            op: FileOp::Modify,
            entropy: None,
            ext_changed: false,
        }
    }

    #[test]
    fn mass_modification_fires_at_threshold() {
        let mut d = RansomwareDetector::new(5_000, 10);
        let mut fired = None;
        for i in 0..10 {
            fired = d.observe(&modify(&format!("/home/u/f{i}.doc")), 1_000 + i as u64 * 10);
        }
        let f = fired.expect("should fire at 10 distinct files");
        assert_eq!(f.severity, Severity::Critical);
    }

    #[test]
    fn same_file_touched_repeatedly_does_not_fire() {
        let mut d = RansomwareDetector::new(5_000, 10);
        let mut last = None;
        for i in 0..50 {
            last = d.observe(&modify("/home/u/same.doc"), 1_000 + i as u64 * 10);
        }
        assert!(
            last.is_none(),
            "one file changed many times is not mass-encryption"
        );
    }

    #[test]
    fn high_entropy_rename_is_flagged() {
        let mut d = RansomwareDetector::new(5_000, 100);
        let ev = FileEvent {
            path: "/home/u/report.docx.locked".to_string(),
            op: FileOp::Rename,
            entropy: Some(7.9),
            ext_changed: true,
        };
        assert!(d.observe(&ev, 0).is_some());
    }
}
