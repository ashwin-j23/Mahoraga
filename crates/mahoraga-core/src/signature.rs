//! Offline signature matching: known-bad hashes + byte patterns (a tiny YARA-lite).
//!
//! Real YARA/ClamAV integration lives in a later, separate crate behind a feature flag
//! (ADR-011). This built-in matcher keeps the core self-contained and ships the EICAR test
//! signature so detection is provable without handling real malware.

use std::collections::HashSet;

use crate::event::{Finding, Severity};

pub struct SignatureDb {
    hashes: HashSet<String>,
    patterns: Vec<(String, Vec<u8>)>,
}

impl SignatureDb {
    pub fn new() -> Self {
        SignatureDb {
            hashes: HashSet::new(),
            patterns: Vec::new(),
        }
    }

    /// A database pre-loaded with the EICAR test signature.
    pub fn with_defaults() -> Self {
        let mut db = SignatureDb::new();
        db.add_pattern(
            "EICAR-Test-File",
            b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!".to_vec(),
        );
        db
    }

    pub fn add_hash(&mut self, sha256: impl Into<String>) {
        self.hashes.insert(sha256.into().to_lowercase());
    }

    pub fn add_pattern(&mut self, name: impl Into<String>, bytes: Vec<u8>) {
        self.patterns.push((name.into(), bytes));
    }

    pub fn match_hash(&self, sha256: &str) -> Option<Finding> {
        if self.hashes.contains(&sha256.to_lowercase()) {
            Some(Finding::new(
                Severity::Critical,
                "Known-malicious file",
                format!("file hash {sha256} is on the blocklist"),
            ))
        } else {
            None
        }
    }

    pub fn match_bytes(&self, data: &[u8]) -> Option<Finding> {
        for (name, pat) in &self.patterns {
            if contains(data, pat) {
                return Some(Finding::new(
                    Severity::Critical,
                    "Malware signature match",
                    format!("matched signature '{name}'"),
                ));
            }
        }
        None
    }
}

impl Default for SignatureDb {
    fn default() -> Self {
        SignatureDb::new()
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EICAR: &[u8] =
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    #[test]
    fn detects_eicar_and_ignores_clean_data() {
        let db = SignatureDb::with_defaults();
        assert!(db.match_bytes(EICAR).is_some());
        assert!(db.match_bytes(b"a perfectly ordinary file").is_none());
    }

    #[test]
    fn hash_blocklist_is_case_insensitive() {
        let mut db = SignatureDb::new();
        db.add_hash("ABC123");
        assert!(db.match_hash("abc123").is_some());
        assert!(db.match_hash("deadbeef").is_none());
    }
}
