//! Serialize the agent's findings into the `mahoraga.export/1` feed — the same versioned JSON
//! the Python prototype's dashboard and the Tempest project already consume.
//!
//! Hand-rolled JSON, std-only: ADR-003 keeps this layer dependency-free and auditable, so there
//! is no serde here. Timestamps come from the system clock at write time (an I/O concern), not
//! from the engine, which stays deterministic on the caller's `now_ms`.

use std::fs;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::agent::DecisionRecord;

pub const SCHEMA: &str = "mahoraga.export/1";

/// One recorded finding, kept with the wall-clock time it was seen.
struct Row {
    epoch_secs: u64,
    source: &'static str,
    severity: String,
    title: String,
    detail: String,
    score: u32,
    decision: String,
}

/// Accumulates findings and renders the export snapshot. It keeps only the most recent `cap`
/// rows so a long-running agent's feed stays bounded.
pub struct Exporter {
    mode: &'static str,
    host: String,
    cap: usize,
    rows: Vec<Row>,
    alerts_since_start: u64,
}

impl Exporter {
    pub fn new(mode: &'static str) -> Self {
        Exporter {
            mode,
            host: hostname(),
            cap: 500,
            rows: Vec::new(),
            alerts_since_start: 0,
        }
    }

    /// Record one decision for the feed.
    pub fn record(&mut self, rec: &DecisionRecord) {
        let decision = format!("{:?}", rec.decision);
        if decision == "Alert" || decision == "Contain" {
            self.alerts_since_start += 1;
        }
        self.rows.push(Row {
            epoch_secs: now_secs(),
            source: rec.source,
            severity: rec.finding.severity.to_string(),
            title: rec.finding.title.clone(),
            detail: rec.finding.detail.clone(),
            score: rec.score,
            decision,
        });
        if self.rows.len() > self.cap {
            let overflow = self.rows.len() - self.cap;
            self.rows.drain(0..overflow);
        }
    }

    /// Render the current snapshot as a `mahoraga.export/1` JSON document.
    pub fn snapshot_json(&self) -> String {
        let generated = now_secs();
        let mut by_sev: Vec<(&str, u64)> = vec![
            ("info", 0),
            ("low", 0),
            ("medium", 0),
            ("high", 0),
            ("critical", 0),
        ];
        for r in &self.rows {
            if let Some(slot) = by_sev.iter_mut().find(|(k, _)| *k == r.severity) {
                slot.1 += 1;
            }
        }
        let open_issues = self
            .rows
            .iter()
            .filter(|r| r.severity == "high" || r.severity == "critical")
            .count();

        let sev_json = by_sev
            .iter()
            .map(|(k, v)| format!("\"{k}\":{v}"))
            .collect::<Vec<_>>()
            .join(",");

        // Most-recent-first for both feeds.
        let events = self
            .rows
            .iter()
            .rev()
            .map(|r| {
                format!(
                    "{{\"time\":\"{}\",\"category\":\"{}\",\"severity\":\"{}\",\"title\":\"{}\",\"detail\":\"{}\"}}",
                    iso8601_utc(r.epoch_secs),
                    esc(r.source),
                    esc(&r.severity),
                    esc(&r.title),
                    esc(&r.detail),
                )
            })
            .collect::<Vec<_>>()
            .join(",");

        let decisions = self
            .rows
            .iter()
            .rev()
            .map(|r| {
                format!(
                    "{{\"time\":\"{}\",\"source\":\"{}\",\"severity\":\"{}\",\"title\":\"{}\",\"score\":{},\"decision\":\"{}\"}}",
                    iso8601_utc(r.epoch_secs),
                    esc(r.source),
                    esc(&r.severity),
                    esc(&r.title),
                    r.score,
                    esc(&r.decision),
                )
            })
            .collect::<Vec<_>>()
            .join(",");

        format!(
            concat!(
                "{{\"schema\":\"{schema}\",\"generated_at\":\"{gen}\",\"host\":\"{host}\",",
                "\"running\":true,\"status_age_seconds\":0,",
                "\"status\":{{\"version\":\"0.1.0-agent\",\"platform\":\"linux\",\"mode\":\"{mode}\",\"running\":true}},",
                "\"metrics\":{{\"events_by_severity\":{{{sev}}},\"alerts_since_start\":{alerts},",
                "\"processes_seen\":0,\"quarantined\":0,\"bans_active\":0,\"open_issues\":{issues},",
                "\"mode\":\"{mode}\",\"isolated\":false}},",
                "\"issues\":[],\"events\":[{events}],\"decisions\":[{decisions}]}}"
            ),
            schema = SCHEMA,
            gen = iso8601_utc(generated),
            host = esc(&self.host),
            mode = self.mode,
            sev = sev_json,
            alerts = self.alerts_since_start,
            issues = open_issues,
            events = events,
            decisions = decisions,
        )
    }

    /// Write the snapshot atomically to `path` (temp file + rename), creating parent dirs.
    pub fn write(&self, path: &Path) -> io::Result<()> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, self.snapshot_json())?;
        fs::rename(&tmp, path)
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".to_string())
}

/// Escape a string for inclusion in a JSON double-quoted value.
fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

/// Format epoch seconds as an ISO-8601 UTC timestamp, with no external dependency
/// (civil-date algorithm after Howard Hinnant).
fn iso8601_utc(epoch_secs: u64) -> String {
    let secs_of_day = epoch_secs % 86_400;
    let days = (epoch_secs / 86_400) as i64;
    let (h, mi, s) = (
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60,
    );

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };

    format!("{year:04}-{month:02}-{day:02}T{h:02}:{mi:02}:{s:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::DecisionRecord;
    use mahoraga_core::{Decision, Finding, Severity};

    fn rec(sev: Severity, title: &str, decision: Decision) -> DecisionRecord {
        DecisionRecord {
            source: "linux-proc",
            finding: Finding::new(sev, title, "detail \"with\" quotes"),
            score: sev.weight(),
            decision,
        }
    }

    #[test]
    fn snapshot_has_schema_and_counts() {
        let mut e = Exporter::new("observation");
        e.record(&rec(
            Severity::Critical,
            "fileless reverse shell",
            Decision::Observe,
        ));
        e.record(&rec(
            Severity::High,
            "remote script piped to a shell",
            Decision::Alert,
        ));
        let json = e.snapshot_json();

        assert!(json.contains("\"schema\":\"mahoraga.export/1\""));
        assert!(json.contains("\"critical\":1"));
        assert!(json.contains("\"high\":1"));
        assert!(json.contains("\"open_issues\":2"));
        assert!(json.contains("\"alerts_since_start\":1")); // only the Alert counts
        assert!(json.contains("fileless reverse shell"));
        // quotes in detail must be escaped
        assert!(json.contains("detail \\\"with\\\" quotes"));
    }

    #[test]
    fn ring_buffer_is_bounded() {
        let mut e = Exporter::new("auto");
        e.cap = 3;
        for _ in 0..10 {
            e.record(&rec(Severity::Low, "noise", Decision::Allow));
        }
        assert_eq!(e.rows.len(), 3);
    }

    #[test]
    fn iso_timestamp_is_well_formed() {
        // 2021-01-01T00:00:00Z == 1609459200
        assert_eq!(iso8601_utc(1_609_459_200), "2021-01-01T00:00:00Z");
    }
}
