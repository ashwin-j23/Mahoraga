//! Portable directory-polling file watcher.
//!
//! No kernel hooks: it snapshots `(path -> (mtime, size))` for the watched directories and
//! diffs consecutive snapshots into [`FileEvent`]s. The native fanotify/eBPF backend will emit
//! the same events in real time behind the [`Source`] trait; the diff logic here is pure and
//! unit-tested.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;

use mahoraga_core::{FileEvent, FileOp};

use crate::source::{AgentEvent, Source};

/// A snapshot of the watched tree: path -> (mtime in ms, size in bytes).
pub type Snapshot = HashMap<String, (u64, u64)>;

/// Diff two snapshots into file events (pure; this is the tested core of the watcher).
pub fn diff(prev: &Snapshot, cur: &Snapshot) -> Vec<FileEvent> {
    let mut out = Vec::new();
    for (path, meta) in cur {
        match prev.get(path) {
            None => out.push(file_event(path, FileOp::Create)),
            Some(old) if old != meta => out.push(file_event(path, FileOp::Modify)),
            _ => {}
        }
    }
    for path in prev.keys() {
        if !cur.contains_key(path) {
            out.push(file_event(path, FileOp::Delete));
        }
    }
    out
}

fn file_event(path: &str, op: FileOp) -> FileEvent {
    FileEvent {
        path: path.to_string(),
        op,
        entropy: None,
        ext_changed: false,
    }
}

/// Watches a set of directories by polling.
pub struct DirWatcher {
    dirs: Vec<String>,
    snap: Snapshot,
}

impl DirWatcher {
    pub fn new(dirs: Vec<String>) -> Self {
        DirWatcher {
            dirs,
            snap: Snapshot::new(),
        }
    }

    fn scan(&self) -> Snapshot {
        let mut snap = Snapshot::new();
        for dir in &self.dirs {
            scan_dir(Path::new(dir), &mut snap);
        }
        snap
    }
}

fn scan_dir(dir: &Path, out: &mut Snapshot) {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return,
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let md = match entry.metadata() {
            Ok(md) => md,
            Err(_) => continue,
        };
        if md.is_file() {
            let mtime = md
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            out.insert(path.to_string_lossy().into_owned(), (mtime, md.len()));
        } else if md.is_dir() {
            scan_dir(&path, out);
        }
    }
}

impl Source for DirWatcher {
    fn poll(&mut self, _now_ms: u64) -> Vec<AgentEvent> {
        let cur = self.scan();
        let events = diff(&self.snap, &cur);
        self.snap = cur;
        events.into_iter().map(AgentEvent::File).collect()
    }
    fn name(&self) -> &'static str {
        "fs-poll"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(pairs: &[(&str, u64, u64)]) -> Snapshot {
        pairs
            .iter()
            .map(|(p, m, s)| (p.to_string(), (*m, *s)))
            .collect()
    }

    #[test]
    fn detects_create_modify_delete() {
        let prev = snap(&[("/w/a.txt", 100, 10), ("/w/gone.txt", 1, 1)]);
        let cur = snap(&[("/w/a.txt", 200, 10), ("/w/new.txt", 5, 5)]);
        let events = diff(&prev, &cur);

        let find = |p: &str| events.iter().find(|e| e.path == p).map(|e| e.op);
        assert_eq!(find("/w/a.txt"), Some(FileOp::Modify));
        assert_eq!(find("/w/new.txt"), Some(FileOp::Create));
        assert_eq!(find("/w/gone.txt"), Some(FileOp::Delete));
        assert_eq!(events.len(), 3);
    }

    #[test]
    fn unchanged_tree_yields_nothing() {
        let s = snap(&[("/w/a.txt", 100, 10)]);
        assert!(diff(&s, &s).is_empty());
    }
}
