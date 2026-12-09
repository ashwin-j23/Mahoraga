//! Process-lineage and privilege detectors: catch the classic attack chains.

use crate::event::{Finding, ProcessEvent, Severity};

const OFFICE_PARENTS: &[&str] = &[
    "winword",
    "excel",
    "powerpnt",
    "outlook",
    "soffice",
    "soffice.bin",
    "acrord32",
    "wps",
];
const BROWSERS: &[&str] = &[
    "chrome", "chromium", "firefox", "msedge", "brave", "opera", "safari",
];
/// Living-off-the-land binaries attackers abuse as the child of a document or browser.
const LOLBINS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "powershell",
    "pwsh",
    "cmd",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
    "curl",
    "wget",
    "nc",
    "ncat",
    "python",
    "python3",
    "perl",
    "ruby",
];

fn base(name: &str) -> String {
    name.rsplit(['/', '\\'])
        .next()
        .unwrap_or(name)
        .to_lowercase()
}

fn in_untrusted_dir(path: &str) -> bool {
    let p = path.to_lowercase();
    p.starts_with("/tmp/")
        || p.starts_with("/var/tmp/")
        || p.starts_with("/dev/shm/")
        || p.contains("\\temp\\")
        || p.contains("\\appdata\\local\\temp\\")
        || p.contains("/downloads/")
}

/// Inspect a single process execution for suspicious lineage or privilege signals.
pub fn inspect(ev: &ProcessEvent) -> Option<Finding> {
    let parent = base(&ev.parent);
    let name = base(&ev.name);

    if OFFICE_PARENTS.contains(&parent.as_str()) && LOLBINS.contains(&name.as_str()) {
        return Some(Finding::new(
            Severity::Critical,
            "Document app launched a shell or script tool",
            format!("'{parent}' launched '{name}' — typical of a malicious macro or exploit"),
        ));
    }
    if BROWSERS.contains(&parent.as_str()) && LOLBINS.contains(&name.as_str()) {
        return Some(Finding::new(
            Severity::Critical,
            "Browser launched a shell or script tool",
            format!("'{parent}' launched '{name}' — drive-by download or browser exploit"),
        ));
    }
    // Privilege escalation: elevated effective uid from a non-root user, binary in an untrusted dir.
    if ev.euid == 0 && ev.ruid != 0 && in_untrusted_dir(&ev.exe_path) {
        return Some(Finding::new(
            Severity::Critical,
            "Privilege escalation from an untrusted path",
            format!("'{name}' is running as root from {}", ev.exe_path),
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(name: &str, parent: &str, exe: &str, euid: u32, ruid: u32) -> ProcessEvent {
        ProcessEvent {
            pid: 1,
            name: name.to_string(),
            parent: parent.to_string(),
            exe_path: exe.to_string(),
            cmdline: String::new(),
            euid,
            ruid,
        }
    }

    #[test]
    fn office_macro_shell_is_critical() {
        let f = inspect(&proc("bash", "soffice.bin", "/usr/bin/bash", 1000, 1000)).unwrap();
        assert_eq!(f.severity, Severity::Critical);
    }

    #[test]
    fn browser_spawning_powershell_is_critical() {
        assert!(inspect(&proc("powershell", "chrome", "C:/w/ps.exe", 0, 0)).is_some());
    }

    #[test]
    fn root_from_tmp_is_escalation() {
        assert!(inspect(&proc("x", "init", "/tmp/x", 0, 1000)).is_some());
    }

    #[test]
    fn ordinary_process_is_clean() {
        assert!(inspect(&proc("bash", "gnome-terminal", "/usr/bin/bash", 1000, 1000)).is_none());
    }
}
