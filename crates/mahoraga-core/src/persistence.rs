//! Persistence detector: catches attempts to survive a reboot or re-login by writing to the
//! places attackers plant autostart hooks and backdoors on Linux.
//!
//! Stateless and pure: it classifies a single filesystem write by where it lands. The location
//! sets the severity — an SSH backdoor or a global library preload is immediate and critical; a
//! cron/systemd/init hook is high; a shell-rc or desktop-autostart touch is medium (noisier,
//! since installers legitimately write there, so it only adds up with other evidence).

use crate::event::{FileEvent, FileOp, Finding, Severity};

/// Immediate code execution or silent remote access.
const CRITICAL: &[&str] = &[
    "authorized_keys",    // silent SSH backdoor
    "/etc/ld.so.preload", // inject a shared library into every process
];

/// Survives reboot via the service/scheduler machinery.
const HIGH: &[&str] = &[
    "/etc/cron",
    "/var/spool/cron",
    "crontab",
    "/etc/systemd/system/",
    "/lib/systemd/system/",
    "/usr/lib/systemd/system/",
    "/.config/systemd/user/",
    "/etc/rc.local",
    "/etc/init.d/",
    "/etc/rc.d/",
    "/etc/udev/rules.d/",
    "/etc/pam.d/",
];

/// Runs on the next login or desktop session.
const MEDIUM: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_aliases",
    ".profile",
    ".zshrc",
    ".zprofile",
    "/etc/profile.d/",
    "/.config/autostart/",
    "/etc/xdg/autostart/",
    ".xinitrc",
    ".xprofile",
];

/// Returns a finding if the write targets a known persistence location.
pub fn inspect(ev: &FileEvent) -> Option<Finding> {
    // Only creating or changing a file establishes persistence; a delete does not.
    if matches!(ev.op, FileOp::Delete) {
        return None;
    }
    let path = ev.path.to_lowercase();
    let hit = |set: &[&'static str]| -> Option<&'static str> {
        set.iter().copied().find(|p| path.contains(*p))
    };

    if let Some(loc) = hit(CRITICAL) {
        return Some(Finding::new(
            Severity::Critical,
            "persistence mechanism installed",
            format!("write to {loc} ({})", ev.path),
        ));
    }
    if let Some(loc) = hit(HIGH) {
        return Some(Finding::new(
            Severity::High,
            "persistence mechanism installed",
            format!("write to {loc} ({})", ev.path),
        ));
    }
    if let Some(loc) = hit(MEDIUM) {
        return Some(Finding::new(
            Severity::Medium,
            "autostart location modified",
            format!("write to {loc} ({})", ev.path),
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &str) -> FileEvent {
        FileEvent {
            path: path.to_string(),
            op: FileOp::Create,
            entropy: None,
            ext_changed: false,
        }
    }

    #[test]
    fn ssh_backdoor_is_critical() {
        let f = inspect(&write("/home/u/.ssh/authorized_keys")).unwrap();
        assert_eq!(f.severity, Severity::Critical);
    }

    #[test]
    fn systemd_unit_is_high() {
        let f = inspect(&write("/etc/systemd/system/evil.service")).unwrap();
        assert_eq!(f.severity, Severity::High);
    }

    #[test]
    fn shell_rc_is_medium() {
        let f = inspect(&write("/home/u/.bashrc")).unwrap();
        assert_eq!(f.severity, Severity::Medium);
    }

    #[test]
    fn ordinary_file_and_deletes_are_ignored() {
        assert!(inspect(&write("/home/u/notes.txt")).is_none());
        let mut del = write("/home/u/.ssh/authorized_keys");
        del.op = FileOp::Delete;
        assert!(inspect(&del).is_none(), "a delete is not persistence");
    }
}
