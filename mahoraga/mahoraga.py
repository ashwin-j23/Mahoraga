#!/usr/bin/env python3
"""
Mahoraga Guardian - real-time, AI-assisted protection for every machine you own.

Runs on: Linux (Arch, Debian/Ubuntu, Fedora, Raspberry Pi, ChromeOS Linux), Windows 10/11
and Server, macOS, and Android (via Termux). Each platform gets the layers it can support:

  1. File guard      - watches risky folders; new/changed files are checked with ClamAV,
                       Microsoft Defender (Windows), a hash blocklist and behaviour heuristics.
                       Confirmed malware is quarantined and running copies are killed.
  2. Process guard   - attack rules (miners, reverse shells, Office macros spawning shells,
                       ransomware deleting backups, Defender being disabled, fileless code,
                       PowerShell download-and-run, fake macOS password prompts...) plus an
                       IsolationForest model that learns this machine's normal behaviour.
  3. Ransomware guard- hidden decoy files in Documents/Desktop/Pictures. If anything touches
                       them, the writing process is found and stopped.
  4. Network guard   - new listening services, connections to backdoor/miner ports, fan-out.
  5. Login guard     - SSH (Linux/macOS) and RDP/SMB/Windows logons: brute-force IPs are
                       banned in nftables / pf / Windows Firewall; every remote login reported.
  6. Integrity guard - accounts, sudoers, SSH keys, cron, systemd, LaunchAgents/Daemons,
                       Windows Run keys, services, IFEO hijacks, startup folders, hosts file.
  7. Scheduled scan  - nightly full sweep.

Alerts: log file, JSON event stream, phone (ntfy), Discord, Slack/generic webhook, Telegram, desktop pop-ups.
"""
from __future__ import annotations

import argparse
import contextlib
import copy
import datetime
import glob
import hashlib
import io
import ipaddress
import json
import logging
import math
import os
import queue
import random
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter, defaultdict, deque
from pathlib import Path

try:
    import yaml
except ImportError as exc:  # pragma: no cover
    sys.exit(f"Missing dependency: {exc}. Run the installer or: pip install -r requirements.txt")

try:
    import psutil
except ImportError:  # Android/Termux can run file protection without it
    psutil = None

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
    from watchdog.observers.polling import PollingObserver
except ImportError:  # pragma: no cover
    Observer = PollingObserver = None
    FileSystemEventHandler = object

try:
    import joblib
    import numpy as np
    from sklearn.ensemble import IsolationForest

    HAVE_ML = True
except ImportError:  # pragma: no cover
    HAVE_ML = False

VERSION = "2.0.0"
log = logging.getLogger("mahoraga")


# --------------------------------------------------------------------------------------
# Platform detection
# --------------------------------------------------------------------------------------
def detect_platform() -> str:
    forced = os.environ.get("MAHORAGA_PLATFORM")
    if forced:
        return forced
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    if hasattr(sys, "getandroidapilevel") or "ANDROID_ROOT" in os.environ or "com.termux" in os.environ.get("PREFIX", ""):
        return "android"
    return "linux"


PLATFORM = detect_platform()
IS_WIN = PLATFORM == "windows"
IS_MAC = PLATFORM == "macos"
IS_ANDROID = PLATFORM == "android"
_NO_WINDOW = {"creationflags": 0x08000000} if sys.platform.startswith("win") else {}


def run(cmd: list[str], timeout: float = 60, **kw) -> subprocess.CompletedProcess:
    """subprocess.run that never pops up a console window on Windows."""
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout,
                          **_NO_WINDOW, **kw)


def platform_paths(plat: str = PLATFORM) -> dict:
    if plat == "windows":
        base = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Mahoraga")
        return {"config": os.path.join(base, "config.yaml"), "state_dir": os.path.join(base, "state"),
                "log_dir": os.path.join(base, "logs"), "run_dir": os.path.join(base, "run"),
                "bad_hashes": os.path.join(base, "bad_hashes.txt")}
    if plat == "macos":
        return {"config": "/etc/mahoraga/config.yaml", "state_dir": "/Library/Application Support/Mahoraga",
                "log_dir": "/Library/Logs/Mahoraga", "run_dir": "/var/run/mahoraga",
                "bad_hashes": "/etc/mahoraga/bad_hashes.txt"}
    if plat == "android":
        base = os.path.expanduser("~/.mahoraga")
        return {"config": os.path.join(base, "config.yaml"), "state_dir": os.path.join(base, "state"),
                "log_dir": os.path.join(base, "logs"), "run_dir": os.path.join(base, "run"),
                "bad_hashes": os.path.join(base, "bad_hashes.txt")}
    return {"config": "/etc/mahoraga/config.yaml", "state_dir": "/var/lib/mahoraga", "log_dir": "/var/log/mahoraga",
            "run_dir": "/run/mahoraga", "bad_hashes": "/etc/mahoraga/bad_hashes.txt"}


# --------------------------------------------------------------------------------------
# Configuration (Linux defaults, then per-platform overrides, then the user's file)
# --------------------------------------------------------------------------------------
DEFAULTS: dict = {
    "mode": "auto",  # auto = act on high-confidence threats, alert = notify only
    "alerts": {
        "dedupe_seconds": 600,
        "push_min_severity": "medium",   # push medium+ events (USB plugged in, new device, suspicious
                                         # process) to your channels; info/low stay in the live feed only.
                                         # Set "high" for only serious alerts, or "low"/"info" for everything.
        "ntfy_url": "",
        "ntfy_token": "",
        "discord_webhook": "",
        "webhook_url": "",          # generic JSON webhook: Slack / Mattermost / Google Chat / your own
        "telegram_bot_token": "",
        "telegram_chat_id": "",
        "desktop_user": "",
    },
    "files": {
        "enabled": True,
        "watch": ["/tmp", "/var/tmp", "/dev/shm", "/home/*/Downloads", "/home/*/Desktop",
                  "/home/*/.local/bin", "/root", "/var/www", "/srv"],
        "recursive": True,
        "polling": False,
        "exclude": [r"/\.cache/", r"/\.git/", r"/node_modules/", r"/\.local/share/Steam/",
                    r"/\.mozilla/", r"/\.config/(google-chrome|chromium|BraveSoftware)/",
                    r"/\.local/share/Trash/", r"/\.npm/", r"/__pycache__/", r"!mahoraga-canary",
                    r"/AppData/Local/(Microsoft/Windows/(INetCache|WebCache|Explorer)|Packages|"
                    r"Google/Chrome/User Data|Microsoft/Edge/User Data|BraveSoftware)/",
                    r"/Library/(Caches|Containers/com\.apple\.|Group Containers/)",
                    r"\.(part|crdownload|tmp|swp|swx|lock|pid|sock|etl|log)$"],
        "max_file_mb": 100,
        "settle_seconds": 1.5,
        "use_clamav": True,
        "realtime_clamav": True,
        "use_defender": True,
        "allow_clamscan_fallback": True,
        "bad_hashes_file": "/etc/mahoraga/bad_hashes.txt",
    },
    "processes": {
        "enabled": True,
        "interval_seconds": 10,
        "high_cpu_percent": 90,
        "high_cpu_minutes": 10,
        "kill_miners": True,
        "kill_reverse_shells": True,
        "kill_deleted_temp_binaries": True,
        "kill_attack_commands": True,
        "kill_privilege_escalation": True,
        "injection_scan_every": 6,
        "ignore_exes": [],
    },
    "ai": {
        "enabled": True,
        "learning_hours": 24,
        "min_samples": 3000,
        "max_samples": 60000,
        "contamination": 0.005,
        "strong_anomaly_score": -0.12,
        "novel_anomaly_score": -0.03,
        "retrain_days": 7,
    },
    "canary": {
        "enabled": True,
        "interval_seconds": 3,
        "folders": ["/home/*/Documents", "/home/*/Desktop", "/home/*/Pictures"],
        "min_write_mb_s": 1.0,
    },
    "network": {
        "enabled": True,
        "interval_seconds": 15,
        "suspicious_ports": [4444, 5555, 1337, 31337, 6666, 6667, 3333, 14444, 45700],
        "fanout_threshold": 250,
        "ignore_exes": ["qbittorrent", "transmission-daemon", "transmission-gtk", "deluged", "ktorrent",
                        "qbittorrent.exe", "utorrent.exe", "bittorrent.exe", "steam.exe"],
    },
    "login": {
        "enabled": True,
        "max_retries": 5,
        "find_time_seconds": 600,
        "ban_seconds": 3600,
        "max_ban_seconds": 604800,
        "trusted_networks": ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12",
                             "192.168.0.0/16", "fe80::/10"],
        "auth_log": "/var/log/auth.log",
        "spray_sources": 25,
    },
    "integrity": {
        "enabled": True,
        "interval_seconds": 60,
        "registry": True,
        "boot_sector": True,
        "files": [
            {"path": "/etc/passwd", "severity": "high"},
            {"path": "/etc/shadow", "severity": "high"},
            {"path": "/etc/group", "severity": "medium"},
            {"path": "/etc/sudoers", "severity": "high"},
            {"path": "/etc/sudoers.d/*", "severity": "high"},
            {"path": "/etc/pam.d/*", "severity": "high"},
            {"path": "/etc/ssh/sshd_config", "severity": "high"},
            {"path": "/etc/ssh/sshd_config.d/*", "severity": "high"},
            {"path": "/root/.ssh/authorized_keys", "severity": "high"},
            {"path": "/home/*/.ssh/authorized_keys", "severity": "high"},
            {"path": "/etc/ld.so.preload", "severity": "critical"},
            {"path": "/etc/crontab", "severity": "high"},
            {"path": "/etc/cron.d/*", "severity": "high"},
            {"path": "/etc/cron.hourly/*", "severity": "high"},
            {"path": "/etc/cron.daily/*", "severity": "medium"},
            {"path": "/var/spool/cron/*", "severity": "high"},
            {"path": "/var/spool/cron/crontabs/*", "severity": "high"},
            {"path": "/etc/systemd/system/*.service", "severity": "medium"},
            {"path": "/etc/systemd/system/*.timer", "severity": "medium"},
            {"path": "/home/*/.config/systemd/user/*", "severity": "medium"},
            {"path": "/home/*/.config/autostart/*", "severity": "medium"},
            {"path": "/etc/xdg/autostart/*", "severity": "medium"},
            {"path": "/home/*/.bashrc", "severity": "low"},
            {"path": "/home/*/.zshrc", "severity": "low"},
            {"path": "/home/*/.profile", "severity": "low"},
            {"path": "/etc/hosts", "severity": "medium"},
            {"path": "/etc/nsswitch.conf", "severity": "high"},
            {"path": "/etc/environment", "severity": "medium"},
            {"path": "/etc/profile.d/*", "severity": "medium"},
            {"path": "/etc/rc.local", "severity": "high"},
            {"path": "/etc/ld.so.conf.d/*", "severity": "high"},
            {"path": "/etc/modules-load.d/*", "severity": "high"},
            {"path": "/etc/udev/rules.d/*", "severity": "high"},
            {"path": "/etc/ca-certificates/trust-source/anchors/*", "severity": "high"},
            {"path": "/usr/local/share/ca-certificates/**/*", "severity": "high"},
            {"path": "/etc/pki/ca-trust/source/anchors/*", "severity": "high"},
            {"path": "/boot/vmlinuz*", "severity": "medium"},
            {"path": "/boot/grub/grub.cfg", "severity": "medium"},
            {"path": "/boot/efi/EFI/**/*.efi", "severity": "high"},
            {"path": "/boot/EFI/**/*.efi", "severity": "high"},
            {"path": "/efi/EFI/**/*.efi", "severity": "high"},
            {"path": "/var/lib/bluetooth/*/*/info", "severity": "medium"},
        ],
    },
    "scheduled_scan": {
        "enabled": True,
        "hour": 3,
        "paths": ["/home", "/tmp", "/var/tmp", "/root", "/var/www", "/srv"],
    },
    "response": {
        "quarantine_malicious": True,
        "quarantine_suspicious": False,
        "kill_processes": False,      # isolate-only by default: quarantine files + block IPs, but
                                      # NEVER force-kill a process by itself. You verify an alert
                                      # and stop the program yourself. Set true to let it kill.
        "analyse_samples": True,      # study captured malware in the sandbox lab and learn from it
        "keep_samples_days": 14,      # then destroy the sample permanently (0 = right after study)
        "retro_hunt": True,           # after learning, search for other copies/variants
        "process_threshold": 12,      # evidence score at which the AI stops a program by itself
        "ip_threshold": 12,
        "evidence_minutes": 30,
        "isolate_on": ["ransomware"],          # add "many-criticals" to also isolate after 3+ critical incidents in 10 min
        "isolate_minutes": 60,
    },
    "intel": {
        "enabled": True,
        "block": True,
        "update_hours": 12,
        "keep_hash_days": 30,
        "ip_feeds": {
            "feodo": {"url": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt", "block": True,
                      "label": "botnet command server (abuse.ch Feodo Tracker: Emotet/QakBot/Dridex/TrickBot...)"},
            "spamhaus_drop": {"url": "https://www.spamhaus.org/drop/drop_v4.json", "block": True,
                              "label": "hijacked / criminal network (Spamhaus DROP)"},
            "et_compromised": {"url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "block": False,
                               "label": "known compromised / attacking host (Emerging Threats)"},
        },
        "hash_feeds": {"malwarebazaar_recent": "https://bazaar.abuse.ch/export/txt/sha256/recent/"},
    },
    "web": {
        "enabled": True,
        "logs": ["/var/log/nginx/*access*.log", "/var/log/apache2/*access*.log", "/var/log/httpd/*access_log",
                 "/var/log/caddy/*.log", "/var/log/lighttpd/access.log", "/var/www/*/logs/*access*.log"],
        "window_seconds": 600,
        "ban_threshold": 6,
        "ban_seconds": 86400,
        "flood_per_minute": 600,
        "notfound_per_minute": 60,
        "login_posts": 20,
        "spray_ips": 40,
    },
    "netwatch": {
        "enabled": True,
        "interval_seconds": 30,
        "wifi": True,
        "syn_flood_threshold": 200,
        "portscan_ports": 15,
        "portscan_window": 60,
        "flood_drops_per_window": 600,
        "watch_lan_scans": True,
    },
    "devices": {"enabled": True, "interval_seconds": 5, "scan_new_drives": True},
    "posture": {"enabled": True, "interval_hours": 24},
    "supply_chain": {"enabled": True},
    "sysmon": {"enabled": True},
    "spy": {
        "enabled": True,
        "lan": True,                  # inventory of devices on your network + hidden-camera recognition
        "lan_interval_minutes": 15,
        "probe_devices": True,        # check new devices for camera services (RTSP/ONVIF/DVR ports)
        "reprobe_every_sweep": False,
        "auto_block_cameras": False,  # also cut unknown cameras off from THIS computer automatically
        "trackers": "auto",           # Bluetooth trackers following you (auto = laptops only)
        "tracker_scan_minutes": 5,
        "tracker_follow_minutes": 30,
        "av_monitor": True,           # programs using your camera / microphone
        "kill_sneaky_av": True,       # kill hidden programs (temp folder / scripts) that use them
        "usb": True,                  # spy / attack USB devices
        "block_badusb": True,         # switch off known attack boards and keyboard+storage/network combos
        "usb_interval_seconds": 5,
        "announce_reconnects": True,  # alert on EVERY plug-in. False = only the first time a device is ever seen.
    },
}

_U = r"C:\Users\*"
PLATFORM_OVERRIDES: dict = {
    "windows": {
        "files": {
            "watch": [_U + r"\Downloads", _U + r"\Desktop", _U + r"\AppData\Local\Temp", r"C:\Windows\Temp",
                      r"C:\Users\Public", _U + r"\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
                      r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp", r"C:\inetpub\wwwroot"],
        },
        "canary": {"folders": [_U + r"\Documents", _U + r"\Desktop", _U + r"\Pictures"]},
        "integrity": {"files": [
            {"path": r"C:\Windows\System32\drivers\etc\hosts", "severity": "medium"},
            {"path": r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\*", "severity": "high"},
            {"path": _U + r"\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\*", "severity": "high"},
            {"path": r"C:\Windows\System32\Tasks\**\*", "severity": "medium"},
            {"path": r"C:\Windows\System32\GroupPolicy\Machine\Scripts\**\*", "severity": "high"},
            {"path": r"C:\ProgramData\ssh\administrators_authorized_keys", "severity": "high"},
            {"path": r"C:\ProgramData\ssh\sshd_config", "severity": "high"},
            {"path": _U + r"\.ssh\authorized_keys", "severity": "high"},
            {"path": r"C:\Windows\System32\sethc.exe", "severity": "high"},
            {"path": r"C:\Windows\System32\utilman.exe", "severity": "high"},
            {"path": r"C:\Windows\System32\osk.exe", "severity": "high"},
            {"path": r"C:\Windows\System32\Magnify.exe", "severity": "high"},
            {"path": r"C:\Windows\System32\Narrator.exe", "severity": "high"},
            {"path": r"C:\Windows\System32\DisplaySwitch.exe", "severity": "high"},
        ]},
        "web": {"logs": [r"C:\inetpub\logs\LogFiles\W3SVC*\u_ex*.log", r"C:\nginx\logs\access.log",
                         r"C:\xampp\apache\logs\access.log"]},
        "scheduled_scan": {"paths": [r"C:\Users", r"C:\Windows\Temp", r"C:\ProgramData", r"C:\inetpub"]},
    },
    "macos": {
        "files": {
            "watch": ["/private/tmp", "/private/var/tmp", "/Users/*/Downloads", "/Users/*/Desktop", "/Users/Shared",
                      "/Users/*/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons",
                      "/Library/WebServer/Documents"],
        },
        "canary": {"folders": ["/Users/*/Documents", "/Users/*/Desktop", "/Users/*/Pictures"]},
        "integrity": {"files": [
            {"path": "/etc/sudoers", "severity": "high"},
            {"path": "/etc/sudoers.d/*", "severity": "high"},
            {"path": "/etc/pam.d/*", "severity": "high"},
            {"path": "/etc/ssh/sshd_config", "severity": "high"},
            {"path": "/etc/ssh/sshd_config.d/*", "severity": "high"},
            {"path": "/var/root/.ssh/authorized_keys", "severity": "high"},
            {"path": "/Users/*/.ssh/authorized_keys", "severity": "high"},
            {"path": "/etc/hosts", "severity": "medium"},
            {"path": "/Library/LaunchDaemons/*", "severity": "high"},
            {"path": "/Library/LaunchAgents/*", "severity": "high"},
            {"path": "/Users/*/Library/LaunchAgents/*", "severity": "high"},
            {"path": "/Library/StartupItems/*", "severity": "high"},
            {"path": "/Library/Security/SecurityAgentPlugins/*", "severity": "high"},
            {"path": "/usr/lib/cron/tabs/*", "severity": "high"},
            {"path": "/etc/periodic/daily/*", "severity": "medium"},
            {"path": "/Users/*/.zshrc", "severity": "low"},
            {"path": "/Users/*/.zprofile", "severity": "low"},
            {"path": "/Users/*/.bash_profile", "severity": "low"},
            {"path": "/etc/zshrc", "severity": "medium"},
            {"path": "/etc/resolver/*", "severity": "high"},
            {"path": "/Library/Extensions/*", "severity": "high"},
            {"path": "/Library/Managed Preferences/*", "severity": "high"},
        ]},
        "web": {"logs": ["/opt/homebrew/var/log/nginx/*access*.log", "/usr/local/var/log/nginx/*access*.log",
                         "/private/var/log/apache2/access_log"]},
        "scheduled_scan": {"paths": ["/Users", "/private/tmp", "/private/var/tmp", "/Applications",
                                     "/Library/LaunchAgents", "/Library/LaunchDaemons"]},
    },
    "android": {
        "files": {
            "watch": ["/storage/emulated/0/Download", "/storage/emulated/0/Documents",
                      "/storage/emulated/0/Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Documents",
                      "/storage/emulated/0/Telegram/Telegram Documents", "/storage/emulated/0/Bluetooth"],
            "polling": True,
            "realtime_clamav": False,  # clamscan per file is too heavy for a phone; nightly scan uses it
        },
        "processes": {"enabled": False},  # Android hides other apps' processes from normal apps
        "network": {"enabled": False},
        "login": {"enabled": False},
        "integrity": {"enabled": False},
        "ai": {"enabled": False},
        "web": {"enabled": False},
        "netwatch": {"enabled": False},
        "devices": {"enabled": False},
        "supply_chain": {"enabled": False},
        "spy": {"lan": False, "trackers": False, "av_monitor": False, "usb": False},
        "canary": {"folders": ["/storage/emulated/0/Documents", "/storage/emulated/0/Pictures",
                               "/storage/emulated/0/DCIM"]},
        "scheduled_scan": {"paths": ["/storage/emulated/0/Download", "/storage/emulated/0/Documents",
                                     "/storage/emulated/0/Android/media", "/storage/emulated/0/Telegram", "~"]},
    },
}


def deep_merge(base: dict, override: dict | None) -> dict:
    out = copy.deepcopy(base)
    for key, val in (override or {}).items():
        if isinstance(val, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], val)
        else:
            out[key] = val
    return out


def platform_defaults(plat: str = PLATFORM) -> dict:
    paths = platform_paths(plat)
    base = deep_merge(DEFAULTS, PLATFORM_OVERRIDES.get(plat, {}))
    base.update({k: paths[k] for k in ("state_dir", "log_dir", "run_dir")})
    base["files"]["bad_hashes_file"] = paths["bad_hashes"]
    return base


def load_config(path: str | None) -> dict:
    data = {}
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    cfg = deep_merge(platform_defaults(), data)
    register_own_paths(path or "", cfg.get("state_dir"), cfg.get("log_dir"),
                        cfg.get("run_dir"), (cfg.get("files") or {}).get("bad_hashes_file"))
    return cfg


# --------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------
TEMP_MARKERS = {
    "linux": ("/tmp/", "/var/tmp/", "/dev/shm/"),
    "android": ("/data/local/tmp/", "/data/data/com.termux/files/usr/tmp/"),
    "macos": ("/tmp/", "/private/tmp/", "/private/var/tmp/", "/var/tmp/", "/users/shared/"),
    "windows": ("/appdata/local/temp/", "/windows/temp/", "/users/public/", "/$recycle.bin/"),
}
SAFE_TEMP_MARKERS = ("/tmp/.mount_",)  # AppImage runtime mounts
SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "mksh", "fish", "ash", "busybox", "csh", "tcsh", "cmd"}
POWERSHELL = {"powershell", "pwsh", "powershell_ise"}
INTERPRETER_RX = re.compile(r"^(python[\d.]*w?|perl[\d.]*|ruby[\d.]*|php[\d.\-a-z]*|node|lua[\d.]*|"
                            r"nc|ncat|netcat|nc\.openbsd|nc\.traditional|socat|telnet|awk|gawk)$")
MINER_NAMES = {"xmrig", "xmr-stak", "minerd", "cpuminer", "cpuminer-multi", "kdevtmpfsi", "kinsing",
               "nanominer", "lolminer", "t-rex", "phoenixminer", "ethminer", "nbminer", "srbminer",
               "teamredminer", "gminer", "bminer", "nheqminer"}
OFFICE_PARENTS = {"winword", "excel", "powerpnt", "outlook", "onenote", "msaccess", "mspub", "visio",
                  "acrord32", "acrobat", "soffice.bin", "microsoft word", "microsoft excel",
                  "microsoft powerpoint", "microsoft outlook", "pages", "numbers", "keynote"}
LOLBIN_CHILDREN = {"cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
                   "certutil", "bitsadmin", "msbuild", "installutil", "schtasks", "wmic",
                   "sh", "bash", "zsh", "dash", "osascript", "curl", "wget", "python", "python3", "perl"}
SCRIPT_EXTS = {".sh", ".bash", ".zsh", ".py", ".pl", ".php", ".phtml", ".rb", ".js", ".jse", ".ps1", ".psm1",
               ".elf", ".bin", ".run", ".appimage", ".desktop", ".service", ".jar", ".exe", ".com", ".bat",
               ".cmd", ".vbs", ".vbe", ".wsf", ".hta", ".lnk", ".jsp", ".asp", ".aspx", ".so", ".dll", ".sys",
               ".scr", ".cpl", ".msi", ".msix", ".deb", ".rpm", ".apk", ".xapk", ".dmg", ".pkg", ".command",
               ".scpt", ".dylib", ".plist", ".docm", ".xlsm", ".pptm", ".iso", ".img", ".one"}
SEVERITIES = ["info", "low", "medium", "high", "critical"]
LOG_LEVEL = {"info": logging.INFO, "low": logging.INFO, "medium": logging.WARNING,
             "high": logging.ERROR, "critical": logging.CRITICAL}
SELF_DIR = os.path.dirname(os.path.abspath(__file__))

# Mahoraga's own program, config, state, logs and run files. These are never
# quarantined, killed, signatured or flagged, so a false positive on itself can
# never take the protection down. load_config() registers the rest at startup.
OWN_PATHS: set[str] = set()


def npath(path: str) -> str:
    """Normalised path for matching: forward slashes, lower-case on case-insensitive systems."""
    path = path.replace("\\", "/")
    return path.lower() if PLATFORM in ("windows", "macos") else path


def in_temp(path: str) -> bool:
    if not path:
        return False
    p = npath(path)
    if any(m in p for m in SAFE_TEMP_MARKERS) or "/apptranslocation/" in p:
        return False
    markers = TEMP_MARKERS.get(PLATFORM, ())
    return any(m in p for m in markers) if IS_WIN else p.startswith(markers)


def in_user_dir(path: str) -> bool:
    p = npath(path or "")
    if IS_WIN:
        return p[1:].startswith(":/users/")
    if IS_MAC:
        return p.startswith("/users/")
    return p.startswith("/home/")


def register_own_paths(*paths: str) -> None:
    OWN_PATHS.add(npath(SELF_DIR).rstrip("/"))
    for p in paths:
        if p:
            OWN_PATHS.add(npath(os.path.abspath(p)).rstrip("/"))
    # Mahoraga's own service files, so the integrity guard never reports installing
    # or updating Mahoraga as "something set itself to run automatically" (DEF-024).
    if PLATFORM == "linux":
        for unit in ("mahoraga.service", "mahoraga-dashboard.service"):
            for base in ("/etc/systemd/system/", "/run/systemd/system/", "/usr/lib/systemd/system/"):
                OWN_PATHS.add(base + unit)
            OWN_PATHS.add(npath(os.path.expanduser("~/.config/systemd/user/" + unit)))


def is_own_path(path: str) -> bool:
    """True for Mahoraga's own program, config, state, log and run files."""
    if not path:
        return False
    p = npath(os.path.abspath(path)).rstrip("/")
    self_dir = npath(SELF_DIR).rstrip("/")
    if p == self_dir or p.startswith(self_dir + "/"):
        return True
    for base in OWN_PATHS:
        if p == base or p.startswith(base + "/"):
            return True
    return False


def is_own_process(exe: str, cmdline) -> bool:
    """True if a process is Mahoraga itself: the service, the dashboard or a helper command."""
    for arg in (cmdline or []):
        if not isinstance(arg, str) or not arg:
            continue
        if os.path.basename(arg).lower() in ("mahoraga.py", "dashboard.py"):
            return True
        if (os.sep in arg or "/" in arg) and is_own_path(arg):
            return True
    return False


def is_system_path(path: str) -> bool:
    p = npath(path or "")
    if p.startswith(npath(SELF_DIR) + "/"):
        return True
    if IS_WIN:
        return p[1:].startswith((":/windows/", ":/program files/", ":/program files (x86)/"))
    if IS_MAC:
        return p.startswith(("/system/", "/usr/", "/bin/", "/sbin/", "/library/apple/", "/etc/", "/private/etc/"))
    return p.startswith(("/usr/", "/bin/", "/sbin/", "/lib", "/etc/", "/boot/", "/system/", "/apex/"))


def proc_name(name: str | None) -> str:
    name = (name or "").lower()
    return name[:-4] if name.endswith(".exe") else name


def has_glob(pattern: str) -> bool:
    return any(ch in pattern for ch in "*?[")


def expand(patterns) -> list[str]:
    out = []
    for pat in patterns:
        pat = os.path.expanduser(pat)
        out.extend(sorted(glob.glob(pat, recursive=True)) if has_glob(pat) else [pat])
    return out


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def human_time(seconds: float) -> str:
    seconds = int(seconds)
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size:
            return f"{seconds / size:.0f}{unit}" if seconds % size == 0 else f"{seconds / size:.1f}{unit}"
    return f"{seconds}s"


def atomic_write_json(path: Path, data) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1, default=str)
    os.replace(tmp, path)


def read_json(path: Path, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


# ----------------------------------------------------------------------------------------
# Export feed: a stable JSON snapshot other tools (e.g. the Tempest dashboard) can read.
# Schema is versioned so consumers can depend on it.
# ----------------------------------------------------------------------------------------
EXPORT_SCHEMA = "mahoraga.export/1"


def _tail_jsonl(path: Path, n: int) -> list:
    if not Path(path).exists():
        return []
    out = []
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines()[-n:]:
        with contextlib.suppress(Exception):
            out.append(json.loads(line))
    return out


def build_export(cfg: dict, status: dict | None = None, events_n: int = 200, decisions_n: int = 60) -> dict:
    """One self-contained snapshot of what Mahoraga knows right now."""
    if status is None:
        status = read_json(Path(cfg["run_dir"]) / "status.json", {}) or {}
    events = _tail_jsonl(Path(cfg["log_dir"]) / "events.jsonl", events_n)
    decisions = _tail_jsonl(Path(cfg["log_dir"]) / "decisions.jsonl", decisions_n)
    age = time.time() - (status.get("updated_epoch", 0) or 0)
    running = bool(status) and age < 60
    sev_counts = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    for e in events:
        sev = str(e.get("severity", "info")).lower()
        if sev in sev_counts:
            sev_counts[sev] += 1
    alerts = status.get("alerts", {}) or {}
    stats = status.get("stats", {}) or {}
    learned = status.get("learned", {}) or {}
    intel = status.get("intel", {}) or {}
    # Issues: service/state problems first, then distinct high/critical event titles grouped.
    issues = []
    if status and not running:
        issues.append({"severity": "high", "title": "Mahoraga service not responding",
                       "detail": f"last status {int(age)}s ago", "count": 1, "last": status.get("updated", "")})
    if status and status.get("isolated_until"):
        issues.append({"severity": "medium", "title": "Computer is isolated from the network",
                       "detail": f"until {status['isolated_until']}", "count": 1, "last": ""})
    grp: dict = {}
    for e in events:
        sev = str(e.get("severity", "info")).lower()
        if sev in ("high", "critical"):
            key = (sev, e.get("title", ""))
            g = grp.setdefault(key, {"severity": sev, "title": e.get("title", ""),
                                     "detail": e.get("detail", ""), "count": 0, "last": ""})
            g["count"] += 1
            g["last"] = e.get("time", g["last"])
    issues += sorted(grp.values(), key=lambda x: (x["severity"] != "critical", -x["count"]))
    metrics = {
        "running": 1 if running else 0,
        "isolated": 1 if (status and status.get("isolated_until")) else 0,
        "mode": status.get("mode") if status else None,
        "ai_enabled": bool((status.get("ai") or {}).get("enabled")) if status else False,
        "alerts_since_start": alerts,
        "events_recent": len(events),
        "events_by_severity": sev_counts,
        "processes_seen": stats.get("processes_seen", 0),
        "quarantined": stats.get("quarantined", 0),
        "bans_active": stats.get("bans", 0),
        "intel_hashes": intel.get("hashes", 0) if isinstance(intel, dict) else 0,
        "learned_signatures": learned.get("rules", 0) if isinstance(learned, dict) else 0,
        "open_issues": len(issues),
    }
    return {
        "schema": EXPORT_SCHEMA,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "generated_epoch": time.time(),
        "host": socket.gethostname(),
        "source": "mahoraga",
        "running": running,
        "status_age_seconds": round(age, 1) if status else None,
        "status": status,
        "metrics": metrics,
        "issues": issues[:100],
        "events": events,
        "decisions": decisions,
    }


def write_export(cfg: dict, status: dict | None = None) -> Path | None:
    """Write the snapshot plus a capped time-series of metric points, for file-feed consumers."""
    try:
        d = Path(cfg["state_dir"]) / "export"
        d.mkdir(parents=True, exist_ok=True)
        snap = build_export(cfg, status)
        atomic_write_json(d / "mahoraga-export.json", snap)
        m, sev = snap["metrics"], snap["metrics"]["events_by_severity"]
        point = {"t": snap["generated_at"], "epoch": snap["generated_epoch"], "running": m["running"],
                 "isolated": m["isolated"], "events": m["events_recent"], "quarantined": m["quarantined"],
                 "bans": m["bans_active"], "crit": sev["critical"], "high": sev["high"], "med": sev["medium"]}
        mp = d / "metrics.jsonl"
        with open(mp, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(point) + "\n")
        lines = mp.read_text(encoding="utf-8").splitlines()
        if len(lines) > 2000:
            mp.write_text("\n".join(lines[-2000:]) + "\n", encoding="utf-8")
        return d / "mahoraga-export.json"
    except OSError:
        return None


@contextlib.contextmanager
def file_lock(path: Path):
    """Cross-process exclusive lock (fcntl on Unix, msvcrt on Windows)."""
    with open(path, "a+") as fh:
        if sys.platform.startswith("win"):
            import msvcrt
            fh.seek(0)
            while True:
                try:
                    msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
                    break
                except OSError:
                    time.sleep(0.05)
            try:
                yield
            finally:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh, fcntl.LOCK_UN)


def is_admin() -> bool:
    if sys.platform.startswith("win"):
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:  # noqa: BLE001
            return False
    return os.geteuid() == 0


def raw_exe_link(pid: int) -> str:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return ""


def stdio_socket_inodes(pid: int) -> set[str]:
    """Linux: socket inodes wired to the process's stdin/stdout."""
    inodes = set()
    for fd in (0, 1):
        try:
            link = os.readlink(f"/proc/{pid}/fd/{fd}")
        except OSError:
            continue
        if link.startswith("socket:["):
            inodes.add(link[8:-1])
    return inodes


def _hex_ip(hexstr: str) -> str:
    raw = bytes.fromhex(hexstr)
    if len(raw) == 4:
        return str(ipaddress.IPv4Address(raw[::-1]))
    words = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
    addr = ipaddress.IPv6Address(words)
    return str(addr.ipv4_mapped or addr)


def established_tcp_inodes() -> dict[str, str]:
    """Linux: socket inode -> remote IP for every ESTABLISHED TCP connection."""
    out = {}
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(table) as fh:
                next(fh, None)
                for line in fh:
                    parts = line.split()
                    if len(parts) > 9 and parts[3] == "01":
                        out[parts[9]] = _hex_ip(parts[2].split(":")[0])
        except (OSError, ValueError):
            continue
    return out


def is_loopback(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        if addr.version == 6 and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return addr.is_loopback
    except ValueError:
        return False


def request_file(state_dir: str, name: str) -> Path:
    return Path(state_dir) / "requests" / name


def take_request(state_dir: str, name: str) -> bool:
    path = request_file(state_dir, name)
    if path.exists():
        with contextlib.suppress(OSError):
            path.unlink()
        return True
    return False


# --------------------------------------------------------------------------------------
# Alerts
# --------------------------------------------------------------------------------------

class Alerter:
    def __init__(self, cfg: dict):
        self.cfg = cfg["alerts"]
        self.events_path = Path(cfg["log_dir"]) / "events.jsonl"
        self.lock = threading.Lock()
        self.recent: dict[str, float] = {}
        self.counts: dict[str, int] = defaultdict(int)
        self.listener = None  # the response engine ("brain") subscribes here

    def alert(self, severity: str, category: str, title: str, detail: str = "",
              key: str | None = None, data: dict | None = None, dedupe: int | None = None,
              entity: dict | None = None) -> bool:
        now = time.time()
        key = key or f"{category}|{title}"
        window = self.cfg["dedupe_seconds"] if dedupe is None else dedupe
        with self.lock:
            if window and now - self.recent.get(key, 0) < window:
                return False
            self.recent[key] = now
            if len(self.recent) > 5000:
                cutoff = now - 86400
                self.recent = {k: t for k, t in self.recent.items() if t > cutoff}
            self.counts[severity] += 1
            event = {"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "host": socket.gethostname(),
                     "platform": PLATFORM, "severity": severity, "category": category, "title": title,
                     "detail": detail, "data": data or {}}
            try:
                with open(self.events_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(event, default=str) + "\n")
            except OSError as exc:
                log.debug("cannot write events file: %s", exc)
        # Logged as ALERT (not ERROR) so a detected threat isn't mistaken for Mahoraga itself failing.
        log.log(LOG_LEVEL.get(severity, logging.INFO), "[%s] %s: %s%s", severity.upper(), category,
                title, f" | {detail}" if detail else "", extra={"mahoraga_alert": True})
        if SEVERITIES.index(severity) >= SEVERITIES.index(self.cfg["push_min_severity"]):
            threading.Thread(target=self.push, args=(event,), daemon=True).start()
        if entity and self.listener:
            try:
                self.listener(severity, category, title, detail, entity)
            except Exception:  # noqa: BLE001
                log.exception("response engine error")
        return True

    def push(self, event: dict) -> list[tuple[str, bool, str]]:
        cfg = self.cfg
        results: list[tuple[str, bool, str]] = []
        title = f"Mahoraga [{event['severity'].upper()}] {event['title']}"
        body = f"{event['host']}: {event['detail'] or event['category']}"[:1500]
        if cfg.get("ntfy_url"):
            headers = {"Title": title.encode("ascii", "replace").decode(),
                       "Priority": {"critical": "5", "high": "4", "medium": "3"}.get(event["severity"], "2"),
                       "Tags": "shield"}
            if cfg.get("ntfy_token"):
                headers["Authorization"] = f"Bearer {cfg['ntfy_token']}"
            results.append(("ntfy", *self._post(cfg["ntfy_url"], body.encode(), headers)))
        if cfg.get("discord_webhook"):
            color = {"critical": 0xE03131, "high": 0xF08C00, "medium": 0xF2C14E,
                     "low": 0x4C6EF5}.get(event["severity"], 0x868E96)
            embed = {"title": f"[{event['severity'].upper()}] {event['title']}"[:256],
                     "description": (event.get("detail") or event.get("category") or "")[:4000],
                     "color": color,
                     "fields": [{"name": "Host", "value": str(event.get("host", "?"))[:256], "inline": True},
                                {"name": "Category", "value": str(event.get("category", "?"))[:256], "inline": True}],
                     "footer": {"text": f"Mahoraga Guardian {VERSION}"},
                     "timestamp": self._iso(event.get("time"))}
            payload = json.dumps({"username": "Mahoraga", "embeds": [embed]}).encode()
            results.append(("Discord", *self._post(cfg["discord_webhook"], payload, {"Content-Type": "application/json"})))
        if cfg.get("webhook_url"):
            # Works out of the box with Slack, Mattermost and Google Chat (all read "text");
            # the full event is attached for anything that wants to parse it.
            payload = json.dumps({"text": f"*{title}*\n{body}", "event": event}, default=str).encode()
            results.append(("webhook", *self._post(cfg["webhook_url"], payload, {"Content-Type": "application/json"})))
        if cfg.get("telegram_bot_token") and cfg.get("telegram_chat_id"):
            url = f"https://api.telegram.org/bot{cfg['telegram_bot_token']}/sendMessage"
            payload = urllib.parse.urlencode({"chat_id": cfg["telegram_chat_id"], "text": f"{title}\n{body}"}).encode()
            results.append(("Telegram", *self._post(url, payload, {"Content-Type": "application/x-www-form-urlencoded"})))
        self._desktop(title, body)
        return results

    @staticmethod
    def _iso(ts: str | None) -> str:
        """ISO-8601 timestamp with a colon in the offset, as Discord embeds require."""
        with contextlib.suppress(Exception):
            if ts:
                return datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S%z").isoformat()
        return datetime.datetime.now().astimezone().isoformat()

    @staticmethod
    def _post(url: str, data: bytes, headers: dict) -> tuple[bool, str]:
        """POST and report whether it was actually accepted, so 'sent' never lies."""
        headers = {"User-Agent": f"Mahoraga-Guardian/{VERSION}", **headers}
        netloc = urllib.parse.urlsplit(url).netloc
        try:
            req = urllib.request.Request(url, data=data, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=10) as resp:
                resp.read()
                return True, f"HTTP {resp.status}"
        except urllib.error.HTTPError as exc:  # delivered but rejected (bad URL, 403/1010, rate-limit)
            hint = " (Discord blocks data-centre IPs and default clients - try from the protected host)" \
                if exc.code in (403, 1010) and "discord" in netloc else ""
            log.warning("Push alert to %s failed: HTTP %s%s", netloc, exc.code, hint)
            return False, f"HTTP {exc.code}{hint}"
        except Exception as exc:  # noqa: BLE001 - never let alert delivery crash a guard
            log.warning("Push alert to %s failed: %s", netloc, exc)
            return False, type(exc).__name__

    def _desktop(self, title: str, body: str) -> None:
        user = self.cfg.get("desktop_user")
        try:
            if IS_ANDROID and shutil.which("termux-notification"):
                run(["termux-notification", "--title", title, "--content", body, "--priority", "high",
                     "--id", "mahoraga"], timeout=15)
            elif IS_WIN:
                msg = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "msg.exe")
                if os.path.exists(msg):
                    run([msg, "*", "/TIME:120", f"{title}\n\n{body}"[:250]], timeout=15)
            elif IS_MAC and user:
                import pwd
                uid = pwd.getpwnam(user).pw_uid
                esc = lambda s: s.replace("\\", "\\\\").replace('"', '\\"')  # noqa: E731
                script = f'display notification "{esc(body[:200])}" with title "{esc(title)}" sound name "Basso"'
                run(["launchctl", "asuser", str(uid), "sudo", "-u", user, "osascript", "-e", script], timeout=15)
            elif user:
                import pwd
                uid = pwd.getpwnam(user).pw_uid
                env = f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"
                run(["runuser", "-u", user, "--", "env", env, "notify-send", "-u", "critical", "-a", "Mahoraga",
                     title, body], timeout=15)
        except Exception as exc:  # noqa: BLE001
            log.debug("desktop notification failed: %s", exc)


# --------------------------------------------------------------------------------------
# Firewall - nftables (Linux), pf (macOS), Windows Firewall (netsh)
# --------------------------------------------------------------------------------------

def complement_networks(nets, version: int) -> list[str]:
    """Every address range EXCEPT the given networks (used for Windows isolation block rules)."""
    remaining = [ipaddress.ip_network("0.0.0.0/0" if version == 4 else "::/0")]
    for net in nets:
        if net.version != version:
            continue
        nxt = []
        for r in remaining:
            if net.subnet_of(r):
                nxt.extend(r.address_exclude(net))
            elif not r.subnet_of(net):
                nxt.append(r)
        remaining = nxt
    return [str(n) for n in ipaddress.collapse_addresses(remaining)]


class Firewall:
    TABLE = "mahoraga"
    PF_ANCHOR = "com.apple/mahoraga"  # macOS's default pf.conf evaluates every com.apple/* anchor
    PF_ISOLATE = "com.apple/mahoraga-isolate"
    PF_TABLE = "mahoraga_banned"

    def __init__(self, cfg: dict):
        self.nets = [ipaddress.ip_network(n, strict=False) for n in cfg["login"]["trusted_networks"]]
        self.bans_path = Path(cfg["state_dir"]) / "bans.json"
        self.kind = None
        if PLATFORM == "linux" and shutil.which("nft"):
            self.kind = "nft"
        elif IS_MAC and shutil.which("pfctl"):
            self.kind = "pf"
        elif IS_WIN and shutil.which("netsh"):
            self.kind = "netsh"

    @property
    def available(self) -> bool:
        return self.kind is not None

    def trusted(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True  # not a valid IP - never try to ban it
        if addr.version == 6 and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return any(addr.version == n.version and addr in n for n in self.nets)

    @contextlib.contextmanager
    def _registry(self):
        self.bans_path.parent.mkdir(parents=True, exist_ok=True)
        with file_lock(self.bans_path.with_suffix(".lock")):
            bans = read_json(self.bans_path, {}) or {}
            yield bans
            atomic_write_json(self.bans_path, bans)

    def _nft(self, args, stdin=None):
        return run(["nft", *args], timeout=30, input=stdin)

    def _apply(self, ip: str) -> bool:
        if self.kind == "pf":
            res = run(["pfctl", "-a", self.PF_ANCHOR, "-t", self.PF_TABLE, "-T", "add", ip], timeout=15)
            run(["pfctl", "-k", ip], timeout=15)  # drop connections already open
            return res.returncode == 0
        if self.kind == "netsh":
            name = f"Mahoraga-Ban {ip}"
            run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"], timeout=30)
            ok = True
            for direction in ("in", "out"):  # close the door both ways
                res = run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", f"dir={direction}",
                           "action=block", f"remoteip={ip}", "enable=yes"], timeout=30)
                ok = ok and res.returncode == 0
            return ok
        return False

    def _remove(self, ip: str) -> bool:
        if self.kind == "pf":
            return run(["pfctl", "-a", self.PF_ANCHOR, "-t", self.PF_TABLE, "-T", "delete", ip], timeout=15).returncode == 0
        if self.kind == "netsh":
            return run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name=Mahoraga-Ban {ip}"],
                       timeout=30).returncode == 0
        return False

    def setup(self) -> bool:
        if not self.kind:
            log.warning("No supported firewall found - attackers will be reported but NOT blocked")
            return False
        if self.kind == "nft":
            if self._nft(["list", "table", "inet", self.TABLE]).returncode != 0:
                script = (f"table inet {self.TABLE} {{\n"
                          "  set banned4 { type ipv4_addr; flags timeout; }\n"
                          "  set banned6 { type ipv6_addr; flags timeout; }\n"
                          "  chain input {\n    type filter hook input priority -10; policy accept;\n"
                          "    ip saddr @banned4 counter drop\n    ip6 saddr @banned6 counter drop\n  }\n"
                          "  chain output {\n    type filter hook output priority -10; policy accept;\n"
                          "    ip daddr @banned4 counter drop\n    ip6 daddr @banned6 counter drop\n  }\n}\n")
                res = self._nft(["-f", "-"], stdin=script)
                if res.returncode:
                    log.error("nftables setup failed (%s) - bans disabled", res.stderr.strip())
                    self.kind = None
                    return False
            return True
        if self.kind == "pf":
            rules = (f"table <{self.PF_TABLE}> persist\ntable <mahoraga_intel> persist\n"
                     f"block drop in quick from <{self.PF_TABLE}> to any\nblock drop out quick to <{self.PF_TABLE}>\n"
                     "block drop in quick from <mahoraga_intel> to any\nblock drop out quick to <mahoraga_intel>\n")
            res = run(["pfctl", "-a", self.PF_ANCHOR, "-f", "-"], timeout=15, input=rules)
            run(["pfctl", "-E"], timeout=15)
            if res.returncode:
                log.error("pf setup failed (%s) - bans disabled", res.stderr.strip())
                self.kind = None
                return False
        self.expire()
        with self._registry() as bans:
            for ip in bans:
                self._apply(ip)
        return True

    def ban(self, ip: str, seconds: int, force: bool = False) -> bool:
        """force=True also blocks devices inside your trusted LAN (used for spy devices you chose to block)."""
        if not self.kind or (self.trusted(ip) and not force):
            return False
        if self.kind == "nft":
            res = self._nft(["add", "element", "inet", self.TABLE, "banned6" if ":" in ip else "banned4",
                             "{", f"{ip} timeout {int(seconds)}s", "}"])
            if res.returncode:
                log.error("ban %s failed: %s", ip, res.stderr.strip())
            return res.returncode == 0
        ok = self._apply(ip)
        if ok:
            with self._registry() as bans:
                bans[ip] = max(bans.get(ip, 0), time.time() + seconds)
        return ok

    def unban(self, ip: str) -> bool:
        if self.kind == "nft":
            return self._nft(["delete", "element", "inet", self.TABLE, "banned6" if ":" in ip else "banned4",
                              "{", ip, "}"]).returncode == 0
        if not self.kind:
            return False
        ok = self._remove(ip)
        with self._registry() as bans:
            ok = bans.pop(ip, None) is not None or ok
        return ok

    def expire(self) -> None:
        if self.kind not in ("pf", "netsh"):
            return
        now = time.time()
        with self._registry() as bans:
            for ip in [ip for ip, until in bans.items() if until <= now]:
                self._remove(ip)
                del bans[ip]

    def list_bans(self) -> list[dict]:
        if self.kind == "nft":
            out = []
            for set_name in ("banned4", "banned6"):
                res = self._nft(["-j", "list", "set", "inet", self.TABLE, set_name])
                if res.returncode:
                    continue
                for item in json.loads(res.stdout).get("nftables", []):
                    for elem in (item.get("set") or {}).get("elem", []):
                        if isinstance(elem, dict) and "elem" in elem:
                            out.append({"ip": elem["elem"]["val"], "expires": elem["elem"].get("expires")})
                        else:
                            out.append({"ip": elem, "expires": None})
            return out
        bans = read_json(self.bans_path, {}) or {}
        return [{"ip": ip, "expires": max(0, int(until - time.time()))} for ip, until in bans.items()]

    # -- threat-intelligence blocklist (inbound AND outbound) ----------------------------
    def set_intel(self, networks: list[str]) -> bool:
        nets4 = [n for n in networks if ":" not in n]
        if self.kind == "nft":
            listing = self._nft(["list", "table", "inet", self.TABLE]).stdout
            script = "add set inet mahoraga intel4 { type ipv4_addr; flags interval; auto-merge; }\n"
            if "chain output" not in listing:
                script += "add chain inet mahoraga output { type filter hook output priority -10; policy accept; }\n"
            if "daddr @intel4" not in listing:
                script += "add rule inet mahoraga output ip daddr @intel4 counter drop\n"
            if "saddr @intel4" not in listing:
                script += "add rule inet mahoraga input ip saddr @intel4 counter drop\n"
            script += "flush set inet mahoraga intel4\n"
            for i in range(0, len(nets4), 2000):
                script += "add element inet mahoraga intel4 { " + ", ".join(nets4[i:i + 2000]) + " }\n"
            res = self._nft(["-f", "-"], stdin=script)
            if res.returncode:
                log.warning("could not load threat blocklist into nftables: %s", res.stderr.strip()[:300])
            return res.returncode == 0
        if self.kind == "pf":
            fd, tmp = tempfile.mkstemp(suffix=".txt")
            with os.fdopen(fd, "w") as fh:
                fh.write("\n".join(nets4))
            res = run(["pfctl", "-a", self.PF_ANCHOR, "-t", "mahoraga_intel", "-T", "replace", "-f", tmp], timeout=60)
            os.remove(tmp)
            return res.returncode == 0
        if self.kind == "netsh":
            meta = self.bans_path.parent / "intel_rules.json"
            for i in range(read_json(meta, 0) or 0):
                for d in ("Out", "In"):
                    run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name=Mahoraga-Intel-{d}-{i}"], timeout=30)
            chunks = [nets4[i:i + 300] for i in range(0, len(nets4), 300)]
            for i, chunk in enumerate(chunks):
                for d, direction in (("Out", "out"), ("In", "in")):
                    run(["netsh", "advfirewall", "firewall", "add", "rule", f"name=Mahoraga-Intel-{d}-{i}",
                         f"dir={direction}", "action=block", f"remoteip={','.join(chunk)}", "enable=yes"], timeout=60)
            atomic_write_json(meta, len(chunks))
            return True
        return False

    # -- emergency network isolation (only trusted/LAN networks stay reachable) ---------
    def isolate(self, enable: bool) -> bool:
        v4 = [str(n) for n in self.nets if n.version == 4]
        v6 = [str(n) for n in self.nets if n.version == 6]
        if self.kind == "nft":
            self._nft(["delete", "table", "inet", "mahoraga_isolate"])
            if not enable:
                return True
            allow_in = (f"    ip saddr {{ {', '.join(v4)} }} accept\n" if v4 else "") + \
                       (f"    ip6 saddr {{ {', '.join(v6)} }} accept\n" if v6 else "")
            allow_out = allow_in.replace("saddr", "daddr")
            script = ("table inet mahoraga_isolate {\n"
                      "  chain input {\n    type filter hook input priority -20; policy drop;\n"
                      "    iif \"lo\" accept\n" + allow_in + "  }\n"
                      "  chain output {\n    type filter hook output priority -20; policy drop;\n"
                      "    oif \"lo\" accept\n" + allow_out + "  }\n}\n")
            return self._nft(["-f", "-"], stdin=script).returncode == 0
        if self.kind == "pf":
            if not enable:
                return run(["pfctl", "-a", self.PF_ISOLATE, "-F", "all"], timeout=15).returncode == 0
            rules = (f"table <mahoraga_trusted> const {{ {', '.join(v4 + v6)} }}\n"
                     "pass quick on lo0 all\npass quick from <mahoraga_trusted> to any\n"
                     "pass quick from any to <mahoraga_trusted>\nblock drop quick all\n")
            res = run(["pfctl", "-a", self.PF_ISOLATE, "-f", "-"], timeout=15, input=rules)
            run(["pfctl", "-E"], timeout=15)
            return res.returncode == 0
        if self.kind == "netsh":
            run(["netsh", "advfirewall", "firewall", "delete", "rule", "name=Mahoraga-Isolate-Block"], timeout=30)
            if not enable:
                return True
            block = complement_networks(self.nets, 4) + complement_networks(self.nets, 6)
            ok = True
            for direction in ("in", "out"):  # block rules beat every allow rule on Windows
                res = run(["netsh", "advfirewall", "firewall", "add", "rule", "name=Mahoraga-Isolate-Block",
                           f"dir={direction}", "action=block", f"remoteip={','.join(block)}", "enable=yes"], timeout=60)
                ok = ok and res.returncode == 0
            return ok
        return False


# --------------------------------------------------------------------------------------
# Malware scanner (ClamAV + Microsoft Defender + hash list + heuristics)
# --------------------------------------------------------------------------------------
_EICAR = (r"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode()

HEURISTICS = [
    (re.compile(re.escape(_EICAR)), 100, "EICAR antivirus test file"),
    # --- Linux / macOS / generic Unix ---
    (rb"bash\s+-i\s*>&\s*/dev/tcp/", 80, "Bash reverse shell"),
    (rb"/dev/(tcp|udp)/\d{1,3}(\.\d{1,3}){3}/\d+", 45, "Raw /dev/tcp network connection"),
    (rb"\b(nc|ncat|netcat)\b[^\n]{0,80}\s-(e|c)\s*/bin/(ba)?sh", 80, "Netcat reverse shell"),
    (rb"socat\b[^\n]{0,160}exec:['\"]?/bin/(ba)?sh", 70, "Socat remote shell"),
    (rb"socket\.socket\(.{0,400}?(pty\.spawn|os\.dup2\(\s*s\.fileno)", 70, "Python reverse shell"),
    (rb"(fsockopen|proc_open)\s*\(.{0,200}/bin/(ba)?sh", 70, "PHP reverse shell"),
    (rb"(curl|wget)\b[^\n|;]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b", 30, "Downloads code and pipes it to a shell"),
    (rb"base64\s+(-d|--decode|-D)[^\n]{0,60}\|\s*(ba|z|da)?sh\b", 50, "Runs a hidden base64 payload"),
    (rb"stratum\+(tcp|ssl|tls)://", 70, "Crypto-mining pool address"),
    (rb"\b(xmrig|minerd|cpuminer|kdevtmpfsi|kinsing)\b", 40, "Known crypto-miner name"),
    (rb"--donate-level", 30, "Miner command-line option"),
    (rb"chattr\s+\+i\b[^\n]{0,120}(authorized_keys|/etc/|cron|/usr/bin)", 40, "Locks system files to resist removal"),
    (rb"(echo|printf|cat)\b[^\n]{0,300}>>\s*\S{0,60}\.ssh/authorized_keys", 45, "Adds an SSH backdoor key"),
    (rb">\s*/etc/ld\.so\.preload", 70, "Writes the LD preload rootkit hook"),
    (rb"(history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null)", 20, "Erases shell history (anti-forensics)"),
    (rb"(crontab\s+-|/var/spool/cron|/etc/cron\.)[^\n]{0,160}(curl|wget|/dev/tcp)", 40, "Cron persistence that downloads code"),
    (rb"(iptables\s+-F|ufw\s+disable|systemctl\s+(stop|disable)\s+(ufw|firewalld|nftables|apparmor))", 30, "Disables the firewall/security"),
    # --- web shells ---
    (rb"\beval\s*\(\s*(base64_decode|gzinflate|str_rot13)\s*\(", 60, "Obfuscated PHP eval (webshell)"),
    (rb"\b(shell_exec|passthru|system|exec|popen)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)", 80, "PHP webshell"),
    (rb"(pkill|killall)\s+-9\s+[^\n]{0,40}(xmrig|kdevtmpfsi|kinsing|minerd)", 40, "Kills rival miners"),
    # --- Windows ---
    (rb"powershell(\.exe)?[^\n]{0,120}\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{60,}", 45, "Hidden (encoded) PowerShell command"),
    (rb"(iex|invoke-expression)\b[^\n]{0,80}(downloadstring|invoke-webrequest|\biwr\b|net\.webclient)", 60, "PowerShell download-and-run"),
    (rb"net\.sockets\.tcpclient\([^\n]{0,300}(getstream|iex|invoke-expression)", 75, "PowerShell reverse shell"),
    (rb"certutil(\.exe)?\s+[^\n]{0,40}-urlcache[^\n]{0,40}\s-f\s", 50, "Abuses certutil to download files"),
    (rb"bitsadmin(\.exe)?\s+/transfer", 30, "Abuses BITS to download files"),
    (rb"mshta(\.exe)?\s+['\"]?(https?:|javascript:|vbscript:)", 60, "mshta runs remote script"),
    (rb"regsvr32(\.exe)?\s[^\n]{0,60}/i:\s*https?:", 70, "regsvr32 'Squiblydoo' attack"),
    (rb"vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|wbadmin(\.exe)?\s+delete\s+catalog|"
     rb"bcdedit(\.exe)?\s+/set\s+\S+\s+recoveryenabled\s+no", 80, "Deletes backups/recovery (ransomware)"),
    (rb"set-mppreference\s[^\n]{0,80}-disable(realtimemonitoring|behaviormonitoring|ioavprotection)|"
     rb"add-mppreference\s[^\n]{0,40}-exclusion(path|process|extension)", 60, "Disables Microsoft Defender"),
    (rb"schtasks(\.exe)?\s+/create[^\n]{0,250}(powershell|mshta|wscript|https?:)", 35, "Scheduled-task persistence"),
    (rb"reg(\.exe)?\s+add\s[^\n]{0,120}\\currentversion\\run", 30, "Registry autorun persistence"),
    (rb"wevtutil(\.exe)?\s+cl\s|clear-eventlog", 30, "Clears event logs (anti-forensics)"),
    (rb"createobject\(\s*['\"]wscript\.shell['\"]\s*\)[^\n]{0,300}\.run", 25, "Script launches programs via WScript.Shell"),
    (rb"autoopen|document_open|workbook_open", 10, "Office macro auto-run"),
    # --- macOS ---
    (rb"display dialog[^\n]{0,300}hidden answer", 60, "Fake password prompt (macOS stealer)"),
    (rb"osascript\s+-e[^\n]{0,200}do shell script[^\n]{0,200}administrator privileges", 35, "Asks for admin via AppleScript"),
    (rb"xattr\s+-\w*[dc]\w*\s[^\n]{0,40}com\.apple\.quarantine", 40, "Removes Gatekeeper download quarantine"),
    (rb"security\s+(dump-keychain|find-generic-password\s[^\n]{0,80}-w)", 45, "Reads Keychain passwords"),
    (rb"launchctl\s+(load|bootstrap)[^\n]{0,160}(/tmp/|/users/shared/)", 40, "Loads a launch agent from a temp folder"),
    (rb"(cookies\.sqlite|login data|logins\.json|key4\.db)[^\n]{0,200}(curl|zip|ditto)", 45, "Collects browser passwords/cookies"),
]
HEURISTICS = [(re.compile(rx, re.I | re.S) if isinstance(rx, bytes) else rx, pts, label)
              for rx, pts, label in HEURISTICS]
MALICIOUS_SCORE = 80
SUSPICIOUS_SCORE = 40
MACHO_MAGIC = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce")


def parse_defender(output: str) -> dict[str, str]:
    """Parse MpCmdRun.exe output into {file: threat name}."""
    found, current = {}, None
    for line in output.splitlines():
        match = re.match(r"\s*Threat\s*:\s*(.+)", line)
        if match:
            current = match.group(1).strip()
            continue
        match = re.match(r"\s*file\s*:\s*(.+)", line, re.I)
        if match and current:
            found[match.group(1).split("->")[0].strip()] = current
    return found


def find_defender() -> str | None:
    if not IS_WIN:
        return None
    candidates = sorted(glob.glob(os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"),
                                               r"Microsoft\Windows Defender\Platform\*\MpCmdRun.exe")), reverse=True)
    candidates.append(os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Windows Defender", "MpCmdRun.exe"))
    return next((c for c in candidates if os.path.exists(c)), None)


class Scanner:
    def __init__(self, cfg: dict):
        self.cfg = cfg["files"]
        self.self_dir = npath(SELF_DIR) + "/"
        self.state_dir = npath(cfg["state_dir"]).rstrip("/") + "/"
        self.bad_hashes = self._load_hashes(self.cfg.get("bad_hashes_file"))
        self.defender = find_defender() if self.cfg.get("use_defender") else None
        self._clamd_broken_until = 0.0
        self._warned_no_engine = False
        self.intel = None    # ThreatIntel - fresh malware hashes
        self.learned = None  # LearnedStore - protection written after studying captured malware

    @staticmethod
    def _load_hashes(path: str | None) -> set[str]:
        hashes = set()
        if path and os.path.exists(path):
            with open(path, encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    token = line.strip().split()[0] if line.strip() else ""
                    if re.fullmatch(r"[0-9a-fA-F]{64}", token):
                        hashes.add(token.lower())
        return hashes

    def skip(self, path: str) -> bool:
        return npath(path).startswith((self.self_dir, self.state_dir))

    def scan(self, path: str, use_engines: bool = True) -> dict:
        verdict = {"path": path, "verdict": "clean", "score": 0, "reasons": [], "sha256": None, "engine": None}
        if self.skip(path):
            return verdict
        try:
            st = os.stat(path)
            if not stat.S_ISREG(st.st_mode):
                return verdict
            if st.st_size > self.cfg["max_file_mb"] * 1024 * 1024:
                verdict["reasons"].append("skipped (too large)")
                return verdict
            verdict["sha256"] = sha256_file(path)
            with open(path, "rb") as fh:
                head = fh.read(4 * 1024 * 1024)
        except OSError as exc:
            verdict["verdict"] = "error"
            verdict["reasons"].append(str(exc))
            return verdict
        if verdict["sha256"] in self.bad_hashes:
            verdict["score"] += 100
            verdict["reasons"].append("SHA-256 is on your blocklist")
        score, reasons = self.heuristics(path, head, st)
        verdict["score"] += score
        verdict["reasons"] += reasons
        s2, r2 = deep_inspect(path, head, st, self.member_check)
        verdict["score"] += s2
        verdict["reasons"] += r2
        s3, r3 = self.member_check(head, verdict["sha256"])
        verdict["score"] += s3
        verdict["reasons"] = r3 + verdict["reasons"]
        if use_engines:
            hit = self.engine_scan(path)
            if hit:
                engine, sig = hit
                verdict["engine"] = f"{engine}: {sig}"
                verdict["score"] += 100
                verdict["reasons"].insert(0, f"{engine}: {sig}")
        return self.classify(verdict)

    def member_check(self, data: bytes, sha: str | None = None) -> tuple[int, list[str]]:
        """Known-bad hash feeds + signatures the AI wrote for itself after studying earlier attacks."""
        sha = sha or hashlib.sha256(data).hexdigest()
        if self.intel and sha in self.intel.hashes:
            return 100, ["Known malware sample (MalwareBazaar threat feed)"]
        if self.learned:
            name = self.learned.known_hash(sha)
            if name:
                return 100, [f"Exact copy of malware Mahoraga captured before ({name})"]
            hits = self.learned.match_bytes(data)
            if hits:
                return 100, [f"Matches a signature Mahoraga learned from earlier attack: {', '.join(hits[:3])}"]
        return 0, []

    @staticmethod
    def classify(verdict: dict) -> dict:
        if verdict["score"] >= MALICIOUS_SCORE:
            verdict["verdict"] = "malicious"
        elif verdict["score"] >= SUSPICIOUS_SCORE:
            verdict["verdict"] = "suspicious"
        else:
            verdict["verdict"] = "clean"
        return verdict

    @staticmethod
    def heuristics(path: str, head: bytes, st: os.stat_result) -> tuple[int, list[str]]:
        score, reasons = 0, []
        is_elf = head[:4] == b"\x7fELF"
        is_pe = head[:2] == b"MZ"
        is_macho = head[:4] in MACHO_MAGIC
        is_binary = is_elf or is_pe or is_macho
        exec_bit = bool(st.st_mode & 0o111)
        ext = os.path.splitext(path)[1].lower()
        code_like = is_binary or exec_bit or head[:2] == b"#!" or ext in SCRIPT_EXTS
        eicar = False
        for rx, pts, label in HEURISTICS:
            if rx.search(head):
                score += pts
                reasons.append(label)
                eicar = eicar or pts >= 100
        if not code_like and not eicar and score > SUSPICIOUS_SCORE:
            # notes, logs, docs that merely *mention* attack techniques: flag, never auto-quarantine
            score = SUSPICIOUS_SCORE
            reasons.append("(text/data file - mentions attack techniques, not executable)")
        tmp = in_temp(path)
        if is_binary and tmp:
            score += 40 if is_elf else 30
            reasons.append("Program sitting in a temp folder")
        elif tmp and exec_bit and head[:2] == b"#!":
            score += 15
            reasons.append("Executable script in a temp folder")
        if tmp and os.path.basename(path).startswith(".") and (is_binary or exec_bit):
            score += 20
            reasons.append("Hidden executable in a temp folder")
        if is_binary and b"UPX!" in head[:4096]:
            score += 25
            reasons.append("Packed (UPX) program - common malware trick")
        if st.st_mode & stat.S_ISUID and getattr(st, "st_uid", 1) == 0 and (tmp or in_user_dir(path)):
            score += 90
            reasons.append("Set-UID root program in a temp/user folder (privilege-escalation backdoor)")
        name = os.path.basename(path).lower()
        if re.search(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt|mp4|zip)\s*\.(exe|scr|com|bat|cmd|js|vbs|lnk|hta|app|command)$", name):
            score += 80
            reasons.append("Disguised double extension (e.g. invoice.pdf.exe)")
        if "\u202e" in name:
            score += 60
            reasons.append("Right-to-left override trick in file name")
        return score, reasons

    # -- engines ---------------------------------------------------------------------
    def _engines(self, recursive: bool):
        """(name, base command, infected return code, parser) in preference order."""
        engines = []
        if self.defender:
            engines.append(("Defender", [self.defender, "-Scan", "-ScanType", "3", "-DisableRemediation", "-File"], 2, parse_defender))
        if self.cfg["use_clamav"]:
            clam_parse = lambda out: {m.group(1): m.group(2) for m in re.finditer(r"^(.*?):\s+(\S.*?)\s+FOUND$", out, re.M)}  # noqa: E731
            if shutil.which("clamdscan") and time.time() >= self._clamd_broken_until:
                engines.append(("ClamAV", ["clamdscan", "--fdpass", "--no-summary"] +
                                (["--multiscan", "--infected"] if recursive else []), 1, clam_parse))
            if self.cfg["allow_clamscan_fallback"] and shutil.which("clamscan"):
                engines.append(("ClamAV", ["clamscan", "--no-summary"] + (["-r", "--infected"] if recursive else []), 1, clam_parse))
        if not engines and not self._warned_no_engine:
            log.warning("No antivirus engine (ClamAV/Defender) found - using heuristics and hash list only")
            self._warned_no_engine = True
        return engines

    def engine_scan(self, path: str) -> tuple[str, str] | None:
        for name, base, infected_rc, parser in self._engines(recursive=False):
            try:
                res = run(base + [path], timeout=600)
            except (subprocess.TimeoutExpired, OSError):
                continue
            if res.returncode == infected_rc:
                found = parser(res.stdout)
                return name, next(iter(found.values()), "malware")
            if res.returncode == 0:
                return None
            if base[0] == "clamdscan":
                log.warning("clamd unreachable (%s) - using clamscan for 10 min", (res.stdout + res.stderr).strip()[:160])
                self._clamd_broken_until = time.time() + 600
        return None

    def engines_tree(self, paths: list[str]) -> dict[str, str]:
        found: dict[str, str] = {}
        existing = [p for p in paths if os.path.exists(p)]
        if not existing:
            return found
        done = set()
        for name, base, infected_rc, parser in self._engines(recursive=True):
            if name in done:
                continue
            try:
                if name == "Defender":  # MpCmdRun takes one path at a time
                    for root in existing:
                        res = run(base + [root], timeout=6 * 3600)
                        found.update({p: f"Defender: {s}" for p, s in parser(res.stdout).items()})
                    done.add(name)
                    continue
                res = run(base + existing, timeout=6 * 3600)
            except (subprocess.TimeoutExpired, OSError):
                continue
            found.update({p: f"{name}: {s}" for p, s in parser(res.stdout).items()})
            if res.returncode in (0, infected_rc):
                done.add(name)
        return found

    def scan_tree(self, paths: list[str], exclude_rx, use_engines: bool = True, progress=None) -> tuple[list[dict], int]:
        paths = expand(paths)
        hits = self.engines_tree(paths) if use_engines else {}
        hits_n = {npath(p): v for p, v in hits.items()}
        results, checked, seen = [], 0, set()
        max_bytes = self.cfg["max_file_mb"] * 1024 * 1024

        def consider(path: str, st: os.stat_result) -> None:
            nonlocal checked
            np_ = npath(path)
            ext = os.path.splitext(path)[1].lower()
            if not (st.st_mode & 0o111 or ext in SCRIPT_EXTS or ext in DOC_EXTS or np_ in hits_n or in_temp(path)):
                return
            seen.add(np_)
            verdict = self.scan(path, use_engines=False)
            if np_ in hits_n:
                verdict["engine"] = hits_n[np_]
                verdict["score"] += 100
                verdict["reasons"].insert(0, hits_n[np_])
                self.classify(verdict)
            checked += 1
            if progress and checked % 500 == 0:
                progress(checked)
            if verdict["verdict"] in ("malicious", "suspicious"):
                results.append(verdict)

        for root in paths:
            if os.path.isfile(root):
                with contextlib.suppress(OSError):
                    consider(root, os.stat(root))
                continue
            for dirpath, dirnames, filenames in os.walk(root):
                nd = npath(dirpath) + "/"
                if nd.startswith(("/proc/", "/sys/", "/run/", "/dev/")) and not nd.startswith("/dev/shm/"):
                    dirnames[:] = []
                    continue
                if (exclude_rx and exclude_rx.search(nd)) or self.skip(nd):
                    dirnames[:] = []
                    continue
                for fname in filenames:
                    path = os.path.join(dirpath, fname)
                    if exclude_rx and exclude_rx.search(npath(path)) and npath(path) not in hits_n:
                        continue
                    try:
                        st = os.lstat(path)
                    except OSError:
                        continue
                    if stat.S_ISREG(st.st_mode) and 0 < st.st_size <= max_bytes:
                        consider(path, st)
        for path, sig in hits.items():  # engine hits outside the walked set
            if npath(path) not in seen and os.path.isfile(path):
                verdict = {"path": path, "verdict": "malicious", "score": 100, "engine": sig,
                           "reasons": [sig], "sha256": None}
                with contextlib.suppress(OSError):
                    verdict["sha256"] = sha256_file(path)
                results.append(verdict)
        return results, checked


# --------------------------------------------------------------------------------------
# Shared helpers for the extended layers
# --------------------------------------------------------------------------------------
def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def read_text_any(data: bytes) -> str:
    """Text view of bytes that also exposes UTF-16 strings (Windows shortcuts, task XML, binaries)."""
    return data.decode("utf-8", "ignore") + "\n" + data.decode("utf-16-le", "ignore")


def run_powershell(script: str, timeout: float = 120) -> str:
    exe = shutil.which("powershell") or shutil.which("pwsh")
    if not exe:
        return ""
    try:
        return run([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                   timeout=timeout).stdout
    except (subprocess.TimeoutExpired, OSError):
        return ""


class TailFollower:
    """Follows growing log files across rotation, on every OS, without external tools."""

    def __init__(self, patterns):
        self.patterns = list(patterns)
        self.pos: dict[str, tuple] = {}

    def files(self) -> list[str]:
        out, now = [], time.time()
        for pat in self.patterns:
            if has_glob(pat):
                for m in expand([pat]):
                    with contextlib.suppress(OSError):
                        if os.path.isfile(m) and now - os.path.getmtime(m) < 2 * 86400:
                            out.append(m)
            elif os.path.isfile(os.path.expanduser(pat)):
                out.append(os.path.expanduser(pat))
        return out

    def read_new(self) -> list[tuple[str, str]]:
        lines = []
        for path in self.files():
            try:
                st = os.stat(path)
            except OSError:
                continue
            ident = (st.st_ino, st.st_dev)
            prev = self.pos.get(path)
            if prev is None:  # start at the end: only new events matter
                self.pos[path] = (ident, st.st_size)
                continue
            old_ident, off = prev
            if old_ident != ident or st.st_size < off:
                off = 0  # rotated or truncated
            if st.st_size == off:
                continue
            try:
                with open(path, "rb") as fh:
                    fh.seek(off)
                    data = fh.read(min(st.st_size - off, 8 * 1024 * 1024))
            except OSError:
                continue
            cut = data.rfind(b"\n")
            if cut < 0:
                continue
            self.pos[path] = (ident, off + cut + 1)
            enc = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8"
            lines.extend((path, line) for line in data[:cut].decode(enc, "replace").splitlines())
        return lines


# --------------------------------------------------------------------------------------
# Deep file analysis: Office/PDF/RTF/LNK/HTML/SVG/ISO/archives/Android apps/packed programs
# --------------------------------------------------------------------------------------
DOC_EXTS = {".pdf", ".doc", ".docx", ".docm", ".dot", ".dotm", ".xls", ".xlsx", ".xlsm", ".xlsb", ".ppt", ".pptx",
            ".pptm", ".rtf", ".zip", ".7z", ".rar", ".html", ".htm", ".shtml", ".svg", ".iso", ".img", ".vhd",
            ".vhdx", ".lnk", ".apk", ".xapk", ".one", ".hta", ".xll"}
ARCHIVE_RISKY_EXTS = {".exe", ".scr", ".com", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".lnk",
                      ".ps1", ".msi", ".dll", ".jar", ".apk", ".sh", ".elf", ".bin", ".run", ".appimage", ".iso",
                      ".img", ".vhd", ".vhdx", ".one", ".cpl", ".html", ".htm", ".svg", ".pdf", ".docm", ".xlsm",
                      ".command", ".pkg", ".dmg", ".py", ".pl", ".php", ".xll"}
CRACK_RX = re.compile(r"\b(crack|keygen|activator|kmspico|kms_?auto|patcher|cheat|aimbot|wallhack|robux|"
                      r"generator|unlocker|hacked|loader|injector|spoofer)\b", re.I)
# Compiled shared libraries / language extension modules are build artifacts, not pirated apps;
# never run the "cracked software" name heuristic on them (e.g. numpy's _generator.so). (DEF: false positives)
LIBRARY_RX = re.compile(r"(\.so(\.\d+)*|\.dylib|\.pyd|\.cpython-\d+|\.node)$|\.cpython-", re.I)
APK_PERMS = [
    ("BIND_ACCESSIBILITY_SERVICE", 25, "use Accessibility (read your screen and tap for you)"),
    ("SYSTEM_ALERT_WINDOW", 10, "draw over other apps (fake login overlays)"),
    ("RECEIVE_SMS", 20, "read incoming SMS (steal OTP codes)"),
    ("READ_SMS", 15, "read your SMS"),
    ("SEND_SMS", 15, "send SMS (premium-SMS fraud)"),
    ("BIND_DEVICE_ADMIN", 20, "become device admin (hard to uninstall)"),
    ("REQUEST_INSTALL_PACKAGES", 10, "install other apps (dropper)"),
    ("BIND_NOTIFICATION_LISTENER_SERVICE", 15, "read all notifications"),
    ("PROCESS_OUTGOING_CALLS", 10, "intercept calls"),
    ("READ_CALL_LOG", 5, "read call history"),
    ("RECORD_AUDIO", 5, "record audio"),
    ("QUERY_ALL_PACKAGES", 5, "list your installed (banking) apps"),
]


class _FakeStat:
    st_mode = stat.S_IFREG | 0o644


def _zip_read(zf, name: str, limit: int = 5_000_000) -> bytes:
    try:
        with zf.open(name) as fh:
            return fh.read(limit)
    except Exception:  # noqa: BLE001 - encrypted/corrupt members
        return b""


def inspect_apk(zf, path: str) -> tuple[int, list[str]]:
    names = zf.namelist()
    if "AndroidManifest.xml" not in names:
        inner = next((n for n in names if n.lower().endswith(".apk")), None)  # .xapk / split bundles
        if not inner:
            return 0, []
        try:
            with zipfile.ZipFile(io.BytesIO(_zip_read(zf, inner, 200 * 1024 * 1024))) as z2:
                return inspect_apk(z2, path)
        except (zipfile.BadZipFile, ValueError):
            return 0, []
    manifest = _zip_read(zf, "AndroidManifest.xml", 4 * 1024 * 1024)
    text = manifest + manifest.decode("utf-16-le", "ignore").encode() + manifest[1:].decode("utf-16-le", "ignore").encode()
    found = [(p, w, d) for p, w, d in APK_PERMS if p.encode() in text]
    score, reasons = 0, []
    if found:
        score += min(sum(w for _, w, _ in found), 60)
        reasons.append("Android app wants to: " + "; ".join(d for _, _, d in found))
    perms = {p for p, _, _ in found}
    if "BIND_ACCESSIBILITY_SERVICE" in perms and perms & {"SYSTEM_ALERT_WINDOW", "RECEIVE_SMS", "READ_SMS", "BIND_DEVICE_ADMIN"}:
        score += 25
        reasons.append("Permission combination typical of banking trojans / spyware")
    if "classes.dex" in names:
        dex = _zip_read(zf, "classes.dex", 16 * 1024 * 1024)
        if b"DexClassLoader" in dex or b"InMemoryDexClassLoader" in dex:
            score += 10
            reasons.append("Loads hidden code at runtime")
    if any(k in npath(path) for k in ("/whatsapp", "/telegram", "/bluetooth")):
        score += 15
        reasons.append("App file arrived through a chat app / Bluetooth (common scam delivery)")
    return score, reasons


def inspect_zip(path: str, ext: str, member_check=None) -> tuple[int, list[str]]:
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError, ValueError):
        return 0, []
    score, reasons = 0, []
    with zf:
        infos = zf.infolist()[:400]
        names = [i.filename for i in infos]
        lower = [n.lower() for n in names]
        if ext in (".apk", ".xapk") or "androidmanifest.xml" in lower:
            return inspect_apk(zf, path)
        if any(n.startswith(("word/", "xl/", "ppt/")) for n in lower):
            vba = next((n for n in names if n.lower().endswith("vbaproject.bin")), None)
            if vba:
                score += 20
                reasons.append("Office document with macros")
                data = _zip_read(zf, vba)
                if re.search(rb"(?i)(autoopen|auto_open|document_open|workbook_open)", data):
                    score += 20
                    reasons.append("Macro runs automatically when opened")
                if re.search(rb"(?i)(shell|wscript|createobject|urldownloadtofile|powershell|xmlhttp|adodb\.stream)", data):
                    score += 35
                    reasons.append("Macro runs programs / downloads files")
            for n in names:
                ln = n.lower()
                if not (ln.endswith(".rels") or ln.endswith("document.xml")):
                    continue
                dl = _zip_read(zf, n, 2_000_000).lower()
                if re.search(rb"(mhtml:|ms-msdt:|search-ms:|ms-officecmd:|!x-usc:)", dl):
                    score += 80
                    reasons.append("Follina-style Office exploit (CVE-2022-30190 family)")
                if re.search(rb'type="[^"]*(attachedtemplate|oleobject|frame|subdocument)"[^>]*target="(https?:|\\\\)', dl) or \
                        re.search(rb'target="(https?:|\\\\)[^"]*"[^>]*type="[^"]*(attachedtemplate|oleobject)', dl):
                    score += 50
                    reasons.append("Loads a remote template/object when opened (template injection)")
                    if re.search(rb'target="(http://|\\\\|https?://\d+\.\d+\.\d+\.\d+)', dl):
                        score += 35
                        reasons.append("...from a plain-HTTP / raw-IP / network-share address")
                if ln.endswith("document.xml") and re.search(rb"ddeauto|instrtext[^>]*>\s*dde\b", dl):
                    score += 60
                    reasons.append("DDE command execution hidden in document")
            return score, list(dict.fromkeys(reasons))
        risky = [i for i in infos if os.path.splitext(i.filename.lower())[1] in ARCHIVE_RISKY_EXTS]
        if risky and any(i.flag_bits & 0x1 for i in infos):
            score += 30
            reasons.append("Password-protected archive hiding a program (phishing trick)")
        for info in risky[:25]:
            if info.flag_bits & 0x1 or info.file_size > 25 * 1024 * 1024:
                continue
            data = _zip_read(zf, info.filename, 4 * 1024 * 1024)
            s1, r1 = Scanner.heuristics(info.filename, data, _FakeStat())
            s2, r2 = deep_inspect(info.filename, data, _FakeStat(), member_check, nested=True)
            s3, r3 = member_check(data) if member_check else (0, [])
            if s1 + s2 + s3 >= 30:
                score += min(s1 + s2 + s3, 100)
                reasons.append(f"inside archive '{info.filename}': {', '.join(r3 + r1 + r2)[:160]}")
    return score, reasons


def deep_inspect(path: str, head: bytes, st, member_check=None, nested: bool = False) -> tuple[int, list[str]]:
    score, reasons = 0, []

    def add(points: int, why: str) -> None:
        nonlocal score
        score += points
        reasons.append(why)

    name = os.path.basename(path).lower()
    ext = os.path.splitext(name)[1]
    is_bin = head[:4] == b"\x7fELF" or head[:2] == b"MZ" or head[:4] in MACHO_MAGIC
    low = head.lower()
    if is_bin:
        if len(head) > 64 * 1024 and entropy(head[:1024 * 1024]) > 7.4:
            add(20, "Encrypted/packed program (hides its code from antivirus)")
        if CRACK_RX.search(name) and not LIBRARY_RX.search(name):
            add(25, "Cracked software / keygen / cheat (a top source of malware)")
    elif ext in SCRIPT_EXTS or head[:2] == b"#!":
        if re.search(rb"[A-Za-z0-9+/]{3000,}={0,2}", head):
            add(25, "Large hidden (base64) payload inside a script")
        if len(re.findall(rb"\\x[0-9a-fA-F]{2}", head)) > 300 or \
                len(re.findall(rb"(?i)(fromcharcode|chr\(|\[char\])", head)) > 50:
            add(25, "Heavily obfuscated script")
        if CRACK_RX.search(name):
            add(15, "Cheat/crack script")
    if head[:4] == b"PK\x03\x04" and not nested and os.path.isfile(path):
        s, r = inspect_zip(path, ext, member_check)
        score += s
        reasons += r
    if ext == ".lnk" or head[:4] == b"L\x00\x00\x00":
        keys = ("powershell", "cmd.exe", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "certutil",
                "bitsadmin", "curl", "http")
        if any(k.encode("utf-16-le") in low or k.encode() in low for k in keys):
            add(50, "Shortcut file runs a command / downloads (malicious .lnk)")
            if any(k.encode("utf-16-le") in low or k.encode() in low
                   for k in ("http", "-w hidden", "-windowstyle hidden", "-enc", "iwr ", "downloadstring", "frombase64")):
                add(35, "...hidden window / download / encoded command")
        if len(head) > 100 * 1024:
            add(20, "Shortcut file with a payload stuffed inside")
    if head[:5] == b"%PDF-":
        js = re.search(rb"/(JavaScript|JS)\b", head)
        if js:
            add(25, "PDF contains JavaScript")
            if re.search(rb"/(OpenAction|AA)\b", head):
                add(20, "PDF runs script automatically when opened")
        if re.search(rb"/Launch\b", head):
            add(50, "PDF tries to launch a program")
        if re.search(rb"/EmbeddedFile", head) and re.search(rb"(?i)\.(exe|scr|js|vbs|bat|cmd|ps1|hta|lnk)\b", head):
            add(40, "PDF hides a program inside")
        if re.search(rb"/(RichMedia|XFA)\b", head):
            add(10, "PDF uses risky features (Flash/XFA)")
    if ext in (".html", ".htm", ".shtml", ".xhtml", ".svg", ".hta") or \
            low.lstrip()[:15].startswith((b"<!doctype html", b"<html", b"<svg")):
        if re.search(rb"createobjecturl|mssaveoropenblob|mssaveblob", low) and re.search(rb"atob\(|base64|uint8array", low) \
                and re.search(rb"\.click\(\)|download\s*=", low):
            add(80, "HTML smuggling (secretly drops a file when opened)")
        if re.search(rb"type\s*=\s*['\"]?password", low) and \
                re.search(rb"(action\s*=\s*['\"]?https?://|fetch\(|xmlhttprequest|\$\.post|sendbeacon|api\.telegram\.org)", low):
            add(45, "Saved web page asking for your password and sending it online (phishing)")
        if ext == ".svg" and re.search(rb"<script|javascript:|\bonload\s*=", low):
            add(40, "SVG image with hidden script (phishing trick)")
    if ext in (".iso", ".img", ".vhd", ".vhdx"):
        add(15, "Disk image (used to slip programs past download warnings)")
        if re.search(rb"\.(LNK|EXE|SCR|BAT|CMD|JS|VBS|HTA|MSI|DLL);1", head):
            add(30, "Disk image contains a shortcut/program")
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":  # legacy Office / OLE
        if b"_VBA_PROJECT" in head or b"\x00V\x00B\x00A" in head:
            add(20, "Office document with macros")
            if re.search(rb"(?i)(autoopen|auto_open|document_open|workbook_open)", head):
                add(20, "Macro runs automatically when opened")
            if re.search(rb"(?i)(shell|wscript|createobject|urldownloadtofile|powershell|xmlhttp)", head):
                add(25, "Macro runs programs / downloads files")
        if re.search(rb"(?i)equation\.3|eqnedt32", head):
            add(50, "Equation Editor exploit object (CVE-2017-11882)")
    if head[:5] == b"{\\rtf" and re.search(rb"(?i)\\objupdate|\\objautlink", head):
        add(40, "RTF with an auto-updating embedded object")
    if head[:5] == b"{\\rtf" and re.search(rb"(?i)equation\.3|eqnedt32|ole2link", head):
        add(45, "RTF carrying an Equation Editor / OLE2Link exploit object")
    return score, reasons


# --------------------------------------------------------------------------------------
# Protection the AI wrote for itself after studying captured malware
# --------------------------------------------------------------------------------------
class LearnedStore:
    def __init__(self, state_dir: str):
        self.path = Path(state_dir) / "learned_rules.json"
        self.lock = threading.Lock()
        self._mtime = None
        self.data = {"hashes": {}, "rules": [], "indicators": []}
        self._rules: list[tuple[dict, list[tuple[bytes, bytes]]]] = []
        self._indicators: list[str] = []
        self.reload()

    def reload(self) -> None:
        try:
            mtime = self.path.stat().st_mtime
        except OSError:
            return
        if mtime == self._mtime:
            return
        data = read_json(self.path)
        if isinstance(data, dict):
            self.data = {"hashes": data.get("hashes", {}), "rules": data.get("rules", []),
                         "indicators": data.get("indicators", [])}
            self._rules = [(r, [(s.encode(), s.encode("utf-16-le")) for s in r["strings"]]) for r in self.data["rules"]]
            self._indicators = [i["value"].lower() for i in self.data["indicators"] if len(i.get("value", "")) >= 7]
        self._mtime = mtime

    def match_bytes(self, data: bytes) -> list[str]:
        self.reload()
        hits = []
        for rule, strings in self._rules:
            if sum(1 for a, w in strings if a in data or w in data) >= rule["min"]:
                hits.append(rule["name"])
        return hits

    def match_text(self, text: str) -> str | None:
        self.reload()
        t = text.lower()
        return next((i for i in self._indicators if i in t), None)

    def known_hash(self, sha: str | None) -> str | None:
        self.reload()
        return self.data["hashes"].get(sha) if sha else None

    def learn(self, sha: str, name: str, rule: dict | None, indicators: list[dict]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.lock, file_lock(self.path.with_suffix(".lock")):
            data = read_json(self.path, {}) or {}
            data.setdefault("hashes", {})[sha] = name
            if rule:
                data.setdefault("rules", [])
                if not any(r.get("source") == sha for r in data["rules"]):
                    data["rules"].append({**rule, "name": name, "source": sha, "created": time.strftime("%Y-%m-%d %H:%M")})
            have = {i["value"] for i in data.setdefault("indicators", [])}
            data["indicators"] += [i for i in indicators if i["value"] not in have]
            atomic_write_json(self.path, data)
        self._mtime = None
        self.reload()


# --------------------------------------------------------------------------------------
# Quarantine
# --------------------------------------------------------------------------------------

QMAGIC = b"MAHORAGAQ1\n"


def _xor(data: bytes) -> bytes:
    """Defang samples in the vault so they can never run or be opened by accident."""
    if not data:
        return data
    n = len(data)
    return (int.from_bytes(data, "little") ^ int.from_bytes(b"\xa5" * n, "little")).to_bytes(n, "little")


def secure_delete(path: str) -> None:
    """Overwrite a file with zeros before deleting it (best effort - SSDs may keep old blocks)."""
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)
    try:
        size = os.path.getsize(path)
        with open(path, "r+b") as fh:
            zero = b"\0" * (1 << 20)
            left = size
            while left > 0:
                fh.write(zero[:min(left, len(zero))])
                left -= len(zero)
            fh.flush()
            with contextlib.suppress(OSError):
                os.fsync(fh.fileno())
    except OSError:
        pass
    os.remove(path)


class Quarantine:
    """The isolated vault: samples are stored defanged (XOR-scrambled, no execute rights),
    the original is wiped, and after analysis + retention the sample is destroyed for good."""

    def __init__(self, state_dir: str):
        self.dir = Path(state_dir) / "quarantine"
        self.dir.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self.dir, 0o700)
        self.index_path = self.dir / "index.json"

    @contextlib.contextmanager
    def _locked(self):
        with file_lock(self.dir / ".lock"):
            index = read_json(self.index_path, {}) or {}
            yield index

    def add(self, path: str, reasons: list[str], sha: str | None = None, allow_system: bool = False) -> str:
        if is_own_path(path):
            raise PermissionError(f"refusing to quarantine Mahoraga's own file {path}")
        if is_system_path(path) and not allow_system:
            raise PermissionError(f"refusing to quarantine system file {path}")
        with self._locked() as index:
            st = os.lstat(path)
            qid = time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
            dest = self.dir / f"{qid}.quarantined"
            digest = hashlib.sha256()
            with open(path, "rb") as src, open(dest, "wb") as out:
                out.write(QMAGIC)
                for chunk in iter(lambda: src.read(1 << 20), b""):
                    digest.update(chunk)
                    out.write(_xor(chunk))
            with contextlib.suppress(OSError):
                os.chmod(dest, 0o400)
            with contextlib.suppress(OSError, AttributeError):
                os.chown(dest, 0, 0)
            secure_delete(path)
            index[qid] = {"original_path": path, "mode": stat.S_IMODE(st.st_mode),
                          "uid": getattr(st, "st_uid", 0), "gid": getattr(st, "st_gid", 0),
                          "size": st.st_size, "sha256": sha or digest.hexdigest(), "reasons": reasons,
                          "time": time.strftime("%Y-%m-%d %H:%M:%S"), "stored_at": time.time(),
                          "defanged": True, "analysed": False, "purged": False}
            atomic_write_json(self.index_path, index)
        return qid

    def list(self) -> dict:
        with self._locked() as index:
            return index

    def sample_bytes(self, qid: str, limit: int = 64 * 1024 * 1024) -> bytes:
        item = self.list().get(qid)
        if not item or item.get("purged"):
            raise KeyError(qid)
        with open(self.dir / f"{qid}.quarantined", "rb") as fh:
            data = fh.read(limit + len(QMAGIC))
        if item.get("defanged") and data.startswith(QMAGIC):
            return _xor(data[len(QMAGIC):])
        return data

    def update(self, qid: str, **fields) -> None:
        with self._locked() as index:
            if qid in index:
                index[qid].update(fields)
                atomic_write_json(self.index_path, index)

    def restore(self, qid: str) -> str:
        with self._locked() as index:
            item = index.get(qid)
            if not item or item.get("purged"):
                raise KeyError(f"{qid} (unknown or already destroyed)")
            dest = item["original_path"]
            if os.path.exists(dest):
                raise FileExistsError(dest)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            src = self.dir / f"{qid}.quarantined"
            with open(src, "rb") as fh:
                data = fh.read()
            if item.get("defanged") and data.startswith(QMAGIC):
                data = _xor(data[len(QMAGIC):])
            with open(dest, "wb") as out:
                out.write(data)
            with contextlib.suppress(OSError):
                os.chmod(dest, item["mode"])
            with contextlib.suppress(OSError, AttributeError):
                os.chown(dest, item["uid"], item["gid"])
            secure_delete(str(src))
            del index[qid]
            atomic_write_json(self.index_path, index)
            return dest

    def _destroy(self, index: dict, qid: str) -> None:
        with contextlib.suppress(FileNotFoundError):
            secure_delete(str(self.dir / f"{qid}.quarantined"))
        index[qid]["purged"] = True
        index[qid]["purged_at"] = time.strftime("%Y-%m-%d %H:%M:%S")

    def delete(self, qid: str) -> None:
        with self._locked() as index:
            if qid not in index:
                raise KeyError(qid)
            self._destroy(index, qid)
            atomic_write_json(self.index_path, index)

    def purge(self, keep_days: float) -> int:
        """Permanently destroy analysed samples older than keep_days (their learned protection stays)."""
        cutoff, n = time.time() - keep_days * 86400, 0
        with self._locked() as index:
            for qid, item in index.items():
                if not item.get("purged") and item.get("analysed") and item.get("stored_at", 0) <= cutoff:
                    self._destroy(index, qid)
                    n += 1
            if n:
                atomic_write_json(self.index_path, index)
        return n


# --------------------------------------------------------------------------------------
# AI behaviour model
# --------------------------------------------------------------------------------------
class AnomalyModel:
    """Learns this machine's normal process behaviour with an IsolationForest."""

    FEATURES = ["cpu", "memory", "threads", "open files/handles", "connections", "listening sockets",
                "distinct remote hosts", "runs from temp", "runs from a user folder", "runs as root/SYSTEM",
                "process age", "command length", "child processes", "stdin/stdout is a network socket"]
    # IsolationForest can't split on a yes/no trait that never varied during training,
    # so a rare trait is scored separately as an extra penalty
    TRAITS = [7, 8, 13]
    RARE_TRAIT_FREQ = 0.005
    RARE_TRAIT_PENALTY = 0.15

    def __init__(self, cfg: dict):
        self.cfg = cfg["ai"]
        self.enabled = bool(self.cfg["enabled"]) and HAVE_ML and psutil is not None
        self.dir = Path(cfg["state_dir"])
        self.meta_path = self.dir / "ai_meta.json"
        self.model_path = self.dir / "ai_model.joblib"
        self.samples_path = self.dir / "ai_samples.npy"
        self.trust_path = self.dir / "trusted_exes.txt"
        self.lock = threading.Lock()
        self.model = None
        self.samples: list[list[float]] = []
        self.seen_total = 0
        self.seen_exes: set[str] = set()
        self.trusted: set[str] = set()
        self._trust_mtime = 0.0
        self._known_cache = (-1, set())
        self.meta = {"learning_started": time.time(), "trained_at": None, "known_exes": [],
                     "mean": None, "std": None, "n_train": 0}
        if self.enabled:
            self.load()

    def load(self) -> None:
        meta = read_json(self.meta_path)
        if meta:
            self.meta.update(meta)
        if self.model_path.exists():
            try:
                self.model = joblib.load(self.model_path)
            except Exception as exc:  # noqa: BLE001
                log.warning("AI model could not be loaded (%s) - relearning", exc)
        if self.samples_path.exists():
            with contextlib.suppress(Exception):
                self.samples = np.load(self.samples_path).tolist()
        self.seen_total = len(self.samples)

    def save(self) -> None:
        if not self.enabled:
            return
        with self.lock:
            atomic_write_json(self.meta_path, self.meta)
            if self.samples:
                tmp = self.dir / "ai_samples.tmp.npy"
                np.save(tmp, np.asarray(self.samples, dtype=np.float32))
                os.replace(tmp, self.samples_path)

    @property
    def trained(self) -> bool:
        return self.model is not None

    def progress(self) -> float:
        hours = (time.time() - self.meta["learning_started"]) / 3600
        return min(1.0, hours / max(self.cfg["learning_hours"], 0.01),
                   len(self.samples) / max(self.cfg["min_samples"], 1))

    def is_known(self, exe: str) -> bool:
        try:
            mtime = self.trust_path.stat().st_mtime
            if mtime != self._trust_mtime:
                self._trust_mtime = mtime
                self.trusted = {npath(l.strip()) for l in self.trust_path.read_text(encoding="utf-8").splitlines() if l.strip()}
        except OSError:
            pass
        if self._known_cache[0] != len(self.meta["known_exes"]):
            self._known_cache = (len(self.meta["known_exes"]), set(self.meta["known_exes"]))
        return npath(exe) in self.trusted or exe in self._known_cache[1]

    def observe(self, rows: list[list[float]], exes) -> None:
        if not self.enabled:
            return
        limit = self.cfg["max_samples"]
        with self.lock:
            for row in rows:
                self.seen_total += 1
                if len(self.samples) < limit:
                    self.samples.append(row)
                else:
                    j = random.randrange(self.seen_total)
                    if j < limit:
                        self.samples[j] = row
            self.seen_exes.update(e for e in exes if e)

    def ready_to_train(self) -> bool:
        if not self.enabled or len(self.samples) < self.cfg["min_samples"]:
            return False
        if self.trained:
            return time.time() - (self.meta["trained_at"] or 0) > self.cfg["retrain_days"] * 86400
        return time.time() - self.meta["learning_started"] >= self.cfg["learning_hours"] * 3600

    def train(self, flagged: set[str] | None = None) -> int:
        if not self.enabled:
            raise RuntimeError("AI disabled or scikit-learn/psutil missing")
        with self.lock:
            if len(self.samples) < 50:
                raise RuntimeError(f"only {len(self.samples)} samples collected - let it learn longer")
            X = np.asarray(self.samples, dtype=float)
            model = IsolationForest(n_estimators=200, contamination=self.cfg["contamination"],
                                    random_state=42, n_jobs=1).fit(X)
            self.model = model
            self.meta["trained_at"] = time.time()
            self.meta["n_train"] = len(X)
            self.meta["mean"] = X.mean(axis=0).tolist()
            self.meta["std"] = X.std(axis=0).tolist()
            self.meta["trait_freq"] = {str(i): float(X[:, i].mean()) for i in self.TRAITS}
            self.meta["known_exes"] = sorted(set(self.meta["known_exes"]) | (self.seen_exes - (flagged or set())))
            self.seen_exes.clear()
            self.seen_total = len(self.samples)
            joblib.dump(model, self.model_path)
        self.save()
        return len(X)

    def rare_traits(self, row: list[float]) -> list[int]:
        freq = self.meta.get("trait_freq") or {}
        return [i for i in self.TRAITS if row[i] >= 0.5 and freq.get(str(i), 0.0) < self.RARE_TRAIT_FREQ]

    def score(self, rows: list[list[float]]):
        with self.lock:
            base = self.model.decision_function(np.asarray(rows, dtype=float))
        return [b - self.RARE_TRAIT_PENALTY * len(self.rare_traits(r)) for b, r in zip(base, rows)]

    def explain(self, row: list[float]) -> str:
        mean, std = self.meta.get("mean"), self.meta.get("std")
        if not mean:
            return ""
        rare_idx = set(self.rare_traits(row))
        rare = [f"rare on this machine: {self.FEATURES[i]}" for i in sorted(rare_idx)]
        parts = sorted(((abs((v - mean[i]) / max(std[i], 0.05)), i, (v - mean[i]) / max(std[i], 0.05))
                        for i, v in enumerate(row)), reverse=True)
        unusual = [f"{self.FEATURES[i]} unusually {'high' if z > 0 else 'low'}"
                   for _, i, z in parts if abs(z) >= 2 and i not in rare_idx][:3]
        return "; ".join(rare + unusual) or "unusual combination of traits"


# --------------------------------------------------------------------------------------
# File guard
# --------------------------------------------------------------------------------------
class _FsHandler(FileSystemEventHandler):
    def __init__(self, guard: "FileGuard"):
        super().__init__()
        self.guard = guard

    def on_created(self, event):
        if not event.is_directory:
            self.guard.submit(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.guard.submit(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.guard.submit(event.dest_path)

    def on_closed(self, event):
        if not event.is_directory:
            self.guard.submit(event.src_path)


def compile_exclude(patterns) -> re.Pattern | None:
    return re.compile("|".join(patterns), re.I if PLATFORM in ("windows", "macos") else 0) if patterns else None


class FileGuard:
    def __init__(self, g: "Guardian"):
        self.g = g
        self.cfg = g.cfg["files"]
        self.exclude_rx = compile_exclude(self.cfg["exclude"])
        self.pending: dict[str, float] = {}
        self.lock = threading.Lock()
        self.cache: dict[tuple, bool] = {}
        self.observer = None
        self.watched: list[str] = []

    def start(self) -> None:
        if Observer is None:
            log.error("watchdog not installed - real-time file protection disabled")
            return
        self.observer = PollingObserver(timeout=3) if self.cfg.get("polling") else Observer()
        handler = _FsHandler(self)
        for path in expand(self.cfg["watch"]):
            if os.path.isdir(path):
                try:
                    self.observer.schedule(handler, path, recursive=self.cfg["recursive"])
                    self.watched.append(path)
                except OSError as exc:
                    log.warning("cannot watch %s: %s", path, exc)
        self.observer.daemon = True
        self.observer.start()
        threading.Thread(target=self._worker, name="file-guard", daemon=True).start()
        log.info("File guard watching: %s", ", ".join(self.watched) or "nothing")

    def stop(self) -> None:
        if self.observer:
            self.observer.stop()

    def submit(self, path) -> None:
        if isinstance(path, bytes):
            path = os.fsdecode(path)
        if self.exclude_rx and self.exclude_rx.search(npath(path)):
            return
        if self.g.scanner.skip(path):
            return
        with self.lock:
            self.pending[path] = time.time()

    def _worker(self) -> None:
        settle = self.cfg["settle_seconds"]
        while not self.g.stopping.is_set():
            self.g.stopping.wait(0.5)
            now = time.time()
            with self.lock:
                ready = [p for p, t in self.pending.items() if now - t >= settle]
                for p in ready:
                    del self.pending[p]
            for path in ready:
                try:
                    self.handle(path)
                except Exception:  # noqa: BLE001
                    log.exception("file guard error on %s", path)

    def handle(self, path: str) -> None:
        try:
            st = os.lstat(path)
        except OSError:
            return
        if not stat.S_ISREG(st.st_mode) or st.st_size == 0:
            return
        key = (path, st.st_mtime_ns, st.st_size)
        if key in self.cache:
            return
        if len(self.cache) > 20000:
            self.cache.clear()
        self.cache[key] = True
        verdict = self.g.scanner.scan(path, use_engines=self.cfg.get("realtime_clamav", True))
        self.g.stats["files_scanned"] += 1
        self.g.respond_to_file(verdict, source="real-time")


# --------------------------------------------------------------------------------------
# Process guard
# --------------------------------------------------------------------------------------

# (regex on the command line, severity, title, kill?, only for these process names)
CMDLINE_RULES = [(re.compile(rx, re.I), sev, title, kill, names) for rx, sev, title, kill, names in [
    # ransomware / destruction
    (r"vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup)|"
     r"bcdedit(\.exe)?\s+/set\s+\S+\s+recoveryenabled\s+no|vssadmin(\.exe)?\s+resize\s+shadowstorage", "critical",
     "Ransomware behaviour: deleting backups/recovery", True, None),
    (r"cipher(\.exe)?\s+/w:|dd\s+if=/dev/(zero|urandom)\s+of=/dev/(sd|nvme|vd|hd|mmcblk)|\bshred\s.{0,40}/dev/(sd|nvme)",
     "critical", "Wiper behaviour: destroying disk contents", True, None),
    # PowerShell / Windows living-off-the-land
    (r"\s-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{60,}", "high", "Hidden (encoded) PowerShell command", False, POWERSHELL),
    (r"(iex|invoke-expression)\b.{0,120}(downloadstring|invoke-webrequest|\biwr\b|net\.webclient)|"
     r"(downloadstring|net\.webclient).{0,160}\|\s*(iex|invoke-expression)", "critical", "PowerShell download-and-run", True, None),
    (r"(-w(indowstyle)?\s+hid(den)?|-nop\b).{0,200}(downloadfile|start-bitstransfer|invoke-webrequest|\biwr\b)",
     "critical", "Hidden PowerShell downloading code", True, POWERSHELL),
    (r"amsiutils|amsiinitfailed|amsiscanbuffer", "critical", "AMSI bypass (switching off script scanning)", True, None),
    (r"net\.sockets\.tcpclient", "critical", "PowerShell reverse shell", True, POWERSHELL),
    (r"set-mppreference\s.{0,80}-disable(realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning)|"
     r"add-mppreference\s.{0,40}-exclusion(path|process|extension)", "critical", "Attempt to disable Microsoft Defender", True, None),
    (r"certutil(\.exe)?\s.{0,40}-urlcache.{0,40}\s-f\s", "high", "certutil abused to download a file", True, None),
    (r"bitsadmin(\.exe)?\s+/transfer", "high", "BITS abused to download a file", True, None),
    (r"mshta(\.exe)?\s+['\"]?(https?:|javascript:|vbscript:)", "critical", "mshta running remote script", True, None),
    (r"regsvr32(\.exe)?\s.{0,60}/i:\s*https?:", "critical", "regsvr32 'Squiblydoo' attack", True, None),
    (r"rundll32(\.exe)?\s.{0,40}javascript:|msiexec(\.exe)?\s.{0,60}https?://|wmic(\.exe)?\s.{0,40}process\s+call\s+create",
     "critical", "Living-off-the-land execution trick", True, None),
    (r"wevtutil(\.exe)?\s+cl\s|clear-eventlog|fsutil(\.exe)?\s+usn\s+deletejournal|auditpol(\.exe)?\s+/clear",
     "critical", "Security logs being wiped (covering tracks)", True, None),
    (r"\bsc(\.exe)?\s+(stop|config|delete)\s+(windefend|sense|wscsvc|eventlog|mpssvc)|netsh(\.exe)?\s+advfirewall\s+set\s+\w+\s+state\s+off",
     "critical", "Windows security services being switched off", True, None),
    (r"schtasks(\.exe)?\s+/create.{0,250}(powershell|mshta|wscript|cmd(\.exe)?\s*/c|https?:|\\appdata\\|\\temp\\|\\users\\public)",
     "high", "Scheduled-task persistence (scheduled task abuse)", False, None),
    (r"\bsc(\.exe)?\s+create\s.{0,200}binpath=.{0,120}(\\temp\\|\\appdata\\|\\users\\public|powershell|cmd)",
     "high", "Suspicious Windows service being created (service abuse)", False, None),
    # credential theft
    (r"sekurlsa|mimikatz|lsadump::|kerberos::(golden|ptt|list)|invoke-mimikatz|privilege::debug", "critical",
     "Credential theft tool (Mimikatz / golden ticket / pass-the-ticket)", True, None),
    (r"procdump(64)?(\.exe)?\s.{0,60}lsass|comsvcs(\.dll)?\W{0,4}(minidump|#24)|rundll32.{0,80}comsvcs.{0,60}minidump",
     "critical", "Dumping LSASS memory (password theft)", True, None),
    (r"reg(\.exe)?\s+save\s+hklm\\(sam|security|system)\b|ntdsutil.{0,60}(ifm|create full)|copy\s.{0,100}ntds\.dit",
     "critical", "Copying the Windows password database", True, None),
    (r"invoke-kerberoast|rubeus(\.exe)?\s+(kerberoast|asreproast|asktgt|ptt|golden|silver)", "critical",
     "Kerberos ticket attack (Kerberoasting / AS-REP roasting / golden-silver ticket)", True, None),
    (r"lazagne|mimipenguin|\bpypykatz\b|secretsdump|hashdump|\bunshadow\b", "critical", "Password-dumping tool", True, None),
    (r"\bhashcat\s|\bjohn\s.{0,40}(--wordlist|shadow)|\bhydra\s.{0,80}(ssh|rdp|ftp|smb)://", "high",
     "Password cracking / brute-force tool running", False, None),
    # lateral movement / discovery / exfiltration / accounts
    (r"psexec(64|svc)?(\.exe)?\s+\\\\|wmic(\.exe)?\s.{0,20}/node:|invoke-command\s.{0,80}-computername|enter-pssession|winrs(\.exe)?\s+-r:",
     "high", "Lateral movement to another computer", False, None),
    (r"whoami\s+/(all|priv)|net\s+group\s+\"?domain admins|nltest\s+/(dclist|domain_trusts)|adfind|bloodhound|sharphound",
     "medium", "Attacker-style discovery commands", False, None),
    (r"rclone(\.exe)?\s+(copy|sync)\s.{0,200}:|mega-put|megacmd|curl\s.{0,80}(-T|--upload-file)\s|transfer\.sh",
     "medium", "Possible data exfiltration (bulk upload)", False, None),
    (r"\bnet1?(\.exe)?\s+user\s.{0,60}/add|\buseradd\s|\badduser\s|dscl\s+\.\s+-create\s+/users/", "high",
     "New user account being created", False, None),
    (r"\bnet1?(\.exe)?\s+localgroup\s+(administrators|\"remote desktop users\")\s.{0,60}/add|usermod\s+-a?G\s+(sudo|wheel|admin)",
     "high", "User being given admin rights", False, None),
    # Linux / macOS
    (r"display dialog.{0,300}hidden answer", "critical", "Fake password prompt (macOS stealer)", True, {"osascript"}),
    (r"security\s+(dump-keychain|find-generic-password\s.{0,80}-w)", "high", "Program reading Keychain passwords", False, None),
    (r"xattr\s+-\w*[dc]\w*\s.{0,40}com\.apple\.quarantine", "medium", "Gatekeeper quarantine flag removed", False, None),
    (r"bash\s+-i\s*>&\s*/dev/tcp/", "critical", "Bash reverse shell", True, None),
    (r"\bnc(at)?\s.{0,20}-l.{0,20}-e\s|socat\s+tcp-listen.{0,80}exec:", "critical", "Bind-shell backdoor", True, None),
    (r"(wget|curl)\s.{0,150}-o\s*/(tmp|dev/shm|var/tmp)/\S+\s*(&&|;)\s*chmod\s+\+?[0-7]*x", "critical",
     "Dropper: downloads a program into a temp folder and runs it", True, None),
    (r"(curl|wget)\s[^|]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b", "medium", "Downloads and runs a script", False, None),
    (r"echo\s.{0,80}>\s*/proc/sys/kernel/(modprobe|core_pattern)|insmod\s+/(tmp|dev/shm|var/tmp)|modprobe\s.{0,40}/(tmp|dev/shm)",
     "critical", "Kernel module / rootkit loading from a temp folder", True, None),
    (r"nsenter\s.{0,20}(-t|--target)\s*1\b|docker\s+run\s.{0,160}(-v\s+/:/|--privileged|--pid=host)|chroot\s+/host\b",
     "high", "Container escape / host takeover technique", False, None),
    (r"iptables\s+-F|ufw\s+disable|setenforce\s+0|systemctl\s+(stop|disable|mask)\s+(mahoraga|auditd|apparmor|firewalld|ufw)",
     "high", "Security protection being switched off", False, None),
    (r"crontab\s.{0,60}(curl|wget|/dev/tcp|base64)|@reboot.{0,120}(curl|wget|/tmp/)", "high", "Cron persistence that downloads code", False, None),
    (r"(certutil(\.exe)?\s.{0,20}-decode|base64\s+(-d|--decode)\s.{0,60}>\s*/(tmp|dev/shm))", "medium", "Decoding a hidden payload to disk", False, None),
]]
BROWSERS = {"chrome", "msedge", "firefox", "brave", "opera", "iexplore", "vivaldi", "safari", "chromium", "msedgewebview2"}
SCRIPT_HOSTS = {"wscript", "cscript", "mshta"}
BROWSER_BAD_CHILDREN = {"powershell", "pwsh", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "certutil",
                        "bitsadmin", "msbuild", "installutil"}
ESCALATION_PARENTS = {"sudo", "sudo-rs", "su", "doas", "pkexec", "run0", "login", "sshd", "sshd-session", "polkitd",
                      "gdm-session-worker", "lightdm", "sddm-helper", "sddm", "gdm", "xdm", "lxdm", "systemd", "init",
                      "cron", "crond", "atd", "launchd", "authorizationhost", "security_authtrampoline", "sudoedit",
                      "xorg.wrap", "fusermount", "fusermount3", "newgrp", "sg", "passwd", "chsh", "chfn", "mount",
                      "umount", "ksu", "userhelper", "consolehelper", "snap-confine", "bwrap", "firejail", "kdesu",
                      "gksu", "flatpak-bwrap", "unix_chkpwd", "polkit-agent-helper-1"}
# setuid-root helpers shipped by the OS/desktop: effective-uid 0 is by design, not an exploit.
SETUID_TOLERATED = {"xorg", "xorg.bin", "x", "fusermount", "fusermount3", "fusermount-glusterfs",
                    "mount", "umount", "ping", "ping6", "ssh-keysign", "dbus-daemon-launch-helper",
                    "gpasswd", "chage", "expiry", "write", "wall", "crontab", "at", "pmount",
                    "vmware-user-suid-wrapper", "spice-client-glib-usb-acl-helper", "ntfs-3g",
                    "xdg-desktop-portal", "xdg-document-portal", "xdg-permission-store",
                    "polkit-agent-helper-1", "pkexec", "sudo", "sudo-rs", "su", "doas", "pkttyagent"}
DEBUGGERS = {"gdb", "gdbserver", "strace", "ltrace", "lldb", "lldb-server", "perf", "valgrind", "rr", "dlv", "bpftrace",
             "uftrace", "code", "codium", "proot", "crashpad_handler", "chrome_crashpad_handler", "minidump-2-core",
             "apport", "systemd-coredump", "drkonqi"}
SAFE_PRELOADS = ("gameoverlayrenderer", "libmangohud", "libvkbasalt", "libstrangle", "libgamemode", "libjemalloc",
                 "libtcmalloc", "libgtk3-nocsd", "libfakeroot", "libeatmydata", "steam-runtime",
                 # Flatpak/Electron sandbox shim used by Discord, Slack, VS Code, Chromium flatpaks - normal.
                 "zypak", "libzypak", "flatpak")


def is_setuid(path: str) -> bool:
    try:
        return bool(os.stat(path).st_mode & stat.S_ISUID)
    except OSError:
        return False


def linux_tracer(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/status") as fh:
            for line in fh:
                if line.startswith("TracerPid:"):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return 0


def is_package_lib(path: str) -> bool:
    """A native extension installed by a package manager / virtualenv, not an injected library."""
    p = npath(path or "")
    return any(m in p for m in ("/site-packages/", "/dist-packages/", "/.venv/", "/venv/",
                                "/node_modules/", "/lib/python", "/__pycache__/"))


def linux_injection_signs(pid: int) -> list[tuple[str, str]]:
    signs = []
    try:
        with open(f"/proc/{pid}/environ", "rb") as fh:
            for item in fh.read().split(b"\0"):
                if item.startswith(b"LD_PRELOAD=") and item[11:].strip():
                    for lib in re.split(rb"[\s:]+", item[11:]):
                        if lib:
                            signs.append(("LD_PRELOAD", lib.decode("utf-8", "replace")))
    except OSError:
        pass
    try:
        with open(f"/proc/{pid}/maps") as fh:
            for line in fh:
                parts = line.split(None, 5)
                if len(parts) == 6 and "x" in parts[1]:
                    path = parts[5].strip().replace(" (deleted)", "")
                    if in_temp(path) and ".so" in os.path.basename(path) and not is_package_lib(path):
                        signs.append(("library", path))
    except OSError:
        pass
    return list(dict.fromkeys(signs))


class ProcessGuard:
    def __init__(self, g: "Guardian"):
        self.g = g
        self.cfg = g.cfg["processes"]
        self.ai_cfg = g.cfg["ai"]
        self.ai = g.ai
        self.mypid = os.getpid()
        self.high_cpu: dict[int, int] = defaultdict(int)
        self.exe_verdicts: dict[tuple, dict] = {}
        self.flagged_exes: set[str] = set()
        self.ignore = {npath(x) for x in self.cfg["ignore_exes"]}
        self.last_save = time.time()
        self.cycle_no = 0
        attrs = ["pid", "ppid", "name", "exe", "cmdline", "create_time", "username"]
        self.attrs = attrs if IS_WIN else attrs + ["uids"]

    def loop(self) -> None:
        log.info("Process guard on (AI %s)", "ready" if self.ai.trained else ("learning" if self.ai.enabled else "disabled"))
        while not self.g.stopping.is_set():
            try:
                self.cycle()
            except Exception:  # noqa: BLE001
                log.exception("process guard cycle failed")
            self.g.stopping.wait(self.cfg["interval_seconds"])
        self.ai.save()

    def threat(self, pid: int, exe: str, severity: str, title: str, detail: str, kill: bool = False,
               quarantine: bool = False, key: str | None = None, dedupe: int | None = None, ips=None) -> bool:
        action, killed, qid, paths = "alert only", False, None, set()
        if self.g.auto and kill:
            try:
                proc = psutil.Process(pid)
                ips = set(ips or []) | {c.raddr.ip for c in proc_connections(proc) if c.raddr and is_public_ip(c.raddr.ip)}
                with contextlib.suppress(psutil.Error, OSError):
                    cwd = proc.cwd()
                    for arg in proc.cmdline()[1:5]:  # the script an interpreter was running
                        full = arg if os.path.isabs(arg) else os.path.join(cwd, arg)
                        if os.path.isfile(full) and (in_temp(full) or in_user_dir(full)) \
                                and not is_system_path(full) and not is_own_path(full):
                            paths.add(os.path.abspath(full))
                if self.g.may_kill:
                    proc.kill()
                    action, killed = "process killed", True
                    self.g.stats["processes_killed"] += 1
                else:
                    action = "left running (isolate-only: verify this alert, then stop it yourself)"
            except psutil.NoSuchProcess:
                action = "process already gone"
            except psutil.AccessDenied:
                action = "kill denied (Mahoraga must run as root/admin)"
            if quarantine and exe and os.path.isfile(exe) and not is_system_path(exe) and not is_own_path(exe):
                try:
                    qid = self.g.quarantine.add(exe, [title], None)
                    action += f", program moved to the vault ({qid})"
                except Exception as exc:  # noqa: BLE001
                    action += f", quarantine failed: {exc}"
        if exe:
            self.flagged_exes.add(exe)
        self.g.alerter.alert(severity, "process", title, f"{detail} | pid {pid} | {exe or '?'} | action: {action}",
                             key=key or f"proc|{title}|{exe}|{pid}", dedupe=dedupe,
                             entity={"pid": pid, "exe": exe, "ips": sorted(ips or []), "handled": killed,
                                     "incident": killed, "qid": qid, "paths": sorted(paths)})
        return killed

    def note(self, severity: str, title: str, detail: str, pid: int, exe: str, key: str, dedupe: int) -> None:
        """An alert without automatic action; the brain still weighs it as evidence."""
        self.g.alerter.alert(severity, "process", title, detail, key=key, dedupe=dedupe,
                             entity={"pid": pid, "exe": exe, "handled": False})

    def cycle(self) -> None:
        now = time.time()
        self.cycle_no += 1
        deep = self.cycle_no % max(1, self.cfg.get("injection_scan_every", 6)) == 0
        conn_by_pid: dict[int, dict] = defaultdict(lambda: {"est": 0, "listen": 0, "remotes": set()})
        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError):
            conns = []
        for c in conns:
            if not c.pid:
                continue
            entry = conn_by_pid[c.pid]
            if c.status == psutil.CONN_LISTEN:
                entry["listen"] += 1
            elif c.status == psutil.CONN_ESTABLISHED and c.raddr:
                entry["est"] += 1
                entry["remotes"].add(c.raddr.ip)

        procs, children, names, uids = [], defaultdict(int), {}, {}
        for p in psutil.process_iter(self.attrs):
            info = p.info
            pid = info["pid"]
            names[pid] = proc_name(info.get("name"))
            uids[pid] = info.get("uids")
            children[info.get("ppid") or 0] += 1
            if pid == self.mypid:
                continue
            raw = raw_exe_link(pid)
            if not (raw or info.get("exe")) and not info.get("cmdline"):
                continue  # kernel thread / system idle
            try:
                with p.oneshot():
                    cpu = p.cpu_percent(None)
                    mem = p.memory_percent()
                    threads = p.num_threads()
                    try:
                        nfds = p.num_handles() if IS_WIN else p.num_fds()
                    except (psutil.AccessDenied, AttributeError):
                        nfds = 0
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
            except psutil.AccessDenied:
                cpu, mem, threads, nfds = 0.0, 0.0, 1, 0
            procs.append((p, info, raw, cpu, mem, threads, nfds))

        tcp = established_tcp_inodes() if PLATFORM == "linux" else {}
        rows, metas, alive = [], [], set()
        for p, info, raw, cpu, mem, threads, nfds in procs:
            pid = info["pid"]
            alive.add(pid)
            name = proc_name(info.get("name"))
            exe = info.get("exe") or raw.replace(" (deleted)", "")
            cmd = " ".join(info.get("cmdline") or [])
            if npath(exe) in self.ignore or name in self.ignore:
                continue
            if is_own_process(exe, info.get("cmdline")):
                continue  # never flag or stop Mahoraga's own service/dashboard/helpers
            if IS_WIN:
                root = (info.get("username") or "").upper().endswith("SYSTEM")
            else:
                root = bool(info.get("uids")) and info["uids"][1] == 0
            conn = conn_by_pid.get(pid) or {"est": 0, "listen": 0, "remotes": set()}
            stdio = stdio_socket_inodes(pid) if PLATFORM == "linux" else set()
            shell_remotes = {tcp[i] for i in stdio if i in tcp} if PLATFORM == "linux" else \
                {ip for ip in conn["remotes"] if not is_loopback(ip)}
            ppid = info.get("ppid") or 0
            ctx = {"pid": pid, "name": name, "exe": exe, "raw": raw, "cmd": cmd, "cpu": cpu, "conn": conn,
                   "shell_remotes": shell_remotes, "parent": names.get(ppid, ""), "ppid": ppid,
                   "uids": uids.get(pid), "parent_uids": uids.get(ppid), "names": names}
            try:
                self.rules(ctx)
                if deep:
                    self.deep_checks(p, ctx)
            except (psutil.Error, OSError):
                pass
            rows.append([min(cpu, 400.0) / 100.0, float(mem), math.log1p(threads), math.log1p(nfds),
                         math.log1p(conn["est"]), math.log1p(conn["listen"]), math.log1p(len(conn["remotes"])),
                         1.0 if in_temp(exe) else 0.0, 1.0 if in_user_dir(exe) else 0.0, 1.0 if root else 0.0,
                         math.log1p(max(0.0, now - (info.get("create_time") or now))), math.log1p(len(cmd)),
                         math.log1p(children.get(pid, 0)), 1.0 if stdio else 0.0])
            metas.append((pid, name, exe, cmd))

        for pid in list(self.high_cpu):
            if pid not in alive:
                del self.high_cpu[pid]
        self.g.stats["processes_seen"] = len(rows)
        self.ai_step(rows, metas)

    def rules(self, c: dict) -> None:
        cfg = self.cfg
        pid, name, exe, raw, cmd, parent = c["pid"], c["name"], c["exe"], c["raw"], c["cmd"], c["parent"]
        ips = {ip for ip in c["conn"]["remotes"] if is_public_ip(ip)}
        # 0. matches something the AI learned from malware it studied earlier
        indicator = self.g.learned.match_text(cmd) if cmd else None
        if indicator:
            self.threat(pid, exe, "critical", "Matches a learned attack indicator",
                        f"command contains '{indicator[:80]}' seen in captured malware; cmd: {cmd[:160]}",
                        kill=True, quarantine=True, ips=ips)
            return
        # 1. crypto-miners
        if name in MINER_NAMES or re.search(r"stratum\+(tcp|ssl|tls)://|--donate-level", cmd):
            self.threat(pid, exe, "critical", f"Crypto-miner running: {name}", f"cmd: {cmd[:200]}",
                        kill=cfg["kill_miners"], quarantine=True, ips=ips)
            return
        # 2. documents / browsers / script files launching attack tools
        if parent in OFFICE_PARENTS and name in LOLBIN_CHILDREN:
            self.threat(pid, exe, "critical", f"Document app '{parent}' launched {name}",
                        f"typical of a malicious macro/exploit; cmd: {cmd[:200]}", kill=cfg["kill_attack_commands"], ips=ips)
            return
        if parent in BROWSERS and name in BROWSER_BAD_CHILDREN:
            self.threat(pid, exe, "critical", f"Browser '{parent}' launched {name}",
                        f"drive-by download / browser exploit; cmd: {cmd[:200]}", kill=cfg["kill_attack_commands"], ips=ips)
            return
        if parent in SCRIPT_HOSTS and name in LOLBIN_CHILDREN:
            self.threat(pid, exe, "high", f"Script file ({parent}) launched {name}",
                        f"typical JavaScript/VBScript dropper; cmd: {cmd[:200]}", kill=cfg["kill_attack_commands"], ips=ips)
            return
        # 3. known attacker command lines
        for rx, sev, title, kill, only in CMDLINE_RULES:
            if (only is None or name in only) and rx.search(cmd):
                self.threat(pid, exe, sev, title, f"{name}: {cmd[:220]}", kill=kill and cfg["kill_attack_commands"],
                            key=f"cmd|{title}|{pid}", ips=ips)
                if kill:
                    return
        # 4. privilege escalation (Linux/macOS): root appearing under a normal user's process
        u, pu = c["uids"], c["parent_uids"]
        if not IS_WIN and u and pu and c["ppid"] > 1 and name not in SETUID_TOLERATED:
            real = raw.replace(" (deleted)", "") or exe
            strong = name in SHELLS or bool(INTERPRETER_RX.match(name)) or in_temp(real) or in_user_dir(real)
            if u[1] == 0 and pu[1] != 0 and parent not in ESCALATION_PARENTS and not is_setuid(real):
                if self.threat(pid, real, "critical", f"Privilege escalation: '{name}' became root under user process '{parent}'",
                               "normal programs cannot start root processes without sudo/pkexec - typical of a local root exploit",
                               kill=strong and cfg.get("kill_privilege_escalation", True), ips=ips,
                               key=f"lpe|{pid}", dedupe=3600):
                    return
            elif u[0] != 0 and u[1] == 0 and not is_setuid(real) and parent not in ESCALATION_PARENTS:
                if self.threat(pid, real, "critical", f"'{name}' gained root without a setuid program",
                               "real user is not root but effective user is root - kernel exploit / credential overwrite",
                               kill=strong and cfg.get("kill_privilege_escalation", True), ips=ips,
                               key=f"lpe2|{pid}", dedupe=3600):
                    return
        # 5. reverse shell: shell/interpreter wired to a live TCP connection
        if c["shell_remotes"] and (name in SHELLS or INTERPRETER_RX.match(name)):
            self.threat(pid, exe, "critical", f"Reverse shell detected ({name})",
                        f"shell is wired to a network connection to {', '.join(sorted(c['shell_remotes']))}; cmd: {cmd[:160]}",
                        kill=cfg["kill_reverse_shells"], ips=ips | {i for i in c["shell_remotes"] if is_public_ip(i)})
            return
        if name in POWERSHELL and c["shell_remotes"]:
            self.note("medium", "PowerShell holding a network connection",
                      f"to {', '.join(sorted(c['shell_remotes']))} | pid {pid} | cmd: {cmd[:200]}", pid, exe,
                      f"psnet|{cmd[:120]}", 3600)
        # 6. code injection via ptrace (Linux)
        if PLATFORM == "linux":
            tracer = linux_tracer(pid)
            if tracer and tracer != self.mypid:
                try:
                    tproc = psutil.Process(tracer)
                    tname, texe = proc_name(tproc.name()), tproc.exe()
                except psutil.Error:
                    tname, texe = "?", ""
                if tname not in DEBUGGERS:
                    self.threat(tracer, texe, "high", f"Code injection: '{tname}' is controlling '{name}' (ptrace)",
                                f"target pid {pid} {exe}", kill=in_temp(texe) or in_user_dir(texe),
                                key=f"ptrace|{tracer}|{pid}", dedupe=3600)
        # 7. fileless program running from memory (Linux)
        if raw.startswith("/memfd:") and "runc" not in raw:
            self.threat(pid, exe, "high", f"Fileless program running from memory ({name})",
                        f"exe {raw}; cmd: {cmd[:160]}", key=f"memfd|{name}", dedupe=6 * 3600, ips=ips)
        # 8. programs running from temp folders
        real = raw.replace(" (deleted)", "") if raw else exe
        if in_temp(real):
            if raw.endswith(" (deleted)"):
                self.threat(pid, real, "critical", f"Program ran from temp folder then deleted itself ({name})",
                            f"cmd: {cmd[:160]}", kill=cfg["kill_deleted_temp_binaries"], ips=ips)
                return
            verdict = self.verdict_for(real)
            if verdict and verdict["verdict"] == "malicious":
                self.threat(pid, real, "critical", f"Malware running: {name}", ", ".join(verdict["reasons"]),
                            kill=True, quarantine=self.g.cfg["response"]["quarantine_malicious"], ips=ips)
                return
            if verdict:
                self.note("medium" if IS_WIN else "high", f"Program running from temp folder: {name}",
                          f"{real} | {', '.join(verdict['reasons']) or 'no malware signature'} | cmd: {cmd[:160]}",
                          pid, real, f"tmpexe|{real}", 6 * 3600)
        # 9. sustained high CPU from an unfamiliar program
        unfamiliar = in_temp(exe) or in_user_dir(exe) or (self.ai.trained and not self.ai.is_known(exe))
        if c["cpu"] >= cfg["high_cpu_percent"] and unfamiliar:
            self.high_cpu[pid] += 1
            if self.high_cpu[pid] * cfg["interval_seconds"] >= cfg["high_cpu_minutes"] * 60:
                self.note("medium", f"Unfamiliar program hogging CPU: {name}",
                          f"{c['cpu']:.0f}% CPU for {cfg['high_cpu_minutes']}+ min | {exe} | cmd: {cmd[:160]}",
                          pid, exe, f"cpu|{exe}", 6 * 3600)
        else:
            self.high_cpu.pop(pid, None)

    def verdict_for(self, path: str) -> dict | None:
        try:
            st = os.stat(path)
        except OSError:
            return None
        key = (path, st.st_mtime_ns, st.st_size)
        verdict = self.exe_verdicts.get(key)
        if verdict is None:
            verdict = self.g.scanner.scan(path)
            if len(self.exe_verdicts) > 3000:
                self.exe_verdicts.clear()
            self.exe_verdicts[key] = verdict
        return verdict

    def deep_checks(self, p, c: dict) -> None:
        """Every few cycles: look for code injected into running programs."""
        pid, name, exe = c["pid"], c["name"], c["exe"]
        libs = []
        if PLATFORM == "linux":
            for kind, lib in linux_injection_signs(pid):
                if kind == "LD_PRELOAD" and any(s in lib for s in SAFE_PRELOADS):
                    continue
                libs.append((kind, lib))
        elif IS_MAC:
            with contextlib.suppress(psutil.Error, OSError):
                for lib in (p.environ().get("DYLD_INSERT_LIBRARIES") or "").split(":"):
                    if lib:
                        libs.append(("DYLD_INSERT_LIBRARIES", lib))
        elif IS_WIN:
            with contextlib.suppress(psutil.Error, OSError):
                for m in p.memory_maps(grouped=True):
                    path = m.path or ""
                    if path.lower().endswith((".dll", ".cpl", ".ocx")) and (in_temp(path) or "/downloads/" in npath(path)):
                        libs.append(("DLL", path))
        for kind, lib in libs:
            verdict = self.verdict_for(lib) if os.path.isfile(lib) else None
            if verdict and verdict["verdict"] == "malicious":
                if self.threat(pid, exe, "critical", f"Malicious code injected into {name}",
                               f"{kind} {lib}: {', '.join(verdict['reasons'])}", kill=True, key=f"inj|{pid}|{lib}"):
                    with contextlib.suppress(Exception):
                        self.g.quarantine.add(lib, [f"injected into {name}"] + verdict["reasons"], verdict["sha256"])
                continue
            risky = in_temp(lib) or in_user_dir(lib) or kind == "DYLD_INSERT_LIBRARIES"
            self.note("high" if risky else "medium", f"Code loaded into {name} from an unusual place",
                      f"{kind} {lib} | pid {pid} | {exe} - DLL hijacking/side-loading or library injection",
                      pid, exe, f"lib|{exe}|{lib}", 86400)

    def ai_step(self, rows, metas) -> None:
        ai = self.ai
        if not ai.enabled or not rows:
            return
        if take_request(self.g.cfg["state_dir"], "train"):
            try:
                n = ai.train(self.flagged_exes)
                self.g.alerter.alert("info", "ai", f"AI model trained on {n} samples (manual request)", dedupe=0)
            except Exception as exc:  # noqa: BLE001
                log.warning("manual training failed: %s", exc)
        clean_rows, clean_exes = rows, [m[2] for m in metas]
        if ai.trained:
            scores = ai.score(rows)
            strong, novel = self.ai_cfg["strong_anomaly_score"], self.ai_cfg["novel_anomaly_score"]
            clean_rows, clean_exes = [], []
            for row, meta, score in zip(rows, metas, scores):
                pid, name, exe, cmd = meta
                known = ai.is_known(exe)
                if score < strong or (score < novel and not known):
                    severity = "high" if (score < strong and not known) else "medium"
                    kind = "new program" if not known else "familiar program acting differently"
                    self.note(severity, f"AI: unusual behaviour from {name}",
                              f"score {score:.3f} ({kind}); {ai.explain(row)} | pid {pid} | {exe} | cmd: {cmd[:160]}",
                              pid, exe, f"ai|{exe}", 6 * 3600)
                    self.g.stats["ai_anomalies"] += 1
                else:
                    clean_rows.append(row)
                    clean_exes.append(exe)
        ai.observe(clean_rows, clean_exes)
        if ai.ready_to_train():
            try:
                n = ai.train(self.flagged_exes)
                self.g.alerter.alert("info", "ai", f"AI model trained on {n} behaviour samples",
                                     f"{len(ai.meta['known_exes'])} programs learned as normal", dedupe=0)
            except Exception as exc:  # noqa: BLE001
                log.warning("AI training failed: %s", exc)
        if time.time() - self.last_save > 600:
            ai.save()
            self.last_save = time.time()


def proc_connections(proc) -> list:
    fn = getattr(proc, "net_connections", None) or getattr(proc, "connections")
    try:
        return fn(kind="inet")
    except (psutil.Error, OSError):
        return []


# --------------------------------------------------------------------------------------
# Ransomware guard (decoy files)
# --------------------------------------------------------------------------------------
CANARY_NAME = "!mahoraga-canary-do-not-touch.docx"
# never killed by the ransomware guard, even if they have files open in a decoy folder
PROTECTED_PROCS = {"systemd", "init", "launchd", "kernel_task", "windowserver", "finder", "loginwindow", "mds",
                   "mds_stores", "mdworker", "mdworker_shared", "explorer", "svchost", "lsass", "csrss", "winlogon",
                   "wininit", "services", "smss", "system", "msmpeng", "searchindexer", "searchprotocolhost",
                   "searchfilterhost", "onedrive", "dropbox", "tracker-miner-fs-3", "tracker-miner-fs", "baloo_file",
                   "sshd", "xorg", "gnome-shell", "plasmashell", "kwin_x11", "kwin_wayland", "dwm"}


class CanaryGuard:
    def __init__(self, g: "Guardian"):
        self.g = g
        self.cfg = g.cfg["canary"]
        self.canaries: dict[str, str] = {}

    def deploy(self) -> None:
        for folder in expand(self.cfg["folders"]):
            if not os.path.isdir(folder):
                continue
            path = os.path.join(folder, CANARY_NAME)
            try:
                if not os.path.exists(path) or path not in self.canaries:
                    if not os.path.exists(path):
                        with open(path, "wb") as fh:  # looks like a real document to ransomware
                            fh.write(b"PK\x03\x04" + os.urandom(64 * 1024))
                        with contextlib.suppress(OSError, AttributeError):
                            st = os.stat(folder)
                            os.chown(path, st.st_uid, st.st_gid)
                        if IS_WIN:
                            run(["attrib", "+h", path], timeout=10)
                    self.canaries[path] = sha256_file(path)
            except OSError as exc:
                log.debug("cannot place decoy in %s: %s", folder, exc)

    def _tripped(self, path: str, digest: str) -> bool:
        try:
            return sha256_file(path) != digest
        except FileNotFoundError:
            return True
        except OSError:
            return False  # locked for a moment (indexer, AV) - check again next round

    def loop(self) -> None:
        self.deploy()
        log.info("Ransomware guard: %d decoy files", len(self.canaries))
        last_deploy = time.time()
        while not self.g.stopping.wait(self.cfg["interval_seconds"]):
            try:
                tripped = [p for p, h in list(self.canaries.items()) if self._tripped(p, h)]
                if tripped:
                    self.respond(tripped)
                    for path in tripped:
                        self.canaries.pop(path, None)
                    self.deploy()
                if time.time() - last_deploy > 600:
                    self.deploy()
                    last_deploy = time.time()
            except Exception:  # noqa: BLE001
                log.exception("ransomware guard error")

    def suspects(self, tripped: list[str]) -> list[tuple]:
        """Processes most likely to be encrypting files: open handles in the folder, then top writers."""
        if psutil is None:
            return []
        folders = {npath(os.path.dirname(p)) + "/" for p in tripped}
        holders = []
        for p in psutil.process_iter(["pid", "name", "exe"]):
            with contextlib.suppress(psutil.Error, OSError):
                if p.info["pid"] == os.getpid():
                    continue
                if any(npath(f.path).startswith(tuple(folders)) for f in p.open_files()):
                    holders.append((p, "has files open in the decoy folder"))
        def counters():
            snap = {}
            for p in psutil.process_iter(["pid"]):
                with contextlib.suppress(psutil.Error, AttributeError, OSError):
                    snap[p.pid] = (p, p.io_counters().write_bytes if hasattr(p, "io_counters") else p.cpu_percent(None))
            return snap
        first = counters()
        time.sleep(2)
        second = counters()
        rates = []
        for pid, (p, v2) in second.items():
            if pid in first and pid != os.getpid():
                rates.append(((v2 - first[pid][1]) / 2 if hasattr(p, "io_counters") else v2, p))
        rates.sort(key=lambda t: t[0], reverse=True)
        writers = [(p, f"writing {rate / 1e6:.1f} MB/s" if hasattr(p, "io_counters") else f"{rate:.0f}% CPU")
                   for rate, p in rates[:3] if rate >= (100_000 if hasattr(p, "io_counters") else 10)]
        held = {p.pid for p, _ in holders}
        return holders + [(p, why) for p, why in writers if p.pid not in held]

    def respond(self, tripped: list[str]) -> None:
        actions, paths, ips = [], set(), set()
        min_rate = self.cfg["min_write_mb_s"]
        for proc, why in self.suspects(tripped)[:4]:
            with contextlib.suppress(psutil.Error, OSError):
                exe = proc.exe() or proc.name()
                pname = proc_name(proc.name())
                if why.startswith("has files open"):
                    # an interpreter (python/powershell/node...) running a ransomware script lives in a
                    # system folder, so open handles alone are enough - except core OS processes
                    killable = pname not in PROTECTED_PROCS and proc.pid > 1
                else:
                    unfamiliar = in_temp(exe) or in_user_dir(exe) or (self.g.ai.trained and not self.g.ai.is_known(exe))
                    fast = why.startswith("writing") and float(why.split()[1]) >= min_rate
                    killable = unfamiliar and (fast or not why.startswith("writing")) and not is_system_path(exe) \
                        and pname not in PROTECTED_PROCS
                if self.g.auto and killable:
                    ips |= {c.raddr.ip for c in proc_connections(proc) if c.raddr and is_public_ip(c.raddr.ip)}
                    if exe and os.path.isabs(exe) and not is_system_path(exe):
                        paths.add(exe)
                    with contextlib.suppress(psutil.Error, OSError):
                        cwd = proc.cwd()
                        for arg in proc.cmdline()[1:5]:  # the ransomware script an interpreter is running
                            full = arg if os.path.isabs(arg) else os.path.join(cwd, arg)
                            if os.path.isfile(full) and not is_system_path(full) and not full.endswith(CANARY_NAME):
                                paths.add(os.path.abspath(full))
                    if self.g.may_kill:
                        proc.kill()
                        self.g.stats["processes_killed"] += 1
                        actions.append(f"KILLED {proc.name()} (pid {proc.pid}, {why})")
                    else:
                        actions.append(f"SUSPECT {proc.name()} (pid {proc.pid}, {why}) - left running (isolate-only; stop it yourself)")
                else:
                    actions.append(f"suspect {proc.name()} (pid {proc.pid}, {why})")
        self.g.alerter.alert("critical", "ransomware", "RANSOMWARE ALERT: decoy files were modified",
                             f"{len(tripped)} decoy file(s) changed: {', '.join(tripped)[:400]} | "
                             f"{'; '.join(actions) or 'no suspect process found'} | Disconnect from the network "
                             "and check your files NOW.", key="ransomware", dedupe=120,
                             entity={"paths": sorted(paths), "ips": sorted(ips), "incident": bool(paths or ips),
                                     "handled": True})


# --------------------------------------------------------------------------------------
# Network guard
# --------------------------------------------------------------------------------------

class NetworkGuard:
    def __init__(self, g: "Guardian"):
        self.g = g
        self.cfg = g.cfg["network"]
        self.baseline_path = Path(g.cfg["state_dir"]) / "listeners.json"
        self.baseline: set[str] | None = None
        self.exe_cache: dict[int, str] = {}
        self.bad_ports = set(self.cfg["suspicious_ports"])

    def exe_of(self, pid) -> str:
        if not pid:
            return "?"
        if pid not in self.exe_cache:
            try:
                proc = psutil.Process(pid)
                self.exe_cache[pid] = proc.exe() or proc.name()
            except (psutil.Error, OSError):
                try:
                    return psutil.Process(pid).name()
                except (psutil.Error, OSError):
                    return "?"
        return self.exe_cache[pid]

    def loop(self) -> None:
        while not self.g.stopping.is_set():
            try:
                self.cycle()
            except Exception:  # noqa: BLE001
                log.exception("network guard cycle failed")
            self.g.stopping.wait(self.cfg["interval_seconds"])

    def intel_hit(self, pid, ip: str, port: int, hit) -> None:
        feed, spec = hit
        exe = self.exe_of(pid)
        action, killed = "alert only", False
        if self.g.may_kill and spec.get("block") and pid and exe != "?" and not is_system_path(exe) \
                and (in_temp(exe) or in_user_dir(exe) or not self.g.ai.is_known(exe)):
            with contextlib.suppress(psutil.Error):
                psutil.Process(pid).kill()
                action, killed = "process killed", True
        if spec.get("block"):
            action += "; address is blocked in the firewall"
        self.g.alerter.alert("critical" if spec.get("block") else "high", "network",
                             f"Connection to known malicious server {ip}",
                             f"{exe} (pid {pid}) -> {ip}:{port} | {spec.get('label', feed)} | action: {action}",
                             key=f"intel|{exe}|{ip}", dedupe=3600,
                             entity={"pid": pid, "exe": exe, "ip": ip, "ips": [ip], "handled": killed, "incident": killed})

    def cycle(self) -> None:
        if take_request(self.g.cfg["state_dir"], "rebaseline-network"):
            self.baseline = None
            with contextlib.suppress(OSError):
                self.baseline_path.unlink()
        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError):
            return
        if len(self.exe_cache) > 5000:
            self.exe_cache.clear()
        intel = self.g.intel
        if intel:
            intel.maybe_reload()
        listeners: dict[str, tuple[int, str, int]] = {}
        remotes: dict[int, set] = defaultdict(set)
        for c in conns:
            if c.status == psutil.CONN_LISTEN and c.laddr:
                if is_loopback(c.laddr.ip):
                    continue
                exe = self.exe_of(c.pid)
                listeners[f"{c.laddr.port}|{exe}"] = (c.laddr.port, exe, c.pid)
            elif c.status == psutil.CONN_ESTABLISHED and c.raddr:
                rip, rport = c.raddr.ip, c.raddr.port
                if c.pid:
                    remotes[c.pid].add(rip)
                hit = intel.lookup(rip) if intel and is_public_ip(rip) else None
                if hit:
                    self.intel_hit(c.pid, rip, rport, hit)
                elif rport in self.bad_ports and not self.g.firewall.trusted(rip):
                    exe = self.exe_of(c.pid)
                    self.g.alerter.alert("high", "network", f"Connection to suspicious port {rport}",
                                         f"{exe} (pid {c.pid}) -> {rip}:{rport} - common for backdoors / miners",
                                         key=f"badport|{exe}|{rip}|{rport}", dedupe=3600,
                                         entity={"pid": c.pid, "exe": exe, "ip": rip, "handled": False})
        if self.baseline is None:
            saved = read_json(self.baseline_path)
            if saved is None:
                self.baseline = set(listeners)
                atomic_write_json(self.baseline_path, sorted(self.baseline))
                self.g.alerter.alert("info", "network", f"Learned {len(listeners)} existing listening services",
                                     ", ".join(f"{p}:{os.path.basename(e)}" for p, e, _ in listeners.values())[:500], dedupe=0)
            else:
                self.baseline = set(saved)
        new = set(listeners) - self.baseline
        for item in new:
            port, exe, pid = listeners[item]
            severity = "high" if (in_temp(exe) or in_user_dir(exe) or port in self.bad_ports or exe == "?") else "medium"
            who = "an unknown program (owner hidden - run as root to see it)" if exe == "?" else exe
            self.g.alerter.alert(severity, "network", f"New service listening on port {port}",
                                 f"{who} is now accepting connections from the network (possible backdoor / new entry point)",
                                 key=f"listen|{item}", dedupe=0, entity={"pid": pid, "exe": exe, "handled": False})
        if new:
            self.baseline |= new
            atomic_write_json(self.baseline_path, sorted(self.baseline))
        ignore = {x.lower() for x in self.cfg["ignore_exes"]}
        for pid, ips in remotes.items():
            if len(ips) >= self.cfg["fanout_threshold"]:
                exe = self.exe_of(pid)
                if os.path.basename(exe).lower() in ignore:
                    continue
                self.g.alerter.alert("medium", "network", f"Process talking to {len(ips)} different hosts",
                                     f"{exe} (pid {pid}) - possible scanner/worm/botnet (lateral movement / DDoS)",
                                     key=f"fanout|{exe}", dedupe=3600, entity={"pid": pid, "exe": exe, "handled": False})


# --------------------------------------------------------------------------------------
# Login guard - SSH (Linux/macOS) and Windows logons (RDP/SMB/OpenSSH)
# --------------------------------------------------------------------------------------

IP = r"(?P<ip>[0-9a-fA-F:.]{3,45})"
SSH_FAIL_PATTERNS = [re.compile(p) for p in [
    rf"Failed \S+ for (?:invalid user )?.*? from {IP} port",
    rf"Invalid user .*? from {IP}(?: port|$)",
    rf"authentication failure;.*rhost={IP}",
    rf"PAM: authentication error for (?:illegal user )?\S+ from {IP}",
    rf"maximum authentication attempts exceeded for .*? from {IP} port",
    rf"Connection closed by authenticating user \S+ {IP} port \d+ \[preauth\]",
    rf"Did not receive identification string from {IP}",
    rf"banner exchange: Connection from {IP} port",
    rf"Unable to negotiate with {IP} port",
]]
SSH_OK = re.compile(rf"Accepted (?P<method>\S+) for (?P<user>\S+) from {IP} port")
WIN_EVT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
LOGON_TYPES = {"2": "console", "3": "network/SMB", "7": "unlock", "8": "network (cleartext)", "9": "new-credentials",
               "10": "Remote Desktop", "11": "cached"}
ADMIN_GROUPS = {"administrators", "domain admins", "enterprise admins", "remote desktop users", "backup operators",
                "schema admins", "account operators", "hyper-v administrators"}


def parse_windows_events(text: str) -> list[dict]:
    """Parse `wevtutil qe /f:xml` output (concatenated <Event> elements)."""
    text = re.sub(r"<\?xml[^>]*\?>", "", text or "")
    try:
        root = ET.fromstring(f"<Events>{text}</Events>")
    except ET.ParseError:
        return []
    events = []
    for ev in root.findall(f"{WIN_EVT_NS}Event"):
        system = ev.find(f"{WIN_EVT_NS}System")
        if system is None:
            continue
        data = {d.get("Name"): (d.text or "") for d in ev.iter(f"{WIN_EVT_NS}Data")}
        events.append({"id": int(system.findtext(f"{WIN_EVT_NS}EventID") or 0),
                       "record": int(system.findtext(f"{WIN_EVT_NS}EventRecordID") or 0),
                       "ip": data.get("IpAddress", ""), "user": data.get("TargetUserName", ""),
                       "domain": data.get("TargetDomainName", ""), "logon_type": data.get("LogonType", ""),
                       "data": data})
    return events


class LoginGuard:
    def __init__(self, g: "Guardian"):
        self.g = g
        self.cfg = g.cfg["login"]
        self.fails: dict[str, deque] = defaultdict(deque)
        self.global_fails: deque = deque()
        self.offences: dict[str, int] = defaultdict(int)
        self.proc: subprocess.Popen | None = None

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()

    def loop(self) -> None:
        if IS_WIN:
            self._windows_loop()
            return
        while not self.g.stopping.is_set():
            if IS_MAC:
                cmd = ["log", "stream", "--style", "syslog", "--predicate",
                       'process == "sshd" OR process == "sshd-session" OR process == "sshd-auth"']
            elif shutil.which("journalctl"):
                cmd = ["journalctl", "-f", "-n", "0", "-o", "cat", "SYSLOG_IDENTIFIER=sshd",
                       "SYSLOG_IDENTIFIER=sshd-session", "SYSLOG_IDENTIFIER=sshd-auth"]
            elif os.path.exists(self.cfg["auth_log"]):
                cmd = ["tail", "-F", "-n", "0", self.cfg["auth_log"]]
            else:
                log.warning("No sshd log source - SSH login guard disabled")
                return
            self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                         text=True, bufsize=1, errors="replace")
            log.info("Login guard following sshd logs")
            for line in self.proc.stdout:
                if self.g.stopping.is_set():
                    break
                try:
                    self.handle(line.strip())
                except Exception:  # noqa: BLE001
                    log.exception("login guard error")
            self.proc.wait()
            self.g.stopping.wait(5)

    # -- Windows Security event log ----------------------------------------------------
    WIN_IDS = (4625, 4624, 4720, 4728, 4732, 4756, 1102, 4769, 4768)

    def _windows_loop(self) -> None:
        res = run(["wevtutil", "qe", "Security", "/c:1", "/rd:true", "/f:xml"], timeout=60)
        events = parse_windows_events(res.stdout)
        if res.returncode and not events:
            log.warning("Cannot read the Security event log (%s) - Windows login guard disabled", res.stderr.strip()[:200])
            return
        last = events[0]["record"] if events else 0
        cond = " or ".join(f"EventID={i}" for i in self.WIN_IDS)
        log.info("Login guard following Windows security events")
        while not self.g.stopping.wait(10):
            try:
                query = f"*[System[({cond}) and EventRecordID>{last}]]"
                res = run(["wevtutil", "qe", "Security", f"/q:{query}", "/f:xml", "/c:500"], timeout=120)
                for ev in parse_windows_events(res.stdout):
                    last = max(last, ev["record"])
                    self.handle_windows_event(ev)
            except Exception:  # noqa: BLE001
                log.exception("windows login guard error")

    def handle_windows_event(self, ev: dict) -> None:
        eid, d = ev["id"], ev.get("data") or {}
        who = d.get("SubjectUserName", "?")
        if eid == 1102:
            self.g.alerter.alert("critical", "login", "Windows Security log was cleared",
                                 f"by {who} - attackers wipe logs to hide what they did", dedupe=0,
                                 entity={"category": "anti-forensics"})
            return
        if eid == 4720:
            self.g.alerter.alert("high", "login", f"New Windows user account created: {d.get('TargetUserName')}",
                                 f"created by {who} - if this wasn't you, an attacker may be adding a backdoor account",
                                 key=f"newuser|{d.get('TargetUserName')}", dedupe=0)
            return
        if eid in (4728, 4732, 4756):
            group = d.get("TargetUserName", "")
            member = d.get("MemberName") or d.get("MemberSid") or "?"
            sev = "critical" if group.lower() in ADMIN_GROUPS else "medium"
            self.g.alerter.alert(sev, "login", f"Account added to group '{group}'", f"{member} added by {who}",
                                 key=f"grp|{group}|{member}", dedupe=0)
            return
        if eid == 4769:
            if d.get("TicketEncryptionType", "").lower() in ("0x17", "0x18") and not d.get("ServiceName", "").endswith("$"):
                self.g.alerter.alert("high", "login", "Kerberoasting: weak (RC4) service ticket requested",
                                     f"service {d.get('ServiceName')} requested by {d.get('TargetUserName')} from {d.get('IpAddress')}",
                                     key=f"kerberoast|{d.get('IpAddress')}", dedupe=3600)
            return
        if eid == 4768:
            if d.get("PreAuthType") == "0":
                self.g.alerter.alert("high", "login", "AS-REP roasting: ticket requested without pre-authentication",
                                     f"account {d.get('TargetUserName')} from {d.get('IpAddress')}",
                                     key=f"asrep|{d.get('TargetUserName')}", dedupe=3600)
            return
        if eid == 4624 and d.get("LogonType") == "9" and d.get("LogonProcessName", "").strip().lower() == "seclogo":
            self.g.alerter.alert("high", "login", "Pass-the-hash style logon (new credentials injected)",
                                 f"by {who} - created by Mimikatz 'sekurlsa::pth' or runas /netonly",
                                 key=f"pth|{who}", dedupe=3600)
            return
        ip = (ev.get("ip") or "").strip()
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return  # local logons have IpAddress "-"
        if is_loopback(ip):
            return
        kind = LOGON_TYPES.get(ev.get("logon_type", ""), f"type {ev.get('logon_type')}")
        user = f"{ev.get('domain')}\\{ev.get('user')}".strip("\\")
        if eid == 4625:
            self.failure(ip, service=f"Windows {kind} logon")
        elif eid == 4624 and ev.get("logon_type") in ("3", "8", "10"):
            trusted = self.g.firewall.trusted(ip)
            if trusted and ev.get("logon_type") == "3":
                return  # normal file sharing on your LAN
            self.g.alerter.alert("info" if trusted else "high", "login", f"{kind} login: {user} from {ip}",
                                 "" if trusted else "from OUTSIDE your trusted networks",
                                 key=f"login|{user}|{ip}", dedupe=300)

    # -- SSH -----------------------------------------------------------------------------
    def handle(self, line: str) -> None:
        ok = SSH_OK.search(line)
        if ok:
            ip, user, method = ok.group("ip"), ok.group("user"), ok.group("method")
            trusted = self.g.firewall.trusted(ip)
            self.g.alerter.alert("info" if trusted else "high", "login", f"SSH login: {user} from {ip}",
                                 f"method {method}{'' if trusted else ' - from OUTSIDE your trusted networks'}",
                                 key=f"login|{user}|{ip}", dedupe=300)
            return
        for rx in SSH_FAIL_PATTERNS:
            match = rx.search(line)
            if match:
                ip = match.group("ip")
                try:
                    ipaddress.ip_address(ip)
                except ValueError:
                    return
                self.failure(ip)
                return

    def failure(self, ip: str, service: str = "SSH") -> None:
        now = time.time()
        window = self.cfg["find_time_seconds"]
        attempts = self.fails[ip]
        attempts.append(now)
        while attempts and now - attempts[0] > window:
            attempts.popleft()
        self.global_fails.append((now, ip))
        while self.global_fails and now - self.global_fails[0][0] > window:
            self.global_fails.popleft()
        sources = {i for _, i in self.global_fails}
        if len(sources) >= self.cfg.get("spray_sources", 25):
            self.g.alerter.alert("high", "login", f"Distributed {service} attack from {len(sources)} addresses",
                                 "many IPs each trying a few passwords (password spraying / credential stuffing / botnet). "
                                 "Use keys/passkeys, disable password logins, or hide the service behind a VPN.",
                                 key=f"spray|{service}", dedupe=3600)
        self.g.stats["login_failures"] += 1
        if len(attempts) < self.cfg["max_retries"]:
            if len(self.fails) > 10000:
                self.fails = defaultdict(deque, {k: v for k, v in self.fails.items() if v and now - v[-1] < window})
            return
        attempts.clear()
        if self.g.firewall.trusted(ip):
            self.g.alerter.alert("medium", "login", f"Repeated {service} failures from trusted network {ip}",
                                 "not banned because it is inside trusted_networks", key=f"trustedfail|{ip}")
            return
        self.offences[ip] += 1
        n = self.offences[ip]
        duration = min(self.cfg["ban_seconds"] * 2 ** (n - 1), self.cfg["max_ban_seconds"])
        if not self.g.auto:
            action, banned = "not banned (alert mode)", False
        elif self.g.firewall.ban(ip, duration):
            action, banned = f"banned for {human_time(duration)}", True
            self.g.stats["ips_banned"] += 1
        else:
            action, banned = "ban FAILED (no usable firewall?)", False
        self.g.alerter.alert("high", "login", f"{service} brute-force from {ip}",
                             f"{self.cfg['max_retries']}+ failed logins within {human_time(window)}; {action} (offence #{n})",
                             key=f"brute|{ip}|{n}", entity={"ip": ip, "handled": banned})


# --------------------------------------------------------------------------------------
# Integrity guard (files + Windows registry persistence points)
# --------------------------------------------------------------------------------------

WIN_RUN_KEYS = [r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"]
PERSISTENCE_WORDS = ("cron", "systemd", "autostart", "launchagents", "launchdaemons", "startup", "/tasks/", "startupitems",
                     "rc.local", "profile.d", ".bashrc", ".zshrc", ".profile", ".zprofile", "registry:", "wmi:", "ld.so",
                     "modules-load", "udev", "authorized_keys", "securityagentplugins", "bootsector:", "suid:")
# Integrity snapshot keys that are NOT filesystem paths (so is_own_path must not be run on them).
INTEGRITY_PSEUDO = ("bootsector:", "suid:", "registry:", "wmi:", "rootcert:", "config:")


def stable_disk_id(dev: str) -> str:
    """A name for a disk that stays put when /dev/sdX is reassigned (e.g. a USB is replugged):
    its /dev/disk/by-id serial where available, else the kernel device name. Prevents a boot
    sector from looking 'new' just because the kernel gave the disk a different /dev/sdX (DEF-025)."""
    try:
        want = os.path.realpath(dev)
        best = None
        for name in sorted(os.listdir("/dev/disk/by-id")):
            if "-part" in name:   # skip partitions, we hash the whole-disk device
                continue
            if os.path.realpath(os.path.join("/dev/disk/by-id", name)) != want:
                continue
            if name.startswith(("wwn-", "nvme-eui", "nvme-", "ata-", "scsi-", "usb-")):
                return name
            best = best or name
        if best:
            return best
    except OSError:
        pass
    return dev


def registry_snapshot() -> dict:
    """Windows autostart, security and trust points in the registry."""
    import winreg
    snap = {}

    def put(key: str, val, sev: str) -> None:
        snap[key] = {"h": hashlib.sha256(str(val).encode()).hexdigest(), "sev": sev, "value": str(val)[:300]}

    def values(root, root_name, sub, sev, only=None):
        try:
            with winreg.OpenKey(root, sub) as key:
                i = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(key, i)
                    except OSError:
                        break
                    i += 1
                    if not only or name in only:
                        put(f"registry:{root_name}\\{sub}\\{name}", val, sev)
        except OSError:
            pass

    def subkeys(root, root_name, sub, sev, value_name=None):
        try:
            with winreg.OpenKey(root, sub) as key:
                i = 0
                while True:
                    try:
                        child = winreg.EnumKey(key, i)
                    except OSError:
                        break
                    i += 1
                    if value_name is None:
                        put(f"registry:{root_name}\\{sub}\\{child}", child, sev)
                        continue
                    with contextlib.suppress(OSError):
                        with winreg.OpenKey(key, child) as ck:
                            val, _ = winreg.QueryValueEx(ck, value_name)
                            put(f"registry:{root_name}\\{sub}\\{child}\\{value_name}", val, sev)
        except OSError:
            pass

    hklm = winreg.HKEY_LOCAL_MACHINE
    for sub in WIN_RUN_KEYS:
        values(hklm, "HKLM", sub, "high")
    values(hklm, "HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "high", {"Shell", "Userinit", "Notify"})
    for sub in (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows"):
        values(hklm, "HKLM", sub, "critical", {"AppInit_DLLs", "LoadAppInit_DLLs"})
    values(hklm, "HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa", "high",
           {"Security Packages", "Authentication Packages", "Notification Packages", "RunAsPPL"})
    values(hklm, "HKLM", r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "critical", {"UseLogonCredential"})
    for kind in ("Paths", "Processes", "Extensions", "IpAddresses"):
        values(hklm, "HKLM", rf"SOFTWARE\Microsoft\Windows Defender\Exclusions\{kind}", "critical")
    subkeys(hklm, "HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", "critical", "Debugger")
    subkeys(hklm, "HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit", "critical", "MonitorProcess")
    subkeys(hklm, "HKLM", r"SYSTEM\CurrentControlSet\Services", "medium", "ImagePath")
    subkeys(hklm, "HKLM", r"SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates", "high")
    subkeys(hklm, "HKLM", r"SOFTWARE\Policies\Microsoft\SystemCertificates\Root\Certificates", "high")
    subkeys(hklm, "HKLM", r"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices", "medium")
    with contextlib.suppress(OSError):
        with winreg.OpenKey(winreg.HKEY_USERS, "") as users:
            i = 0
            while True:
                try:
                    sid = winreg.EnumKey(users, i)
                except OSError:
                    break
                i += 1
                if sid.startswith("S-1-5-21") and not sid.endswith("_Classes"):
                    for sub in WIN_RUN_KEYS[:2]:
                        values(winreg.HKEY_USERS, "HKU", f"{sid}\\{sub}", "high")
                    values(winreg.HKEY_USERS, "HKU", rf"{sid}\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                           "high", {"ProxyServer", "AutoConfigURL", "ProxyEnable"})
                    subkeys(winreg.HKEY_USERS, "HKU", rf"{sid}\Software\Microsoft\SystemCertificates\Root\Certificates", "high")
    return snap


def boot_sector_items() -> dict:
    """Hash of the first 4 KiB of each disk (MBR + GPT header) - catches boot-sector viruses/bootkits."""
    if IS_WIN:
        devices = [rf"\\.\PhysicalDrive{i}" for i in range(4)]
    elif IS_MAC:
        devices = ["/dev/rdisk0", "/dev/rdisk1"]
    else:
        try:
            devices = [f"/dev/{d}" for d in os.listdir("/sys/block")
                       if not d.startswith(("loop", "ram", "zram", "dm-", "sr", "md", "nbd", "fd"))]
        except OSError:
            devices = []
    items = {}
    for dev in devices:
        try:
            with open(dev, "rb") as fh:
                data = fh.read(4096)
        except OSError:
            continue
        if len(data) >= 512:
            name = stable_disk_id(dev) if PLATFORM == "linux" else dev
            items[f"bootsector:{name}"] = {"h": hashlib.sha256(data).hexdigest(), "sev": "critical"}
    return items


def suid_items() -> dict:
    """Every setuid/setgid program on the system (new ones are privilege-escalation backdoors)."""
    items = {}
    for root in ("/usr/bin", "/usr/sbin", "/usr/lib", "/usr/libexec", "/usr/local", "/opt", "/bin", "/sbin"):
        for dirpath, dirnames, filenames in os.walk(root):
            for fname in filenames:
                path = os.path.join(dirpath, fname)
                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                    items[f"suid:{path}"] = {"h": "setuid" if st.st_mode & stat.S_ISUID else "setgid", "sev": "high"}
    return items


def mac_trust_items() -> dict:
    items = {}
    out = run(["security", "find-certificate", "-a", "-Z", "/Library/Keychains/System.keychain"], timeout=60).stdout
    for h in re.findall(r"SHA-256 hash:\s*([0-9A-Fa-f]+)", out):
        items[f"rootcert:System.keychain:{h}"] = {"h": h, "sev": "high"}
    for name, cmd, sev in (("trust-settings", ["security", "dump-trust-settings", "-d"], "high"),
                           ("profiles", ["profiles", "list", "-all"], "high"),
                           ("proxy", ["scutil", "--proxy"], "high")):
        res = run(cmd, timeout=60)
        if res.returncode == 0 or res.stdout:
            items[f"config:{name}"] = {"h": hashlib.sha256(res.stdout.encode()).hexdigest(), "sev": sev,
                                       "value": res.stdout.strip()[:300]}
    return items


def windows_wmi_items() -> dict:
    out = run_powershell("Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue"
                         " | ForEach-Object { $_.__CLASS + '|' + $_.Name }")
    return {f"wmi:{line.strip()}": {"h": "present", "sev": "critical"} for line in out.splitlines() if line.strip()}


class IntegrityGuard:
    def __init__(self, g: "Guardian"):
        self.g = g
        self.cfg = g.cfg["integrity"]
        self.path = Path(g.cfg["state_dir"]) / "integrity.json"
        self.entries = [e if isinstance(e, dict) else {"path": e} for e in self.cfg["files"]]
        self._extra: dict | None = None
        self._extra_at = 0.0

    def extra_items(self) -> dict:
        if self._extra is not None and time.time() - self._extra_at < 1800:
            return self._extra
        items = {}
        try:
            if self.cfg.get("boot_sector", True):
                items.update(boot_sector_items())
            if PLATFORM == "linux":
                items.update(suid_items())
            elif IS_MAC:
                items.update(mac_trust_items())
            elif IS_WIN:
                items.update(windows_wmi_items())
        except Exception as exc:  # noqa: BLE001
            log.debug("extra integrity checks failed: %s", exc)
        self._extra, self._extra_at = items, time.time()
        return items

    def snapshot(self) -> dict:
        snap = {}
        for entry in self.entries:
            sev = entry.get("severity", "medium")
            for path in expand([entry["path"]]):
                try:
                    st = os.lstat(path)
                    if stat.S_ISLNK(st.st_mode):
                        digest = "link:" + os.readlink(path)
                    elif stat.S_ISREG(st.st_mode):
                        digest = sha256_file(path)
                    else:
                        continue
                except OSError:
                    continue
                snap[path] = {"h": digest, "sev": sev}
        if IS_WIN and self.cfg.get("registry", True):
            try:
                snap.update(registry_snapshot())
            except Exception as exc:  # noqa: BLE001
                log.debug("registry snapshot failed: %s", exc)
        snap.update(self.extra_items())
        return snap

    @staticmethod
    def hint(path: str, item: dict | None = None) -> str:
        p = npath(path)
        value = f" Value: {item['value']}" if item and item.get("value") else ""
        if p.startswith("bootsector:"):
            return "The disk's boot sector changed - boot-sector virus / bootkit, unless you just repartitioned or installed an OS."
        if p.startswith("suid:"):
            return "New setuid/setgid program - a classic privilege-escalation backdoor unless a package update added it."
        if p.startswith("wmi:"):
            return "WMI event consumer = fileless persistence used by advanced malware."
        if p.startswith("rootcert:") or "\\certificates\\" in p or "ca-certificates" in p or "ca-trust" in p:
            return "A new TRUSTED ROOT CERTIFICATE - lets someone decrypt your HTTPS traffic (MITM / SSL interception)."
        if p.startswith("config:proxy") or "internet settings" in p:
            return "Your system proxy changed - traffic can be intercepted (MITM, banking trojans, adware)." + value
        if p.startswith("config:profiles"):
            return "A configuration profile changed - profiles can add root certificates, proxies and VPNs."
        if p.startswith("registry:"):
            if "exclusions" in p:
                return "A Microsoft Defender EXCLUSION was added - malware does this to hide from antivirus." + value
            if "wdigest" in p:
                return "Windows was set to keep passwords in memory as plain text (Mimikatz prep)." + value
            if "image file execution options" in p or "silentprocessexit" in p:
                return "A debugger hijack was set on a program - a known backdoor trick (e.g. sticky-keys)." + value
            if "appinit" in p or "\\lsa\\" in p:
                return "DLL injection / credential-theft persistence point changed." + value
            if "bthport" in p:
                return "A new Bluetooth device was paired."
            if "\\services\\" in p:
                return "A Windows service was added or changed. Check it belongs to software you installed." + value
            return "A program was set to start automatically via the registry." + value
        if "bluetooth" in p:
            return "A new Bluetooth device was paired."
        if p.startswith(("/boot", "/efi")):
            return "Boot files changed - expected only after a kernel/bootloader update; otherwise bootkit / evil-maid tampering."
        if p.endswith(("sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe")):
            return "Accessibility program replaced - the 'sticky keys' login-screen backdoor."
        if "authorized_keys" in p:
            return "An SSH key that can log in changed. If you didn't add a key, remove unknown lines NOW."
        if "ld.so.preload" in p:
            return "Classic rootkit technique - this file should normally not exist."
        if p.endswith(("shadow", "passwd", "group")) or "sudoers" in p:
            return "Accounts, passwords or admin rights changed. Expected only if you did it (or an update did)."
        if any(k in p for k in PERSISTENCE_WORDS):
            return "Something set itself to run automatically. Check it is a program you installed."
        if "pam.d" in p:
            return "Login rules changed - expected after system updates, otherwise investigate."
        if "/etc/resolver" in p or p.endswith("hosts"):
            return "Name resolution changed - can redirect websites to fake copies (pharming / DNS hijack)."
        return "Verify this change was made by you or a software update."

    def report(self, what: str, path: str, item: dict) -> None:
        persistence = any(k in npath(path) for k in PERSISTENCE_WORDS)
        self.g.alerter.alert(item["sev"], "integrity", f"{what}: {path}", self.hint(path, item),
                             key=f"integ|{path}|{item['h']}", dedupe=0,
                             entity={"path": path, "persistence": persistence, "value": item.get("value", ""),
                                     "handled": False} if persistence else None)

    def loop(self) -> None:
        base = read_json(self.path)
        if base is None:
            base = self.snapshot()
            atomic_write_json(self.path, base)
            self.g.alerter.alert("info", "integrity", f"Integrity baseline created ({len(base)} items)", dedupe=0)
            for path, item in base.items():
                if item["sev"] == "critical" and not path.startswith(("bootsector:", "registry:", "wmi:")):
                    self.g.alerter.alert("critical", "integrity", f"Dangerous item present: {path}",
                                         self.hint(path, item), key=f"integ|{path}", dedupe=0)
        while not self.g.stopping.wait(self.cfg["interval_seconds"]):
            try:
                if take_request(self.g.cfg["state_dir"], "rebaseline-integrity"):
                    self._extra = None
                    base = self.snapshot()
                    atomic_write_json(self.path, base)
                    self.g.alerter.alert("info", "integrity", "Integrity baseline reset", dedupe=0)
                    continue
                current = self.snapshot()
                changed = False
                for path, item in current.items():
                    old = base.get(path)
                    if old is None:
                        what = "New"
                    elif old["h"] != item["h"]:
                        what = "Changed"
                    else:
                        continue
                    # Never alarm on Mahoraga's own files (e.g. its systemd units) - self-protection.
                    # Pseudo keys (bootsector:, suid:, ...) are not filesystem paths, so skip the check.
                    if not path.startswith(INTEGRITY_PSEUDO) and is_own_path(path):
                        changed = True
                        continue
                    # A boot sector seen for the first time (a disk just attached) is a baseline to
                    # record, not a bootkit. Only a CHANGE on a disk we already know is critical (DEF-025).
                    if what == "New" and path.startswith("bootsector:"):
                        changed = True
                        self.g.alerter.alert("info", "integrity", f"Boot sector baseline recorded: {path}",
                                             "First time this disk's boot sector was seen - saved as the baseline. "
                                             "You'll be warned only if it changes later.",
                                             key=f"integ-base|{path}", dedupe=0)
                        continue
                    changed = True
                    self.report(what, path, item)
                for path in set(base) - set(current):
                    changed = True
                    self.g.alerter.alert("low", "integrity", f"Removed: {path}", "", key=f"integ-rm|{path}", dedupe=0)
                if changed:
                    base = current
                    atomic_write_json(self.path, base)
            except Exception:  # noqa: BLE001
                log.exception("integrity guard error")


# --------------------------------------------------------------------------------------
# Threat intelligence: known botnet C2 / criminal networks + fresh malware hashes
# --------------------------------------------------------------------------------------
class ThreatIntel:
    def __init__(self, cfg: dict):
        self.cfg = cfg["intel"]
        self.dir = Path(cfg["state_dir"]) / "intel"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.single: dict[int, str] = {}
        self.nets: dict[int, dict[int, str]] = {}
        self.hashes: set[str] = set()
        self.counts: dict[str, int] = {}
        self._stamp = None
        self.load()

    def feeds(self) -> dict:
        feeds = dict(self.cfg["ip_feeds"])
        feeds["learned"] = {"url": "", "block": True, "label": "address used by malware Mahoraga captured and studied"}
        return feeds

    def _signature(self):
        sig = []
        for p in sorted(self.dir.glob("*")):
            with contextlib.suppress(OSError):
                sig.append((p.name, p.stat().st_mtime))
        return tuple(sig)

    @staticmethod
    def parse_networks(text: str) -> list:
        out = []
        for m in re.finditer(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?(?![\d.])", text):
            try:
                net = ipaddress.ip_network(f"{m.group(1)}/{m.group(2) or 32}", strict=False)
            except ValueError:
                continue
            if net.prefixlen >= 8 and net.network_address.is_global:
                out.append(net)
        return out

    def load(self) -> None:
        single, nets, counts = {}, {}, {}
        for name in self.feeds():
            path = self.dir / f"{name}.txt"
            if not path.exists():
                continue
            networks = self.parse_networks(path.read_text(encoding="utf-8", errors="ignore"))
            for net in networks:
                if net.prefixlen == 32:
                    single[int(net.network_address)] = name
                else:
                    nets.setdefault(net.prefixlen, {})[int(net.network_address) >> (32 - net.prefixlen)] = name
            counts[name] = len(networks)
        hashes = read_json(self.dir / "hashes.json", {}) or {}
        self.single, self.nets, self.hashes = single, nets, set(hashes)
        counts["malware_hashes"] = len(hashes)
        self.counts = counts
        self._stamp = self._signature()

    def maybe_reload(self) -> None:
        if self._signature() != self._stamp:
            self.load()

    def lookup(self, ip: str):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if addr.version == 6:
            if not addr.ipv4_mapped:
                return None
            addr = addr.ipv4_mapped
        value = int(addr)
        name = self.single.get(value)
        if name is None:
            for plen, table in self.nets.items():
                name = table.get(value >> (32 - plen))
                if name:
                    break
        return (name, self.feeds().get(name, {})) if name else None

    def block_networks(self) -> list[str]:
        nets = set()
        for name, spec in self.feeds().items():
            path = self.dir / f"{name}.txt"
            if spec.get("block") and path.exists():
                nets.update(str(n) for n in self.parse_networks(path.read_text(encoding="utf-8", errors="ignore")))
        return sorted(nets)

    def learn_ips(self, ips, why: str) -> int:
        path = self.dir / "learned.txt"
        existing = path.read_text(encoding="utf-8", errors="ignore") if path.exists() else ""
        new = [ip for ip in ips if is_public_ip(ip) and ip not in existing]
        if new:
            with open(path, "a", encoding="utf-8") as fh:
                fh.writelines(f"{ip}  # {why[:80]}\n" for ip in new)
            self.load()
        return len(new)

    @staticmethod
    def download(url: str, limit: int = 30 * 1024 * 1024) -> str:
        req = urllib.request.Request(url, headers={"User-Agent": f"Mahoraga-Guardian/{VERSION}"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.read(limit).decode("utf-8", "ignore")

    def stale(self) -> bool:
        files = [self.dir / f"{n}.txt" for n in self.cfg["ip_feeds"]] + [self.dir / "hashes.json"]
        ages = [time.time() - f.stat().st_mtime for f in files if f.exists()]
        return not ages or min(ages) > self.cfg["update_hours"] * 3600

    def update(self) -> dict:
        results = {}
        for name, spec in self.cfg["ip_feeds"].items():
            try:
                text = self.download(spec["url"])
                n = len(self.parse_networks(text))
                if n:
                    (self.dir / f"{name}.txt").write_text(text, encoding="utf-8")
                results[name] = n
            except Exception as exc:  # noqa: BLE001
                results[name] = f"failed: {exc}"
        hashes = read_json(self.dir / "hashes.json", {}) or {}
        now = time.time()
        for name, url in self.cfg["hash_feeds"].items():
            try:
                found = set(re.findall(r"\b[a-f0-9]{64}\b", self.download(url).lower()))
                for h in found:
                    hashes.setdefault(h, now)
                results[name] = len(found)
            except Exception as exc:  # noqa: BLE001
                results[name] = f"failed: {exc}"
        cutoff = now - self.cfg["keep_hash_days"] * 86400
        atomic_write_json(self.dir / "hashes.json", {h: t for h, t in hashes.items() if t >= cutoff})
        self.load()
        return results


# --------------------------------------------------------------------------------------
# Web attack guard - a small WAF that reads your web server's access logs
# --------------------------------------------------------------------------------------
WEB_RULES = [(re.compile(rx, re.I), weight, label) for rx, weight, label in [
    (r"\$\{\s*(jndi|\$\{\s*(lower|upper|env|sys|::-))", 10, "Log4Shell exploit (Log4j JNDI injection)"),
    (r"\(\)\s*\{\s*:?\s*;\s*\}\s*;", 10, "Shellshock exploit (bash CVE-2014-6271)"),
    (r"(\bunion\b[\s(/*]+(all[\s(/*]+)?select\b|\bselect\b.{1,80}\bfrom\b.{1,80}\bwhere\b|'\s*(or|and)\s+'?\w+'?\s*=\s*'?\w+|"
     r"\bor\s+1\s*=\s*1\b|\b(sleep|benchmark|pg_sleep)\s*\(\s*\d|waitfor\s+delay|information_schema|load_file\s*\(|"
     r"into\s+(out|dump)file|xp_cmdshell|;\s*(drop|truncate)\s+table|extractvalue\s*\(|updatexml\s*\()", 3, "SQL injection"),
    (r"(\[\$(ne|gt|lt|regex|where)\]|\$where\s*:|\{\s*\"?\$(ne|gt|regex)\"?\s*:)", 3, "NoSQL injection"),
    (r"(<\s*script\b|javascript\s*:|\bon(error|load|mouseover|focus|toggle|animationstart)\s*=|<\s*svg[^>]*\bon\w+\s*=|"
     r"<\s*img[^>]+onerror|document\.cookie|<\s*iframe|\balert\s*\(|\bprompt\s*\()", 2, "Cross-site scripting (XSS)"),
    (r"((\.\.|%2e%2e)[/\\]){2,}|/etc/(passwd|shadow|hosts)\b|\bwin\.ini\b|\bboot\.ini\b|/proc/self/(environ|cmdline|fd)|c:\\windows\\",
     3, "Path traversal / local file inclusion"),
    (r"\b(php|zip|phar|expect|glob)://|\bfile:///|data://text", 3, "File inclusion via stream wrapper (LFI/RFI)"),
    (r"[?&][\w.-]*(file|page|include|inc|path|template|doc|folder|lang)=(https?|ftp)://", 3, "Remote file inclusion (RFI)"),
    (r"([;|`]|\$\(|&&|\|\|)\s*(cat|id|whoami|uname|wget|curl|nc|ncat|bash|sh|powershell|cmd|ping|nslookup)\b",
     4, "Command injection"),
    (r"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|"
     r"[?&][\w.-]*(url|uri|dest|redirect|target|proxy|feed|host|site|callback)=(https?://)?(127\.\d+\.\d+\.\d+|localhost|0\.0\.0\.0|\[::1?\])",
     3, "Server-side request forgery (SSRF)"),
    (r"<!\s*(entity|doctype)[^>]*(system|public|\[)", 3, "XML external entity (XXE)"),
    (r"(\{\{.{0,30}(\d+\s*\*\s*\d+|config|self\.|__class__|__globals__|request\.application|lipsum|cycler)|"
     r"\$\{\s*\d+\s*\*\s*\d+\s*\}|<%=?\s*\d+\s*\*\s*\d+|#\{\s*\d+\s*\*\s*\d+)", 3, "Server-side template injection (SSTI)"),
    (r"(rO0AB|aced0005|O:\d+:\"[\w\\]+\":\d+:\{|__reduce__|ysoserial|java\.lang\.Runtime|ObjectDataProvider|TypeConfuseDelegate)",
     4, "Deserialization attack"),
    (r"\(\|?\s*(objectclass|cn|uid|mail)\s*=\s*\*\s*\)|\*\)\(\|", 2, "LDAP injection"),
    (r"(/\.env\b|/\.git/(config|head)|/wp-config\.php|/\.aws/credentials|/\.ssh/id_|/server-status|/phpmyadmin|/\.ds_store|"
     r"/backup\.(zip|sql|tar|gz)|/\.htpasswd|/actuator/(env|heapdump)|/debug/pprof|/\.vscode/sftp\.json)", 1,
     "Probing for secrets / config files"),
    (r"(/cgi-bin/.*\.(sh|cgi|pl)|/boaform/|/hnap1|/vendor/phpunit/.*eval-stdin|/solr/admin|/owa/auth/|/remote/fgt_lang|"
     r"/autodiscover/autodiscover\.json.*powershell|/mgmt/tm/util/bash|/cgi-bin/luci|/setup\.cgi|/goform/|/\.well-known/.*\.\./)",
     2, "Known exploit probe"),
    (r"(sqlmap|nikto|nmap|masscan|zgrab|nuclei|wpscan|dirbuster|gobuster|ffuf|acunetix|netsparker|hydra|joomscan|wfuzz|commix|"
     r"jaeles|burpcollaborator|interact\.sh|oast\.(fun|me|pro|online))", 2, "Attack tool / vulnerability scanner"),
    (r"/(uploads?|images?|files|tmp|media|assets)/[^ ?\"]*\.(php\d?|phtml|phar|jspx?|aspx?|ashx|cgi)(\?|\s|\"|$)",
     3, "Request to a script inside an upload folder (webshell)"),
    (r"[?&](cmd|exec|command|execute|run)=[^&\s]*(whoami|\bid\b|uname|\bdir\b|\bls\b|\bcat\b|ipconfig|ifconfig|net\s+user)",
     10, "Webshell command"),
    (r"(\r?\n|%0d%0a)\s*(set-cookie|location)\s*:", 3, "HTTP response splitting / header injection"),
]]
COMBINED_RX = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[[^\]]+\] "(?P<method>[A-Z]{3,10}) (?P<uri>\S+)[^"]*" (?P<status>\d{3}) \S+'
                         r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')
LOGIN_PATH_RX = re.compile(r"(wp-login\.php|xmlrpc\.php|/login|/signin|/sign-in|/auth|/session|/user/login|/administrator|"
                           r"/admin/?$|/api/(v\d+/)?(auth|login|token))", re.I)


def parse_access_line(line: str, fields=None) -> dict | None:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    if line.startswith("{"):
        try:
            j = json.loads(line)
        except ValueError:
            return None
        req = j.get("request") if isinstance(j.get("request"), dict) else {}
        ua = (req.get("headers") or {}).get("User-Agent") or [""]
        return {"ip": j.get("client_ip") or req.get("client_ip") or req.get("remote_ip") or j.get("remote_ip") or "",
                "method": req.get("method", ""), "uri": req.get("uri", ""), "status": str(j.get("status", "")),
                "ua": ua[0] if isinstance(ua, list) else str(ua)}
    m = COMBINED_RX.match(line)
    if m:
        return {"ip": m["ip"], "method": m["method"], "uri": m["uri"], "status": m["status"], "ua": m["ua"] or ""}
    if fields:  # IIS W3C format
        parts = line.split(" ")
        if len(parts) == len(fields):
            f = dict(zip(fields, parts))
            query = f.get("cs-uri-query", "-")
            return {"ip": f.get("c-ip", ""), "method": f.get("cs-method", ""),
                    "uri": f.get("cs-uri-stem", "") + ("?" + query if query not in ("-", "") else ""),
                    "status": f.get("sc-status", ""), "ua": f.get("cs(User-Agent)", "").replace("+", " ")}
    ip = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
    return {"ip": ip.group(1) if ip else "", "method": "", "uri": line, "status": "", "ua": ""}


class WebGuard:
    def __init__(self, g: "Guardian"):
        self.g = g
        self.cfg = g.cfg["web"]
        self.tail = TailFollower(self.cfg["logs"])
        self.fields: dict[str, list] = {}
        self.strikes: dict[str, deque] = defaultdict(deque)
        self.rate: dict[str, deque] = defaultdict(deque)
        self.logins: dict[str, deque] = defaultdict(deque)
        self.notfound: dict[str, deque] = defaultdict(deque)
        self.login_ips: deque = deque()

    def loop(self) -> None:
        log.info("Web guard following: %s", ", ".join(self.tail.files()) or "no web-server logs yet (will pick them up)")
        while not self.g.stopping.wait(2):
            try:
                for path, line in self.tail.read_new():
                    if line.startswith("#Fields:"):
                        self.fields[path] = line.split()[1:]
                        continue
                    self.handle(line, self.fields.get(path))
                if len(self.rate) > 50000:
                    self.rate.clear()
                    self.notfound.clear()
            except Exception:  # noqa: BLE001
                log.exception("web guard error")

    @staticmethod
    def _push(q: deque, now: float, window: float) -> int:
        q.append(now)
        while q and now - q[0] > window:
            q.popleft()
        return len(q)

    def handle(self, line: str, fields=None) -> None:
        req = parse_access_line(line, fields)
        if not req or not req["ip"]:
            return
        ip = req["ip"]
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return
        now, win, cfg = time.time(), self.cfg["window_seconds"], self.cfg
        text = f'{req["method"]} {req["uri"]} {req["ua"]}'
        decoded = urllib.parse.unquote_plus(urllib.parse.unquote_plus(text))
        hits = [(w, label) for rx, w, label in WEB_RULES if rx.search(decoded)]
        if self._push(self.rate[ip], now, 60) == cfg["flood_per_minute"]:
            hits.append((10, f"HTTP flood: {cfg['flood_per_minute']}+ requests/min (DoS)"))
        if req["status"] == "404" and self._push(self.notfound[ip], now, 60) == cfg["notfound_per_minute"]:
            hits.append((5, "Directory / file brute forcing (404 flood)"))
        if req["method"] == "POST" and LOGIN_PATH_RX.search(req["uri"]):
            if self._push(self.logins[ip], now, win) == cfg["login_posts"]:
                hits.append((10, "Web login brute force / credential stuffing"))
            self.login_ips.append((now, ip))
            while self.login_ips and now - self.login_ips[0][0] > win:
                self.login_ips.popleft()
            distinct = {i for _, i in self.login_ips}
            if len(distinct) >= cfg["spray_ips"]:
                self.g.alerter.alert("high", "web", "Distributed login attack on your website",
                                     f"{len(distinct)} IPs posting to login pages in {human_time(win)} "
                                     "(password spraying / credential stuffing). Add 2FA / rate limits.",
                                     key="web-spray", dedupe=3600)
        if not hits:
            return
        labels = sorted({label for _, label in hits})
        self.g.stats["web_attacks"] += 1
        self.g.alerter.alert("medium", "web", f"Web attack from {ip}: {labels[0]}",
                             f'{", ".join(labels)} | {req["method"]} {req["uri"][:200]}', key=f"webhit|{ip}", dedupe=3600)
        q = self.strikes[ip]
        for w, _ in hits:
            q.append((now, w))
        while q and now - q[0][0] > win:
            q.popleft()
        if sum(w for _, w in q) >= cfg["ban_threshold"]:
            q.clear()
            self.g.ban_ip(ip, cfg["ban_seconds"], f"web attacks: {', '.join(labels)}", category="web")


# --------------------------------------------------------------------------------------
# Network attack watch: ARP spoofing / MITM, DNS hijack, evil-twin Wi-Fi, SYN flood, port scans
# --------------------------------------------------------------------------------------
def _norm_mac(mac: str) -> str:
    parts = re.split(r"[:-]", mac.strip().lower())
    return ":".join(p.zfill(2) for p in parts) if len(parts) == 6 else mac.lower()


def default_gateway() -> str | None:
    try:
        if PLATFORM in ("linux", "android"):
            with open("/proc/net/route") as fh:
                for line in fh.readlines()[1:]:
                    f = line.split()
                    if len(f) > 2 and f[1] == "00000000":
                        return str(ipaddress.IPv4Address(bytes.fromhex(f[2])[::-1]))
        elif IS_MAC:
            m = re.search(r"gateway:\s*(\S+)", run(["route", "-n", "get", "default"], timeout=10).stdout)
            return m.group(1) if m else None
        elif IS_WIN:
            m = re.search(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", run(["route", "print", "-4", "0.0.0.0"],
                          timeout=10).stdout, re.M)
            return m.group(1) if m else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return None


def arp_table() -> dict[str, str]:
    table = {}
    try:
        if PLATFORM in ("linux", "android"):
            with open("/proc/net/arp") as fh:
                for line in fh.readlines()[1:]:
                    f = line.split()
                    if len(f) >= 4 and f[2] != "0x0":
                        table[f[0]] = _norm_mac(f[3])
        elif IS_MAC:
            for m in re.finditer(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-f:]+)", run(["arp", "-an"], timeout=10).stdout):
                table[m.group(1)] = _norm_mac(m.group(2))
        elif IS_WIN:
            for m in re.finditer(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f-]{17})\s+dynamic", run(["arp", "-a"], timeout=10).stdout,
                                 re.M | re.I):
                table[m.group(1)] = _norm_mac(m.group(2))
    except (OSError, subprocess.TimeoutExpired):
        pass
    return {ip: mac for ip, mac in table.items()
            if mac not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") and not mac.startswith("01:00:5e")}


def dns_servers() -> list[str]:
    try:
        if PLATFORM == "linux":
            path = "/run/systemd/resolve/resolv.conf" if os.path.exists("/run/systemd/resolve/resolv.conf") else "/etc/resolv.conf"
            with open(path) as fh:
                return sorted({l.split()[1] for l in fh if l.startswith("nameserver") and len(l.split()) > 1})
        if IS_MAC:
            return sorted(set(re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", run(["scutil", "--dns"], timeout=10).stdout)))
        if IS_WIN:
            out = run(["netsh", "interface", "ip", "show", "dnsservers"], timeout=15).stdout
            return sorted(set(re.findall(r"\b(\d+\.\d+\.\d+\.\d+)\b", out)))
    except (OSError, subprocess.TimeoutExpired):
        pass
    return []


def current_wifi() -> dict | None:
    try:
        if PLATFORM == "linux" and shutil.which("nmcli"):
            out = run(["nmcli", "-t", "-f", "ACTIVE,SSID,BSSID,SECURITY", "dev", "wifi", "list", "--rescan", "no"], timeout=15).stdout
            for line in out.splitlines():
                parts = [p.replace("\\:", ":") for p in re.split(r"(?<!\\):", line)]
                if len(parts) >= 4 and parts[0] == "yes":
                    return {"ssid": parts[1], "bssid": parts[2].lower(), "security": parts[3] or "open"}
        elif IS_WIN:
            out = run(["netsh", "wlan", "show", "interfaces"], timeout=15).stdout
            if re.search(r"^\s*State\s*:\s*connected", out, re.M | re.I):
                g = lambda k: (re.search(rf"^\s*{k}\s*:\s*(.+)$", out, re.M) or [None, ""])[1].strip()  # noqa: E731
                return {"ssid": g("SSID"), "bssid": g("BSSID").lower(), "security": g("Authentication") or "open"}
        elif IS_MAC and shutil.which("wdutil"):
            out = run(["wdutil", "info"], timeout=20).stdout
            g = lambda k: (re.search(rf"^\s*{k}\s*:\s*(.+)$", out, re.M) or [None, ""])[1].strip()  # noqa: E731
            if g("SSID") and "redacted" not in g("SSID").lower():
                return {"ssid": g("SSID"), "bssid": g("BSSID").lower(), "security": g("Security") or "open"}
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def wifi_rank(security: str) -> int:
    s = (security or "").lower()
    if "wpa3" in s or "sae" in s:
        return 4
    if "wpa2" in s or "rsn" in s:
        return 3
    if "wpa" in s:
        return 2
    if "wep" in s:
        return 1
    return 0


class NetWatch:
    def __init__(self, g: "Guardian"):
        self.g = g
        self.cfg = g.cfg["netwatch"]
        self.path = Path(g.cfg["state_dir"]) / "netwatch.json"
        self.state = read_json(self.path, {}) or {}
        for k in ("gateways", "wifi", "dns"):
            self.state.setdefault(k, {})
        self.scan_hits: dict[str, deque] = defaultdict(deque)
        self.session_gw: dict[str, str] = {}

    def save(self) -> None:
        with contextlib.suppress(OSError):
            atomic_write_json(self.path, self.state)

    def loop(self) -> None:
        threading.Thread(target=self._portscan_loop, name="portscan-watch", daemon=True).start()
        while not self.g.stopping.is_set():
            for check in (self.check_lan, self.check_dns_answers, self.check_syn_flood):
                try:
                    check()
                except Exception:  # noqa: BLE001
                    log.exception("netwatch %s failed", check.__name__)
            self.g.stopping.wait(self.cfg["interval_seconds"])

    # -- ARP / gateway / DNS servers / Wi-Fi -----------------------------------------------
    def check_lan(self) -> None:
        wifi = current_wifi() if self.cfg.get("wifi", True) else None
        gw = default_gateway()
        arp = arp_table()
        net = (wifi or {}).get("ssid") or gw or "?"
        if wifi:
            self.check_wifi(wifi)
        gw_mac = arp.get(gw) if gw else None
        if gw and gw_mac:
            key = f"{net}|{gw}"
            known = self.state["gateways"].get(key)
            if known is None:
                self.state["gateways"][key] = gw_mac
                self.save()
            elif known != gw_mac:
                seen_now = self.session_gw.get(key) == known
                self.g.alerter.alert("high" if seen_now else "medium", "netwatch",
                                     f"Router identity changed on '{net}' (possible ARP spoofing / man-in-the-middle)",
                                     f"gateway {gw} was {known}, now {gw_mac}. If you didn't replace the router, someone on "
                                     "this network may be intercepting your traffic - disconnect and use a VPN.",
                                     key=f"gwmac|{key}|{gw_mac}", dedupe=3600)
                self.state["gateways"][key] = gw_mac
                self.save()
            self.session_gw[key] = gw_mac
            clones = [ip for ip, mac in arp.items() if mac == gw_mac and ip != gw]
            if clones:
                self.g.alerter.alert("high", "netwatch", "ARP spoofing: one device is pretending to be your router",
                                     f"{gw_mac} answers for router {gw} and also {', '.join(clones[:5])} (man-in-the-middle)",
                                     key=f"arpdup|{gw_mac}", dedupe=3600)
        servers = dns_servers()
        if servers:
            known = self.state["dns"].get(net)
            if known is None:
                self.state["dns"][net] = servers
                self.save()
            elif known != servers:
                self.g.alerter.alert("medium", "netwatch", f"DNS servers changed on '{net}'",
                                     f"{', '.join(known)} -> {', '.join(servers)}. If you (or your ISP) didn't change this, "
                                     "your router/DHCP may be hijacked (DNS hijacking / rogue DHCP).",
                                     key=f"dns|{net}|{servers}", dedupe=86400)
                self.state["dns"][net] = servers
                self.save()

    def check_wifi(self, wifi: dict) -> None:
        ssid, bssid, sec = wifi["ssid"], wifi["bssid"], wifi["security"]
        rank = wifi_rank(sec)
        known = self.state["wifi"].get(ssid)
        if rank == 0:
            self.g.alerter.alert("low", "netwatch", f"Connected to OPEN Wi-Fi '{ssid}'",
                                 "anyone nearby can read unencrypted traffic - use a VPN on this network",
                                 key=f"openwifi|{ssid}", dedupe=86400)
        if known is None:
            self.state["wifi"][ssid] = {"bssids": [bssid], "rank": rank}
            self.save()
            return
        if rank < known["rank"]:
            self.g.alerter.alert("high", "netwatch", f"Possible evil-twin Wi-Fi: '{ssid}' now has WEAKER security",
                                 f"was {['open', 'WEP', 'WPA', 'WPA2', 'WPA3'][known['rank']]}, now '{sec}' (access point {bssid}). "
                                 "A fake hotspot with the same name may be impersonating your network - disconnect.",
                                 key=f"twin|{ssid}|{bssid}", dedupe=3600)
        if bssid and bssid not in known["bssids"]:
            ouis = {b[:8] for b in known["bssids"]}
            sev = "medium" if bssid[:8] not in ouis else "info"
            self.g.alerter.alert(sev, "netwatch", f"New access point for Wi-Fi '{ssid}'",
                                 f"{bssid}{' from a different manufacturer - possible rogue access point / evil twin' if sev == 'medium' else ' (mesh/extender?)'}",
                                 key=f"newap|{ssid}|{bssid}", dedupe=86400)
            known["bssids"] = (known["bssids"] + [bssid])[-20:]
            self.save()

    def check_dns_answers(self) -> None:
        hosts_text = ""
        hosts = r"C:\Windows\System32\drivers\etc\hosts" if IS_WIN else "/etc/hosts"
        with contextlib.suppress(OSError):
            hosts_text = open(hosts, encoding="utf-8", errors="ignore").read().lower()
        results = {}

        def resolve(name):
            with contextlib.suppress(OSError):
                results[name] = {a[4][0] for a in socket.getaddrinfo(name, 443, proto=socket.IPPROTO_TCP)}

        for name in ("www.google.com", "www.microsoft.com", "www.cloudflare.com", "www.apple.com"):
            if name in hosts_text:
                continue
            t = threading.Thread(target=resolve, args=(name,), daemon=True)
            t.start()
            t.join(5)
        bad = {n: sorted(ips) for n, ips in results.items()
               if any(not is_public_ip(ip) for ip in ips) and ips}
        if bad:
            self.g.alerter.alert("high", "netwatch", "DNS is giving fake answers (DNS spoofing / pharming)",
                                 "; ".join(f"{n} -> {', '.join(ips)}" for n, ips in bad.items())
                                 + " - well-known sites resolve to private addresses. Could also be a captive portal.",
                                 key=f"dnsfake|{sorted(bad)}", dedupe=3600)

    def check_syn_flood(self) -> None:
        if psutil is None:
            return
        try:
            half_open = [c for c in psutil.net_connections(kind="tcp") if c.status == psutil.CONN_SYN_RECV and c.raddr]
        except (psutil.AccessDenied, OSError):
            return
        if len(half_open) < self.cfg["syn_flood_threshold"]:
            return
        sources = Counter(c.raddr.ip for c in half_open)
        top = sources.most_common(5)
        self.g.alerter.alert("high", "netwatch", f"SYN flood in progress ({len(half_open)} half-open connections)",
                             f"top sources: {', '.join(f'{ip} x{n}' for ip, n in top)} - DoS/DDoS attack. "
                             "Big floods must be stopped upstream (router/ISP/Cloudflare).", key="synflood", dedupe=600)
        for ip, n in top:
            if n >= 20:
                self.g.ban_ip(ip, 3600, f"SYN flood ({n} half-open connections)", category="netwatch")

    # -- port scans / floods from firewall drop logs ---------------------------------------
    def _portscan_loop(self) -> None:
        if IS_WIN:
            path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), r"System32\LogFiles\Firewall\pfirewall.log")
            tail = TailFollower([path])
            while not self.g.stopping.wait(3):
                for _, line in tail.read_new():
                    f = line.split()
                    if len(f) >= 8 and f[2] == "DROP":
                        self.drop_seen(f[4], f[7], f[3])
            return
        if PLATFORM != "linux" or not shutil.which("journalctl"):
            return
        while not self.g.stopping.is_set():
            proc = subprocess.Popen(["journalctl", "-k", "-f", "-n", "0", "-o", "cat"], stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, text=True, errors="replace")
            for line in proc.stdout:
                if self.g.stopping.is_set():
                    break
                if "SRC=" in line and re.search(r"BLOCK|DROP|REJECT|mahoraga", line):
                    m = re.search(r"SRC=(\S+).*?PROTO=(\w+)(?:.*?DPT=(\d+))?", line)
                    if m:
                        self.drop_seen(m.group(1), m.group(3) or "-", m.group(2))
            proc.terminate()
            self.g.stopping.wait(5)

    def drop_seen(self, src: str, dport: str, proto: str) -> None:
        if not is_public_ip(src) and not self.cfg.get("watch_lan_scans", True):
            return
        now = time.time()
        q = self.scan_hits[src]
        q.append((now, dport))
        while q and now - q[0][0] > self.cfg["portscan_window"]:
            q.popleft()
        ports = {p for _, p in q if p != "-"}
        if len(ports) >= self.cfg["portscan_ports"]:
            q.clear()
            self.g.ban_ip(src, 86400, f"port scan: probed {len(ports)} ports ({proto})", category="netwatch")
        elif len(q) >= self.cfg.get("flood_drops_per_window", 600):
            n = len(q)
            q.clear()
            self.g.ban_ip(src, 3600, f"flood: {n}+ blocked packets ({proto}) - DoS attempt", category="netwatch")
        if len(self.scan_hits) > 20000:
            self.scan_hits.clear()


# --------------------------------------------------------------------------------------
# USB / BadUSB / USB-drop protection
# --------------------------------------------------------------------------------------
def list_keyboards() -> dict[str, str]:
    found = {}
    try:
        if PLATFORM == "linux":
            with open("/proc/bus/input/devices") as fh:
                blocks = fh.read().split("\n\n")
            for block in blocks:
                bus = re.search(r"Bus=(\w+) Vendor=(\w+) Product=(\w+)", block)
                name = re.search(r'N: Name="([^"]*)"', block)
                handlers = re.search(r"H: Handlers=(.*)", block)
                ev = re.search(r"B: EV=(\w+)", block)
                if bus and handlers and "kbd" in handlers.group(1) and ev and \
                        (int(ev.group(1), 16) & 0x120013) == 0x120013 and bus.group(1) in ("0003", "0005"):
                    kid = f"{bus.group(1)}:{bus.group(2)}:{bus.group(3)}:{name.group(1) if name else ''}"
                    found[kid] = name.group(1) if name else kid
        elif IS_WIN:
            out = run(["pnputil", "/enum-devices", "/connected", "/class", "Keyboard"], timeout=30).stdout
            for block in re.split(r"\r?\n\r?\n", out):
                iid = re.search(r"Instance ID:\s+(.+)", block)
                desc = re.search(r"Device Description:\s+(.+)", block)
                if iid and not iid.group(1).upper().startswith(("ACPI\\", "ROOT\\")) and "TERMINAL" not in block.upper():
                    found[iid.group(1).strip()] = desc.group(1).strip() if desc else iid.group(1).strip()
        elif IS_MAC and shutil.which("hidutil"):
            out = run(["hidutil", "list", "--matching", '{"PrimaryUsagePage":1,"PrimaryUsage":6}'], timeout=20).stdout
            for line in out.splitlines():
                if re.search(r"0x[0-9a-fA-F]+\s+0x[0-9a-fA-F]+", line):
                    kid = re.sub(r"\s+", " ", re.sub(r"0x[0-9a-fA-F]{8,}", "", line)).strip()
                    found[kid] = kid
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return found


def removable_mounts() -> set[str]:
    mounts = set()
    if psutil is None:
        return mounts
    with contextlib.suppress(Exception):
        for part in psutil.disk_partitions(all=False):
            mp = part.mountpoint
            if IS_WIN and "removable" in (part.opts or ""):
                mounts.add(mp)
            elif PLATFORM == "linux" and mp.startswith(("/media/", "/run/media/", "/mnt/")):
                mounts.add(mp)
            elif IS_MAC and mp.startswith("/Volumes/"):
                mounts.add(mp)
    return mounts


class DeviceGuard:
    def __init__(self, g: "Guardian"):
        self.g = g
        self.cfg = g.cfg["devices"]
        self.path = Path(g.cfg["state_dir"]) / "devices.json"

    def loop(self) -> None:
        state = read_json(self.path, {}) or {}
        known_kbd = set(state.get("keyboards", []))
        first = not known_kbd
        drives = removable_mounts()
        interval = self.cfg["interval_seconds"] * (2 if IS_WIN else 1)
        while not self.g.stopping.is_set():
            try:
                kbds = list_keyboards()
                new = set(kbds) - known_kbd
                if new and not first:
                    for kid in new:
                        self.g.alerter.alert("high", "usb", f"New keyboard connected: {kbds[kid]}",
                                             "If you did NOT just plug in a keyboard, UNPLUG the last USB device now - "
                                             "'BadUSB' sticks and cables pretend to be keyboards and type commands.",
                                             key=f"kbd|{kid}", dedupe=0)
                if new:
                    known_kbd |= new
                    atomic_write_json(self.path, {"keyboards": sorted(known_kbd)})
                first = False
                now_drives = removable_mounts()
                for mp in now_drives - drives:
                    self.on_drive(mp)
                drives = now_drives
            except Exception:  # noqa: BLE001
                log.exception("device guard error")
            self.g.stopping.wait(interval)

    def on_drive(self, mp: str) -> None:
        notes = []
        with contextlib.suppress(OSError):
            names = os.listdir(mp)
            if any(n.lower() == "autorun.inf" for n in names):
                notes.append("contains autorun.inf (old USB-worm trick)")
            if sum(1 for n in names if n.lower().endswith(".lnk")) >= 2:
                notes.append("several shortcut files at the top level (USB-worm trick)")
        self.g.alerter.alert("medium" if notes else "info", "usb", f"USB drive connected: {mp}",
                             ("; ".join(notes) + " - ") * bool(notes) + "scanning it now", key=f"drive|{mp}", dedupe=60)
        if self.cfg.get("scan_new_drives", True):
            threading.Thread(target=self.g.run_full_scan, args=([mp], f"USB drive {mp}"), daemon=True).start()


# --------------------------------------------------------------------------------------
# Windows: System log + Microsoft Sysmon (code injection, LSASS dumping, hollowing, WMI)
# --------------------------------------------------------------------------------------
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
LSASS_SAFE = {"msmpeng", "csrss", "wininit", "svchost", "lsm", "services", "mrt", "taskmgr", "wmiprvse", "vmtoolsd",
              "smartscreen", "securityhealthservice", "msiexec", "trustedinstaller", "tiworker", "sgrmbroker",
              "mssense", "nissrv", "procexp", "procexp64", "lsass", "searchindexer", "mpdefendercoreservice"}


class WinEventGuard:
    def __init__(self, g: "Guardian"):
        self.g = g
        self.last: dict[str, int] = {}

    def _latest(self, channel: str):
        res = run(["wevtutil", "qe", channel, "/c:1", "/rd:true", "/f:xml"], timeout=60)
        if res.returncode:
            return None
        evs = parse_windows_events(res.stdout)
        return evs[0]["record"] if evs else 0

    def loop(self) -> None:
        channels = {"System": "EventID=7045 or EventID=104",
                    SYSMON_CHANNEL: "EventID=8 or EventID=10 or EventID=25 or EventID=7 or EventID=19 or EventID=20 or EventID=21"}
        for ch in list(channels):
            latest = self._latest(ch)
            if latest is None:
                del channels[ch]
                if ch == SYSMON_CHANNEL:
                    log.info("Sysmon not installed - code-injection detection uses process scanning only")
            else:
                self.last[ch] = latest
        while not self.g.stopping.wait(10):
            for ch, cond in channels.items():
                try:
                    query = f"*[System[({cond}) and EventRecordID>{self.last[ch]}]]"
                    res = run(["wevtutil", "qe", ch, f"/q:{query}", "/f:xml", "/c:300"], timeout=120)
                    for ev in parse_windows_events(res.stdout):
                        self.last[ch] = max(self.last[ch], ev["record"])
                        self.handle(ch, ev)
                except Exception:  # noqa: BLE001
                    log.exception("windows event guard error (%s)", ch)

    def _threat(self, pid, exe, sev, title, detail, kill):
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            pid = 0
        if pid and psutil:
            self.g.process_guard.threat(pid, exe, sev, title, detail, kill=kill, key=f"sysmon|{title}|{pid}")
        else:
            self.g.alerter.alert(sev, "process", title, detail, key=f"sysmon|{title}|{exe}")

    def handle(self, ch: str, ev: dict) -> None:
        d, eid = ev["data"], ev["id"]
        if ch == "System":
            if eid == 7045:
                img, name = d.get("ImagePath", ""), d.get("ServiceName", "")
                bad = in_temp(img) or in_user_dir(img) or re.search(
                    r"(?i)(powershell|cmd(\.exe)?\s*/c|mshta|rundll32|%comspec%|\\\\.+\\admin\$|psexesvc)", img + " " + name)
                self.g.alerter.alert("critical" if bad else "high", "integrity", f"New Windows service installed: {name}",
                                     f"{img} | {'looks malicious (lateral movement / persistence)' if bad else 'check it belongs to software you installed'}",
                                     key=f"svc|{name}|{img}", dedupe=0,
                                     entity={"path": img.strip('"').split('" ')[0], "persistence": True, "value": img, "handled": False})
            elif eid == 104:
                self.g.alerter.alert("critical", "integrity", "A Windows event log was cleared",
                                     "attackers wipe logs to hide what they did", dedupe=0)
            return
        src = d.get("SourceImage") or d.get("Image", "")
        tgt = d.get("TargetImage", "")
        if eid == 10 and tgt.lower().endswith("\\lsass.exe"):
            access = d.get("GrantedAccess", "0x0")
            with contextlib.suppress(ValueError):
                if int(access, 16) & 0x10 and proc_name(os.path.basename(src)) not in LSASS_SAFE \
                        and not npath(src).startswith(npath(SELF_DIR)):
                    self._threat(d.get("SourceProcessId"), src, "critical", "Credential theft: a program read LSASS memory",
                                 f"{src} opened lsass.exe with access {access} (password dumping, Mimikatz-style)", kill=True)
        elif eid == 8 and not is_system_path(src):
            self._threat(d.get("SourceProcessId"), src, "high", "Code injection into another program",
                         f"{src} created a thread inside {tgt}", kill=in_temp(src) or in_user_dir(src))
        elif eid == 25:
            self._threat(d.get("ProcessId"), d.get("Image", ""), "critical", "Process hollowing / tampering detected",
                         f"{d.get('Type')} in {d.get('Image')} - its code was swapped for something else", kill=True)
        elif eid == 7 and d.get("Signed", "").lower() == "false":
            loaded = d.get("ImageLoaded", "")
            verdict = self.g.process_guard.verdict_for(loaded) if psutil and os.path.isfile(loaded) else None
            malicious = bool(verdict and verdict["verdict"] == "malicious")
            self._threat(d.get("ProcessId"), d.get("Image", ""), "critical" if malicious else "high",
                         "Unsigned DLL loaded from a user/temp folder (DLL side-loading / hijacking)",
                         f"{d.get('Image')} loaded {loaded}", kill=malicious)
        elif eid in (19, 20, 21):
            self.g.alerter.alert("critical", "integrity", "WMI persistence created",
                                 f"{d.get('Name') or d.get('Consumer') or ''} {d.get('Destination') or d.get('Query') or ''}"[:300],
                                 key=f"wmi|{d.get('Name')}|{d.get('Consumer')}", dedupe=0)


# --------------------------------------------------------------------------------------
# Security posture audit (Secure Boot, encryption, firewall, SMBv1, RDP, LSA, updates...)
# --------------------------------------------------------------------------------------
WIN_POSTURE_PS = r"""
$r=@{}
try{$r.secureboot=Confirm-SecureBootUEFI}catch{$r.secureboot=$null}
try{$r.bitlocker=[string](Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus}catch{}
try{$m=Get-MpComputerStatus -ErrorAction Stop;$r.rtp=$m.RealTimeProtectionEnabled;$r.tamper=$m.IsTamperProtected;$r.sigage=$m.AntivirusSignatureAge}catch{}
try{$r.fwoff=@(Get-NetFirewallProfile -ErrorAction Stop | Where-Object {-not $_.Enabled} | ForEach-Object Name)}catch{}
try{$r.smb1=(Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol}catch{}
try{$r.rdpoff=(Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop).fDenyTSConnections}catch{}
try{$r.nla=(Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction Stop).UserAuthentication}catch{}
try{$r.uac=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop).EnableLUA}catch{}
try{$r.ppl=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction Stop).RunAsPPL}catch{}
try{$r.wdigest=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -ErrorAction Stop).UseLogonCredential}catch{}
try{$r.hotfix=((Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn).ToString('yyyy-MM-dd')}catch{}
try{$r.admins=@(Get-LocalGroupMember -SID S-1-5-32-544 -ErrorAction Stop | ForEach-Object Name)}catch{}
$r | ConvertTo-Json -Compress
"""


class PostureAudit:
    def __init__(self, g: "Guardian"):
        self.g = g

    def run(self) -> list[tuple[str, str, str]]:
        try:
            if IS_WIN:
                return self._windows()
            if IS_MAC:
                return self._mac()
            if PLATFORM == "linux":
                return self._linux()
        except Exception as exc:  # noqa: BLE001
            return [("warn", f"Posture audit failed: {exc}", "")]
        return [("ok", "Android: keep Google Play Protect on and install apps only from the Play Store", "")]

    @staticmethod
    def _read(path: str) -> str:
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                return fh.read()
        except OSError:
            return ""

    def _linux(self) -> list:
        out = []
        if not os.path.isdir("/sys/firmware/efi"):
            out.append(("warn", "Computer boots in legacy BIOS mode (no Secure Boot)", "Switch to UEFI + Secure Boot to block bootkits"))
        else:
            sb = glob.glob("/sys/firmware/efi/efivars/SecureBoot-*")
            on = False
            with contextlib.suppress(OSError, IndexError):
                with open(sb[0], "rb") as fh:
                    on = fh.read()[-1:] == b"\x01"
            out.append(("ok", "Secure Boot is on", "") if on else
                       ("warn", "Secure Boot is off", "Turn it on (Arch: sbctl) to block bootkits / evil-maid attacks"))
        lsblk = run(["lsblk", "-nro", "TYPE"], timeout=20).stdout.split() if shutil.which("lsblk") else []
        out.append(("ok", "Disk encryption (LUKS) in use", "") if "crypt" in lsblk else
                   ("warn", "Disk is not encrypted", "A stolen or tampered laptop (evil maid, cold boot) exposes all data - use LUKS on next install"))
        fw = (shutil.which("ufw") and "Status: active" in run(["ufw", "status"], timeout=20).stdout) or \
             run(["systemctl", "is-active", "firewalld"], timeout=20).stdout.strip() == "active" or \
             bool(re.search(r"hook input[^\n]*policy drop", run(["nft", "list", "ruleset"], timeout=20).stdout if shutil.which("nft") else ""))
        out.append(("ok", "Firewall blocks unsolicited incoming connections", "") if fw else
                   ("bad", "No firewall is blocking incoming connections", "Run harden.sh (step 1) or enable ufw/firewalld"))
        if shutil.which("sshd"):
            t = run(["sshd", "-T"], timeout=20).stdout.lower()
            if "passwordauthentication yes" in t:
                out.append(("warn", "SSH accepts passwords", "Use SSH keys and set PasswordAuthentication no (harden.sh)"))
            if "permitrootlogin yes" in t:
                out.append(("bad", "SSH allows direct root login", "Set PermitRootLogin no (harden.sh)"))
        if self._read("/proc/sys/net/ipv4/tcp_syncookies").strip() not in ("1", ""):
            out.append(("warn", "SYN-flood protection (syncookies) is off", "harden.sh step 3"))
        if self._read("/proc/sys/kernel/randomize_va_space").strip() not in ("2", ""):
            out.append(("bad", "Memory randomisation (ASLR) is weakened", "echo 2 > /proc/sys/kernel/randomize_va_space"))
        for line in self._read("/etc/shadow").splitlines():
            parts = line.split(":")
            if len(parts) > 1 and parts[1] == "":
                out.append(("bad", f"Account '{parts[0]}' has NO password", f"sudo passwd {parts[0]} (or lock it: sudo passwd -l {parts[0]})"))
        for line in self._read("/etc/passwd").splitlines():
            parts = line.split(":")
            if len(parts) > 3 and parts[2] == "0" and parts[0] != "root":
                out.append(("bad", f"Extra root account '{parts[0]}' (uid 0) - possible backdoor", "Remove it unless you created it"))
        if os.path.exists("/var/log/pacman.log"):
            last = re.findall(r"^\[(\d{4}-\d{2}-\d{2})[^\]]*\] \[PACMAN\] starting full system upgrade",
                              self._read("/var/log/pacman.log"), re.M)
            if last:
                days = (time.time() - time.mktime(time.strptime(last[-1], "%Y-%m-%d"))) / 86400
                if days > 14:
                    out.append(("warn", f"System not updated for {days:.0f} days", "sudo pacman -Syu  (most attacks use old, already-fixed bugs)"))
        elif os.path.isdir("/etc/apt") and "1" not in self._read("/etc/apt/apt.conf.d/20auto-upgrades"):
            out.append(("warn", "Automatic security updates are off", "harden.sh step 4 (unattended-upgrades)"))
        return out or [("ok", "No posture problems found", "")]

    def _windows(self) -> list:
        raw = run_powershell(WIN_POSTURE_PS, timeout=180)
        try:
            r = json.loads(raw) if raw.strip() else {}
        except ValueError:
            r = {}
        out = []
        chk = lambda cond, ok, bad, fix, level="warn": out.append(("ok", ok, "") if cond else (level, bad, fix))  # noqa: E731
        if "secureboot" in r:
            chk(r.get("secureboot") is True, "Secure Boot is on", "Secure Boot is off", "Turn it on in UEFI settings (blocks bootkits)")
        if "bitlocker" in r:
            chk(r.get("bitlocker") in ("On", "1"), "BitLocker disk encryption is on", "Disk is not encrypted (BitLocker off)",
                "Turn on BitLocker/Device Encryption - protects a stolen laptop and against evil-maid/cold-boot attacks")
        if "rtp" in r:
            chk(r.get("rtp") is True, "Defender real-time protection on", "Defender real-time protection is OFF",
                "Windows Security > Virus & threat protection", "bad")
            chk(r.get("tamper") is True, "Defender tamper protection on", "Defender tamper protection is off",
                "Turn on Tamper Protection so malware can't switch Defender off")
            chk((r.get("sigage") or 0) <= 3, "Defender signatures are fresh", f"Defender signatures are {r.get('sigage')} days old",
                "Run Windows Update")
        if r.get("fwoff"):
            out.append(("bad", f"Windows Firewall is OFF for: {', '.join(r['fwoff'])}", "Turn it on in Windows Security > Firewall"))
        if r.get("smb1") is True:
            out.append(("bad", "SMBv1 is enabled (WannaCry / NotPetya / EternalBlue)", "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol"))
        if r.get("rdpoff") == 0:
            chk(r.get("nla") == 1, "Remote Desktop requires Network Level Authentication",
                "Remote Desktop is on WITHOUT Network Level Authentication (BlueKeep-style attacks)",
                "Enable NLA or turn Remote Desktop off; never expose RDP to the internet", "bad")
        if r.get("uac") == 0:
            out.append(("bad", "User Account Control (UAC) is OFF", "Turn UAC back on"))
        if r.get("ppl") != 1:
            out.append(("warn", "LSA protection is off (Mimikatz can read passwords from memory)",
                        "Windows Security > Device security > Core isolation > Local Security Authority protection"))
        if r.get("wdigest") == 1:
            out.append(("bad", "WDigest keeps passwords in memory as plain text",
                        r"Set HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest UseLogonCredential = 0"))
        if r.get("hotfix"):
            with contextlib.suppress(ValueError):
                days = (time.time() - time.mktime(time.strptime(r["hotfix"], "%Y-%m-%d"))) / 86400
                chk(days <= 45, "Windows updates are recent", f"No Windows update installed for {days:.0f} days", "Run Windows Update")
        if r.get("admins") and len(r["admins"]) > 2:
            out.append(("warn", f"{len(r['admins'])} accounts are administrators: {', '.join(r['admins'][:6])}",
                        "Use a normal account day-to-day; remove admin rights you don't need"))
        return out or [("warn", "Could not read Windows security settings", "Run mahoraga audit from an admin terminal")]

    def _mac(self) -> list:
        out = []
        t = lambda cmd: run(cmd, timeout=30).stdout.lower()  # noqa: E731
        out.append(("ok", "FileVault disk encryption is on", "") if "filevault is on" in t(["fdesetup", "status"]) else
                   ("warn", "FileVault disk encryption is off", "System Settings > Privacy & Security > FileVault"))
        out.append(("ok", "System Integrity Protection is on", "") if "enabled" in t(["csrutil", "status"]) else
                   ("bad", "System Integrity Protection (SIP) is OFF", "Re-enable SIP from Recovery: csrutil enable"))
        out.append(("ok", "Gatekeeper is on", "") if "enabled" in t(["spctl", "--status"]) else
                   ("bad", "Gatekeeper is OFF (any downloaded app can run)", "sudo spctl --master-enable"))
        fw = t(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
        out.append(("ok", "macOS firewall is on", "") if "enabled" in fw else
                   ("warn", "macOS firewall is off", "System Settings > Network > Firewall"))
        proxy = t(["scutil", "--proxy"])
        if re.search(r"(httpenable|httpsenable|proxyautoconfigenable)\s*:\s*1", proxy):
            out.append(("warn", "A system-wide web proxy is set", "If you didn't set it, it may be intercepting your traffic (adware/MITM)"))
        return out


class SupplyChainAudit:
    """Checks installed pip/npm packages against OSV for malicious (typosquat) and vulnerable versions."""

    def __init__(self, g: "Guardian"):
        self.g = g

    @staticmethod
    def packages() -> list[tuple[str, str, str]]:
        pkgs = set()
        for exe in {shutil.which(x) for x in ("python3", "python")} - {None}:
            res = run([exe, "-m", "pip", "list", "--format", "json", "--disable-pip-version-check"], timeout=120)
            with contextlib.suppress(ValueError):
                for p in json.loads(res.stdout or "[]"):
                    pkgs.add(("PyPI", p["name"].lower(), p["version"]))
        npm = shutil.which("npm")
        if npm:
            res = run([npm, "ls", "-g", "--depth=0", "--json"], timeout=120)
            with contextlib.suppress(ValueError):
                for name, info in (json.loads(res.stdout or "{}").get("dependencies") or {}).items():
                    if info.get("version"):
                        pkgs.add(("npm", name, info["version"]))
        return sorted(pkgs)

    @staticmethod
    def osv(pkgs) -> list:
        found = []
        for i in range(0, len(pkgs), 500):
            chunk = pkgs[i:i + 500]
            body = json.dumps({"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in chunk]})
            req = urllib.request.Request("https://api.osv.dev/v1/querybatch", data=body.encode(), method="POST",
                                         headers={"Content-Type": "application/json", "User-Agent": f"Mahoraga-Guardian/{VERSION}"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = json.loads(resp.read())
            for pkg, res in zip(chunk, data.get("results", [])):
                ids = [v["id"] for v in res.get("vulns", []) or []]
                if ids:
                    found.append((pkg, ids))
        return found

    def run(self) -> list[tuple[str, str, str]]:
        out = []
        pkgs = self.packages()
        if pkgs:
            try:
                vulns = self.osv(pkgs)
            except Exception as exc:  # noqa: BLE001
                vulns = None
                out.append(("warn", f"Package audit could not reach osv.dev ({exc})", "Check your internet connection"))
            if vulns is not None:
                mal = [(p, ids) for p, ids in vulns if any(i.startswith("MAL-") for i in ids)]
                for (eco, name, ver), ids in mal:
                    out.append(("critical", f"MALICIOUS {eco} package installed: {name} {ver}",
                                f"Remove it now ({'pip uninstall ' if eco == 'PyPI' else 'npm rm -g '}{name}) and change "
                                f"passwords/tokens on this machine - {', '.join(i for i in ids if i.startswith('MAL-'))}"))
                other = [(p, ids) for p, ids in vulns if (p, ids) not in mal]
                if other:
                    out.append(("warn", f"{len(other)} installed packages have known vulnerabilities",
                                ", ".join(f"{n} {v}" for (_, n, v), _ in other[:12]) + (" ..." if len(other) > 12 else "") + " - update them"))
                elif not mal:
                    out.append(("ok", f"{len(pkgs)} pip/npm packages audited - nothing malicious or vulnerable", ""))
        if shutil.which("arch-audit"):
            lines = [l for l in run(["arch-audit", "-u"], timeout=120).stdout.splitlines() if l.strip()]
            if lines:
                out.append(("warn", f"{len(lines)} vulnerable Arch packages have fixes waiting", "sudo pacman -Syu"))
        return out


# --------------------------------------------------------------------------------------
# Malware lab: sandboxed static analysis of captured samples + self-written protection
# --------------------------------------------------------------------------------------
CAPABILITIES = [(tag, desc, re.compile(rx, re.I)) for tag, desc, rx in [
    ("downloader", "downloads more code from the internet",
     r"urldownloadtofile|winhttp|internetopenurl|downloadstring|downloadfile|invoke-webrequest|\bwget\b|\bcurl\b|bitsadmin|urlcache"),
    ("persistence", "makes itself start automatically",
     r"currentversion\\run|schtasks|crontab|/etc/cron|systemctl enable|\.service\b|launchagents|launchdaemons|rc\.local|\\startup\\|\.bashrc|autostart"),
    ("privilege-escalation", "tries to get admin/root rights",
     r"sedebugprivilege|fodhelper|eventvwr|computerdefaults|sdclt|/etc/sudoers|pkexec|dirtypipe|dirty_?cow|setuid\(0|chmod\s+[u+]*s\b"),
    ("injection", "injects code into other programs",
     r"virtualallocex|writeprocessmemory|createremotethread|ntunmapviewofsection|queueuserapc|setthreadcontext|process_vm_writev|ptrace|ld_preload|dyld_insert_libraries|reflectiveloader"),
    ("credential-theft", "steals passwords, cookies, tokens or keys",
     r"lsass|mimikatz|sekurlsa|login data|cookies\.sqlite|logins\.json|key4\.db|keychain|/etc/shadow|\\sam\b|wallet\.dat|\.ssh/id_|discord.{0,20}token|local state|\.aws/credentials"),
    ("ransomware", "encrypts files and demands money",
     r"vssadmin.{0,20}delete|shadowcopy|files (have been|are) encrypted|decrypt(or|ion) (key|tool)|\bransom|\.onion\b|bitcoin|cryptencrypt|bcryptencrypt"),
    ("spyware/keylogger", "records keystrokes, screen, camera, microphone or clipboard",
     r"getasynckeystate|setwindowshookex|/dev/input/event|bitblt|screencapture|capturescreen|webcam|avfoundation|record_audio|getclipboarddata"),
    ("anti-analysis", "hides from antivirus / sandboxes / debuggers",
     r"isdebuggerpresent|checkremotedebugger|vmware|virtualbox|vbox|qemu|sandboxie|wine_get_version|ptrace_traceme|amsiscanbuffer|etweventwrite"),
    ("crypto-miner", "mines cryptocurrency using your computer",
     r"stratum\+|xmrig|randomx|donate-level|cryptonight|nicehash|minexmr|supportxmr|hashvault|2miners"),
    ("worm/spreader", "tries to spread to other machines",
     r"known_hosts|masscan|zmap|stricthostkeychecking=no|\\\\ipc\$|psexec|wmic.{0,10}/node|/bin/busybox|sshpass"),
    ("wiper", "destroys data or the disk",
     r"dd if=/dev/(zero|urandom) of=/dev/|\\\\\.\\physicaldrive0|cipher\s+/w|\bshred\b|mkfs\.|rm -rf /\s|format c:"),
    ("backdoor/RAT", "gives an attacker remote control",
     r"/dev/tcp/|reverse.?shell|bind.?shell|/bin/sh -i|pty\.spawn|nc -e|meterpreter|cobaltstrike|beacon\.dll|remote desktop|vnc"),
    ("webshell", "lets an attacker run commands on your web server through a web page",
     r"(?:system|shell_exec|passthru|exec|popen|proc_open|assert|eval|create_function|preg_replace)\s*\(\s*(?:base64_decode\s*\(\s*)?"
     r"\$_(?:get|post|request|cookie|server)|runtime\.getruntime\(\)\.exec\(\s*request\.getparameter|"
     r"eval\s*\(\s*request|process\.start\(.{0,60}request|\bc99shell|\br57shell|\bwso\s*shell|b374k|weevely"),
    ("ddos-bot", "used to flood/attack other websites",
     r"udp.?flood|syn.?flood|http.?flood|attack_\w+|killer_\w+|botnet|dvrhelper|gafgyt|mirai"),
    ("rootkit", "hides itself deep in the system",
     r"insmod|init_module|kallsyms|getdents|/etc/ld\.so\.preload|hide_pid|rootkit|zwquerysysteminformation"),
    ("data-exfiltration", "uploads your data somewhere",
     r"api\.telegram\.org|discord(app)?\.com/api/webhooks|pastebin|transfer\.sh|anonfiles|smtp\.|ftp://|rclone|mega\.nz"),
    ("phishing", "fake login page to steal passwords",
     r"type=.?password.{0,300}(action=.?https?://|fetch\(|xmlhttprequest)|verify your account|unusual sign-in activity"),
]]
FAMILY_MARKERS = [("Mirai", r"dvrhelper|/bin/busybox mirai|mirai"), ("Gafgyt/Bashlite", r"gafgyt|bashlite"),
                  ("XMRig miner", r"xmrig"), ("Kinsing", r"kinsing|kdevtmpfsi"), ("WannaCry", r"wncry|wanacry|wanadecryptor|tasksche\.exe"),
                  ("Petya/NotPetya", r"wowsmith123456|ooops, your important files are encrypted"),
                  ("LockBit", r"lockbit|restore-my-files\.txt"), ("Ryuk", r"ryukreadme|unique_id_do_not_remove"),
                  ("Conti", r"conti_readme|\.conti\b"), ("REvil/Sodinokibi", r"sodinokibi|revil"),
                  ("Maze", r"decrypt-files\.txt|maze ransomware"), ("BlackCat/ALPHV", r"alphv|blackcat"),
                  ("Clop", r"clopreadme|cl0p"), ("DarkSide", r"darkside"), ("njRAT", r"njrat|\|'\|'\|"),
                  ("DarkComet", r"darkcomet|dcratmutex"), ("Agent Tesla", r"agenttesla|agent tesla"),
                  ("Remcos", r"remcos|breaking-security\.net"), ("RedLine Stealer", r"redline"),
                  ("Raccoon Stealer", r"raccoon"), ("FormBook/XLoader", r"formbook|xloader"), ("Emotet", r"emotet"),
                  ("TrickBot", r"trickbot"), ("QakBot", r"qakbot|qbot"), ("Dridex", r"dridex"), ("Zeus", r"zeus|zbot"),
                  ("Cobalt Strike", r"cobaltstrike|beacon\.(dll|x64)"), ("Metasploit/Meterpreter", r"meterpreter|metasploit")]
COMMON_NOISE = re.compile(r"^(?:[\W_\d]+|.*\.(?:dll|so)(?:\.\d+)*|GLIBC.*|GCC:.*|.*This program cannot be run.*|"
                          r"(kernel32|ntdll|msvcrt|user32|advapi32|libc|ws2_32|shell32|ole32).*|__\w+|\.(text|data|rdata|rsrc|reloc|bss)|"
                          r"Microsoft Corporation.*|https?://(www\.)?(w3\.org|schemas\.|microsoft\.com|digicert|verisign|globalsign|sectigo).*|"
                          r".*xmlns.*|.*(Copyright|copyright).*)$")


SHARED_HOSTS = ("github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "discord.com", "discordapp.com",
                "discordapp.net", "pastebin.com", "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
                "microsoft.com", "windows.net", "windowsupdate.com", "live.com", "1drv.ms", "office.com", "apple.com",
                "icloud.com", "amazonaws.com", "cloudfront.net", "cloudflare.com", "telegram.org", "t.me", "dropbox.com",
                "mega.nz", "mediafire.com", "w3.org", "mozilla.org", "digicert.com", "verisign.com", "sectigo.com",
                "globalsign.com", "letsencrypt.org", "ubuntu.com", "debian.org", "archlinux.org", "python.org", "npmjs.org")
WELL_KNOWN_IPS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222",
                  "208.67.220.220", "4.2.2.2", "4.2.2.1"}
CONTAINER_NOISE = re.compile(r"(\[Content_Types\]\.xml|_rels/|docProps/|word/|xl/|ppt/|customXml/|META-INF/|AndroidManifest\.xml|"
                             r"classes\d*\.dex|resources\.arsc|vbaProject\.bin|PK\x03|^PK)", re.I)


def is_shared_host(host: str) -> bool:
    host = (host or "").lower()
    return any(host == h or host.endswith("." + h) for h in SHARED_HOSTS)


def meaningful(s: str) -> bool:
    """Human-meaningful string (not compressed/encrypted noise) - good material for a signature."""
    if not re.search(r"[A-Za-z]{5,}", s) or CONTAINER_NOISE.search(s):
        return False
    return sum(c.isalnum() or c in " ._/:-=\\@%$" for c in s) / len(s) >= 0.85


def extract_strings(data: bytes, minlen: int = 6, limit: int = 40000) -> list[str]:
    data = data[:24 * 1024 * 1024]
    out = [m.group().decode() for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, data)][:limit]
    out += [m.group().decode("utf-16-le") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % minlen, data)][:limit]
    return list(dict.fromkeys(out))


def analyze_sample(data: bytes, name: str, reasons=None) -> dict:
    """Static analysis only - the sample is NEVER executed."""
    strings = extract_strings(data)
    if data[:4] == b"PK\x03\x04":  # study what is inside documents/archives/apps, not the compressed wrapper
        with contextlib.suppress(zipfile.BadZipFile, ValueError, RuntimeError):
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist()[:60]:
                    if info.file_size <= 8 * 1024 * 1024 and not info.flag_bits & 0x1:
                        strings += extract_strings(_zip_read(zf, info.filename, 8 * 1024 * 1024), limit=8000)
        strings = list(dict.fromkeys(strings))
    joined = "\n".join(strings)
    kind = ("ELF (Linux program)" if data[:4] == b"\x7fELF" else "PE (Windows program)" if data[:2] == b"MZ" else
            "Mach-O (macOS program)" if data[:4] in MACHO_MAGIC else "PDF document" if data[:5] == b"%PDF-" else
            "ZIP container (Office/APK/JAR/archive)" if data[:4] == b"PK\x03\x04" else
            "OLE document (old Office/MSI)" if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" else
            "script" if data[:2] == b"#!" or name.lower().endswith(tuple(SCRIPT_EXTS)) else "data/other")
    urls = list(dict.fromkeys(re.findall(r"(?:https?|ftp|tcp|udp|stratum\+(?:tcp|ssl|tls))://[^\s'\"<>|^`\\]{4,200}", joined)))[:60]
    ips = [ip for ip in dict.fromkeys(re.findall(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])", joined)) if is_public_ip(ip)][:60]
    onions = list(dict.fromkeys(re.findall(r"\b[a-z2-7]{16,56}\.onion\b", joined.lower())))[:20]
    wallets = list(dict.fromkeys(re.findall(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b|\bbc1[a-z0-9]{25,60}\b", joined)))[:10]
    registry = list(dict.fromkeys(re.findall(r"(?i)(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\[\w\\ .-]{4,160}", joined)))[:30]
    paths = list(dict.fromkeys(re.findall(r"(?:/(?:tmp|var/tmp|dev/shm|etc|root|usr/local|lib/systemd|Library)/[\w./-]{2,120})|"
                                          r"(?i:%(?:appdata|temp|programdata)%[\\\w .-]{2,120})", joined)))[:40]
    commands = [s.strip() for s in strings if re.search(r"(?i)^(.*\b(curl|wget|chmod|powershell|cmd(\.exe)?\s*/c|bash -c|sh -c|"
                                                           r"schtasks|reg add|crontab|nohup|base64 -d|certutil|mshta)\b.*)$", s)][:30]
    caps = []
    for tag, desc, rx in CAPABILITIES:
        m = rx.search(joined)
        if m:
            caps.append({"tag": tag, "what": desc, "evidence": m.group(0)[:80]})
    if not caps:  # nothing matched in the strings: still report why the scanner caught it, once
        why = "; ".join(str(r) for r in (reasons or []))[:200] or "no identifying strings"
        caps = [{"tag": "detected", "what": "flagged by the scanner", "evidence": why}]
    family = None
    for reason in reasons or []:
        m = re.search(r"(?:ClamAV|Defender):\s*(?:[\w-]+[:.])*?([A-Z][A-Za-z0-9]+)[.!/-]", reason)
        if m and m.group(1).lower() not in ("win32", "win64", "unix", "linux", "trojan", "malware", "osx", "html", "js"):
            family = m.group(1)
            break
    if not family:
        low = joined.lower()
        family = next((fam for fam, rx in FAMILY_MARKERS if re.search(rx, low)), None)
    return {"name": name, "size": len(data), "type": kind, "sha256": hashlib.sha256(data).hexdigest(),
            "md5": hashlib.md5(data).hexdigest(), "entropy": round(entropy(data[:4 * 1024 * 1024]), 2),  # noqa: S324
            "family": family, "capabilities": caps,
            "iocs": {"urls": urls, "ips": ips, "onions": onions, "wallets": wallets, "registry": registry,
                     "paths": paths, "commands": commands},
            "strings": [s for s in strings if 8 <= len(s) <= 200][:3000]}


def sandbox_command(cmd: list[str]) -> list[str]:
    """Run the analysis in a throw-away sandbox: no network, read-only system, private /tmp."""
    if PLATFORM == "linux":
        if shutil.which("bwrap"):
            return ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
                    "--unshare-all", "--die-with-parent", "--new-session", *cmd]
        if shutil.which("unshare") and is_admin():
            return ["unshare", "--net", "--ipc", "--uts", "--fork", *cmd]
    if IS_MAC and shutil.which("sandbox-exec"):
        return ["sandbox-exec", "-p", "(version 1)(allow default)(deny network*)(deny file-write* (subpath \"/Users\"))", *cmd]
    return cmd


def _sandbox_limits() -> None:  # pragma: no cover - runs in the child
    with contextlib.suppress(Exception):
        import resource
        for res, val in ((resource.RLIMIT_CPU, 300), (resource.RLIMIT_AS, 3 * 1024 ** 3),
                         (resource.RLIMIT_FSIZE, 64 * 1024 ** 2)):
            resource.setrlimit(res, (val, val))
    with contextlib.suppress(Exception):
        os.nice(10)


def benign_corpus(limit: int = 160):
    """Clean system programs used to make sure new signatures never match normal software."""
    roots = [r"C:\Windows\System32"] if IS_WIN else ["/usr/bin", "/usr/sbin", "/bin"]
    if IS_MAC:
        roots += ["/System/Applications/Calculator.app/Contents/MacOS"]
    n = 0
    for root in roots:
        with contextlib.suppress(OSError):
            for entry in sorted(os.scandir(root), key=lambda e: e.name):
                if n >= limit:
                    return
                with contextlib.suppress(OSError):
                    if entry.is_file() and entry.stat().st_size > 4096:
                        with open(entry.path, "rb") as fh:
                            yield fh.read(2 * 1024 * 1024)
                        n += 1


def signature_tokens(strings: list[str]) -> list[str]:
    """Distinctive words (names, mutexes, file paths, hosts) - these survive when attackers re-pack or edit code."""
    strong, weak = [], []
    for s in strings:
        for t in re.split(r"[\s'\"`;|&()<>,{}\[\]]+", s):
            t = t.strip("#:=.,")
            if not (8 <= len(t) <= 100) or not meaningful(t) or COMMON_NOISE.match(t):
                continue
            if re.search(r"\d", t) and re.search(r"[A-Za-z]", t) or re.search(r"[A-Za-z]{3,}[_-][A-Za-z0-9]{3,}", t):
                strong.append(t)
            elif "/" in t or "\\" in t:
                weak.append(t)
    return list(dict.fromkeys(strong + weak))


def build_signature(report: dict) -> dict | None:
    iocs = report["iocs"]
    candidates = iocs["urls"] + iocs["onions"] + iocs["wallets"] + iocs["ips"] + iocs["registry"] + iocs["paths"]
    candidates += signature_tokens(report["strings"])
    candidates = [c for c in dict.fromkeys(candidates) if 7 <= len(c) <= 200 and meaningful(c)][:60]
    if len(candidates) < 2:
        return None
    bad = set()
    for blob in benign_corpus():  # false-positive test against clean system programs
        for c in candidates:
            if c not in bad and (c.encode() in blob or c.encode("utf-16-le") in blob):
                bad.add(c)
    good = [c for c in candidates if c not in bad][:12]
    if len(good) < 2:
        return None
    return {"strings": good, "min": 2 if len(good) < 5 else 3, "tested_against": "clean system programs"}


class SampleAnalyzer:
    def __init__(self, g: "Guardian"):
        self.g = g
        self.cfg = g.cfg["response"]
        self.dir = Path(g.cfg["state_dir"]) / "analysis"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.queue: "queue.Queue[str]" = queue.Queue()

    def submit(self, qid: str | None) -> None:
        if qid and self.cfg.get("analyse_samples", True):
            self.queue.put(qid)

    def loop(self) -> None:
        for qid, item in self.g.quarantine.list().items():  # catch up after a restart
            if not item.get("analysed") and not item.get("purged"):
                self.queue.put(qid)
        last_purge = 0.0
        while not self.g.stopping.is_set():
            try:
                qid = self.queue.get(timeout=5)
            except queue.Empty:
                qid = None
            if qid:
                try:
                    self.analyse(qid)
                except Exception:  # noqa: BLE001
                    log.exception("analysis of %s failed", qid)
            if time.time() - last_purge > 600:
                last_purge = time.time()
                n = self.g.quarantine.purge(self.cfg.get("keep_samples_days", 14))
                if n:
                    self.g.alerter.alert("info", "lab", f"Permanently destroyed {n} analysed malware sample(s)",
                                         "their learned protection stays active", dedupe=0)

    def run_in_sandbox(self, qid: str) -> dict:
        cmd = sandbox_command([sys.executable, os.path.abspath(__file__), "--config", self.g.cfg.get("_config_path", ""),
                               "analyze-sample", qid])
        kw = {"preexec_fn": _sandbox_limits} if os.name == "posix" else {}
        res = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=600, **_NO_WINDOW, **kw)
        if res.returncode != 0 and cmd[0] == "bwrap":  # bwrap unusable here - fall back to plain limited process
            cmd = cmd[cmd.index(sys.executable):]
            res = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=600, **_NO_WINDOW, **kw)
        return json.loads(res.stdout.strip().splitlines()[-1])

    def analyse(self, qid: str) -> None:
        item = self.g.quarantine.list().get(qid)
        if not item or item.get("purged") or item.get("analysed"):
            return
        report = self.run_in_sandbox(qid)
        name = report.get("family") or os.path.basename(item["original_path"])
        sha = item.get("sha256") or report["sha256"]
        rule = build_signature(report)
        def specific(url: str) -> bool:  # a full attacker URL, not just a popular website
            parts = urllib.parse.urlsplit(re.sub(r"^stratum\+\w+", "http", url))
            return bool(parts.hostname) and (len(parts.path) > 1 or not is_shared_host(parts.hostname)) \
                and not (is_shared_host(parts.hostname) and len(parts.path) < 8)
        ips = {ip for ip in report["iocs"]["ips"] if ip not in WELL_KNOWN_IPS}
        indicators = [{"value": v, "type": "url", "source": sha} for v in report["iocs"]["urls"] if len(v) >= 12 and specific(v)]
        indicators += [{"value": v, "type": "onion", "source": sha} for v in report["iocs"]["onions"]]
        indicators += [{"value": v, "type": "ip", "source": sha} for v in sorted(ips)]
        self.g.learned.learn(sha, name, rule, indicators)
        for url in report["iocs"]["urls"][:10]:
            host = urllib.parse.urlsplit(re.sub(r"^stratum\+\w+", "http", url)).hostname
            if host and not re.fullmatch(r"[\d.]+", host) and not is_shared_host(host):
                with contextlib.suppress(OSError):
                    ips |= {a[4][0] for a in socket.getaddrinfo(host, 80, proto=socket.IPPROTO_TCP)[:4]}
        blocked = self.g.intel.learn_ips(ips, f"{name} {sha[:12]}") if self.g.intel else 0
        if blocked and self.g.auto and self.g.firewall.available:
            self.g.firewall.set_intel(self.g.intel.block_networks())
        report.update({"qid": qid, "original_path": item["original_path"], "detected_because": item.get("reasons"),
                       "learned_signature": rule, "blocked_addresses": sorted(ips)})
        atomic_write_json(self.dir / f"{qid}.json", {k: v for k, v in report.items() if k != "strings"})
        caps = "; ".join(f"{c['tag']} ({c['what']})" for c in report["capabilities"]) or "no clear capabilities found"
        lines = [f"Mahoraga malware report {qid}", f"File: {item['original_path']}", f"Type: {report['type']}, {report['size']} bytes,"
                 f" entropy {report['entropy']}", f"SHA-256: {sha}", f"Family: {report.get('family') or 'unknown'}",
                 f"What it does: {caps}", f"Contacts: {', '.join(report['iocs']['urls'][:10] + report['iocs']['ips'][:10]) or 'none found'}",
                 f"Learned: exact hash, {'string signature of ' + str(len(rule['strings'])) + ' patterns' if rule else 'no safe string signature'},"
                 f" {len(ips)} addresses blocked"]
        (self.dir / f"{qid}.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.g.quarantine.update(qid, analysed=True, family=report.get("family"),
                                 capabilities=[c["tag"] for c in report["capabilities"]])
        ip_part = f", blocked {len(ips)} contacted address(es)" if ips else ""
        self.g.alerter.alert("high", "lab", f"Studied captured sample: {name}",
                             f"capabilities: {caps[:300]} | learned its hash"
                             f"{(' and a ' + str(len(rule['strings'])) + '-pattern signature') if rule else ''}{ip_part}"
                             f" | report: {self.dir / (qid + '.txt')}",
                             key=f"lab|{qid}", dedupe=0)
        if self.cfg.get("keep_samples_days", 14) <= 0:
            self.g.quarantine.purge(0)
        if rule and self.cfg.get("retro_hunt", True):  # look for other copies / variants already on disk
            threading.Thread(target=self.g.run_full_scan, args=(self.g.cfg["files"]["watch"], f"retro-hunt for {name}", False),
                             daemon=True).start()


# --------------------------------------------------------------------------------------
# The brain: correlates evidence, decides and acts on its own, closes the way in
# --------------------------------------------------------------------------------------
SEV_WEIGHT = {"info": 0, "low": 1, "medium": 3, "high": 6, "critical": 10}
PERSISTENCE_GLOBS = {
    "linux": ["/etc/cron.d/*", "/etc/crontab", "/var/spool/cron/*", "/var/spool/cron/crontabs/*", "/etc/cron.hourly/*",
              "/etc/cron.daily/*", "/etc/systemd/system/*.service", "/etc/systemd/system/*.timer",
              "/home/*/.config/systemd/user/*.service", "/home/*/.config/autostart/*.desktop", "/etc/xdg/autostart/*.desktop",
              "/home/*/.bashrc", "/home/*/.zshrc", "/home/*/.profile", "/root/.bashrc", "/root/.profile", "/etc/profile.d/*",
              "/etc/rc.local", "/etc/ld.so.preload", "/etc/environment", "/etc/udev/rules.d/*", "/home/*/.ssh/authorized_keys",
              "/root/.ssh/authorized_keys"],
    "macos": ["/Library/LaunchDaemons/*.plist", "/Library/LaunchAgents/*.plist", "/Users/*/Library/LaunchAgents/*.plist",
              "/usr/lib/cron/tabs/*", "/Users/*/.zshrc", "/Users/*/.zprofile", "/Users/*/.bash_profile", "/etc/periodic/daily/*"],
    "windows": [r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\*",
                r"C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\*", r"C:\Windows\System32\Tasks\**\*"],
}
WHOLE_FILE_EXTS = (".service", ".timer", ".plist", ".desktop", ".lnk", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".exe")


class ResponseEngine:
    """Weighs every signal per program and per attacker, decides when the evidence is strong enough,
    acts by itself, writes down why, and closes the way the attacker came in."""

    def __init__(self, g: "Guardian"):
        self.g = g
        self.cfg = g.cfg["response"]
        self.queue: "queue.Queue[tuple]" = queue.Queue()
        self.evidence: dict[tuple, deque] = defaultdict(deque)
        self.acted: dict[tuple, float] = {}
        self.criticals: deque = deque()
        self.handled_paths: dict[str, float] = {}
        self.decisions_path = Path(g.cfg["log_dir"]) / "decisions.jsonl"
        self.isolation_path = Path(g.cfg["state_dir"]) / "isolation.json"

    def observe(self, severity, category, title, detail, entity) -> None:
        self.queue.put((severity, category, title, detail, dict(entity)))

    def decide_log(self, decision: str, target: str, reasons: list[str], actions: list[str]) -> None:
        entry = {"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "decision": decision, "target": target,
                 "because": reasons, "actions": actions}
        with contextlib.suppress(OSError):
            with open(self.decisions_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")

    def loop(self) -> None:
        state = read_json(self.isolation_path)
        while not self.g.stopping.is_set():
            try:
                item = self.queue.get(timeout=3)
            except queue.Empty:
                item = None
            try:
                if item:
                    self.handle(*item)
                state = read_json(self.isolation_path)
                if state and (time.time() > state.get("until", 0) or take_request(self.g.cfg["state_dir"], "unisolate")):
                    self.unisolate("isolation period ended" if time.time() > state.get("until", 0) else "released by you")
            except Exception:  # noqa: BLE001
                log.exception("response engine error")

    # -- thinking ----------------------------------------------------------------------
    def handle(self, severity, category, title, detail, e) -> None:
        now, weight = time.time(), SEV_WEIGHT.get(severity, 0)
        window = self.cfg.get("evidence_minutes", 30) * 60
        keys = []
        if e.get("pid") or e.get("exe"):
            exe = npath(e.get("exe") or "")
            shared = not exe or is_system_path(exe) or proc_name(os.path.basename(exe)) in SHELLS \
                or bool(INTERPRETER_RX.match(proc_name(os.path.basename(exe))))
            # evidence from one python/bash/system program must not count against every other copy of it
            keys.append(("process", f"{exe}|{e.get('pid')}" if shared else exe))
        if e.get("ip"):
            keys.append(("ip", e["ip"]))
        for key in keys:
            q = self.evidence[key]
            q.append((now, weight, f"{title} [{severity}]"))
            while q and now - q[0][0] > window:
                q.popleft()
            # Each distinct finding counts once (its strongest severity): one program loading
            # 50 libraries is one kind of evidence, not 50. Stopping a process needs several
            # *different* signals, never the same alert repeated.
            by_finding: dict[str, int] = {}
            for _, w, t in q:
                by_finding[t] = max(by_finding.get(t, 0), w)
            score = sum(by_finding.values())
            reasons = list(dict.fromkeys(t for _, _, t in q))
            recently = now - self.acted.get(key, 0) < 300
            if e.get("handled") or recently:
                continue
            if key[0] == "process" and (score >= self.cfg.get("process_threshold", 12) or severity == "critical"):
                self.acted[key] = now
                self.stop_process(e, reasons, score)
            elif key[0] == "ip" and score >= self.cfg.get("ip_threshold", 12):
                self.acted[key] = now
                self.g.ban_ip(e["ip"], self.g.cfg["login"]["max_ban_seconds"],
                              ("AI decision" if self.g.ai.enabled else "Auto-response")
                              + " - combined evidence: " + "; ".join(reasons[-4:]), category="ai")
        if e.get("incident"):
            self.close_entry_path(e, title)
        if e.get("persistence") and not e.get("handled"):
            self.investigate_persistence(e)
        if severity == "critical":
            self.criticals.append((now, title))
            while self.criticals and now - self.criticals[0][0] > 600:
                self.criticals.popleft()
        isolate_on = self.cfg.get("isolate_on", ["ransomware"])
        if category in isolate_on or ("many-criticals" in isolate_on and len(self.criticals) >= 3):
            self.isolate(f"{title} ({len(self.criticals)} critical incidents in 10 min)")

    # -- acting ------------------------------------------------------------------------
    def stop_process(self, e: dict, reasons: list[str], score: int) -> None:
        pid, exe = e.get("pid"), e.get("exe") or ""
        target = f"{os.path.basename(exe) or pid} (pid {pid})"
        if not self.g.auto or psutil is None:
            self.decide_log("would stop (alert mode)", target, reasons, [])
            return
        try:
            proc = psutil.Process(int(pid))
            if npath(proc.exe() or "") != npath(exe) and exe:
                return  # pid was reused by another program
            pname = proc_name(proc.name())
            if is_own_process(proc.exe() or exe, proc.cmdline()):
                self.decide_log("left running (Mahoraga's own process)", target, reasons, [])
                return
        except (psutil.Error, TypeError, ValueError):
            return
        if pname in PROTECTED_PROCS or proc.pid in (0, 1, os.getpid()):
            self.decide_log("left running (core OS process)", target, reasons, [])
            self.g.alerter.alert("high", "ai", f"AI: strong evidence against core process {pname}",
                                 "; ".join(reasons[-5:]) + " - not stopped automatically because it is part of the OS. "
                                 "It may be injected - consider rebooting and running a full scan.", key=f"ai-core|{pname}")
            return
        brain = "AI decision" if self.g.ai.enabled else "Auto-response"
        e = {**e, "pid": proc.pid, "exe": exe, "incident": True}
        actions = self.close_entry_path(e, f"{brain} (evidence score {score})", announce=False)
        self.decide_log("stopped", target, reasons, actions)
        self.g.alerter.alert("critical", "ai", f"{brain}: stopped {target}",
                             f"why: {'; '.join(reasons[-6:])} (score {score}) | done: {'; '.join(actions) or 'nothing left to do'}",
                             key=f"ai-stop|{exe}", dedupe=300)

    def kill_tree(self, pid: int) -> tuple[list[str], set[str], set[str]]:
        steps, paths, ips = [], set(), set()
        try:
            proc = psutil.Process(pid)
        except (psutil.Error, TypeError, ValueError):
            return steps, paths, ips
        victims = [proc]
        with contextlib.suppress(psutil.Error):
            victims += proc.children(recursive=True)
        parent = None
        with contextlib.suppress(psutil.Error):
            parent = proc.parent()
        while parent and parent.pid > 1:  # walk up to the dropper that started it
            try:
                pexe, pname = parent.exe(), proc_name(parent.name())
            except psutil.Error:
                break
            if not (in_temp(pexe) or in_user_dir(pexe)) or is_system_path(pexe) or pname in PROTECTED_PROCS:
                break
            victims.append(parent)
            try:
                parent = parent.parent()
            except psutil.Error:
                break
        for v in victims:
            try:
                exe = v.exe()
                ips |= {c.raddr.ip for c in proc_connections(v) if c.raddr and is_public_ip(c.raddr.ip)}
                if exe and not is_system_path(exe):
                    paths.add(exe)
                with contextlib.suppress(psutil.Error, OSError):
                    cwd = v.cwd()
                    for arg in v.cmdline()[1:5]:  # the script an interpreter was running
                        full = arg if os.path.isabs(arg) else os.path.join(cwd, arg)
                        if os.path.isfile(full) and (in_temp(full) or in_user_dir(full)) \
                                and not is_system_path(full) and not is_own_path(full):
                            paths.add(os.path.abspath(full))
                if self.g.may_kill:
                    v.kill()
                    steps.append(f"killed {v.name()} (pid {v.pid})")
                else:
                    steps.append(f"left {v.name()} (pid {v.pid}) running (isolate-only; verify and stop it)")
            except psutil.Error:
                continue
        return steps, paths, ips

    def close_entry_path(self, e: dict, title: str, announce: bool = True) -> list[str]:
        if not self.g.auto:
            return []
        steps = []
        paths = {p for p in (e.get("paths") or []) if p}
        for k in ("path", "exe"):
            if e.get(k) and os.path.isabs(str(e[k])) and not is_system_path(e[k]):
                paths.add(e[k])
        ips = set(e.get("ips") or ([e["ip"]] if e.get("ip") else []))
        qids = [e["qid"]] if e.get("qid") else []
        if e.get("pid") and psutil:
            s, p, i = self.kill_tree(e["pid"])
            steps += s
            paths |= p
            ips |= i
        now = time.time()
        cleaned = set(paths)
        for path in sorted(paths):
            if now - self.handled_paths.get(npath(path), 0) < 120:
                continue
            self.handled_paths[npath(path)] = now
            if os.path.isfile(path) and not is_system_path(path):
                with contextlib.suppress(Exception):
                    qids.append(self.g.quarantine.add(path, [f"part of incident: {title}"]))
                    steps.append(f"moved {path} to the vault")
            folder = os.path.dirname(path)
            if folder and (in_temp(path) or "/downloads/" in npath(path)) and os.path.isdir(folder):
                for v in self.sweep_folder(folder):  # other files the dropper left next to it
                    if npath(v["path"]) not in self.handled_paths:
                        self.handled_paths[npath(v["path"])] = now
                        with contextlib.suppress(Exception):
                            qids.append(self.g.quarantine.add(v["path"], v["reasons"], v["sha256"]))
                            steps.append(f"moved dropped file {v['path']} to the vault")
                            cleaned.add(v["path"])
        steps += self.remove_persistence(cleaned)
        for ip in sorted(ips):
            if is_public_ip(ip) and not self.g.firewall.trusted(ip):
                if self.g.firewall.ban(ip, self.g.cfg["login"]["max_ban_seconds"]):
                    steps.append(f"blocked {ip} both ways")
        if ips and self.g.intel:
            if self.g.intel.learn_ips(ips, title) and self.g.firewall.available:
                self.g.firewall.set_intel(self.g.intel.block_networks())
        for qid in dict.fromkeys(qids):
            self.g.analyzer.submit(qid)
        if qids:
            steps.append(f"sent {len(set(qids))} sample(s) to the sandbox lab for study")
        if announce and steps:
            # Name the response for what it actually did, so a lone sandbox submission on a
            # harmless test file is not reported as shutting down an attacker.
            banned = any(s.startswith("blocked ") for s in steps)
            removed = any(s.startswith(("moved ", "removed ")) for s in steps)
            # Only call it an attacker when an address was actually blocked; a lone quarantine
            # (e.g. the EICAR test file) is a removed threat, not a thwarted intrusion.
            headline = ("Closed the attacker's way in" if banned
                        else "Removed a threat and sent it for study" if removed
                        else "Contained and sent for study")
            self.decide_log("responded", title, [title], steps)
            self.g.alerter.alert("high", "ai", headline, f"after '{title}': {'; '.join(steps)}",
                                 key=f"close|{title}|{sorted(paths)}", dedupe=120)
        return steps

    def sweep_folder(self, folder: str, hours: float = 3, limit: int = 300) -> list[dict]:
        """Scan files recently written next to a threat (not recursive - fast)."""
        found, cutoff = [], time.time() - hours * 3600
        with contextlib.suppress(OSError):
            for entry in list(os.scandir(folder))[:5000]:
                if limit <= 0:
                    break
                with contextlib.suppress(OSError):
                    if entry.is_file(follow_symlinks=False) and entry.stat().st_mtime >= cutoff:
                        limit -= 1
                        v = self.g.scanner.scan(entry.path, use_engines=False)
                        if v["verdict"] == "malicious":
                            found.append(v)
        return found

    def remove_persistence(self, paths) -> list[str]:
        needles = [npath(p) for p in paths if p and len(p) > 4]
        if not needles:
            return []
        steps = []
        for f in expand(PERSISTENCE_GLOBS.get(PLATFORM, [])):
            try:
                if not os.path.isfile(f) or os.path.getsize(f) > 2 * 1024 * 1024:
                    continue
                with open(f, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            text = npath(read_text_any(data))
            if not any(n in text for n in needles):
                continue
            try:
                steps.append(self._neutralise(f, data, needles))
            except Exception as exc:  # noqa: BLE001
                steps.append(f"could not clean {f}: {exc}")
        if IS_WIN:
            steps += self._clean_registry(needles)
        return [s for s in steps if s]

    def _neutralise(self, f: str, data: bytes, needles: list[str]) -> str:
        nf = npath(f)
        if IS_WIN and "/system32/tasks/" in nf:
            task = "\\" + f.split("Tasks\\", 1)[-1] if "Tasks\\" in f else os.path.basename(f)
            run(["schtasks", "/Delete", "/TN", task, "/F"], timeout=30)
            return f"deleted scheduled task {task}"
        if f.endswith(WHOLE_FILE_EXTS) or (IS_WIN and "/startup/" in nf):
            if f.endswith((".service", ".timer")):
                run(["systemctl", "disable", "--now", os.path.basename(f)], timeout=60)
            if f.endswith(".plist") and IS_MAC:
                run(["launchctl", "bootout", "system", f], timeout=30)
            self.g.quarantine.add(f, ["malicious autostart entry"], allow_system=True)
            if f.endswith((".service", ".timer")):
                run(["systemctl", "daemon-reload"], timeout=60)
            return f"removed autostart entry {f}"
        lines = data.decode("utf-8", "ignore").splitlines(keepends=True)
        keep = [l for l in lines if not any(n in npath(l) for n in needles)]
        if len(keep) == len(lines):
            return ""
        backup = Path(self.g.cfg["state_dir"]) / "analysis" / f"{os.path.basename(f)}.{int(time.time())}.bak"
        backup.parent.mkdir(parents=True, exist_ok=True)
        backup.write_bytes(data)
        st = os.stat(f)
        with open(f, "w", encoding="utf-8") as fh:
            fh.writelines(keep)
        with contextlib.suppress(OSError, AttributeError):
            os.chown(f, st.st_uid, st.st_gid)
        return f"removed {len(lines) - len(keep)} malicious line(s) from {f} (backup kept)"

    def _clean_registry(self, needles: list[str]) -> list[str]:
        import winreg
        steps = []
        roots = [(winreg.HKEY_LOCAL_MACHINE, "HKLM", sub) for sub in WIN_RUN_KEYS]
        with contextlib.suppress(OSError):
            with winreg.OpenKey(winreg.HKEY_USERS, "") as users:
                i = 0
                while True:
                    try:
                        sid = winreg.EnumKey(users, i)
                    except OSError:
                        break
                    i += 1
                    if sid.startswith("S-1-5-21") and not sid.endswith("_Classes"):
                        roots += [(winreg.HKEY_USERS, "HKU", f"{sid}\\{sub}") for sub in WIN_RUN_KEYS[:2]]
        for root, rname, sub in roots:
            with contextlib.suppress(OSError):
                with winreg.OpenKey(root, sub, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as key:
                    bad, i = [], 0
                    while True:
                        try:
                            name, val, _ = winreg.EnumValue(key, i)
                        except OSError:
                            break
                        i += 1
                        if any(n in npath(str(val)) for n in needles):
                            bad.append(name)
                    for name in bad:
                        winreg.DeleteValue(key, name)
                        steps.append(f"deleted autorun {rname}\\{sub}\\{name}")
        with contextlib.suppress(OSError):
            base = r"SYSTEM\CurrentControlSet\Services"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as svcs:
                i = 0
                while True:
                    try:
                        svc = winreg.EnumKey(svcs, i)
                    except OSError:
                        break
                    i += 1
                    with contextlib.suppress(OSError):
                        with winreg.OpenKey(svcs, svc, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as k:
                            img, _ = winreg.QueryValueEx(k, "ImagePath")
                            if any(n in npath(str(img)) for n in needles):
                                run(["sc", "stop", svc], timeout=30)
                                winreg.SetValueEx(k, "Start", 0, winreg.REG_DWORD, 4)
                                steps.append(f"stopped and disabled service {svc}")
        return steps

    def investigate_persistence(self, e: dict) -> None:
        """A new autostart entry appeared: read what it launches and judge that program."""
        text = str(e.get("value", ""))
        path = e.get("path", "")
        if path and os.path.isfile(path) and os.path.getsize(path) < 2 * 1024 * 1024:
            with contextlib.suppress(OSError):
                with open(path, "rb") as fh:
                    text += "\n" + read_text_any(fh.read())
        targets = set(re.findall(r"(/(?:tmp|var/tmp|dev/shm|home|root|Users|opt|usr/local|Library)/[^\s'\"<>;|&`)]+)", text))
        targets |= set(re.findall(r"(?i)([a-z]:\\[^\"'<>|\r\n]+?\.(?:exe|dll|bat|cmd|ps1|vbs|js|scr|hta))", text))
        bad = []
        for t in targets:
            t = t.rstrip(".,")
            if os.path.isfile(t) and not is_system_path(t):
                v = self.g.scanner.scan(t)
                if v["verdict"] == "malicious" or (v["verdict"] == "suspicious" and (in_temp(t) or "/downloads/" in npath(t))):
                    bad.append(t)
        if bad:
            self.decide_log("removed malicious persistence", path, [f"autostart entry launches {', '.join(bad)}"], [])
            self.close_entry_path({"paths": bad, "incident": True}, f"malicious autostart entry {path}")

    def isolate(self, reason: str) -> None:
        if not self.g.auto or not self.g.firewall.available:
            return
        state = read_json(self.isolation_path)
        if state and state.get("until", 0) > time.time():
            return
        minutes = self.cfg.get("isolate_minutes", 60)
        self.g.alerter.alert("critical", "ai", "AI decision: ISOLATED this machine from the internet",
                             f"because: {reason}. Only your trusted/home network stays reachable for {minutes} min. "
                             f"Undo early with: mahoraga isolate off", key="isolate", dedupe=0)
        time.sleep(4)  # let the phone alert go out first
        if self.g.firewall.isolate(True):
            atomic_write_json(self.isolation_path, {"until": time.time() + minutes * 60, "reason": reason})
            self.decide_log("isolated machine", socket.gethostname(), [reason], [f"network isolation for {minutes} min"])

    def unisolate(self, why: str) -> None:
        self.g.firewall.isolate(False)
        with contextlib.suppress(OSError):
            self.isolation_path.unlink()
        self.g.alerter.alert("high", "ai", "Network isolation lifted", why, key="unisolate", dedupe=0)


# --------------------------------------------------------------------------------------
# Spy-device guard: hidden cameras on your network, Bluetooth trackers following you,
# programs secretly using your camera/microphone, spy USB devices, Android stalkerware
# --------------------------------------------------------------------------------------
CAMERA_PORTS = {554: "RTSP video stream", 8554: "RTSP video stream", 37777: "Dahua camera service",
                34567: "XMEye/cheap-DVR camera service", 8899: "ONVIF camera control", 1935: "RTMP video stream",
                8000: "Hikvision/ONVIF camera service"}
PROBE_PORTS = [554, 8554, 37777, 34567, 8899, 1935, 8000, 80, 8080, 23]
CAMERA_WORDS = re.compile(r"(camera|ipcam|\bipc\b|webcam|\bnvr\b|\bdvr\b|hikvision|dahua|wyze|reolink|amcrest|foscam|ezviz|"
                          r"imou|yi-?cam|tapo|arlo|blink|eufy|xmeye|onvif|rtsp|v380|icsee|uc-httpd|dnvrs-webs|app-webs|"
                          r"hikvision-webs|netsurveillance|ipcamera|spy ?cam|mini ?cam)", re.I)
CAMERA_VENDORS = re.compile(r"(hikvision|dahua|wyze|reolink|amcrest|foscam|ezviz|imou|axis communications|hanwha|"
                            r"uniview|zhejiang uniview|tp-link.*tapo|arlo|blink|eufy|anker|yi technology|shenzhen bilian)", re.I)
IOT_VENDORS = re.compile(r"(espressif|tuya|hangzhou|shenzhen|beken|bouffalo|realtek semiconductor|xiaomi|ingenic|"
                         r"ambarella|fn-link|hi-?silicon|sonix|grain media|allwinner)", re.I)
BADUSB_BOARDS = {("16c0", "0482"): "Teensy (programmable keyboard)", ("16c0", "0483"): "Teensy (programmable USB)",
                 ("16c0", "0486"): "Teensy (programmable keyboard)", ("16c0", "0487"): "Teensy (programmable keyboard)",
                 ("16d0", "0753"): "Digispark ATtiny85 (classic BadUSB board)",
                 ("2341", "8036"): "Arduino Leonardo (can act as a keyboard)", ("2341", "8037"): "Arduino Micro (can act as a keyboard)",
                 ("1b4f", "9205"): "SparkFun Pro Micro (can act as a keyboard)", ("1b4f", "9206"): "SparkFun Pro Micro (can act as a keyboard)"}
STALKERWARE_WORDS = ["mspy", "flexispy", "thetruthspy", "truthspy", "hoverwatch", "cocospy", "spyic", "xnspy", "eyezy",
                     "spyzie", "kidsguard", "mobistealth", "highstermobile", "spyhuman", "ikeymonitor", "copy9", "spyera",
                     "fonemonitor", "clevguard", "umobix", "snoopza", "thewispy", "mobilespy", "spytomobile", "catwatchful",
                     "theonespy", "phonesheriff", "spyphone", "spy2mobile", "mobiletracker", "cellspy"]
AV_ALLOWED = {"zoom", "zoom.us", "teams", "ms-teams", "msteams", "chrome", "google chrome", "chromium", "firefox", "msedge",
              "brave", "opera", "vivaldi", "safari", "obs", "obs64", "obs-studio", "discord", "skype", "slack", "signal",
              "signal-desktop", "whatsapp", "telegram", "telegram-desktop", "facetime", "photo booth", "windowscamera",
              "cheese", "guvcview", "webcamoid", "kamoso", "audacity", "ardour", "reaper", "audacity.exe", "webex",
              "ciscowebex", "gotomeeting", "meet", "element", "jitsi", "vlc", "ffmpeg", "simplescreenrecorder",
              "kdenlive", "screenflow", "quicktime player", "loom", "gnome-sound-recorder", "voice recorder",
              "soundrecorder", "nvidia broadcast", "krisp", "voicemeeter", "dictation", "siri", "cortana", "zoom.exe"}
AUDIO_SERVERS = {"pipewire", "pipewire-pulse", "pulseaudio", "wireplumber", "jackd", "jackdbus", "coreaudiod", "audiodg",
                 "xdg-desktop-portal", "speech-dispatcher"}


def tracker_kind(manufacturer_data: dict, service_data: dict, service_uuids) -> str | None:
    apple = manufacturer_data.get(0x004C)
    if apple and len(apple) >= 2 and apple[0] == 0x12:
        return "Apple Find My tracker (AirTag or Find My accessory) away from its owner"
    uuids = [str(u).lower() for u in list(service_uuids or []) + list(service_data or {})]
    if any(u.startswith(("0000feed", "0000feec")) for u in uuids):
        return "Tile tracker"
    if any(u.startswith("0000fd5a") for u in uuids):
        return "Samsung Galaxy SmartTag"
    return None


def local_subnet():
    """(network, my_ip) of the interface that holds the default route."""
    gw = default_gateway()
    if not gw or psutil is None:
        return None, None
    with contextlib.suppress(Exception):
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family == socket.AF_INET and a.netmask and not a.address.startswith("127."):
                    net = ipaddress.ip_network(f"{a.address}/{a.netmask}", strict=False)
                    if ipaddress.ip_address(gw) in net:
                        if net.prefixlen < 22:  # very large network: only look at our own /24
                            net = ipaddress.ip_network(f"{a.address}/24", strict=False)
                        return net, a.address
    return None, None


def wake_neighbours(net, my_ip: str) -> None:
    """Send one tiny UDP packet to every address so the OS learns who is there (fills the ARP table)."""
    with contextlib.suppress(OSError):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        for host in list(net.hosts())[:1024]:
            if str(host) != my_ip:
                with contextlib.suppress(OSError):
                    sock.sendto(b"", (str(host), 9))
        sock.close()
    time.sleep(2.5)


def ssdp_discover(timeout: float = 3.0) -> dict[str, str]:
    """Ask UPnP devices to introduce themselves (many cameras/DVRs answer with their model)."""
    out: dict[str, str] = defaultdict(str)
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n").encode()
    with contextlib.suppress(OSError):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.settimeout(0.5)
        sock.sendto(msg, ("239.255.255.250", 1900))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            text = data.decode("utf-8", "ignore")
            out[addr[0]] += " ".join(l for l in text.splitlines() if l.lower().startswith(("server", "st:", "usn")))[:300]
        sock.close()
    return dict(out)


def probe_device(ip: str, ports=PROBE_PORTS, timeout: float = 0.7) -> dict[int, str]:
    """Check which camera-style services a device on YOUR network offers (read-only banners)."""
    found = {}
    for port in ports:
        try:
            with socket.create_connection((ip, port), timeout=timeout) as s:
                s.settimeout(timeout)
                banner = ""
                with contextlib.suppress(OSError):
                    if port in (554, 8554):
                        s.sendall(f"OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode())
                        banner = s.recv(512).decode("utf-8", "ignore")
                    elif port in (80, 8080, 8000):
                        s.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                        head = s.recv(1024).decode("utf-8", "ignore")
                        banner = " ".join(l for l in head.splitlines() if l.lower().startswith(("server", "www-authenticate")))
                found[port] = banner[:200]
        except OSError:
            continue
    return found


def classify_device(vendor: str, ports: dict, ssdp: str) -> tuple[str, int, list[str]]:
    score, why = 0, []
    text = " ".join([vendor or "", ssdp or ""] + list(ports.values()))
    if any(p in ports for p in (554, 8554)) and any("RTSP/" in (ports.get(p) or "") for p in (554, 8554)):
        score += 60
        why.append("streams live video (RTSP)")
    elif any(p in ports for p in (554, 8554)):
        score += 40
        why.append("video-stream port open (554)")
    for p in (37777, 34567, 8899, 1935):
        if p in ports:
            score += 40
            why.append(CAMERA_PORTS[p])
    if CAMERA_WORDS.search(text):
        score += 40
        why.append(f"identifies itself as a camera/recorder ('{CAMERA_WORDS.search(text).group(0)}')")
    if vendor and CAMERA_VENDORS.search(vendor):
        score += 40
        why.append(f"made by a camera brand ({vendor})")
    elif vendor and IOT_VENDORS.search(vendor):
        score += 10
        why.append(f"cheap IoT chip maker ({vendor}) - used in many hidden cameras, but also smart plugs/bulbs")
    if 23 in ports:
        why.append("telnet open (insecure)")
    kind = "camera" if score >= 40 else ("iot" if score >= 10 else "device")
    return kind, score, why


def is_random_mac(mac: str) -> bool:
    with contextlib.suppress(ValueError, IndexError):
        return bool(int(mac.split(":")[0], 16) & 0x02)
    return False


def linux_av_users(desktop_user: str = "") -> list[dict]:
    users = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        kinds = set()
        with contextlib.suppress(OSError):
            for fd in os.listdir(f"/proc/{pid}/fd"):
                with contextlib.suppress(OSError):
                    link = os.readlink(f"/proc/{pid}/fd/{fd}")
                    if link.startswith("/dev/video"):
                        kinds.add("camera")
                    elif re.match(r"/dev/snd/pcmC\d+D\d+c$", link):
                        kinds.add("microphone")
        if kinds:
            users.append({"pid": int(pid), "kinds": kinds})
    if desktop_user and shutil.which("pactl"):  # apps recording through PipeWire/PulseAudio
        with contextlib.suppress(Exception):
            import pwd
            uid = pwd.getpwnam(desktop_user).pw_uid
            res = run(["runuser", "-u", desktop_user, "--", "env", f"XDG_RUNTIME_DIR=/run/user/{uid}",
                       "pactl", "-f", "json", "list", "source-outputs"], timeout=15)
            for out in json.loads(res.stdout or "[]"):
                pid = (out.get("properties") or {}).get("application.process.id")
                if pid and str(pid).isdigit():
                    users.append({"pid": int(pid), "kinds": {"microphone"}})
    for u in users:
        with contextlib.suppress(Exception):
            p = psutil.Process(u["pid"])
            u["name"], u["exe"] = proc_name(p.name()), p.exe()
    return [u for u in users if u.get("name") and u["name"] not in AUDIO_SERVERS]


def windows_av_users() -> list[dict]:
    """Windows records every app using the camera/mic; LastUsedTimeStop == 0 means 'in use right now'."""
    import winreg
    users = []
    with contextlib.suppress(OSError):
        with winreg.OpenKey(winreg.HKEY_USERS, "") as hku:
            i = 0
            while True:
                try:
                    sid = winreg.EnumKey(hku, i)
                except OSError:
                    break
                i += 1
                if not sid.startswith("S-1-5-21") or sid.endswith("_Classes"):
                    continue
                for cap, kind in (("webcam", "camera"), ("microphone", "microphone")):
                    base = rf"{sid}\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{cap}\NonPackaged"
                    with contextlib.suppress(OSError):
                        with winreg.OpenKey(winreg.HKEY_USERS, base) as key:
                            j = 0
                            while True:
                                try:
                                    app = winreg.EnumKey(key, j)
                                except OSError:
                                    break
                                j += 1
                                with contextlib.suppress(OSError):
                                    with winreg.OpenKey(key, app) as ak:
                                        stop, _ = winreg.QueryValueEx(ak, "LastUsedTimeStop")
                                        start, _ = winreg.QueryValueEx(ak, "LastUsedTimeStart")
                                        if stop == 0 and start:
                                            exe = app.replace("#", "\\")
                                            users.append({"exe": exe, "name": proc_name(os.path.basename(exe)), "kinds": {kind}})
    for u in users:
        for p in psutil.process_iter(["pid", "exe"]):
            if p.info.get("exe") and npath(p.info["exe"]) == npath(u["exe"]):
                u["pid"] = p.info["pid"]
                break
    return users


def usb_devices(sysfs: str = "/sys/bus/usb/devices") -> dict[str, dict]:
    devs = {}
    try:
        if PLATFORM == "linux":
            for d in glob.glob(os.path.join(sysfs, "*")):
                vid_path = os.path.join(d, "idVendor")
                if not os.path.exists(vid_path) or os.path.basename(d).startswith("usb"):
                    continue
                rd = lambda n: (open(os.path.join(d, n)).read().strip() if os.path.exists(os.path.join(d, n)) else "")  # noqa: E731
                classes = set()
                for c in glob.glob(d + "/" + os.path.basename(d) + ":*/bInterfaceClass"):
                    with contextlib.suppress(OSError):
                        classes.add(open(c).read().strip().lower())
                vid, pid = rd("idVendor").lower(), rd("idProduct").lower()
                busid = os.path.basename(d)
                devs[f"{vid}:{pid}:{rd('serial') or busid}"] = {
                    "vid": vid, "pid": pid, "name": f"{rd('manufacturer')} {rd('product')}".strip() or f"{vid}:{pid}",
                    "classes": sorted(classes), "block_handle": busid}
        elif IS_WIN:
            out = run(["pnputil", "/enum-devices", "/connected"], timeout=60).stdout
            for block in re.split(r"\r?\n\r?\n", out):
                iid = re.search(r"Instance ID:\s+(USB\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})\S*)", block, re.I)
                if not iid:
                    continue
                cls = (re.search(r"Class Name:\s+(.+)", block) or [None, ""])[1].strip().lower()
                desc = (re.search(r"Device Description:\s+(.+)", block) or [None, ""])[1].strip()
                classes = {"keyboard": "03", "hidclass": "03", "diskdrive": "08", "usb": "", "net": "02", "ports": "02"}
                key = iid.group(1)
                devs[key] = {"vid": iid.group(2).lower(), "pid": iid.group(3).lower(), "name": desc or key,
                             "classes": sorted({classes.get(cls, cls)} - {""}), "block_handle": key}
        elif IS_MAC:
            out = run(["ioreg", "-p", "IOUSB", "-l", "-w0"], timeout=30).stdout
            for block in out.split("+-o ")[1:]:
                vid = re.search(r'"idVendor" = (\d+)', block)
                pid = re.search(r'"idProduct" = (\d+)', block)
                if vid and pid:
                    name = (re.search(r'"USB Product Name" = "([^"]*)"', block) or [None, block.split("<")[0].strip()])[1]
                    serial = (re.search(r'"USB Serial Number" = "([^"]*)"', block) or [None, ""])[1]
                    v, p = f"{int(vid.group(1)):04x}", f"{int(pid.group(1)):04x}"
                    devs[f"{v}:{p}:{serial or name}"] = {"vid": v, "pid": p, "name": name, "classes": [], "block_handle": ""}
    except (OSError, subprocess.TimeoutExpired):
        pass
    return devs


def block_usb(handle: str) -> bool:
    """Switch a USB device off at the operating-system level."""
    if PLATFORM == "linux" and handle:
        try:
            with open(f"/sys/bus/usb/devices/{handle}/authorized", "w") as fh:
                fh.write("0")
            return True
        except OSError:
            return False
    if IS_WIN and handle:
        return run(["pnputil", "/disable-device", handle], timeout=60).returncode == 0
    return False


def usb_verdict(dev: dict) -> tuple[str, str]:
    board = BADUSB_BOARDS.get((dev["vid"], dev["pid"]))
    classes = set(dev.get("classes") or [])
    if board:
        return "critical", f"programmable attack board: {board}"
    if "03" in classes and classes & {"08", "02", "0a", "e0", "ef"}:
        return "high", "a 'keyboard' that is also a storage/network device (Rubber-Ducky / O.MG-style attack tool)"
    if classes & {"02", "e0"} or re.search(r"rndis|ethernet|lan|network", dev.get("name", ""), re.I):
        return "high", "new USB network adapter - can redirect your traffic (LAN-Turtle / PoisonTap-style)"
    if "0e" in classes:
        return "medium", "new USB camera"
    if "01" in classes:
        return "medium", "new USB microphone/audio device"
    if "03" in classes:
        return "medium", "new keyboard/mouse-type device"
    return "info", "new USB device"


class SpyGuard:
    def __init__(self, g: "Guardian"):
        self.g = g
        self.cfg = g.cfg["spy"]
        self.dir = Path(g.cfg["state_dir"])
        self.devices_path = self.dir / "spy_devices.json"
        self.blocks_path = self.dir / "spy_blocks.json"
        self.allowed_path = self.dir / "spy_allowed.txt"
        self.oui_path = self.dir / "oui.json"
        self.oui: dict[str, str] = read_json(self.oui_path, {}) or {}
        self.trackers: dict[str, dict] = {}
        self.av_seen: dict[tuple, float] = {}

    # -- shared --------------------------------------------------------------------------
    def vendor(self, mac: str) -> str:
        if is_random_mac(mac):
            return "private/random address (a phone or laptop hiding its identity)"
        return self.oui.get(mac.upper().replace(":", "")[:6], "")

    def update_oui(self) -> int:
        text = ThreatIntel.download("https://standards-oui.ieee.org/oui/oui.txt")
        oui = {m.group(1).replace("-", ""): m.group(2).strip()
               for m in re.finditer(r"^([0-9A-F]{2}-[0-9A-F]{2}-[0-9A-F]{2})\s+\(hex\)\s+(.+)$", text, re.M)}
        if len(oui) > 1000:
            atomic_write_json(self.oui_path, oui)
            self.oui = oui
        return len(oui)

    def allowed(self, name: str, exe: str) -> bool:
        extra = set()
        with contextlib.suppress(OSError):
            extra = {l.strip().lower() for l in self.allowed_path.read_text(encoding="utf-8").splitlines() if l.strip()}
        base = proc_name(os.path.basename(exe or name))
        return name in AV_ALLOWED or base in AV_ALLOWED or name in extra or base in extra or npath(exe or "") in extra

    def loop(self) -> None:
        cfg = self.cfg
        with contextlib.suppress(Exception):  # re-apply device blocks after a restart
            for ip in read_json(self.blocks_path, {}) or {}:
                self.g.firewall.ban(ip, 365 * 86400, force=True)
        trackers_on = cfg["trackers"] is True or (cfg["trackers"] == "auto" and psutil is not None
                                                  and getattr(psutil, "sensors_battery", lambda: None)() is not None)
        if trackers_on:
            threading.Thread(target=self._tracker_loop, name="tracker-watch", daemon=True).start()
        known_usb = None
        present_usb = None
        last_lan, last_oui, last_android = 0.0, 0.0, 0.0
        while not self.g.stopping.is_set():
            now = time.time()
            try:
                if IS_ANDROID:
                    if now - last_android > 6 * 3600:
                        last_android = now
                        self.check_stalkerware()
                else:
                    if now - last_oui > 7 * 86400 and (not self.oui or now - self.oui_path.stat().st_mtime > 7 * 86400):
                        last_oui = now
                        with contextlib.suppress(Exception):
                            self.update_oui()
                    if cfg["lan"] and now - last_lan > cfg["lan_interval_minutes"] * 60:
                        last_lan = now
                        self.lan_sweep(announce=True)
                    if cfg["av_monitor"]:
                        self.check_av()
                    if cfg["usb"]:
                        current = usb_devices()
                        if known_usb is None:
                            known_usb = set(read_json(self.dir / "spy_usb.json", None) or list(current))
                        if present_usb is None:
                            present_usb = set(current)  # baseline at startup: already-plugged devices stay silent
                        # A device in `current` but not in the previous scan was just physically plugged in.
                        if cfg.get("announce_reconnects", True):
                            triggered = set(current) - present_usb          # every plug-in
                        else:
                            triggered = set(current) - known_usb            # only the first time ever seen
                        for key in triggered:
                            self.on_usb(key, current[key], first_seen=key not in known_usb)
                        known_usb |= set(current)
                        present_usb = set(current)
                        atomic_write_json(self.dir / "spy_usb.json", sorted(known_usb))
            except Exception:  # noqa: BLE001
                log.exception("spy guard error")
            self.g.stopping.wait(cfg["usb_interval_seconds"])

    # -- devices on your network ---------------------------------------------------------
    def lan_sweep(self, announce: bool = True) -> list[dict]:
        net, my_ip = local_subnet()
        if not net:
            return []
        wake_neighbours(net, my_ip)
        arp = {ip: mac for ip, mac in arp_table().items() if ipaddress.ip_address(ip) in net}
        ssdp = ssdp_discover()
        known = read_json(self.devices_path, None)
        first = known is None
        known = known or {}
        gw = default_gateway()
        report = []
        for ip, mac in sorted(arp.items(), key=lambda t: ipaddress.ip_address(t[0])):
            entry = known.get(mac)
            new = entry is None
            if new or self.cfg["reprobe_every_sweep"] or entry.get("kind") == "camera":
                ports = probe_device(ip) if self.cfg["probe_devices"] and ip != gw else {}
                vendor = self.vendor(mac)
                kind, score, why = classify_device(vendor, ports, ssdp.get(ip, ""))
                entry = {**(entry or {}), "ip": ip, "vendor": vendor, "kind": kind, "score": score, "why": why,
                         "ports": sorted(ports), "ssdp": ssdp.get(ip, "")[:200], "last_seen": time.strftime("%Y-%m-%d %H:%M"),
                         "first_seen": (entry or {}).get("first_seen", time.strftime("%Y-%m-%d %H:%M"))}
            else:
                entry.update(ip=ip, last_seen=time.strftime("%Y-%m-%d %H:%M"))
            if ip == gw:
                entry["kind"], entry["why"] = "router", ["your router / gateway"]
                if is_random_mac(mac):
                    entry["vendor"] = "router"
            known[mac] = entry
            report.append({"mac": mac, **entry})
            if announce and not entry.get("trusted"):
                if entry["kind"] == "camera" and (new or first):
                    self.found_camera(mac, entry)
                elif new and not first:
                    self.g.alerter.alert("low", "spy", f"New device joined your network: {ip}",
                                         f"{mac} {entry['vendor'] or 'unknown maker'}"
                                         + (f" | {', '.join(entry['why'])}" if entry["why"] else "")
                                         + " | if you don't recognise it: mahoraga spy block " + ip,
                                         key=f"newdev|{mac}", dedupe=86400)
        atomic_write_json(self.devices_path, known)
        if first and announce:
            cams = [d for d in report if d["kind"] == "camera"]
            self.g.alerter.alert("info", "spy", f"Network inventory: {len(report)} devices, {len(cams)} camera-like",
                                 "run 'mahoraga spy devices' to see them", dedupe=0)
        return report

    def found_camera(self, mac: str, entry: dict) -> None:
        action = "not blocked"
        if self.g.auto and self.cfg["auto_block_cameras"]:
            action = "blocked from talking to this computer" if self.block_ip(entry["ip"], "camera-like device") else "block failed"
        self.g.alerter.alert("high", "spy", f"Camera-like device on your network: {entry['ip']}",
                             f"{mac} {entry['vendor'] or 'unknown maker'} | {', '.join(entry['why'])} | {action}. "
                             "If you're somewhere you don't control (hotel, rental, office), look for it physically. "
                             f"Block from this machine: mahoraga spy block {entry['ip']}  |  trust it: mahoraga spy trust {mac}",
                             key=f"cam|{mac}", dedupe=86400)

    def block_ip(self, ip: str, why: str) -> bool:
        ok = self.g.firewall.ban(ip, 365 * 86400, force=True)
        if ok:
            blocks = read_json(self.blocks_path, {}) or {}
            blocks[ip] = why
            atomic_write_json(self.blocks_path, blocks)
        return ok

    # -- Bluetooth trackers following you -----------------------------------------------
    def _tracker_loop(self) -> None:
        try:
            import asyncio
            from bleak import BleakScanner
        except ImportError:
            log.info("Bluetooth tracker detection needs 'bleak' (pip install bleak) - skipped")
            return

        async def scan(seconds: float) -> dict:
            found = {}

            def cb(device, adv):
                kind = tracker_kind(adv.manufacturer_data or {}, adv.service_data or {}, adv.service_uuids or [])
                if kind:
                    found[device.address] = (kind, adv.rssi)
            async with BleakScanner(detection_callback=cb):
                await asyncio.sleep(seconds)
            return found

        log.info("Bluetooth tracker watch on")
        while not self.g.stopping.wait(self.cfg["tracker_scan_minutes"] * 60):
            try:
                self.tracker_sightings(asyncio.run(scan(12)))
            except Exception as exc:  # noqa: BLE001 - Bluetooth off / no adapter
                log.debug("bluetooth scan failed: %s", exc)

    def tracker_sightings(self, found: dict, now: float | None = None, place: str | None = None) -> None:
        now = now or time.time()
        if place is None:
            wifi = current_wifi()
            place = (wifi or {}).get("ssid") or default_gateway() or "?"
        follow = self.cfg["tracker_follow_minutes"] * 60
        for addr, (kind, rssi) in found.items():
            t = self.trackers.setdefault(addr, {"kind": kind, "first": now, "last": now, "count": 0, "places": set()})
            t["last"], t["count"] = now, t["count"] + 1
            t["places"].add(place)
            moved = len(t["places"]) >= 2
            if now - t["first"] >= follow and t["count"] >= 3 and (moved or now - t["first"] >= 4 * follow):
                self.g.alerter.alert("high", "spy", f"A Bluetooth tracker may be following you ({kind})",
                                     f"seen for {human_time(now - t['first'])} in {t['count']} scans"
                                     + (f", at {len(t['places'])} different places" if moved else "")
                                     + f" (signal {rssi} dBm). Search your bag, coat, car and belongings. iPhone: Find My > "
                                     "Items > 'Identify found item'; Android: Settings > Safety > Unknown tracker alerts. "
                                     "If you feel unsafe, contact the police.", key=f"tracker|{addr}", dedupe=6 * 3600)
        for addr in [a for a, t in self.trackers.items() if now - t["last"] > 45 * 60]:
            del self.trackers[addr]

    # -- camera / microphone spying ------------------------------------------------------
    def check_av(self) -> None:
        if psutil is None:
            return
        if PLATFORM == "linux":
            users = linux_av_users(self.g.cfg["alerts"].get("desktop_user", ""))
        elif IS_WIN:
            users = windows_av_users()
        else:
            return
        for u in users:
            name, exe, pid = u.get("name", "?"), u.get("exe", ""), u.get("pid")
            what = " and ".join(sorted(u["kinds"])).upper()
            if self.allowed(name, exe):
                continue
            key = (exe, what)
            if time.time() - self.av_seen.get(key, 0) < 3600:
                continue
            self.av_seen[key] = time.time()
            sneaky = in_temp(exe) or (in_user_dir(exe) and not self.g.ai.is_known(exe)) or name in SHELLS \
                or bool(INTERPRETER_RX.match(name))
            if sneaky and self.cfg["kill_sneaky_av"] and pid:
                self.g.process_guard.threat(pid, exe, "critical", f"Spyware: hidden program was using your {what}",
                                            f"{name} ({exe}) - typical of a RAT / stalkerware", kill=True,
                                            quarantine=in_temp(exe) or in_user_dir(exe), key=f"av|{exe}")
            else:
                self.g.alerter.alert("high" if sneaky else "medium", "spy", f"{name} is using your {what}",
                                     f"{exe or name} (pid {pid}). If this isn't an app you opened, stop it. "
                                     f"Allow it from now on: mahoraga spy allow {name}", key=f"av|{exe}|{what}", dedupe=3600,
                                     entity={"pid": pid, "exe": exe, "handled": False} if pid else None)

    # -- USB spy hardware ------------------------------------------------------------------
    def on_usb(self, key: str, dev: dict, first_seen: bool = True) -> None:
        sev, why = usb_verdict(dev)
        if sev in ("info", "low"):
            sev = "medium"  # a device being plugged in is worth a notification even when it looks benign
        action = ""
        if sev in ("critical", "high") and self.g.auto and self.cfg["block_badusb"] and \
                (sev == "critical" or "keyboard" in why):
            action = " | DEVICE SWITCHED OFF" if block_usb(dev["block_handle"]) else " | could not switch it off - UNPLUG IT"
        elif sev in ("critical", "high"):
            action = f" | switch it off: mahoraga spy block-usb \"{dev['block_handle']}\""
        verb = "connected" if first_seen else "reconnected"
        self.g.alerter.alert(sev, "spy", f"USB device {verb}: {dev['name']}",
                             f"{why} [{dev['vid']}:{dev['pid']}]{action}. If you didn't plug this in, unplug it and "
                             "check the cable/ports for anything unfamiliar.", key=f"usb|{key}", dedupe=30)

    # -- Android stalkerware ----------------------------------------------------------------
    def check_stalkerware(self) -> None:
        res = run(["pm", "list", "packages"], timeout=60) if shutil.which("pm") else None
        pkgs = [l.split(":", 1)[-1].strip() for l in (res.stdout if res else "").splitlines() if l.startswith("package:")]
        hits = [p for p in pkgs if any(w in p.lower() for w in STALKERWARE_WORDS)]
        for p in hits:
            self.g.alerter.alert("critical", "spy", f"Stalkerware-type app installed: {p}",
                                 "Someone may be reading your messages, location and calls. Before removing it, think "
                                 "about your safety - the person who installed it may notice. Get help from a trusted "
                                 "person or stopstalkerware.org, then remove it and change your passwords.",
                                 key=f"stalker|{p}", dedupe=86400)


# --------------------------------------------------------------------------------------
# Guardian (orchestrator)
# --------------------------------------------------------------------------------------

class Guardian:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        if psutil is None:
            for section in ("processes", "network", "ai", "netwatch"):
                cfg[section]["enabled"] = False
            cfg["login"]["enabled"] = cfg["login"]["enabled"] and not IS_WIN
        for key in ("state_dir", "log_dir", "run_dir"):
            os.makedirs(cfg[key], exist_ok=True)
        os.makedirs(Path(cfg["state_dir"]) / "requests", exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(cfg["state_dir"], 0o700)
        self.stopping = threading.Event()
        self.started = time.time()
        self.stats: dict[str, int] = defaultdict(int)
        self.alerter = Alerter(cfg)
        self.firewall = Firewall(cfg)
        self.learned = LearnedStore(cfg["state_dir"])
        self.intel = ThreatIntel(cfg) if cfg["intel"]["enabled"] else None
        self.scanner = Scanner(cfg)
        self.scanner.intel, self.scanner.learned = self.intel, self.learned
        self.quarantine = Quarantine(cfg["state_dir"])
        self.ai = AnomalyModel(cfg)
        self.file_guard = FileGuard(self)
        self.process_guard = ProcessGuard(self)
        self.canary_guard = CanaryGuard(self)
        self.network_guard = NetworkGuard(self)
        self.login_guard = LoginGuard(self)
        self.integrity_guard = IntegrityGuard(self)
        self.web_guard = WebGuard(self)
        self.netwatch = NetWatch(self)
        self.device_guard = DeviceGuard(self)
        self.win_events = WinEventGuard(self)
        self.spy_guard = SpyGuard(self)
        self.analyzer = SampleAnalyzer(self)
        self.brain = ResponseEngine(self)
        self.alerter.listener = self.brain.observe
        self.threads: dict[str, threading.Thread] = {}

    @property
    def auto(self) -> bool:
        return self.cfg["mode"] == "auto"

    @property
    def may_kill(self) -> bool:
        """Whether Mahoraga may force-kill a process on its own. Off by default (isolate-only):
        it still quarantines files and blocks IPs, but leaves processes running for you to verify
        and stop. Enable with response.kill_processes = true."""
        return self.auto and bool(self.cfg["response"].get("kill_processes", False))

    def kill_by_exe(self, path: str) -> int:
        if psutil is None:
            return 0
        killed, target = 0, npath(path)
        for p in psutil.process_iter(["pid", "exe"]):
            if p.info.get("exe") and npath(p.info["exe"]) == target:
                with contextlib.suppress(psutil.Error):
                    p.kill()
                    killed += 1
        return killed

    def ban_ip(self, ip: str, seconds: int, reason: str, category: str = "network") -> bool:
        if self.firewall.trusted(ip):
            self.alerter.alert("medium", category, f"Attack from trusted network {ip} (not blocked)", reason,
                               key=f"trustedatk|{ip}|{category}", dedupe=3600)
            return False
        if not self.auto:
            action = "not blocked (alert mode)"
        elif self.firewall.ban(ip, seconds):
            action = f"blocked both ways for {human_time(seconds)}"
            self.stats["ips_banned"] += 1
        else:
            action = "block FAILED (no usable firewall?)"
        self.alerter.alert("high", category, f"Blocked attacker {ip}", f"{reason} | {action}",
                           key=f"ban|{ip}|{category}", dedupe=600)
        return True

    def respond_to_file(self, verdict: dict, source: str) -> None:
        if verdict["verdict"] not in ("malicious", "suspicious"):
            return
        resp = self.cfg["response"]
        action, qid = "alert only", None
        should_quarantine = (verdict["verdict"] == "malicious" and resp["quarantine_malicious"]) or \
                            (verdict["verdict"] == "suspicious" and resp["quarantine_suspicious"])
        if self.auto and should_quarantine:
            killed = self.kill_by_exe(verdict["path"]) if self.may_kill else 0
            try:
                qid = self.quarantine.add(verdict["path"], verdict["reasons"], verdict["sha256"])
                action = f"moved to the vault ({qid}), original wiped" + (f", killed {killed} running copy(ies)" if killed else "")
                self.stats["files_quarantined"] += 1
            except FileNotFoundError:
                action = "already removed (by another Mahoraga action or another antivirus)"
            except Exception as exc:  # noqa: BLE001
                action = f"quarantine FAILED: {exc}"
        severity = "critical" if verdict["verdict"] == "malicious" else "medium"
        self.stats["threats_found"] += 1
        self.alerter.alert(severity, "file", f"{verdict['verdict'].capitalize()} file: {os.path.basename(verdict['path'])}",
                           f"{verdict['path']} | {', '.join(verdict['reasons'])} | {source} | action: {action}",
                           key=f"file|{verdict['sha256']}|{verdict['path']}", data=verdict,
                           entity={"path": verdict["path"], "qid": qid, "handled": bool(qid), "incident": bool(qid)})

    def run_full_scan(self, paths: list[str], source: str, use_engines: bool = True) -> None:
        log.info("Full scan started (%s): %s", source, ", ".join(paths))
        t0 = time.time()
        results, checked = self.scanner.scan_tree(paths, self.file_guard.exclude_rx, use_engines=use_engines)
        for verdict in results:
            self.respond_to_file(verdict, source=source)
        self.alerter.alert("info" if not results else "high", "scan", f"{source[:1].upper()}{source[1:]} scan finished: {len(results)} threat(s)",
                           f"{checked} risky files checked in {human_time(time.time() - t0)}", dedupe=0)

    def _scheduled_scan_loop(self) -> None:
        cfg = self.cfg["scheduled_scan"]
        last_day = None
        while not self.stopping.wait(60):
            now = time.localtime()
            if now.tm_hour == cfg["hour"] and last_day != now.tm_yday:
                last_day = now.tm_yday
                try:
                    self.run_full_scan(cfg["paths"], source="scheduled")
                except Exception:  # noqa: BLE001
                    log.exception("scheduled scan failed")

    def _intel_loop(self) -> None:
        applied = None
        while not self.stopping.is_set():
            try:
                if self.intel.stale():
                    results = self.intel.update()
                    self.alerter.alert("info", "intel", "Threat intelligence updated",
                                       ", ".join(f"{k}: {v}" for k, v in results.items())[:400], dedupe=0)
                self.intel.maybe_reload()
                if self.auto and self.cfg["intel"].get("block", True) and self.firewall.available \
                        and applied != self.intel._stamp:
                    nets = self.intel.block_networks()
                    if self.firewall.set_intel(nets):
                        log.info("Blocked %d known-malicious networks (in and out)", len(nets))
                    applied = self.intel._stamp
            except Exception:  # noqa: BLE001
                log.exception("threat intel update failed")
            self.stopping.wait(1800)

    def report_findings(self, findings, category: str) -> None:
        for level, title, fix in findings:
            sev = {"critical": "critical", "bad": "high", "warn": "low"}.get(level)
            if sev:
                self.alerter.alert(sev, category, title, fix, key=f"{category}|{title}", dedupe=7 * 86400)

    def _audit_loop(self) -> None:
        if self.stopping.wait(300):
            return
        while not self.stopping.is_set():
            if self.cfg["posture"]["enabled"]:
                with contextlib.suppress(Exception):
                    self.report_findings(PostureAudit(self).run(), "posture")
            if self.cfg["supply_chain"]["enabled"]:
                with contextlib.suppress(Exception):
                    self.report_findings(SupplyChainAudit(self).run(), "supply-chain")
            self.stopping.wait(self.cfg["posture"]["interval_hours"] * 3600)

    def _start(self, name: str, target) -> None:
        thread = threading.Thread(target=target, name=name, daemon=True)
        thread.start()
        self.threads[name] = thread

    def write_status(self) -> None:
        iso = read_json(Path(self.cfg["state_dir"]) / "isolation.json")
        status = {
            "version": VERSION, "platform": PLATFORM, "pid": os.getpid(), "mode": self.cfg["mode"],
            "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.started)),
            "updated": time.strftime("%Y-%m-%d %H:%M:%S"), "updated_epoch": time.time(),
            "components": {name: t.is_alive() for name, t in self.threads.items()},
            "watched_paths": self.file_guard.watched,
            "decoys": len(self.canary_guard.canaries),
            "engines": list(dict.fromkeys(e[0] for e in self.scanner._engines(recursive=False))),
            "stats": dict(self.stats),
            # Counters ordered most-severe first, so the dashboard never shows info before critical (DEF-029).
            "alerts": {s: self.alerter.counts[s] for s in reversed(SEVERITIES) if s in self.alerter.counts},
            "ai": {"enabled": self.ai.enabled, "trained": self.ai.trained,
                   "learning_progress": round(self.ai.progress() * 100, 1),
                   "samples": len(self.ai.samples), "known_programs": len(self.ai.meta["known_exes"])},
            "intel": self.intel.counts if self.intel else {},
            "learned": {k: len(v) for k, v in self.learned.data.items()},
            "isolated_until": time.strftime("%H:%M", time.localtime(iso["until"])) if iso else None,
            "firewall": self.firewall.kind,
            "spy": {"devices": len(read_json(self.spy_guard.devices_path, {}) or {}),
                    "camera_like": sum(1 for d in (read_json(self.spy_guard.devices_path, {}) or {}).values()
                                       if d.get("kind") == "camera" and not d.get("trusted")),
                    "blocked": len(read_json(self.spy_guard.blocks_path, {}) or {}),
                    "trackers_nearby": len(self.spy_guard.trackers)},
        }
        with contextlib.suppress(OSError):
            atomic_write_json(Path(self.cfg["run_dir"]) / "status.json", status)
        with contextlib.suppress(Exception):
            write_export(self.cfg, status)   # keep the Tempest file-feed fresh while running

    def run(self) -> None:
        if not is_admin() and not IS_ANDROID:
            log.warning("Not running as root/admin - protection is limited (can't kill, ban or see all processes)")
        for sig_name in ("SIGTERM", "SIGINT", "SIGBREAK"):
            with contextlib.suppress(AttributeError, ValueError, OSError):
                signal.signal(getattr(signal, sig_name), lambda *_: self.stopping.set())
        if any(self.cfg[s]["enabled"] for s in ("login", "intel", "web", "netwatch")):
            self.firewall.setup()
        if self.cfg["files"]["enabled"]:
            self.file_guard.start()
        starters = [("ai-brain", None, self.brain.loop), ("malware-lab", None, self.analyzer.loop),
                    ("process-guard", "processes", self.process_guard.loop),
                    ("ransomware-guard", "canary", self.canary_guard.loop),
                    ("network-guard", "network", self.network_guard.loop),
                    ("login-guard", "login", self.login_guard.loop),
                    ("integrity-guard", "integrity", self.integrity_guard.loop),
                    ("web-guard", "web", self.web_guard.loop),
                    ("network-attack-watch", "netwatch", self.netwatch.loop),
                    ("usb-guard", "devices", self.device_guard.loop),
                    ("spy-device-guard", "spy", self.spy_guard.loop),
                    ("threat-intel", "intel", self._intel_loop),
                    ("audits", "posture", self._audit_loop),
                    ("scheduled-scan", "scheduled_scan", self._scheduled_scan_loop)]
        if IS_WIN:
            starters.append(("windows-events", "sysmon", self.win_events.loop))
        for name, section, target in starters:
            if section is None or self.cfg[section]["enabled"]:
                self._start(name, target)
        if self.cfg["ai"]["enabled"] and not HAVE_ML:
            log.warning("scikit-learn not installed - AI behaviour model disabled")
        self.alerter.alert("info", "system", f"Mahoraga Guardian {VERSION} started on {PLATFORM}", f"mode={self.cfg['mode']}", dedupe=0)
        while not self.stopping.is_set():
            self.write_status()
            with contextlib.suppress(Exception):
                self.firewall.expire()
            self.stopping.wait(15)
        log.info("Shutting down")
        self.file_guard.stop()
        self.login_guard.stop()
        for thread in self.threads.values():
            thread.join(timeout=5)
        self.ai.save()
        self.alerter.alert("info", "system", "Mahoraga Guardian stopped", dedupe=0)


# --------------------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------------------
def setup_logging(cfg: dict, to_file: bool) -> None:
    handlers = []
    if sys.stderr is not None:  # pythonw.exe (Windows background task) has no console
        handlers.append(logging.StreamHandler(sys.stderr))
    if to_file:
        os.makedirs(cfg["log_dir"], exist_ok=True)
        handlers.append(logging.FileHandler(Path(cfg["log_dir"]) / "mahoraga.log", encoding="utf-8"))
    logging.basicConfig(level=logging.INFO, handlers=handlers or [logging.NullHandler()],
                        format="%(asctime)s %(levelname)-8s %(threadName)s: %(message)s")
    for handler in logging.getLogger().handlers:
        handler.addFilter(_alert_level_filter)


def _alert_level_filter(record: logging.LogRecord) -> bool:
    """Show threat alerts as ALERT; keep ERROR/CRITICAL for Mahoraga's own failures."""
    if getattr(record, "mahoraga_alert", False):
        record.levelname = "ALERT"
    return True


def test_file_path(cfg: dict) -> str:
    """Where `mahoraga test` drops EICAR: the usual temp folder if it is watched, otherwise the first
    watched folder we can write to (a custom `watch:` list without /tmp used to give a false FAIL)."""
    name = "mahoraga-eicar-test.txt"
    if IS_WIN:
        default = os.path.join(tempfile.gettempdir(), name)
    elif IS_ANDROID:
        default = "/storage/emulated/0/Download/" + name
    else:
        default = ("/private/tmp/" if IS_MAC else "/tmp/") + name
    watched = [d for d in expand(cfg["files"].get("watch", [])) if os.path.isdir(d)]
    parent = npath(os.path.dirname(default))
    if any(parent == npath(d) or parent.startswith(npath(d).rstrip("/") + "/") for d in watched):
        return default
    for d in watched:
        if os.access(d, os.W_OK):
            return os.path.join(d, name)
    return default


def cli_scanner(cfg: dict) -> Scanner:
    scanner = Scanner(cfg)
    scanner.learned = LearnedStore(cfg["state_dir"])
    scanner.intel = ThreatIntel(cfg) if cfg["intel"]["enabled"] else None
    return scanner


def cmd_scan(cfg: dict, args) -> int:
    scanner = cli_scanner(cfg)
    quarantine = Quarantine(cfg["state_dir"]) if args.quarantine else None
    print(f"Scanning {', '.join(args.paths)} ...", flush=True)
    results, checked = scanner.scan_tree(args.paths, compile_exclude(cfg["files"]["exclude"]),
                                         use_engines=not args.no_av,
                                         progress=lambda n: print(f"  {n} files checked...", flush=True))
    for v in results:
        line = f"[{v['verdict'].upper():10}] {v['path']}\n             {', '.join(v['reasons'])}"
        if quarantine and v["verdict"] == "malicious":
            try:
                line += f"\n             -> moved to the vault as {quarantine.add(v['path'], v['reasons'], v['sha256'])}"
            except Exception as exc:  # noqa: BLE001
                line += f"\n             -> quarantine failed: {exc}"
        print(line)
    print(f"\nDone: {checked} risky files checked, {len(results)} finding(s).")
    return 1 if any(v["verdict"] == "malicious" for v in results) else 0


def cmd_test(cfg: dict) -> int:
    path = test_file_path(cfg)
    try:
        with open(path, "w") as fh:
            fh.write(_EICAR.decode())
    except OSError as exc:
        print(f"Could not write test file {path}: {exc}")
        return 1
    print(f"Wrote harmless EICAR test file to {path}; waiting for Mahoraga to catch it...")
    for _ in range(45):
        time.sleep(1)
        if not os.path.exists(path):
            index = read_json(Path(cfg["state_dir"]) / "quarantine" / "index.json", {}) or {}
            if any(npath(v["original_path"]) == npath(path) for v in index.values()):
                print("PASS - Mahoraga detected the file, moved it to the vault and wiped the original.")
            else:
                print("PASS (partly) - the file was removed, most likely by Microsoft Defender/another antivirus "
                      "before Mahoraga got to it. Both are protecting you.")
            return 0
    print("FAIL - file still present. Is the Mahoraga service running, and is that folder watched?")
    with contextlib.suppress(OSError):
        os.remove(path)
    return 1


def cmd_spy(cfg: dict, args) -> int:
    g = types.SimpleNamespace(cfg=cfg, firewall=Firewall(cfg), auto=True, stopping=threading.Event(),
                              ai=types.SimpleNamespace(is_known=lambda exe: False))
    printed = []
    g.alerter = types.SimpleNamespace(alert=lambda sev, cat, title, detail="", **kw: printed.append((sev, title, detail)))
    spy = SpyGuard(g)
    if args.action in ("block", "unblock"):
        if args.action == "block":
            g.firewall.setup()
            print("Blocked (this computer will not talk to it, in or out)." if spy.block_ip(args.ip, "blocked by you")
                  else "Could not block (no usable firewall?)")
        else:
            g.firewall.unban(args.ip)
            blocks = read_json(spy.blocks_path, {}) or {}
            blocks.pop(args.ip, None)
            atomic_write_json(spy.blocks_path, blocks)
            print("Unblocked.")
        print("Note: this protects THIS computer. To cut the device off your whole network, block its MAC address "
              "in your router's admin page (or move it to a guest network).")
        return 0
    if args.action == "trust":
        known = read_json(spy.devices_path, {}) or {}
        mac = args.mac.lower()
        known.setdefault(mac, {})["trusted"] = True
        atomic_write_json(spy.devices_path, known)
        print(f"{mac} marked as yours.")
        return 0
    if args.action == "allow":
        with open(spy.allowed_path, "a", encoding="utf-8") as fh:
            fh.write(args.program.lower() + "\n")
        print(f"{args.program} may use the camera/microphone.")
        return 0
    if args.action == "block-usb":
        print("USB device switched off." if block_usb(args.handle) else "Could not switch it off - unplug it.")
        return 0
    if args.action == "scan":
        print("Sweeping your network for devices and cameras (about 30 s)...", flush=True)
        if not spy.oui:
            with contextlib.suppress(Exception):
                print(f"  downloaded manufacturer list ({spy.update_oui()} makers)")
        devices = spy.lan_sweep(announce=False)
    else:
        devices = [{"mac": m, **d} for m, d in (read_json(spy.devices_path, {}) or {}).items() if d.get("ip")]
    if not devices and args.action == "devices":
        print("No devices recorded yet - run: mahoraga spy scan")
    for d in devices:
        flag = {"camera": "CAMERA?", "router": "router ", "iot": "IoT    "}.get(d.get("kind"), "device ")
        print(f"  [{flag}] {d.get('ip', '?'):15} {d['mac']}  {(d.get('vendor') or 'unknown maker')[:40]}"
              + ("  (trusted)" if d.get("trusted") else ""))
        if d.get("why") and d.get("kind") != "router":
            print(f"             {', '.join(d['why'])}")
    if args.action == "scan":
        if PLATFORM == "linux" or IS_WIN:
            users = linux_av_users(cfg["alerts"].get("desktop_user", "")) if PLATFORM == "linux" else windows_av_users()
            print("\nCamera / microphone in use right now:")
            for u in users:
                print(f"  {' & '.join(sorted(u['kinds']))}: {u.get('name')} ({u.get('exe')})"
                      + ("" if spy.allowed(u.get("name", ""), u.get("exe", "")) else "  <- not on your allowed list"))
            if not users:
                print("  nothing")
        print("\nUSB devices:")
        for key, dev in usb_devices().items():
            sev, why = usb_verdict(dev)
            print(f"  {dev['name'][:50]:50} [{dev['vid']}:{dev['pid']}]" + (f"  <- {why}" if sev in ("critical", "high") else ""))
        cams = [d for d in devices if d.get("kind") == "camera" and not d.get("trusted")]
        print(f"\n{len(devices)} network devices, {len(cams)} camera-like." +
              (" Block one from this computer: mahoraga spy block <ip>" if cams else ""))
        print("Not visible to any software: cameras that only record to an SD card, GPS trackers with their own SIM, "
              "inline keyloggers and audio bugs - check physically (phone flashlight for lens glints, look between "
              "keyboard and computer, check the car).")
    return 0


def print_findings(title: str, findings) -> None:
    print(f"\n{title}")
    marks = {"ok": "  OK  ", "warn": "  !   ", "bad": "  XX  ", "critical": "  XX  "}
    for level, text, fix in findings:
        print(f"{marks.get(level, '  ?   ')}{text}")
        if fix and level != "ok":
            print(f"        fix: {fix}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="mahoraga", description=f"Mahoraga Guardian {VERSION} - AI-assisted protection ({PLATFORM})")
    ap.add_argument("--config", default=platform_paths()["config"])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run", help="run the protection service")
    sp = sub.add_parser("scan", help="scan files or folders now")
    sp.add_argument("paths", nargs="+")
    sp.add_argument("--quarantine", action="store_true", help="move malicious files to the vault")
    sp.add_argument("--no-av", "--no-clamav", dest="no_av", action="store_true", help="heuristics only (fast)")
    qp = sub.add_parser("quarantine", help="manage the malware vault")
    qs = qp.add_subparsers(dest="action", required=True)
    qs.add_parser("list")
    qs.add_parser("restore").add_argument("id")
    qs.add_parser("delete", help="destroy a sample permanently").add_argument("id")
    qs.add_parser("report", help="show what the lab learned about a sample").add_argument("id")
    bp = sub.add_parser("bans", help="manage blocked IPs")
    bs = bp.add_subparsers(dest="action", required=True)
    bs.add_parser("list")
    bs.add_parser("unban").add_argument("ip")
    ban = bs.add_parser("ban")
    ban.add_argument("ip")
    ban.add_argument("--hours", type=float, default=24)
    ip_ = sub.add_parser("isolate", help="cut this machine off the internet (trusted LAN stays reachable)")
    ip_.add_argument("state", choices=["on", "off", "status"])
    ip_.add_argument("--minutes", type=int, default=60)
    it = sub.add_parser("intel", help="threat-intelligence feeds")
    it.add_argument("action", choices=["update", "status", "check"])
    it.add_argument("ip", nargs="?")
    sub.add_parser("status", help="show protection status")
    ep = sub.add_parser("events", help="show recent alerts")
    ep.add_argument("-n", type=int, default=20)
    ep = sub.add_parser("export", help="write a JSON snapshot for other tools (e.g. Tempest) to read")
    ep.add_argument("--out", default=None, help="write to this file instead of the default export folder")
    dp = sub.add_parser("decisions", help="show what the AI decided and why")
    dp.add_argument("-n", type=int, default=20)
    sub.add_parser("learned", help="show protection the AI wrote for itself")
    sub.add_parser("audit", help="check security settings and installed packages now")
    spp = sub.add_parser("spy", help="find spy devices: hidden cameras, trackers, camera/mic snooping, spy USB")
    sps = spp.add_subparsers(dest="action", required=True)
    sps.add_parser("scan", help="sweep now (network devices, cameras, camera/mic use, USB, trackers)")
    sps.add_parser("devices", help="list devices seen on your network")
    sps.add_parser("block", help="cut a device off from this computer").add_argument("ip")
    sps.add_parser("unblock").add_argument("ip")
    sps.add_parser("trust", help="mark a device (MAC) as yours").add_argument("mac")
    sps.add_parser("allow", help="allow a program to use camera/microphone").add_argument("program")
    sps.add_parser("block-usb", help="switch off a USB device").add_argument("handle")
    sub.add_parser("trust", help="tell the AI a program is normal").add_argument("exe")
    sub.add_parser("train", help="train the AI model now")
    sub.add_parser("rebaseline", help="accept current system files/ports as normal")
    sub.add_parser("test", help="end-to-end test with the harmless EICAR file")
    sub.add_parser("test-alert", help="send a test push notification")
    sub.add_parser("platform", help="show detected platform and paths")
    sub.add_parser("analyze-sample", help=argparse.SUPPRESS).add_argument("id")
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    cfg["_config_path"] = args.config

    if args.cmd == "run":
        setup_logging(cfg, to_file=True)
        Guardian(cfg).run()
        return 0
    setup_logging(cfg, to_file=False)
    logging.getLogger().setLevel(logging.WARNING)

    if args.cmd == "analyze-sample":  # runs inside the sandbox; never executes the sample
        q = Quarantine(cfg["state_dir"])
        item = q.list().get(args.id, {})
        report = analyze_sample(q.sample_bytes(args.id), os.path.basename(item.get("original_path", args.id)),
                                item.get("reasons"))
        print(json.dumps(report))
        return 0
    if args.cmd == "platform":
        print(json.dumps({"platform": PLATFORM, "admin": is_admin(), "config": args.config,
                          **{k: cfg[k] for k in ("state_dir", "log_dir", "run_dir")},
                          "watch": expand(cfg["files"]["watch"]), "psutil": psutil is not None,
                          "ml_library_installed": HAVE_ML, "ai_model_enabled": bool(cfg["ai"]["enabled"]),
                          "engines": list(dict.fromkeys(e[0] for e in Scanner(cfg)._engines(False))), "firewall": Firewall(cfg).kind,
                          "sandbox": sandbox_command(["python"])[0]}, indent=2))
        return 0
    if args.cmd == "scan":
        return cmd_scan(cfg, args)
    if args.cmd == "quarantine":
        q = Quarantine(cfg["state_dir"])
        if args.action == "list":
            items = q.list()
            if not items:
                print("The vault is empty.")
            for qid, item in items.items():
                state = "DESTROYED" if item.get("purged") else ("studied" if item.get("analysed") else "waiting for study")
                print(f"{qid}  {item['time']}  [{state}]  {item['original_path']}\n    {', '.join(item['reasons'])[:200]}")
        elif args.action == "restore":
            print(f"Restored to {q.restore(args.id)}")
        elif args.action == "report":
            path = Path(cfg["state_dir"]) / "analysis" / f"{args.id}.txt"
            print(path.read_text(encoding="utf-8") if path.exists() else "No report yet (the lab studies samples within a minute).")
        else:
            q.delete(args.id)
            print(f"Destroyed {args.id} permanently")
        return 0
    if args.cmd == "bans":
        fw = Firewall(cfg)
        if args.action == "list":
            bans = fw.list_bans()
            print("\n".join(f"{b['ip']:40} expires in {human_time(b['expires'] or 0)}" for b in bans) or "No active bans.")
        elif args.action == "unban":
            print("Unbanned" if fw.unban(args.ip) else "Not found / firewall unavailable")
        else:
            fw.setup()
            print("Banned" if fw.ban(args.ip, int(args.hours * 3600)) else "Could not ban (trusted IP or no firewall)")
        return 0
    if args.cmd == "isolate":
        fw, path = Firewall(cfg), Path(cfg["state_dir"]) / "isolation.json"
        if args.state == "status":
            state = read_json(path)
            print(f"ISOLATED until {time.ctime(state['until'])} - {state.get('reason')}" if state else "Not isolated.")
        elif args.state == "on":
            ok = fw.isolate(True)
            if ok:
                atomic_write_json(path, {"until": time.time() + args.minutes * 60, "reason": "manual"})
            print(f"Isolated for {args.minutes} min (trusted networks still reachable)" if ok else "Isolation failed")
        else:
            fw.isolate(False)
            with contextlib.suppress(OSError):
                path.unlink()
            print("Network isolation lifted.")
        return 0
    if args.cmd == "intel":
        intel = ThreatIntel(cfg)
        if args.action == "update":
            print(json.dumps(intel.update(), indent=2))
        elif args.action == "check":
            print(intel.lookup(args.ip or "") or "not on any blocklist")
        else:
            print(json.dumps(intel.counts, indent=2))
        return 0
    if args.cmd == "audit":
        g = types.SimpleNamespace(cfg=cfg)
        print_findings("Security settings", PostureAudit(g).run())
        print_findings("Installed packages (supply chain)", SupplyChainAudit(g).run())
        return 0
    if args.cmd == "spy":
        return cmd_spy(cfg, args)
    if args.cmd == "learned":
        store = LearnedStore(cfg["state_dir"])
        d = store.data
        print(f"Self-written protection (learned from studied samples - separate from the downloaded "
              f"threat-intel feeds): {len(d['hashes'])} hashes, {len(d['rules'])} signatures, "
              f"{len(d['indicators'])} attacker indicators")
        for r in d["rules"][-15:]:
            print(f"  rule '{r['name']}' ({r['created']}): needs {r['min']} of {r['strings'][:4]}...")
        return 0
    if args.cmd == "status":
        status = read_json(Path(cfg["run_dir"]) / "status.json")
        if not status:
            print("Mahoraga is not running (no status file). Start the Mahoraga service for your system (see README).")
            return 1
        age = time.time() - status.get("updated_epoch", 0)
        print(f"Mahoraga Guardian {status['version']} on {status['platform']}  mode={status['mode']}  "
              f"{'RUNNING' if age < 60 else 'NOT RESPONDING'}  since {status['started']}")
        for name, alive in status["components"].items():
            print(f"  {'OK ' if alive else 'DOWN'} {name}")
        print(f"  watched: {', '.join(status['watched_paths'])}")
        print(f"  antivirus engines: {', '.join(status['engines']) or 'heuristics only'}  |  ransomware decoys: {status['decoys']}")
        ai = status["ai"]
        ai_state = "trained" if ai["trained"] else ("learning " + str(ai["learning_progress"]) + "%" if ai["enabled"] else "off")
        print(f"  AI: {ai_state} | {ai['samples']} samples | {ai['known_programs']} known programs")
        print(f"  learned from attacks: {json.dumps(status.get('learned', {}))}")
        print(f"  threat intel: {json.dumps(status.get('intel', {}))}")
        print(f"  firewall: {status['firewall'] or 'UNAVAILABLE'}"
              + (f"  |  ISOLATED until {status['isolated_until']}" if status.get("isolated_until") else ""))
        spy = status.get("spy") or {}
        if spy:
            print(f"  spy devices: {spy.get('devices', 0)} on your network, {spy.get('camera_like', 0)} camera-like, "
                  f"{spy.get('blocked', 0)} blocked, {spy.get('trackers_nearby', 0)} Bluetooth trackers nearby")
        print(f"  stats: {json.dumps(status['stats'])}")
        print(f"  alerts: {json.dumps(status['alerts'])}")
        return 0
    if args.cmd == "export":
        if args.out:
            atomic_write_json(Path(args.out), build_export(cfg))
            print(f"wrote {args.out}")
        else:
            p = write_export(cfg)
            print(f"wrote {p}" if p else "could not write export (check state_dir permissions)")
        return 0
    if args.cmd in ("events", "decisions"):
        path = Path(cfg["log_dir"]) / ("events.jsonl" if args.cmd == "events" else "decisions.jsonl")
        if not path.exists():
            print("Nothing yet.")
            return 0
        for line in path.read_text(encoding="utf-8").splitlines()[-args.n:]:
            e = json.loads(line)
            if args.cmd == "events":
                print(f"{e['time']} [{e['severity'].upper():8}] {e['title']}\n    {e['detail']}")
            else:
                print(f"{e['time']} {e['decision'].upper()}: {e['target']}\n    because: {'; '.join(e['because'])[:400]}"
                      + (f"\n    did: {'; '.join(e['actions'])[:400]}" if e["actions"] else ""))
        return 0
    if args.cmd == "trust":
        with open(Path(cfg["state_dir"]) / "trusted_exes.txt", "a", encoding="utf-8") as fh:
            fh.write(os.path.abspath(args.exe) + "\n")
        print(f"AI will treat {args.exe} as a normal program.")
        return 0
    if args.cmd in ("train", "rebaseline"):
        for name in (["train"] if args.cmd == "train" else ["rebaseline-integrity", "rebaseline-network"]):
            path = request_file(cfg["state_dir"], name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        print("Request sent to the running service (takes effect within a minute).")
        return 0
    if args.cmd == "test":
        return cmd_test(cfg)
    if args.cmd == "test-alert":
        cfg["alerts"]["push_min_severity"] = "info"
        results = Alerter(cfg).push({"severity": "high", "title": "Test alert", "host": socket.gethostname(),
                                     "detail": "If you can read this, Mahoraga alerts work.", "category": "test"})
        if not results:
            print("No push channels are configured - set one in config.yaml (alerts:) or the dashboard Settings.")
            return 0
        ok_all = True
        for name, ok, info in results:
            print(f"  {name:10} {'OK   ' if ok else 'FAILED'}  {info}")
            ok_all = ok_all and ok
        print("Test alert delivered to all channels." if ok_all
              else "Some channels failed - see the status above (the desktop pop-up, if any, is separate).")
        return 0 if ok_all else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
