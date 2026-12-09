#!/usr/bin/env bash
# Removes Mahoraga Guardian from Linux or macOS. Keeps config + quarantine unless --purge.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root: sudo ./uninstall.sh [--purge]"; exit 1; }

if [[ "$(uname -s)" == "Darwin" ]]; then
    for d in guardian clamd freshclam; do
        launchctl bootout system "/Library/LaunchDaemons/com.mahoraga.$d.plist" 2>/dev/null || true
        rm -f "/Library/LaunchDaemons/com.mahoraga.$d.plist"
    done
    pfctl -a com.apple/mahoraga -F all 2>/dev/null || true
    pfctl -a com.apple/mahoraga-isolate -F all 2>/dev/null || true
    rm -rf /usr/local/mahoraga
    DATA=("/Library/Application Support/Mahoraga" /Library/Logs/Mahoraga /etc/mahoraga)
    HOMES=/Users
else
    systemctl disable --now mahoraga-dashboard 2>/dev/null || true
    systemctl disable --now mahoraga 2>/dev/null || true
    nft delete table inet mahoraga 2>/dev/null || true
    nft delete table inet mahoraga_isolate 2>/dev/null || true
    rm -f /etc/systemd/system/mahoraga.service /etc/systemd/system/mahoraga-dashboard.service /etc/sysctl.d/90-mahoraga-inotify.conf
    systemctl daemon-reload
    rm -rf /opt/mahoraga
    DATA=(/var/lib/mahoraga /var/log/mahoraga /etc/mahoraga)
    HOMES=/home
fi
rm -f /usr/local/bin/mahoraga /usr/local/bin/mahoraga-dashboard
# remove ransomware decoy files
find "$HOMES" -maxdepth 3 -name '!mahoraga-canary-do-not-touch.docx' -type f -print -delete 2>/dev/null || true

if [[ "${1:-}" == "--purge" ]]; then
    rm -rf "${DATA[@]}"
    echo "Mahoraga removed completely (including quarantined files)."
else
    echo "Mahoraga removed. Kept settings, logs and quarantine: ${DATA[*]}"
fi
