#!/usr/bin/env bash
# Mahoraga Guardian installer for Linux (Arch/Manjaro, Debian/Ubuntu/Mint/Raspberry Pi OS,
# Fedora, openSUSE, ChromeOS Linux) and macOS.  Windows: install-windows.ps1
# Android: install-android-termux.sh
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "Please run as root:  sudo ./install.sh"; exit 1; }
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REAL_USER="${SUDO_USER:-}"
say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

if [[ "$(uname -s)" == "Darwin" ]]; then
    OS=macos; PREFIX=/usr/local/mahoraga
    STATE="/Library/Application Support/Mahoraga"; LOGS=/Library/Logs/Mahoraga
else
    OS=linux; PREFIX=/opt/mahoraga
    STATE=/var/lib/mahoraga; LOGS=/var/log/mahoraga
fi
VENV_PY="$PREFIX/venv/bin/python"

# ------------------------------------------------------------------ packages
say "Installing system packages ($OS)"
CLAMD=""; FRESHCLAM=""
if [[ $OS == linux ]]; then
    if command -v pacman >/dev/null; then
        pacman -S --needed --noconfirm python clamav nftables libnotify bubblewrap
        CLAMD=clamav-daemon; FRESHCLAM=clamav-freshclam
    elif command -v apt-get >/dev/null; then
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 python3-venv python3-pip \
            clamav clamav-daemon clamav-freshclam nftables libnotify-bin bubblewrap
        CLAMD=clamav-daemon; FRESHCLAM=clamav-freshclam
    elif command -v dnf >/dev/null; then
        dnf install -y python3 python3-pip clamav clamav-update clamd nftables libnotify bubblewrap
    elif command -v zypper >/dev/null; then
        zypper --non-interactive install python3 clamav nftables libnotify-tools bubblewrap
        FRESHCLAM=freshclam.timer; CLAMD=clamd
    else
        echo "Unknown distro - install python3 (3.9+), clamav and nftables yourself, then re-run."; exit 1
    fi
else
    if ! /usr/bin/python3 -c 'import sys; assert sys.version_info >= (3, 9)' 2>/dev/null; then
        echo "Python 3.9+ is needed. Run:  xcode-select --install   (or install Python from python.org), then re-run."
        exit 1
    fi
    BREW=""
    if [[ -n "$REAL_USER" ]]; then
        BREW=$(sudo -u "$REAL_USER" bash -lc 'command -v brew' 2>/dev/null || true)
    fi
    if [[ -n "$BREW" ]]; then
        sudo -u "$REAL_USER" "$BREW" install clamav || true
        BREW_PREFIX=$(sudo -u "$REAL_USER" "$BREW" --prefix)
    else
        echo "Homebrew not found - skipping ClamAV (Mahoraga will use its own detection). Get it at https://brew.sh"
    fi
fi

# ------------------------------------------------------------------ Mahoraga itself
say "Creating folders"
install -d -m 0755 "$PREFIX" /etc/mahoraga
install -d -m 0700 "$STATE" "$LOGS"

say "Creating Python environment (this can take a minute)"
PY=python3; [[ $OS == macos ]] && PY=/usr/bin/python3
"$PY" -m venv "$PREFIX/venv"
"$VENV_PY" -m pip install -q --upgrade pip
"$VENV_PY" -m pip install -q -r "$SRC/requirements.txt"
"$VENV_PY" -m pip install -q bleak || echo "Bluetooth tracker detection unavailable (bleak did not install)"

say "Installing Mahoraga"
install -m 0755 "$SRC/mahoraga.py" "$PREFIX/mahoraga.py"
install -m 0755 "$SRC/dashboard.py" "$PREFIX/dashboard.py" 2>/dev/null || true
install -m 0755 "$SRC/selftest.py" "$PREFIX/selftest.py" 2>/dev/null || true
install -m 0644 "$SRC/README.md" "$PREFIX/README.md" 2>/dev/null || true
if [[ -f /etc/mahoraga/config.yaml ]]; then
    echo "Keeping your existing /etc/mahoraga/config.yaml"
else
    install -m 0600 "$SRC/config.yaml" /etc/mahoraga/config.yaml
    if [[ -n "$REAL_USER" && "$REAL_USER" != root ]]; then   # desktop pop-ups for the person installing
        sed -i.bak "s/^  desktop_user: \"\"/  desktop_user: \"$REAL_USER\"/" /etc/mahoraga/config.yaml && rm -f /etc/mahoraga/config.yaml.bak
    fi
fi
[[ -f /etc/mahoraga/bad_hashes.txt ]] || printf '# one SHA-256 per line\n' > /etc/mahoraga/bad_hashes.txt
install -d /usr/local/bin
printf '#!/bin/sh\nexec "%s" "%s" "$@"\n' "$VENV_PY" "$PREFIX/mahoraga.py" > /usr/local/bin/mahoraga
chmod 0755 /usr/local/bin/mahoraga
if [[ -f "$PREFIX/dashboard.py" ]]; then   # web control panel launcher (localhost by default; see --public-url)
    printf '#!/bin/sh\nexec "%s" "%s" "$@"\n' "$VENV_PY" "$PREFIX/dashboard.py" > /usr/local/bin/mahoraga-dashboard
    chmod 0755 /usr/local/bin/mahoraga-dashboard
fi

# ------------------------------------------------------------------ ClamAV + service
if [[ $OS == linux ]]; then
    say "Raising inotify limits for real-time file watching"
    echo "fs.inotify.max_user_watches=524288" > /etc/sysctl.d/90-mahoraga-inotify.conf
    sysctl -q -p /etc/sysctl.d/90-mahoraga-inotify.conf || true

    if [[ -n "$FRESHCLAM" ]]; then
        say "Setting up ClamAV (first virus database download ~250 MB)"
        if ! ls /var/lib/clamav/*.c[vl]d >/dev/null 2>&1; then
            systemctl stop "$FRESHCLAM" 2>/dev/null || true
            freshclam || echo "freshclam failed - check your internet; Mahoraga still runs with its own detection"
        fi
        systemctl enable --now "$FRESHCLAM" || true
        systemctl enable --now "$CLAMD" || echo "clamd failed to start - Mahoraga will use clamscan instead (slower)"
    fi

    say "Starting Mahoraga service"
    install -m 0644 "$SRC/mahoraga.service" /etc/systemd/system/mahoraga.service
    if [[ -f "$PREFIX/dashboard.py" && -f "$SRC/mahoraga-dashboard.service" ]]; then
        install -m 0644 "$SRC/mahoraga-dashboard.service" /etc/systemd/system/mahoraga-dashboard.service
    fi
    systemctl daemon-reload
    systemctl enable --now mahoraga
    systemctl restart mahoraga
    if [[ -f /etc/systemd/system/mahoraga-dashboard.service ]]; then
        systemctl enable --now mahoraga-dashboard
        systemctl restart mahoraga-dashboard
    fi
else
    PATH_ENV="/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin"
    if [[ -n "${BREW_PREFIX:-}" && -x "$BREW_PREFIX/bin/freshclam" ]]; then
        say "Setting up ClamAV"
        PATH_ENV="$BREW_PREFIX/bin:$BREW_PREFIX/sbin:$PATH_ENV"
        CETC="$BREW_PREFIX/etc/clamav"; CDB="$BREW_PREFIX/var/lib/clamav"; CRUN="$BREW_PREFIX/var/run/clamav"
        mkdir -p "$CETC" "$CDB" "$CRUN"; chown "$REAL_USER" "$CDB"
        [[ -f "$CETC/freshclam.conf" ]] || printf 'DatabaseDirectory %s\nDatabaseMirror database.clamav.net\n' "$CDB" > "$CETC/freshclam.conf"
        [[ -f "$CETC/clamd.conf" ]] || printf 'LocalSocket %s/clamd.sock\nDatabaseDirectory %s\nForeground yes\nLogFile %s/clamd.log\n' \
            "$CRUN" "$CDB" "$LOGS" > "$CETC/clamd.conf"
        sudo -u "$REAL_USER" "$BREW_PREFIX/bin/freshclam" || echo "freshclam failed - will retry automatically"
        cat > /Library/LaunchDaemons/com.mahoraga.freshclam.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.mahoraga.freshclam</string>
  <key>ProgramArguments</key><array><string>$BREW_PREFIX/bin/freshclam</string></array>
  <key>UserName</key><string>$REAL_USER</string>
  <key>StartInterval</key><integer>10800</integer>
  <key>RunAtLoad</key><true/>
</dict></plist>
EOF
        cat > /Library/LaunchDaemons/com.mahoraga.clamd.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.mahoraga.clamd</string>
  <key>ProgramArguments</key><array><string>$BREW_PREFIX/sbin/clamd</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict></plist>
EOF
        for d in freshclam clamd; do
            launchctl bootout system "/Library/LaunchDaemons/com.mahoraga.$d.plist" 2>/dev/null || true
            launchctl bootstrap system "/Library/LaunchDaemons/com.mahoraga.$d.plist" || true
        done
    fi

    say "Starting Mahoraga service (LaunchDaemon)"
    cat > /Library/LaunchDaemons/com.mahoraga.guardian.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.mahoraga.guardian</string>
  <key>ProgramArguments</key><array>
    <string>$VENV_PY</string><string>$PREFIX/mahoraga.py</string>
    <string>--config</string><string>/etc/mahoraga/config.yaml</string><string>run</string>
  </array>
  <key>EnvironmentVariables</key><dict><key>PATH</key><string>$PATH_ENV</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ProcessType</key><string>Background</string>
  <key>StandardErrorPath</key><string>$LOGS/stderr.log</string>
</dict></plist>
EOF
    launchctl bootout system /Library/LaunchDaemons/com.mahoraga.guardian.plist 2>/dev/null || true
    launchctl bootstrap system /Library/LaunchDaemons/com.mahoraga.guardian.plist
fi

sleep 6
mahoraga status || true

cat <<EOF

Mahoraga Guardian is installed and protecting this machine.

  mahoraga status              what's running
  sudo mahoraga test           prove real-time protection works (harmless test file)
  sudo mahoraga events         recent alerts
  sudo mahoraga scan ~/Downloads
  sudo mahoraga quarantine list
  sudo mahoraga bans list
  sudo mahoraga decisions      what the AI decided by itself, and why
  sudo mahoraga audit          check security settings + installed packages

Next steps:
  1. Phone alerts: set alerts.ntfy_url in /etc/mahoraga/config.yaml, restart Mahoraga, run: sudo mahoraga test-alert
  2. The AI learns your normal behaviour for 24 h before it starts judging.
EOF
if [[ $OS == linux ]]; then
    echo "  3. Optional hardening (firewall, SSH, kernel):  sudo ./harden.sh"
    echo "  Restart after config changes: sudo systemctl restart mahoraga"
else
    REALPY=$("$VENV_PY" -c 'import os,sys; print(os.path.realpath(sys.executable))')
    cat <<EOF
  3. IMPORTANT on macOS - give Mahoraga Full Disk Access so it can see Downloads/Desktop/Documents:
       System Settings > Privacy & Security > Full Disk Access > + > press Cmd+Shift+G and paste:
       $REALPY
     then: sudo launchctl kickstart -k system/com.mahoraga.guardian
  Restart after config changes: sudo launchctl kickstart -k system/com.mahoraga.guardian
EOF
fi
