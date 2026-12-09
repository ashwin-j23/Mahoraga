#!/usr/bin/env bash
# Optional one-time hardening. Every step asks first and is safe to re-run.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root: sudo ./harden.sh"; exit 1; }

ask() { local a; read -r -p "$1 [y/N] " a; [[ "$a" =~ ^[Yy] ]]; }
say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
pkg() {
    if command -v pacman >/dev/null; then pacman -S --needed --noconfirm "$@"
    elif command -v apt-get >/dev/null; then DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@"
    elif command -v dnf >/dev/null; then dnf install -y "$@"; fi
}

SSH_PORT=$( (sshd -T 2>/dev/null || true) | awk '/^port /{print $2; exit}')
SSH_PORT=${SSH_PORT:-22}

# ---------------------------------------------------------------- 1. firewall
say "1/4 Firewall: block every incoming connection you didn't allow"
echo "Services currently listening on the network:"
ss -tulpnH 2>/dev/null | awk '$5 !~ /^(127\.|\[::1\])/ {print "   " $1, $5, $7}' || true
if ask "Enable firewall (deny incoming, allow outgoing, keep SSH on port $SSH_PORT)?"; then
    if command -v firewall-cmd >/dev/null && systemctl is-active -q firewalld; then
        echo "firewalld is already managing your firewall - leaving it in place."
    else
        command -v ufw >/dev/null || pkg ufw
        ufw --force reset >/dev/null
        ufw default deny incoming
        ufw default allow outgoing
        ufw limit "$SSH_PORT/tcp" comment 'SSH (rate limited)'
        read -r -p "Other ports to allow, e.g. '80/tcp 443/tcp 32400/tcp' (Enter for none): " extra
        for p in $extra; do ufw allow "$p"; done
        ufw logging low   # lets Mahoraga spot port scans and floods
        ufw --force enable
        systemctl enable -q ufw 2>/dev/null || true
        ufw status verbose
        echo "Note: Docker publishes container ports around ufw - bind them to 127.0.0.1 if they're private."
    fi
fi

# ---------------------------------------------------------------- 2. SSH
say "2/4 SSH hardening"
if [[ -f /etc/ssh/sshd_config ]]; then
    if ! grep -qiE '^\s*Include\s+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config; then
        echo "Your sshd_config doesn't include sshd_config.d - skipping (add the Include line first)."
    elif ask "Disable root login, limit login attempts and turn off X11 forwarding?"; then
        CONF=/etc/ssh/sshd_config.d/10-mahoraga.conf
        BACKUP=$(mktemp)
        [[ -f $CONF ]] && cp "$CONF" "$BACKUP"
        {
            echo "# Mahoraga hardening"
            echo "PermitRootLogin no"
            echo "MaxAuthTries 3"
            echo "LoginGraceTime 30"
            echo "X11Forwarding no"
            echo "PermitEmptyPasswords no"
        } > "$CONF"
        KEYS=$(find /home -maxdepth 3 -path '*/.ssh/authorized_keys' -size +0 2>/dev/null | head -1)
        if [[ -n "$KEYS" ]]; then
            echo "Found SSH keys in $KEYS"
            if ask "Turn OFF password logins (keys only)? Only say yes if you log in with a key."; then
                echo "PasswordAuthentication no" >> "$CONF"
                echo "KbdInteractiveAuthentication no" >> "$CONF"
            fi
        else
            echo "No SSH keys found - keeping password login on. (Set up keys with ssh-copy-id, then re-run.)"
        fi
        if sshd -t; then
            systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true
            echo "SSH hardened. Keep this terminal open and test a NEW ssh login before closing it."
        else
            echo "sshd config test failed - rolling back"
            if [[ -s $BACKUP ]]; then cp "$BACKUP" "$CONF"; else rm -f "$CONF"; fi
        fi
        rm -f "$BACKUP"
    fi
else
    echo "OpenSSH server not installed - nothing to do."
fi

# ---------------------------------------------------------------- 3. kernel
say "3/4 Kernel network & memory protections"
if ask "Apply safe kernel hardening settings (sysctl)?"; then
    cat > /etc/sysctl.d/91-mahoraga-hardening.conf <<'EOF'
# Mahoraga hardening
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
fs.suid_dumpable = 0
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
net.ipv4.conf.all.arp_ignore = 1
net.ipv4.conf.all.arp_announce = 2
net.ipv4.tcp_rfc1337 = 1
EOF
    sysctl -q --system || true
    echo "Applied (/etc/sysctl.d/91-mahoraga-hardening.conf)."
fi

# ---------------------------------------------------------------- 4. updates
say "4/4 Security updates"
if command -v apt-get >/dev/null; then
    if ask "Install automatic security updates (unattended-upgrades)?"; then
        pkg unattended-upgrades
        dpkg-reconfigure -f noninteractive unattended-upgrades
        echo "Automatic security updates enabled."
    fi
elif command -v pacman >/dev/null; then
    echo "Arch is rolling-release: run 'sudo pacman -Syu' at least weekly - most real attacks use old bugs."
    if ask "Install arch-audit (lists installed packages with known vulnerabilities)?"; then
        pkg arch-audit && arch-audit || true
    fi
fi

say "Done. Mahoraga keeps watching in real time: mahoraga status"
