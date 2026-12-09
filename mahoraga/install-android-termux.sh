#!/data/data/com.termux/files/usr/bin/bash
# Mahoraga Guardian for Android phones/tablets, running inside Termux (no root needed).
#
# 1. Install from F-Droid (NOT the Play Store version):  Termux, Termux:API, Termux:Boot
# 2. Open Termux:Boot once so Android lets it start Mahoraga after a reboot
# 3. Copy the mahoraga folder to the phone, then in Termux:
#        cd /sdcard/Download/mahoraga && bash install-android-termux.sh
set -e
SRC="$(cd "$(dirname "$0")" && pwd)"
BASE="$HOME/.mahoraga"
APP="$BASE/app"
say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

say "Allowing Termux to read your Downloads/Documents (tap Allow)"
[ -d "$HOME/storage/shared" ] || termux-setup-storage
sleep 3

say "Installing packages"
pkg update -y
pkg install -y python termux-api
pkg install -y clamav || echo "ClamAV not available for this device - Mahoraga uses its own detection"
pip install --upgrade watchdog pyyaml

say "Installing Mahoraga"
mkdir -p "$APP" "$BASE/state" "$BASE/logs" "$BASE/run"
cp "$SRC/mahoraga.py" "$APP/mahoraga.py"
[ -f "$BASE/config.yaml" ] || cp "$SRC/config.yaml" "$BASE/config.yaml"
printf '#!/data/data/com.termux/files/usr/bin/sh\nexec python "%s/mahoraga.py" --config "%s/config.yaml" "$@"\n' "$APP" "$BASE" \
    > "$PREFIX/bin/mahoraga"
chmod 755 "$PREFIX/bin/mahoraga"

if command -v freshclam >/dev/null; then
    say "Downloading ClamAV virus database (~250 MB, use Wi-Fi)"
    freshclam || echo "freshclam failed - run 'freshclam' later on Wi-Fi"
fi

say "Setting Mahoraga to start automatically"
cat > "$BASE/start.sh" <<EOF
#!/data/data/com.termux/files/usr/bin/sh
termux-wake-lock
if ! pgrep -f "mahoraga.py.*run" >/dev/null; then
    nohup python "$APP/mahoraga.py" --config "$BASE/config.yaml" run >> "$BASE/logs/stdout.log" 2>&1 &
fi
EOF
chmod 755 "$BASE/start.sh"
mkdir -p "$HOME/.termux/boot"
ln -sf "$BASE/start.sh" "$HOME/.termux/boot/mahoraga"
"$BASE/start.sh"
sleep 6
mahoraga status || true

cat <<EOF

Mahoraga is protecting this phone: new files in Download, Documents, WhatsApp and Telegram
documents and Bluetooth are scanned as they arrive, ransomware decoys watch your
Documents/Pictures/DCIM, and a full scan runs nightly.

  mahoraga status | mahoraga test | mahoraga events | mahoraga scan /sdcard/Download | mahoraga quarantine list

Phone settings: Settings > Apps > Termux > Battery > Unrestricted (so Android doesn't stop it).
Alerts appear as notifications (needs the Termux:API app). Edit ~/.mahoraga/config.yaml for ntfy etc.
EOF
