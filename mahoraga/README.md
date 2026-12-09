# Mahoraga Guardian 2.0

Real-time, AI-assisted protection for **every machine you own**: Linux laptops and home
servers, Windows PCs, Macs, Raspberry Pis, Chromebooks (Linux) and Android phones. It runs as a
background service, watches continuously, **decides and acts by itself**, closes the way the
attacker came in, studies captured malware in a sandbox, writes new protection from it, and
alerts your phone.

**[COVERAGE.md](COVERAGE.md)** goes through every attack on your list (~300) and says how Mahoraga
handles it, or honestly why no software on the device can.

## How it thinks and acts

```text
 detect ──► think ──────────────► stop ─────────► close the way in ─────► contain ──► vault ─► study ─► learn ─► destroy
 15 layers  AI adds up evidence   kill process    wipe dropped files,     isolate on    scrambled  sandbox,  hash +      after 14
            per program / IP,     tree + the      remove autostart        ransomware    sample,    no network, signature + days
            acts at score 12 or   dropper that    entries, block every    (home LAN     original   never run   blocked
            on one critical sign  started it      attacker address both   stays up)     wiped                  addresses
                                                  ways
```

Every decision is written down with its reasons: `mahoraga decisions`.

## What each system gets

| Protection | Linux / Raspberry Pi | Windows | macOS | Android (Termux) |
|---|:-:|:-:|:-:|:-:|
| Real-time malware scanning of new files | ✅ ClamAV + heuristics | ✅ Defender + heuristics (+ClamAV) | ✅ ClamAV + heuristics | ✅ heuristics (ClamAV nightly) |
| Quarantine + kill running copies | ✅ | ✅ | ✅ | ✅ quarantine |
| Ransomware decoy files (kills the encrypting process) | ✅ | ✅ | ✅ | ✅ alert |
| Attack rules (miners, reverse shells, Office-macro→shell, PowerShell download-and-run, Defender tampering, backup deletion, fake macOS password prompts…) | ✅ | ✅ | ✅ | ❌* |
| AI behaviour model (learns *your* normal, explains anomalies) | ✅ | ✅ | ✅ | ❌* |
| Brute-force blocking | ✅ SSH → nftables | ✅ RDP/SMB/SSH → Windows Firewall | ✅ SSH → pf | ❌* |
| Login alerts from outside your network | ✅ | ✅ | ✅ | ❌* |
| Persistence/integrity watch | ✅ users, sudo, SSH keys, cron, systemd, autostart, LD preload | ✅ Run keys, services, IFEO hijacks, startup folders, tasks, hosts | ✅ LaunchAgents/Daemons, sudo, SSH keys, cron, auth plugins | ❌* |
| New listening ports / backdoor ports | ✅ | ✅ | ✅ | ❌* |
| Nightly full scan | ✅ | ✅ | ✅ | ✅ |
| AI brain (decides on its own, closes entry path, isolates on ransomware) | ✅ | ✅ | ✅ | ✅ files |
| Malware lab (sandboxed study → self-written signatures → blocks attacker servers) | ✅ | ✅ | ✅ | ✅ |
| Deep file analysis (Office macros/Follina/templates, PDF, LNK, ISO, HTML smuggling, phishing pages, APKs, archives, packed programs) | ✅ | ✅ | ✅ | ✅ |
| Threat intel (botnet C2 + criminal networks blocked both ways, fresh malware hashes twice a day) | ✅ | ✅ | ✅ | ✅ hashes |
| Web attack guard for your server (SQLi, XSS, LFI/RFI, command injection, SSRF, XXE, SSTI, Log4Shell, Shellshock, webshells, floods) | ✅ nginx/Apache/Caddy | ✅ IIS/nginx/XAMPP | ✅ nginx/Apache | ❌* |
| Network attacks (ARP spoofing/MITM, DNS hijack/spoofing, evil-twin Wi-Fi, rogue DHCP, SYN flood, port scans) | ✅ | ✅ | ✅ (no port-scan log) | ❌* |
| Privilege escalation, code injection (ptrace, LD_PRELOAD, DLL side-loading), credential dumping | ✅ | ✅ (+Sysmon: injection, LSASS, hollowing) | ✅ | ❌* |
| USB/BadUSB (new keyboards, auto-scan of USB drives) | ✅ | ✅ | ✅ | ❌* |
| Boot sector, trusted root certificates, proxies, Bluetooth pairings, WMI | ✅ | ✅ | ✅ | ❌* |
| Security audit (Secure Boot, encryption, firewall, SMBv1, RDP, LSA, updates) + malicious pip/npm packages | ✅ | ✅ | ✅ | ❌* |
| **Spy devices**: hidden cameras on your Wi-Fi (recognised + blockable), devices joining your network | ✅ | ✅ | ✅ | ❌* |
| **Spy devices**: Bluetooth trackers following you (AirTag, Tile, SmartTag) | ✅ laptops | ✅ laptops | ✅ laptops | use Android's built-in alerts |
| **Spy devices**: programs secretly using your camera/microphone (hidden ones killed) | ✅ | ✅ | macOS shows the green/orange dot | ❌* |
| **Spy devices**: spy/attack USB (BadUSB boards, keyboard+storage, rogue USB network adapters) switched off | ✅ | ✅ | ✅ alert | ❌* |
| **Spy devices**: stalkerware apps | ❌ | ❌ | ❌ | ✅ |

\* Android doesn't let any normal app see other apps' processes, network or logins. Only
system-level security apps can do that. On Android, Mahoraga covers what an app is allowed to:
your files and downloads (where malicious APKs and documents arrive) and ransomware decoys.

**iPhone / iPad:** iOS doesn't allow any app to scan files or watch other apps, which is why
every "iOS antivirus" is really just a VPN or a checklist. Mahoraga can't run there. To protect
an iPhone: keep iOS updated, turn on Lockdown Mode if you're at high risk, use a passkey or
strong password with 2FA on your Apple ID, and install apps only from the App Store. Your
Mahoraga phone alerts (ntfy) still reach your iPhone from all your other machines.

## Install

Copy the `mahoraga` folder to the machine, then:

**Linux (Arch, Debian/Ubuntu/Mint, Fedora, openSUSE, Raspberry Pi OS, ChromeOS Linux) and macOS**
```bash
cd mahoraga
sudo ./install.sh
sudo mahoraga test            # proves real-time protection works (harmless EICAR test file)
sudo ./harden.sh           # Linux only, optional: firewall, SSH, kernel, updates
```
On macOS, give Mahoraga **Full Disk Access** when the installer tells you to. Without it, macOS
hides Downloads/Desktop/Documents from every program. ClamAV comes from Homebrew if you have it.

**Windows 10/11/Server**: open PowerShell as Administrator:
```powershell
cd mahoraga
Set-ExecutionPolicy -Scope Process Bypass -Force
.\install-windows.ps1
mahoraga test
```
It installs Python if needed, runs as a SYSTEM background task that starts with Windows,
uses Microsoft Defender as a scan engine and turns on logon auditing so RDP brute force is caught. It also installs free **Microsoft Sysmon** (skip with `-NoSysmon`), which lets Mahoraga see
code injection, LSASS password dumping and process hollowing.
If Defender ever flags `mahoraga.py` (it contains attack signatures as text), restore it in
Windows Security > Protection history.

**Android**: install **Termux**, **Termux:API** and **Termux:Boot** from F-Droid (not the
Play Store), open Termux:Boot once, copy the folder to the phone, then in Termux:
```bash
cd /sdcard/Download/mahoraga && bash install-android-termux.sh
```
Set Termux's battery mode to *Unrestricted* so Android doesn't stop it.

## Phone alerts for all machines (2 minutes)

1. Install the **ntfy** app (Android/iOS) and subscribe to a long random topic, e.g. `aj-mahoraga-7f3k9q2x`.
2. Put `ntfy_url: https://ntfy.sh/aj-mahoraga-7f3k9q2x` in the config on **every** machine:
   Linux/macOS `/etc/mahoraga/config.yaml` · Windows `C:\ProgramData\Mahoraga\config.yaml` · Android `~/.mahoraga/config.yaml`
3. Restart Mahoraga, then run `mahoraga test-alert`.

Every alert says which machine it came from.

### Discord / Slack / Telegram webhooks

Mahoraga can also post every alert to a chat channel. Put the URL in the `alerts` block of the config, then `mahoraga test-alert`:

- **Discord** — in your server: *Settings → Integrations → Webhooks → New Webhook → Copy URL*, then set `discord_webhook: "https://discord.com/api/webhooks/…"`. Alerts arrive as colour-coded embeds (red = critical, orange = high).
- **Slack / Mattermost / Google Chat / your own server** — create an incoming webhook and set `webhook_url: "https://hooks.slack.com/services/…"`. Mahoraga POSTs `{"text": "…", "event": {…}}`.
- **Telegram** — set `telegram_bot_token` and `telegram_chat_id`.

You can enable any mix of channels at once; all fire in parallel and none can delay or crash a guard. `push_min_severity` controls which alerts go out (default `high`).

| Restart Mahoraga | |
|---|---|
| Linux | `sudo systemctl restart mahoraga` |
| macOS | `sudo launchctl kickstart -k system/com.mahoraga.guardian` |
| Windows | `Restart-ScheduledTask "Mahoraga Guardian"` (admin) |
| Android | `pkill -f mahoraga.py; ~/.mahoraga/start.sh` |

## Everyday commands (same on every system; admin/sudo on desktops)

```text
mahoraga status                    components, engines, AI learning progress, stats
mahoraga events -n 30              recent alerts
mahoraga scan <folder>             on-demand scan (add --quarantine to clean)
mahoraga quarantine list           restore <id> / delete <id>
mahoraga bans list                 unban <ip> / ban <ip> --hours 48
mahoraga trust <program path>      tell the AI a program is fine
mahoraga rebaseline                accept current system files/ports as normal
mahoraga train                     train the AI now instead of waiting 24 h
mahoraga platform                  show detected system, folders, engines, firewall
mahoraga decisions                 what the AI decided by itself, and why
mahoraga learned                   protection the AI wrote after studying attacks
mahoraga quarantine report <id>    the lab's report on a captured sample
mahoraga isolate on|off|status     cut the machine off the internet (your LAN stays reachable)
mahoraga audit                     security settings + malicious/vulnerable packages, right now
mahoraga spy scan                  sweep for hidden cameras, camera/mic snooping, spy USB (great in hotels/rentals)
mahoraga spy devices               everything seen on your network
mahoraga spy block <ip>            cut a device off from this computer (in and out)
mahoraga spy trust <mac>           mark a device as yours · mahoraga spy allow <app>: allow camera/mic use
mahoraga spy block-usb <id>        switch a USB device off
mahoraga intel update|status|check <ip>
```

## The malware vault and lab

* Infected files are **not** just moved. Each one is scrambled into the vault, where it can't run or
  be opened by accident. The original is overwritten with zeros and deleted.
* The lab studies the sample in a **sandbox with no network** (bubblewrap/unshare on Linux, sandbox-exec
  on macOS). It **never runs the malware**: it reads it. The report covers what the sample tries to do
  (download, persistence, injection, password theft, ransomware, mining, spreading...), which family it
  looks like, and which servers it talks to. See `mahoraga quarantine report <id>`.
* From that, Mahoraga writes its own protection: the exact hash, a **string signature** that catches edited
  or re-packed variants (tested against your clean system programs first so it never flags normal
  software), and the attacker's servers, which get blocked in the firewall both ways. Programs whose
  command line mentions those servers are killed. Then it searches your folders for other copies.
* After `keep_samples_days` (14) the sample is destroyed permanently. The protection stays. Set it to `0`
  to destroy samples right after study. The 14-day window exists so you can restore a false positive
  (`mahoraga quarantine restore <id>`).
* Why it doesn't *run* malware to watch it: real "detonation" needs a separate, isolated machine.
  Running live malware on your own laptop, even in a container, is exactly how infections escape.

## Spy devices: what software can and can't find

Mahoraga finds spy devices that **talk to your computer or network**:
* **Hidden cameras on Wi-Fi.** It sweeps your network, then checks each device for camera
  video streams (RTSP), camera/DVR services (ONVIF, Dahua, XMEye), camera brands and the chips cheap spy
  cameras use, and devices that call themselves cameras over UPnP. Run `mahoraga spy scan` when you check into a
  hotel or rental.
* **Bluetooth trackers following you.** A laptop scans for AirTags, Tile and SmartTags. If the same
  one stays with you for 30+ minutes across different places, you get an alert with what to do.
* **Your own camera/microphone.** Any program using them that isn't on your allowed list is reported. Hidden
  ones (running from temp folders, or scripts) are killed as spyware.
* **Spy USB hardware.** BadUSB boards (Digispark, Teensy, Arduino keyboards), keyboards that are also storage or
  network devices, and rogue USB network adapters are switched off at OS level (Linux/Windows).

**Blocking:** `mahoraga spy block <ip>` stops *this* computer talking to the device in either direction. To kick it off
your whole network, block its MAC address in your router (or move it to a guest network). No program on a
laptop can switch off another device on the Wi-Fi.

**Not visible to any software:** cameras that only record to an SD card, GPS trackers with their own SIM,
inline hardware keyloggers, and radio bugs. Check physically: shine your phone flashlight around the room and
look for lens glints, look between keyboard and computer, and check your car and bags.

## How the ransomware guard works

Mahoraga puts a hidden decoy file, `!mahoraga-canary-do-not-touch.docx`, in each user's Documents,
Desktop and Pictures. No real program has a reason to change it. Ransomware encrypts
everything, so it hits the decoy early (the name sorts first). When that happens, Mahoraga finds
the process holding files open in that folder or writing heavily, kills it and sends a
critical alert. **Don't open or delete the decoy files.** If you do by accident, Mahoraga puts
them back and you'll get one false alarm.

## Tuning

* A program you trust gets flagged: run `mahoraga trust <path>`, or add it to `processes.ignore_exes`.
* Notifications only, no automatic action: set `mode: alert`.
* Your LAN ranges are in `trusted_networks`, so you can never ban yourself.
* To watch other folders, set `files.watch` (see the config comments).

## Testing that it works

From the `mahoraga` folder:

**1. Full automated test suite (no root, no service needed)** — 66 `unittest` cases driving
the real backend classes and the real dashboard HTTP server (started in-process). Covers
functional, boundary, negative and security cases: detection, self-protection (DEF-001),
evidence-scoring dedupe, firewall trust, alert delivery/dedupe, every dashboard route, cookie
auth, strict CSP, Host-guard, CSRF, input validation and settings/audit. Each test is named
for what it proves, so a failure points straight at the behaviour that broke.

```bash
python3 tests.py           # verbose; exit 0 = all passed   (python3 tests.py -q for quiet)
```

**2. Quick self-test (no root, no service needed)** — drives Mahoraga's real detection and
response code with safe test inputs (the standard EICAR string, reverse-shell / webshell
signatures, fake brute-force and web-attack log lines, a tripped ransomware decoy) and
checks each layer detects and acts. No real firewall is touched and nothing leaves the
machine (attacker addresses use the reserved `198.51.100.0/24` test range).

```bash
python3 selftest.py        # prints PASS/FAIL per layer; exit 0 = all passed
```

**2. End-to-end, against the live service** — proves real-time protection on the running
daemon with a harmless EICAR file:

```bash
sudo mahoraga test
```

**3. Full attack lab (Docker)** — a throwaway, offline container that runs a locked,
read-only copy of Mahoraga while you attack it from a second container. See
[`../mahoraga-lab/README.md`](../mahoraga-lab/README.md).

## Control dashboard

A web panel to watch Mahoraga and control it fully. It's dependency-free (Python
standard library only), binds to **localhost only by default**, and reads Mahoraga's own
state and drives the same `mahoraga` commands you'd type.

On Linux the installer sets it up as a systemd service (`mahoraga-dashboard`) that starts
on boot and restarts itself, so you never launch it by hand:

```bash
sudo systemctl status mahoraga-dashboard         # is it running?
sudo cat /var/lib/mahoraga/dashboard-token       # the login token
# then open:  http://127.0.0.1:8787/?t=<that-token>
sudo systemctl restart mahoraga-dashboard        # after editing the unit
sudo journalctl -u mahoraga-dashboard -e         # logs (incl. the full URL)
```

To change the port or expose it, edit `ExecStart` in
`/etc/systemd/system/mahoraga-dashboard.service` (add `--port <n>`, or `--host`/
`--public-url` as below), then `daemon-reload` and `restart`. You can also run it
directly instead of via the service:

```bash
sudo python3 dashboard.py        # add --config <path> on non-default installs, --port <n> to change port
```

If you start a second copy on a port that's already in use, it won't crash — it tells you
a dashboard is already running and prints the link to open it.

Open the printed `http://127.0.0.1:8787/?t=…` URL **once**. Opening it sets an HttpOnly,
SameSite=Strict session cookie and redirects to a clean `http://127.0.0.1:8787/`, so the
token leaves the address bar immediately and isn't re-sent on every poll. Every response
carries a strict Content-Security-Policy (no inline script or style). It's a full control
panel — from it you can:

* see live status, components, engines, AI progress, stats and a live event feed;
* **isolate** the machine / un-isolate; **ban** or **unban** an IP;
* **scan** a folder (optionally cleaning), **trust** a program, **rebaseline**, **train** the AI, run an **audit**;
* manage the **vault** (restore / delete / read the lab report on a sample);
* **threat intel**: update the feeds and check whether an IP is on a blocklist;
* **spy devices**: sweep, list devices, block/unblock a device, trust a MAC, allow a program's camera/mic, switch off a USB device;
* run the **self-test** and send a **test alert**;
* read what the AI **decided**, the protection it **wrote**, and the detected **platform & paths**;
* **Settings** — edit mode (auto/alert), alert severity & de-dupe window, notification channels (ntfy/Discord/Slack-webhook/Telegram), watched folders, trusted programs and trusted networks, all validated before saving to `config.yaml` (restart to apply). Mahoraga's own protected paths are shown read-only and can't be removed;
* **Audit trail** — every action taken from the dashboard (who, when, what, result), with token values redacted, saved to `<state>/dashboard-audit.jsonl`.

A top nav jumps to Overview · Events · Vault · Settings · Audit.

Run it as the same user the service runs as (root/admin on a desktop), or privileged
actions like ban and isolate will be refused. The token is saved owner-readable at
`<state>/dashboard-token` and **reused across restarts**, so the printed URL stays valid
and bookmarkable and restarting the dashboard doesn't log you out. Pass `--new-token` to
rotate it (which invalidates any open session), or `--token <value>` to set a fixed one.

### Reaching it from elsewhere (like Grafana/Prometheus)

It starts on `127.0.0.1` so only this machine can reach it. To open it on your network or
give it a web address, expose it **deliberately** — it's a full control panel, so treat it
like any admin console:

```bash
# Recommended: keep it bound to localhost and put a reverse proxy (Caddy/nginx/Traefik)
# with an HTTPS certificate in front, then tell the dashboard its public address:
sudo python3 dashboard.py --host 127.0.0.1 --public-url https://mahoraga.example.com

# Direct on the LAN, no TLS (token travels in clear text — prefer the proxy above):
sudo python3 dashboard.py --host 0.0.0.0 --public-url http://192.168.1.10:8787
```

- `--host` sets the bind address (`127.0.0.1` local-only default; `0.0.0.0` = all interfaces).
- `--public-url` is the address it's reached at. Its host is added to the anti-DNS-rebinding
  allow-list, the start link is printed with it, and an `https://` value marks the session
  cookie **Secure** so the token never crosses the network in clear text.
- `--allow-host HOST` adds an extra accepted `Host` header (repeatable; rarely needed).

The one-time token is **always** required, and requests with an unexpected `Host` header are
still refused. When exposed, the dashboard prints a warning and (without HTTPS) tells you the
token is travelling in clear text. Anyone who can reach the address still needs the token, so
keep the printed link private and prefer the HTTPS reverse-proxy setup.

## Honest limits

No antivirus makes a machine *completely* safe:

* Mahoraga runs as an admin/root service. Malware that already has admin can switch it off. What
  keeps attackers out is updates, SSH keys or passkeys instead of passwords, a firewall, and
  not running unknown programs as admin.
* Signatures (ClamAV/Defender) catch known malware. The rules, decoys and AI catch common
  attacker *behaviour*. Brand-new targeted attacks can still get through.
* Keep **offline backups**. They're what actually saves you from ransomware.

## Uninstall

Linux/macOS: `sudo ./uninstall.sh [--purge]` · Windows: `.\uninstall-windows.ps1 [-Purge]` ·
Android: `pkill -f mahoraga.py; rm -rf ~/.mahoraga ~/.termux/boot/mahoraga $PREFIX/bin/mahoraga`

## Files

| | Program | Settings | Quarantine, AI model, baselines | Logs |
|---|---|---|---|---|
| Linux | /opt/mahoraga | /etc/mahoraga | /var/lib/mahoraga | /var/log/mahoraga |
| macOS | /usr/local/mahoraga | /etc/mahoraga | /Library/Application Support/Mahoraga | /Library/Logs/Mahoraga |
| Windows | C:\Program Files\Mahoraga | C:\ProgramData\Mahoraga | C:\ProgramData\Mahoraga\state | C:\ProgramData\Mahoraga\logs |
| Android | ~/.mahoraga/app | ~/.mahoraga | ~/.mahoraga/state | ~/.mahoraga/logs |

Extra tools in this folder: `selftest.py` (functional self-test), `dashboard.py` (local
control panel), and `../mahoraga-lab/` (Docker attack lab).
