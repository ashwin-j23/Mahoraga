#!/usr/bin/env python3
"""
Mahoraga control dashboard - a local web panel to watch and fully control the Mahoraga service.

It is a tiny, dependency-free web server (Python standard library only) that:
  * reads Mahoraga's own state  (status.json, events.jsonl, decisions.jsonl) and
  * drives the `mahoraga` command line for every control action,
so whatever it shows and does is exactly what the service itself reports and accepts.

Security: it binds to localhost only by default. Opening the start URL (which carries a one-time
token) sets an HttpOnly, SameSite=Strict session cookie and then redirects to a clean URL, so the
token never stays in the address bar, history or logs and is not re-sent on every poll. Every
API request needs that cookie; requests whose Host header is not an allowed host are refused, to
block DNS-rebinding. A strict Content-Security-Policy (no inline script or style) is sent on every
response. Because the controls (isolate, ban/unban, restore from the vault) are privileged, run
the dashboard as the same user the service runs as - root/admin on a desktop.

Expose it beyond localhost only deliberately: --host 0.0.0.0 makes it reachable on your network,
and --public-url names the address it is reached at (so the Host guard accepts it and the start
link is printed with it). Because it is a full control panel, put it behind a reverse proxy with
HTTPS and pass that https:// URL as --public-url: the session cookie is then marked Secure and
the token no longer crosses the network in clear text. The one-time token is always required.

Run:
    sudo python3 dashboard.py                         # localhost only; default config for this OS
    sudo python3 dashboard.py --config /etc/mahoraga/config.yaml --port 8787
    # behind an HTTPS reverse proxy that forwards to this local port:
    sudo python3 dashboard.py --host 127.0.0.1 --public-url https://mahoraga.example.com
    # or reachable directly on the LAN (no TLS - token travels in clear; prefer the proxy above):
    sudo python3 dashboard.py --host 0.0.0.0 --public-url http://192.168.1.10:8787
Then open the URL it prints (it includes the one-time token).
"""
import argparse
import errno
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
MAHORAGA_PY = os.path.join(HERE, "mahoraga.py")

# ----------------------------------------------------------------------------------------
# Talking to Mahoraga: read its state files, and run its CLI for actions
# ----------------------------------------------------------------------------------------


def load_paths(config_path):
    """Import mahoraga just enough to resolve its per-OS state/log/run directories and mode."""
    sys.argv = ["mahoraga-dashboard"]
    sys.path.insert(0, HERE)
    import mahoraga  # noqa: E402
    cfg = mahoraga.load_config(config_path)
    return {
        "config": config_path or mahoraga.platform_paths()["config"],
        "state_dir": cfg["state_dir"], "log_dir": cfg["log_dir"], "run_dir": cfg["run_dir"],
        "mode": cfg.get("mode", "?"),
    }


def read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def tail_jsonl(path, limit=200):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()[-limit:]
    except OSError:
        return []
    out = []
    for line in lines:
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    out.reverse()
    return out


class Mahoraga:
    """Runs the `mahoraga` CLI with the chosen config; prefers an installed `mahoraga`, else mahoraga.py."""
    def __init__(self, config_path, paths):
        self.config = config_path
        self.paths = paths
        from shutil import which
        self.base = [which("mahoraga")] if which("mahoraga") else [sys.executable, MAHORAGA_PY]
        # The CLI-derived fields (bans, quarantine, intel, platform, ...) each spawn a heavy
        # subprocess, so we never run them on the request path. A single background thread
        # refreshes them into this cache; every /api/state reads the cache (instant) and only
        # does the cheap file reads (status.json, events, decisions) itself.
        self._cli_cache = {}
        self._cli_at = 0.0
        self._cli_lock = threading.Lock()
        self._refresher = threading.Thread(target=self._refresh_loop, name="cli-cache", daemon=True)
        self._refresher.start()
        # Background jobs (a folder scan can run for minutes): started detached, polled by id,
        # so the request returns at once instead of timing out. (DEF-026)
        self._jobs = {}
        self._jobs_lock = threading.Lock()

    def start_job(self, argv, label):
        import secrets as _secrets
        job_id = _secrets.token_hex(8)
        with self._jobs_lock:
            self._jobs[job_id] = {"status": "running", "label": label, "started": time.time(),
                                  "ok": None, "code": None, "out": ""}
        def worker():
            res = self.run(argv, timeout=3600)   # jobs get a long ceiling; the UI doesn't wait on it
            with self._jobs_lock:
                job = self._jobs.get(job_id, {})
                job.update(status="done", ok=res.get("ok"), code=res.get("code"),
                           out=res.get("out", ""), finished=time.time())
                # Forget finished jobs after a while so the registry can't grow without bound.
                now = time.time()
                for jid in [j for j, v in self._jobs.items()
                            if v.get("status") == "done" and now - v.get("finished", now) > 600]:
                    self._jobs.pop(jid, None)
        threading.Thread(target=worker, name=f"job-{label}", daemon=True).start()
        return job_id

    def job_status(self, job_id):
        with self._jobs_lock:
            job = self._jobs.get(job_id)
            return dict(job) if job else None

    def run(self, args, timeout=120):
        cmd = list(self.base)
        if self.config:
            cmd += ["--config", self.config]
        cmd += args
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            # `scan` exits 1 when it FINDS something - that's a successful scan, not an error.
            ok = res.returncode == 0 or (args[:1] == ["scan"] and res.returncode == 1)
            return {"ok": ok, "code": res.returncode,
                    "out": (res.stdout or "") + (("\n" + res.stderr) if res.stderr else "")}
        except subprocess.TimeoutExpired:
            return {"ok": False, "code": -1, "out": "timed out"}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "code": -1, "out": f"could not run mahoraga: {exc}"}

    def text(self, args, timeout=60):
        return self.run(args, timeout).get("out", "").strip()

    # CLI-derived fields and the single CLI call that produces each. Refreshed off the
    # request path by _refresh_loop; keep timeouts short so one stuck call can't wedge it.
    _CLI_FIELDS = {
        "bans": ["bans", "list"],
        "quarantine": ["quarantine", "list"],
        "learned": ["learned"],
        "isolation": ["isolate", "status"],
        "intel": ["intel", "status"],
        "spy_devices": ["spy", "devices"],
        "platform": ["platform"],
    }

    def _refresh_cli_once(self):
        fresh = {field: self.text(cmd, timeout=20) for field, cmd in self._CLI_FIELDS.items()}
        with self._cli_lock:
            self._cli_cache = fresh
            self._cli_at = time.time()

    def _refresh_loop(self):
        while True:
            try:
                self._refresh_cli_once()
            except Exception:  # noqa: BLE001  - never let the refresher die
                pass
            time.sleep(8)

    def state(self):
        p = self.paths
        status_file = os.path.join(p["run_dir"], "status.json")
        status = read_json(status_file)
        try:
            status_age = round(time.time() - os.path.getmtime(status_file), 1)
        except OSError:
            status_age = None
        with self._cli_lock:
            cli = dict(self._cli_cache)
            cli_at = self._cli_at
        out = {
            "running": bool(status),
            "served_at": time.strftime("%H:%M:%S"),
            "status_age": status_age,
            "status": status or {},
            "config_mode": p["mode"],
            "events": tail_jsonl(os.path.join(p["log_dir"], "events.jsonl"), 200),
            "decisions": tail_jsonl(os.path.join(p["log_dir"], "decisions.jsonl"), 60),
            # true until the first background refresh completes, so the UI can say "Connecting…"
            # for the detail panels instead of showing them blank.
            "details_pending": cli_at == 0,
            "details_age": round(time.time() - cli_at, 1) if cli_at else None,
        }
        for field in self._CLI_FIELDS:
            out[field] = cli.get(field, "")
        return out


# Every control action maps to a fixed CLI argument list. Inputs are validated before use,
# and nothing is ever passed through a shell.
IP_RX = re.compile(r"^[0-9a-fA-F:.]{3,45}$")
ID_RX = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._-]{0,120}$")  # vault ids only: no path separators
MAC_RX = re.compile(r"^[0-9a-fA-F]{2}([:-][0-9a-fA-F]{2}){5}$")
NAME_RX = re.compile(r"^[0-9A-Za-z._:\\/+ @-]{1,200}$")


def build_action(action, args):
    a = args or {}

    def ip():
        v = (a.get("ip") or "").strip()
        if not IP_RX.match(v):
            raise ValueError("invalid IP address")
        return v

    def vid():
        v = (a.get("id") or "").strip()
        if not ID_RX.match(v):
            raise ValueError("invalid id")
        return v

    def path():
        v = (a.get("path") or "").strip()
        if not v or not os.path.exists(v):
            raise ValueError("path does not exist")
        return v

    def mac():
        v = (a.get("mac") or "").strip()
        if not MAC_RX.match(v):
            raise ValueError("invalid MAC address (expected aa:bb:cc:dd:ee:ff)")
        return v

    def name(field):
        v = (a.get(field) or "").strip()
        if not NAME_RX.match(v):
            raise ValueError(f"invalid {field}")
        return v

    actions = {
        # containment
        "isolate_on": ["isolate", "on"],
        "isolate_off": ["isolate", "off"],
        "rebaseline": ["rebaseline"],
        "train": ["train"],
        "test": ["test"],
        "test_alert": ["test-alert"],
        "audit": ["audit"],
        # threat intel
        "intel_update": ["intel", "update"],
        "intel_status": ["intel", "status"],
        # spy / devices
        "spy_scan": ["spy", "scan"],
        "spy_devices": ["spy", "devices"],
        # info
        "platform": ["platform"],
        "status": ["status"],
    }
    if action in actions:
        return actions[action]
    if action == "ban":
        raw = a.get("hours")
        try:
            hours = 24.0 if raw in (None, "") else float(raw)
        except (TypeError, ValueError):
            raise ValueError("hours must be a number")
        hrs = str(max(1, min(168, int(hours))))
        return ["bans", "ban", ip(), "--hours", hrs]
    if action == "unban":
        return ["bans", "unban", ip()]
    if action == "intel_check":
        return ["intel", "check", ip()]
    if action == "spy_block":
        return ["spy", "block", ip()]
    if action == "spy_unblock":
        return ["spy", "unblock", ip()]
    if action == "spy_trust":
        return ["spy", "trust", mac()]
    if action == "spy_allow":
        return ["spy", "allow", name("program")]
    if action == "spy_block_usb":
        return ["spy", "block-usb", name("handle")]
    if action == "quarantine_restore":
        return ["quarantine", "restore", vid()]
    if action == "quarantine_delete":
        return ["quarantine", "delete", vid()]
    if action == "quarantine_report":
        return ["quarantine", "report", vid()]
    if action == "trust":
        return ["trust", path()]
    if action == "scan":
        extra = ["--quarantine"] if a.get("quarantine") else []
        return ["scan", path(), *extra]
    raise ValueError("unknown action")


# ----------------------------------------------------------------------------------------
# Audit trail: every control action and settings change is recorded (who/when/what/result)
# ----------------------------------------------------------------------------------------
AUDIT_FILE = "dashboard-audit.jsonl"
SENSITIVE = ("token", "secret", "password", "key")


def _redact(args):
    if not isinstance(args, dict):
        return args
    return {k: ("***" if any(s in k.lower() for s in SENSITIVE) else v) for k, v in args.items()}


def audit_write(paths, who, action, args, result):
    rec = {"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "who": who, "action": action,
           "args": _redact(args or {}), "ok": bool((result or {}).get("ok")),
           "code": (result or {}).get("code"), "out": ((result or {}).get("out") or "")[:300]}
    try:
        p = os.path.join(paths["state_dir"], AUDIT_FILE)
        os.makedirs(paths["state_dir"], exist_ok=True)
        with open(p, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, default=str) + "\n")
        os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def read_audit(paths, limit=200):
    return tail_jsonl(os.path.join(paths["state_dir"], AUDIT_FILE), limit)


# ----------------------------------------------------------------------------------------
# Settings: a validated, allow-listed view of config.yaml the dashboard may read and write
# ----------------------------------------------------------------------------------------
ALERT_STR_KEYS = ("ntfy_url", "ntfy_token", "discord_webhook", "webhook_url",
                  "telegram_bot_token", "telegram_chat_id")
URL_RX = re.compile(r"^https?://", re.I)
SEV = ("info", "low", "medium", "high", "critical")


def read_settings(config_path):
    import mahoraga
    cfg = mahoraga.load_config(config_path)
    return {
        "config_path": config_path or mahoraga.platform_paths()["config"],
        "mode": cfg.get("mode", "auto"),
        "push_min_severity": cfg["alerts"].get("push_min_severity", "high"),
        "dedupe_seconds": cfg["alerts"].get("dedupe_seconds", 600),
        "channels": {k: cfg["alerts"].get(k, "") for k in ALERT_STR_KEYS},
        "files_watch": cfg["files"].get("watch", []),
        "ignore_exes": cfg["processes"].get("ignore_exes", []),
        "trusted_networks": cfg["login"].get("trusted_networks", []),
        # Shown read-only: Mahoraga's own files, which can never be quarantined/killed/edited away.
        "protected_paths": sorted(mahoraga.OWN_PATHS),
    }


def _clean_list(val, what):
    if not isinstance(val, list):
        raise ValueError(f"{what} must be a list")
    return [str(x).strip() for x in val if str(x).strip()]


def write_settings(config_path, data):
    """Validate the editable subset and write it back into config.yaml, leaving other keys intact."""
    import ipaddress
    import yaml
    if not config_path:
        raise ValueError("no config file path is set - cannot save settings")
    if not isinstance(data, dict):
        raise ValueError("bad settings payload")

    mode = str(data.get("mode", "auto"))
    if mode not in ("auto", "alert"):
        raise ValueError("mode must be 'auto' (act automatically) or 'alert' (notify only)")

    sev = str(data.get("push_min_severity", "high"))
    if sev not in SEV:
        raise ValueError("push_min_severity must be one of: " + ", ".join(SEV))

    try:
        dedupe = int(data.get("dedupe_seconds", 600))
    except (TypeError, ValueError):
        raise ValueError("dedupe_seconds must be a whole number of seconds")
    if not 0 <= dedupe <= 86400:
        raise ValueError("dedupe_seconds must be between 0 and 86400")

    channels = {}
    src = data.get("channels") or {}
    for k in ALERT_STR_KEYS:
        v = str(src.get(k, "") or "").strip()
        if k in ("ntfy_url", "discord_webhook", "webhook_url") and v and not URL_RX.match(v):
            raise ValueError(f"{k} must be empty or an http(s):// URL")
        channels[k] = v

    watch = _clean_list(data.get("files_watch", []), "watched folders")
    ignore = _clean_list(data.get("ignore_exes", []), "trusted programs")
    nets = _clean_list(data.get("trusted_networks", []), "trusted networks")
    for n in nets:
        try:
            ipaddress.ip_network(n, strict=False)
        except ValueError:
            raise ValueError(f"not a valid IP/CIDR in trusted networks: {n}")

    raw = {}
    if os.path.exists(config_path):
        with open(config_path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
    if not isinstance(raw, dict):
        raw = {}
    raw["mode"] = mode
    raw.setdefault("alerts", {})
    raw["alerts"].update({"push_min_severity": sev, "dedupe_seconds": dedupe, **channels})
    raw.setdefault("files", {})["watch"] = watch
    raw.setdefault("processes", {})["ignore_exes"] = ignore
    raw.setdefault("login", {})["trusted_networks"] = nets

    tmp = config_path + ".dash.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write("# Mahoraga configuration.\n")
        fh.write("# NOTE: last saved from the control dashboard - inline comments are not preserved on save.\n\n")
        yaml.safe_dump(raw, fh, sort_keys=False, default_flow_style=False, allow_unicode=True)
    os.replace(tmp, config_path)


# ----------------------------------------------------------------------------------------
# Web assets: HTML with no inline script/style (served under a strict CSP), plus app.css / app.js
# ----------------------------------------------------------------------------------------
PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mahoraga Control</title>
<link rel="stylesheet" href="app.css">
</head><body>
<header>
  <span class="dot" id="dot"></span><h1>Mahoraga Control</h1>
  <span class="pill" id="p-mode">mode …</span>
  <span class="pill" id="p-plat">…</span>
  <span class="pill" id="p-iso">…</span>
  <span class="pill" id="p-upd">updated …</span>
  <button id="customize" class="gear" title="Rearrange, resize and hide panels">&#9634; Customize</button>
  <button id="gear" class="gear" title="Open settings">&#9881; Settings</button>
</header>
<div id="banner"></div>
<div id="editbar">
  <span class="msg">Customizing — drag the ⠿ grip to reorder, use 1·2·3 to resize, ✕ to hide.</span>
  <div id="edit-tray"></div>
  <button id="edit-reset">Reset</button>
  <button id="edit-done" class="primary">Done</button>
</div>
<main>
  <section class="card wide tilewrap" id="statrow">
    <div class="tiles" id="tiles"></div>
  </section>

  <section class="card" id="top">
    <h2>Service</h2>
    <div class="grid" id="svc"></div>
  </section>

  <section class="card span2" id="events">
    <h2>Live events</h2>
    <div class="feedbar">
      <input id="feed-q" placeholder="Search events…" autocomplete="off" aria-label="Search events">
      <span class="fchip on" data-sev="critical">Critical</span>
      <span class="fchip on" data-sev="high">High</span>
      <span class="fchip on" data-sev="medium">Medium</span>
      <span class="fchip on" data-sev="low">Low</span>
      <span class="fchip on" data-sev="info">Info</span>
    </div>
    <div class="feed" id="feed"></div>
  </section>

  <section class="card danger-zone">
    <h2>Containment <span class="tag-danger">destructive</span></h2>
    <div class="row">
      <button class="danger" data-act="isolate_on"
        data-confirm="Cut ALL network access except your trusted LAN and this dashboard. Continue?">Isolate now</button>
      <button class="go" data-act="isolate_off">Un-isolate</button>
    </div>
    <div class="field">
      <label for="ban-ip">IP address to block</label>
      <div class="row">
        <input class="g" id="ban-ip" placeholder="203.0.113.9" autocomplete="off" inputmode="numeric">
        <label class="inline" for="ban-h">Duration (hours)</label>
        <input id="ban-h" class="num" type="number" min="1" max="168" value="24">
        <button class="danger" data-act="ban" data-args='{"ip":"ban-ip","hours":"ban-h"}'
          data-confirm="Block this IP inbound AND outbound for the chosen number of hours?">Ban</button>
        <button data-act="unban" data-args='{"ip":"ban-ip"}'>Unban</button>
      </div>
    </div>
    <small class="note">Bans block the address inbound and outbound. LAN / trusted IPs are never banned.</small>
    <h2 class="sub">Active bans</h2>
    <pre id="bans"></pre>
    <h2 class="sub">Isolation</h2>
    <pre id="iso"></pre>
  </section>

  <section class="card">
    <h2>Scan &amp; learn</h2>
    <div class="field">
      <label for="scan-path">Folder or file to scan</label>
      <div class="row">
        <input class="g" id="scan-path" placeholder="e.g. Downloads" autocomplete="off" spellcheck="false">
        <label class="ck" for="scan-q"><input type="checkbox" id="scan-q"> Clean infected files (move to vault)</label>
        <button class="primary" data-act="scan" data-args='{"path":"scan-path","quarantine":"scan-q"}'>Scan</button>
      </div>
    </div>
    <div class="field">
      <label for="trust-path">Program to mark as trusted</label>
      <div class="row">
        <input class="g" id="trust-path" placeholder="/usr/local/bin/myapp" autocomplete="off">
        <button data-act="trust" data-args='{"path":"trust-path"}'>Trust program</button>
      </div>
    </div>
    <div class="row">
      <button data-act="rebaseline"
        data-confirm="Accept the current system files and open ports as the new normal baseline?">Rebaseline</button>
      <button data-act="train">Train AI</button>
      <button data-act="audit">Audit</button>
      <button data-act="spy_scan">Spy sweep</button>
      <button class="go" data-act="test">Self test (EICAR)</button>
      <button data-act="test_alert">Test alert</button>
    </div>
  </section>

  <section class="card" id="vault">
    <h2>Vault (quarantine)</h2>
    <div class="field">
      <label for="q-id">Sample id</label>
      <div class="row">
        <input class="g" id="q-id" placeholder="20261209-120000-abcdef" autocomplete="off">
        <button class="go" data-act="quarantine_restore" data-args='{"id":"q-id"}'
          data-confirm="Restore this file from the vault back to its original location?">Restore</button>
        <button class="danger" data-act="quarantine_delete" data-args='{"id":"q-id"}'
          data-confirm="Permanently destroy this quarantined sample? This cannot be undone.">Delete</button>
        <button data-act="quarantine_report" data-args='{"id":"q-id"}'>Report</button>
      </div>
    </div>
    <pre id="quar"></pre>
  </section>

  <section class="card">
    <h2>Threat intel</h2>
    <small class="note">Downloaded blocklist feeds — separate from what the AI learns.</small>
    <div class="field">
      <label for="intel-ip">IP address to check against blocklists</label>
      <div class="row">
        <button data-act="intel_update">Update feeds</button>
        <input class="g" id="intel-ip" placeholder="8.8.8.8" autocomplete="off" inputmode="numeric">
        <button data-act="intel_check" data-args='{"ip":"intel-ip"}'>Check IP</button>
      </div>
    </div>
    <div id="intel"></div>
  </section>

  <section class="card danger-zone span2">
    <h2>Spy devices &amp; hardware <span class="tag-danger">some destructive</span></h2>
    <div class="row">
      <button data-act="spy_scan">Sweep now</button>
      <button data-act="spy_devices">Refresh list</button>
    </div>
    <div class="field">
      <label for="spy-ip">Device IP address</label>
      <div class="row">
        <input class="g" id="spy-ip" placeholder="192.168.1.50" autocomplete="off" inputmode="numeric">
        <button class="danger" data-act="spy_block" data-args='{"ip":"spy-ip"}'
          data-confirm="Cut this device off from this computer?">Block device</button>
        <button data-act="spy_unblock" data-args='{"ip":"spy-ip"}'>Unblock</button>
      </div>
    </div>
    <div class="field">
      <label for="spy-mac">Trust a device by MAC address</label>
      <div class="row">
        <input class="g" id="spy-mac" placeholder="aa:bb:cc:dd:ee:ff" autocomplete="off">
        <button class="go" data-act="spy_trust" data-args='{"mac":"spy-mac"}'>Trust device</button>
      </div>
    </div>
    <div class="field">
      <label for="spy-prog">Allow a program to use the camera / microphone</label>
      <div class="row">
        <input class="g" id="spy-prog" placeholder="/usr/bin/zoom" autocomplete="off">
        <button data-act="spy_allow" data-args='{"program":"spy-prog"}'>Allow cam/mic</button>
      </div>
    </div>
    <div class="field">
      <label for="spy-usb">USB device handle to switch off</label>
      <div class="row">
        <input class="g" id="spy-usb" placeholder="1-3" autocomplete="off">
        <button class="danger" data-act="spy_block_usb" data-args='{"handle":"spy-usb"}'
          data-confirm="Switch off this USB device?">Block USB</button>
      </div>
    </div>
    <pre id="spy"></pre>
  </section>

  <section class="card span2">
    <h2>What the AI decided</h2>
    <pre id="dec"></pre>
  </section>

  <section class="card">
    <h2>Protection it wrote</h2>
    <pre id="learned"></pre>
  </section>

  <section class="card wide settings-card" id="settings">
    <div class="set-top">
      <h2 class="big">Settings &amp; full control</h2>
      <button id="gear-back" class="gear">&larr; Back to dashboard</button>
    </div>
    <small class="note">Everything Mahoraga does is controlled from here. Changes are saved to the config file and take effect the next time Mahoraga is restarted.</small>
    <div class="set-grid">
      <div class="field">
        <label for="set-mode">Mode</label>
        <select id="set-mode">
          <option value="auto">auto — act on high-confidence threats</option>
          <option value="alert">alert — notify only (monitor)</option>
        </select>
      </div>
      <div class="field">
        <label for="set-sev">Push alerts at or above</label>
        <select id="set-sev">
          <option>info</option><option>low</option><option>medium</option><option>high</option><option>critical</option>
        </select>
      </div>
      <div class="field">
        <label for="set-dedupe">Alert de-duplicate window (seconds)</label>
        <input id="set-dedupe" type="number" min="0" max="86400" value="600">
      </div>
    </div>
    <h2 class="sub">Notification channels
      <small class="note">— a webhook URL is a secret; it is masked. <label class="ck" style="display:inline-flex"><input type="checkbox" id="show-secrets"> Show</label></small>
    </h2>
    <div class="set-grid">
      <div class="field"><label for="ch-ntfy_url">ntfy URL (phone)</label><input id="ch-ntfy_url" type="password" autocomplete="off" spellcheck="false" placeholder="https://ntfy.sh/your-topic"></div>
      <div class="field"><label for="ch-ntfy_token">ntfy token</label><input id="ch-ntfy_token" type="password" autocomplete="off" spellcheck="false"></div>
      <div class="field"><label for="ch-discord_webhook">Discord webhook URL</label><input id="ch-discord_webhook" type="password" autocomplete="off" spellcheck="false" placeholder="https://discord.com/api/webhooks/…"></div>
      <div class="field"><label for="ch-webhook_url">Slack / generic webhook URL</label><input id="ch-webhook_url" type="password" autocomplete="off" spellcheck="false" placeholder="https://hooks.slack.com/services/…"></div>
      <div class="field"><label for="ch-telegram_bot_token">Telegram bot token</label><input id="ch-telegram_bot_token" type="password" autocomplete="off" spellcheck="false"></div>
      <div class="field"><label for="ch-telegram_chat_id">Telegram chat id</label><input id="ch-telegram_chat_id" autocomplete="off" spellcheck="false"></div>
    </div>
    <div class="row">
      <button id="ch-test" data-act="test_alert">Send a test alert to all channels</button>
      <small class="note">Sends a real test to every configured channel and reports which succeeded.</small>
    </div>
    <h2 class="sub">Allow-lists &amp; watched folders</h2>
    <div class="set-grid">
      <div class="field"><label for="set-watch">Watched folders (one per line)</label><textarea id="set-watch" rows="6" spellcheck="false"></textarea></div>
      <div class="field"><label for="set-ignore">Trusted programs — never flagged (one per line)</label><textarea id="set-ignore" rows="6" spellcheck="false"></textarea></div>
      <div class="field"><label for="set-nets">Trusted networks — never banned, IP/CIDR (one per line)</label><textarea id="set-nets" rows="6" spellcheck="false"></textarea><div class="valid-err" id="err-nets"></div></div>
    </div>
    <div class="field">
      <label>Protected (Mahoraga's own files — always safe, cannot be removed)</label>
      <pre id="set-protected" class="locked"></pre>
    </div>
    <div class="row">
      <button class="go" id="set-save">Save settings</button>
      <button id="set-reload">Reload from file</button>
      <span id="restart-badge" class="restart-badge" hidden>&#9888; Saved — restart Mahoraga to apply</span>
      <small class="note" id="set-msg"></small>
    </div>
    <div class="valid-err" id="set-err"></div>
  </section>

  <section class="card wide settings-card" id="audit">
    <h2>Audit trail <small class="note">(every action taken from this dashboard — who, when, what, result)</small></h2>
    <pre id="auditlog"></pre>
  </section>

  <section class="card wide">
    <h2>Platform &amp; paths</h2>
    <div id="platform"></div>
  </section>
</main>
<div id="toast" role="status" aria-live="polite"></div>
<script src="app.js"></script>
</body></html>"""

APP_CSS = r""":root{
  --bg:#09080f;
  --ink:#f3f1fb; --ink2:#c9c5de; --mut:#9089aa;
  --violet:#a78bfa; --violet2:#8b5cf6; --violet3:#7c3aed;
  --glow:rgba(139,92,246,.5); --violet-soft:rgba(139,92,246,.15);
  --glass:rgba(255,255,255,.055); --glass-2:rgba(255,255,255,.09);
  --line:rgba(255,255,255,.09); --line2:rgba(255,255,255,.16);
  --ok:#5fd38a; --warn:#f2c14e; --bad:#ff6b7a; --crit:#ff79b0;
  --okl:rgba(95,211,138,.16); --warnl:rgba(242,193,78,.16); --badl:rgba(255,107,122,.16); --critl:rgba(255,121,176,.16);
  --r:16px; --r-sm:10px;
  --mono:ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,monospace;
  --sans:system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
}
*{box-sizing:border-box}
html{color-scheme:dark}
body{margin:0;color:var(--ink);font:14px/1.55 var(--sans);-webkit-font-smoothing:antialiased;
  background:
    radial-gradient(1100px 560px at 12% -8%, rgba(139,92,246,.18), transparent 60%),
    radial-gradient(900px 520px at 108% 2%, rgba(124,58,237,.14), transparent 55%),
    radial-gradient(900px 650px at 50% 125%, rgba(99,102,241,.12), transparent 60%),
    var(--bg);
  background-attachment:fixed;}
::selection{background:var(--violet-soft)}
:focus-visible{outline:2px solid var(--violet);outline-offset:2px}

/* Header */
header{display:flex;align-items:center;gap:10px;padding:14px 22px;flex-wrap:wrap;position:sticky;top:0;z-index:5;
  background:rgba(14,11,24,.62);backdrop-filter:blur(18px) saturate(140%);-webkit-backdrop-filter:blur(18px) saturate(140%);
  border-bottom:1px solid var(--line)}
header h1{font-size:16px;margin:0 8px 0 2px;font-weight:700;letter-spacing:-.02em;
  background:linear-gradient(90deg,#ffffff,#c6b9f7);-webkit-background-clip:text;background-clip:text;color:transparent}
.dot{width:10px;height:10px;border-radius:50%;background:var(--mut);flex:0 0 auto}
.dot.on{background:var(--ok);box-shadow:0 0 0 4px rgba(95,211,138,.18),0 0 12px var(--ok)}
.dot.off{background:var(--bad);box-shadow:0 0 0 4px rgba(255,107,122,.18),0 0 12px var(--bad)}
.pill{font-size:12px;color:var(--ink2);background:var(--glass);border:1px solid var(--line);
  border-radius:999px;padding:4px 11px;line-height:1.3;font-variant-numeric:tabular-nums}
.pill.stale{color:var(--warn);border-color:rgba(242,193,78,.4)}
.gear{margin-left:auto;font-weight:600;color:var(--ink);cursor:pointer;white-space:nowrap;
  background:var(--glass-2);border:1px solid var(--line2);border-radius:999px;padding:8px 16px}
.gear:hover{border-color:var(--violet2);background:rgba(139,92,246,.16)}
#gear-back{margin-left:auto}

/* dashboard / settings view switch */
.set-top{display:flex;align-items:center;gap:12px;margin-bottom:4px}
.set-top .big{font-size:19px;font-weight:700;letter-spacing:-.02em;margin:0}
.settings-card{display:none}
body.show-settings main>.card:not(.settings-card){display:none}
body.show-settings .settings-card{display:block}

/* banner */
#banner{display:none;padding:10px 22px;font-size:13px;color:var(--warn);background:var(--warnl);border-bottom:1px solid rgba(242,193,78,.3)}
#banner.show{display:block}

/* layout */
main{max-width:1600px;margin:0 auto;padding:20px;display:grid;gap:18px;align-items:start;
  grid-template-columns:repeat(3,minmax(0,1fr));grid-auto-flow:row dense}
.wide{grid-column:1/-1}
.span2{grid-column:span 2}
@media (max-width:1100px){main{grid-template-columns:1fr 1fr}.span2{grid-column:1/-1}}
section[id]{scroll-margin-top:78px}

/* ---- Customize (Grafana-style) mode: drag to reorder, resize 1/2/3 cols, hide/show ---- */
.panel-hidden{display:none!important}
.customizing main>.card:not(.settings-card){outline:1px dashed var(--line2);cursor:default}
.customizing .card.drag-over{outline:2px dashed var(--violet)}
.card.dragging{opacity:.5}
.paneltools{display:none}
.customizing .paneltools{display:flex;position:absolute;top:8px;right:8px;z-index:4;gap:4px;align-items:center;
  background:rgba(14,11,24,.9);border:1px solid var(--line2);border-radius:10px;padding:3px 5px;
  backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px)}
.paneltools button{font-size:11px;font-weight:700;padding:3px 7px;border-radius:7px;line-height:1;
  color:var(--ink2);background:var(--glass-2);border:1px solid var(--line2);cursor:pointer}
.paneltools button:hover{border-color:var(--violet2);color:#fff}
.paneltools .pt-span.active{background:rgba(139,92,246,.3);color:#fff;border-color:var(--violet2)}
.paneltools .grip{cursor:grab;color:var(--mut);padding:0 2px;font-size:14px;user-select:none}
.paneltools .pt-hide{color:var(--bad)}
/* floating edit bar */
#editbar{display:none;position:fixed;left:50%;transform:translateX(-50%);bottom:18px;z-index:40;gap:10px;
  align-items:center;background:rgba(20,16,32,.92);border:1px solid var(--line2);border-radius:14px;
  padding:9px 14px;box-shadow:0 20px 50px -20px rgba(0,0,0,.95);backdrop-filter:blur(14px)}
.customizing #editbar{display:flex}
#editbar .msg{font-size:12.5px;color:var(--ink2)}
#edit-tray{display:flex;gap:6px;flex-wrap:wrap;max-width:46vw}
#edit-tray .traychip{font-size:11px;font-weight:600;color:var(--ink2);background:var(--glass-2);
  border:1px solid var(--line2);border-radius:999px;padding:3px 10px;cursor:pointer}
#edit-tray .traychip:hover{border-color:var(--violet2);color:#fff}

/* glass cards */
.card{position:relative;padding:18px;border-radius:var(--r);
  background:linear-gradient(180deg,rgba(255,255,255,.065),rgba(255,255,255,.022));
  border:1px solid var(--line);backdrop-filter:blur(16px) saturate(130%);-webkit-backdrop-filter:blur(16px) saturate(130%);
  box-shadow:0 1px 0 rgba(255,255,255,.07) inset,0 24px 50px -30px rgba(0,0,0,.9)}
.card>h2{margin:-18px -18px 16px;padding:13px 18px;border-bottom:1px solid var(--line);
  font-size:13px;font-weight:700;letter-spacing:-.01em;color:#fff;display:flex;align-items:center;gap:8px}
.card>h2.sub{margin:18px 0 8px;padding:0;border-bottom:0;color:var(--ink2);font-size:12.5px;font-weight:600}
.card>:last-child{margin-bottom:0}
.card.danger-zone{border-color:rgba(255,107,122,.26)}
.card.danger-zone>h2{border-bottom-color:rgba(255,107,122,.22)}
.tag-danger{font-size:10px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;color:#fff;
  background:linear-gradient(180deg,var(--bad),#d6455a);border-radius:999px;padding:2px 9px;margin-left:auto;
  box-shadow:0 4px 12px -4px rgba(255,107,122,.5)}

/* service key/value */
.grid{display:grid;grid-template-columns:1fr 1fr;gap:4px 18px}
.kv{display:flex;justify-content:space-between;gap:8px;padding:6px 0;border-bottom:1px solid var(--line)}
.kv .mut{white-space:nowrap}                 /* keep labels like "auto-response" on one line */
.kv b{font-weight:600;font-variant-numeric:tabular-nums;text-align:right;min-width:0}
.mut{color:var(--mut)}

/* fields / inputs */
.field{margin:13px 0}
.field>label{display:block;font-size:12px;color:var(--mut);margin-bottom:6px}
label.inline{color:var(--mut);font-size:12px;white-space:nowrap}
label.ck{display:inline-flex;align-items:center;gap:7px;color:var(--ink2);font-size:13px}
label.ck input{width:auto;accent-color:var(--violet2)}
.row{display:flex;gap:9px;align-items:center;margin:9px 0;flex-wrap:wrap}
.row>*{flex:0 0 auto}.row .g{flex:1 1 160px;min-width:0}
input,select,textarea{font:inherit;color:var(--ink);background:rgba(0,0,0,.3);border:1px solid var(--line2);
  border-radius:var(--r-sm);padding:9px 11px;width:100%}
input::placeholder{color:var(--mut)}
input:focus,select:focus,textarea:focus{border-color:var(--violet2);box-shadow:0 0 0 3px var(--violet-soft)}
input.num{width:96px}
select{appearance:none}
textarea{font:12.5px/1.5 var(--mono);resize:vertical}
small.note,.note{color:var(--mut);font-weight:400}

/* buttons */
button{font:inherit;font-weight:600;color:var(--ink);cursor:pointer;border-radius:var(--r-sm);padding:9px 15px;
  background:var(--glass-2);border:1px solid var(--line2);transition:.14s}
button:hover{border-color:var(--violet2);background:rgba(139,92,246,.16)}
/* Colour carries meaning: purple = the one main action per card; neutral = safe / undo
   actions (Un-isolate, Restore, Trust, Self test); red = destructive. */
button.primary{color:#fff;border:0;background:linear-gradient(180deg,var(--violet),var(--violet3));box-shadow:0 8px 22px -8px var(--glow)}
button.primary:hover{filter:brightness(1.09);background:linear-gradient(180deg,var(--violet),var(--violet3))}
button.go{color:var(--ink);background:var(--glass-2);border:1px solid var(--line2)}
button.go:hover{border-color:var(--violet2);background:rgba(139,92,246,.16)}
button.danger{color:#fff;border:0;background:linear-gradient(180deg,#ff6b7a,#d6455a);box-shadow:0 8px 20px -8px rgba(255,107,122,.5)}
button.danger:hover{filter:brightness(1.08);background:linear-gradient(180deg,#ff6b7a,#d6455a)}
button.busy{opacity:.6;cursor:progress}
button:disabled{opacity:.5;cursor:not-allowed}

/* logs */
pre{margin:0;max-height:240px;overflow:auto;background:rgba(0,0,0,.34);border:1px solid var(--line);
  border-radius:var(--r-sm);padding:12px;white-space:pre-wrap;word-break:break-word;
  font:12px/1.55 var(--mono);color:var(--ink2)}
pre.locked{color:var(--mut)}
details{margin-top:8px}details summary{cursor:pointer;color:var(--mut);font-size:12px}

/* live event feed */
.feed{max-height:370px;overflow:auto;display:flex;flex-direction:column;gap:8px}
.ev{border-left:3px solid var(--line2);background:rgba(0,0,0,.24);border-radius:0 var(--r-sm) var(--r-sm) 0;padding:8px 12px}
.ev .t{display:flex;gap:8px;align-items:center;font-size:11px;color:var(--mut);font-variant-numeric:tabular-nums}
.ev .ti{font-weight:600;margin-top:3px}
.ev .d{color:var(--ink2);font-size:12.5px;margin-top:2px}
.ev.info,.ev.low{border-left-color:var(--violet2)}
.ev.medium{border-left-color:var(--warn)}
.ev.high{border-left-color:var(--bad)}
.ev.critical{border-left-color:var(--crit)}

/* "what the AI decided" blocks */
.dblock{border-left:3px solid var(--violet2);background:rgba(0,0,0,.24);border-radius:0 var(--r-sm) var(--r-sm) 0;padding:10px 13px;margin-bottom:9px}
.dblock .dh{font-weight:600;margin-bottom:3px}
.dblock .dl{color:var(--mut);font-size:12px}
.dblock .dl b{color:var(--ink2);font-weight:500}
.plain{white-space:pre-wrap;word-break:break-word}

/* KPI stat tiles — the row itself is not a card (no double border) */
.tilewrap{padding:0;background:none;border:0;box-shadow:none;backdrop-filter:none;-webkit-backdrop-filter:none}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}
.tile{position:relative;overflow:hidden;padding:15px 16px;border-radius:14px;
  background:linear-gradient(180deg,rgba(255,255,255,.07),rgba(255,255,255,.02));
  border:1px solid var(--line);box-shadow:0 1px 0 rgba(255,255,255,.06) inset}
.tile::after{content:"";position:absolute;right:-28px;top:-28px;width:96px;height:96px;border-radius:50%;
  background:radial-gradient(circle,var(--violet-soft),transparent 70%);pointer-events:none}
.tile .num{font:700 28px/1.1 var(--mono);font-variant-numeric:tabular-nums;letter-spacing:-.02em;color:var(--violet)}
.tile .lbl{font-size:12px;color:var(--ink2);margin-top:6px;font-weight:600}
.tile .sub{font-size:11px;color:var(--mut);margin-top:3px}
.tile.ok .num{color:var(--ok)} .tile.ok::after{background:radial-gradient(circle,var(--okl),transparent 70%)}
.tile.warn .num{color:var(--warn)} .tile.warn::after{background:radial-gradient(circle,var(--warnl),transparent 70%)}
.tile.bad .num{color:var(--bad)} .tile.bad::after{background:radial-gradient(circle,var(--badl),transparent 70%)}
.tile.crit .num{color:var(--crit)} .tile.crit::after{background:radial-gradient(circle,var(--critl),transparent 70%)}
.tile.acc .num{color:var(--violet)}

/* severity chips (word, never colour alone) */
.sevpill{font-size:10px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;padding:2px 8px;border-radius:999px;
  border:1px solid var(--line2);color:var(--mut);flex:0 0 auto}
.sevpill.critical{color:#fff;background:var(--crit);border-color:transparent}
.sevpill.high{color:#fff;background:var(--bad);border-color:transparent}
.sevpill.medium{color:#2a2208;background:var(--warn);border-color:transparent}

/* alert counters as chips, most-severe first */
.counts{display:flex;flex-wrap:wrap;gap:8px;margin-top:4px}
.cchip{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:600;color:var(--ink2);
  background:rgba(0,0,0,.25);border:1px solid var(--line2);border-radius:999px;padding:3px 10px}
.cchip b{font-variant-numeric:tabular-nums;color:#fff}
.cchip .d{width:8px;height:8px;border-radius:50%;background:var(--mut)}
.cchip.critical .d{background:var(--crit)} .cchip.high .d{background:var(--bad)}
.cchip.medium .d{background:var(--warn)} .cchip.low .d{background:var(--violet2)} .cchip.info .d{background:var(--ok)}
/* collapsed module health */
.health{color:var(--ink2);font-weight:600}
.health summary{cursor:pointer;list-style:none;color:var(--ink2)}
.health summary::-webkit-details-marker{display:none}
.health[open] summary{margin-bottom:6px}
.health .down{color:var(--bad)}
/* event filter bar */
.feedbar{display:flex;gap:7px;align-items:center;flex-wrap:wrap;margin-bottom:10px}
.feedbar input{flex:1 1 150px;padding:6px 10px;font-size:12.5px}
/* Off = clearly muted & struck through (excluded); on = solid violet with a check. */
.fchip{font-size:11px;font-weight:600;border-radius:999px;padding:4px 11px;cursor:pointer;user-select:none;
  color:var(--mut);background:transparent;border:1px dashed var(--line2);opacity:.6;text-decoration:line-through}
.fchip::before{content:"";margin-right:5px}
.fchip.on{color:#fff;background:rgba(139,92,246,.30);border:1px solid var(--violet2);opacity:1;text-decoration:none}
.fchip.on::before{content:"✓ ";margin-right:0}

/* settings page */
.set-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:13px 16px}
.restart-badge{font-size:12px;color:#2a2208;background:var(--warn);border-radius:999px;padding:4px 11px;font-weight:600}
.valid-err{color:var(--bad);font-size:12px;margin-top:4px;min-height:1px}
.secret-row{display:flex;gap:8px;align-items:center}.secret-row input{flex:1 1 auto}
.chtest{flex:0 0 auto;font-size:12px;padding:6px 10px}

/* toast */
#toast{position:fixed;right:18px;bottom:18px;max-width:460px;z-index:30;display:none;
  background:rgba(20,16,32,.86);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
  border:1px solid var(--line2);border-left:3px solid var(--violet);border-radius:12px;
  padding:12px 15px;white-space:pre-wrap;font:12.5px/1.45 var(--mono);color:var(--ink);
  box-shadow:0 20px 50px -20px rgba(0,0,0,.95)}
#toast.show{display:block}
#toast.ok{border-left-color:var(--ok)}#toast.bad{border-left-color:var(--bad)}

@media (prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
@media (max-width:560px){main{padding:14px;grid-template-columns:1fr}header{padding:12px 16px}}
"""

APP_JS = r"""'use strict';
const $ = id => document.getElementById(id);
const esc = s => (s==null?'':String(s)).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));

// --- Plain-language layer: turn the engine's technical text into words anyone can read ---
const JARGON = [
  [/DLL hijacking\/side-loading or library injection/gi, 'a program loaded code from an unusual place'],
  [/library injection/gi, 'code loaded from an unusual place'],
  [/local privilege escalation/gi, 'an attempt to gain admin rights'],
  [/\bLPE\b/g, 'an attempt to gain admin rights'],
  [/reverse shell/gi, 'a hidden remote-control connection'],
  [/evidence score/gi, 'risk points'],
  [/exfiltration/gi, 'data being stolen'],
  [/beaconing/gi, 'secretly calling out to a server'],
  [/\bprocess\b/gi, 'program'],
];
function shortPath(p){
  const parts = p.split('/').filter(Boolean);
  return parts.length<=2 ? p : '…/'+parts.slice(-2).join('/');
}
function humanize(text){
  if(!text) return '';
  let t = String(text);
  t = t.replace(/\[([^\[\]]*?)\]/g,(m,inner)=> /['"]/.test(inner) ? inner.replace(/['"]/g,'') : m); // ['a','b'] -> a, b
  t = t.replace(/\s*\(pid\s+\d+\)/gi,'').replace(/\s*\|\s*pid\s+\d+/gi,'');                       // drop process ids
  t = t.replace(/(?:\/[^\s|)'",]+){2,}/g, m => shortPath(m));                                     // shorten long paths
  for(const [re,sub] of JARGON) t = t.replace(re, sub);
  t = t.replace(/\s*\|\s*/g,' — ').replace(/\s*\[(high|medium|low|critical|info)\]/gi,' ($1 risk)');
  t = t.replace(/\bEt Compromised\b/g,'ET Compromised');   // Emerging Threats feed name, not "Et"
  return t.replace(/[ \t]{2,}/g,' ').replace(/ +\n/g,'\n').trim();
}
// "31 min ago" from an ISO or "YYYY-MM-DD HH:MM:SS" timestamp; full time stays on hover.
function timeAgo(ts){
  if(!ts) return '';
  const d = new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(ts) ? ts : ts.replace(' ','T'));
  if(isNaN(d)) return ts;
  let s = Math.round((Date.now()-d.getTime())/1000);
  if(s<0) s=0;
  const u = s<60?[s,'s'] : s<3600?[Math.round(s/60),'min'] : s<86400?[Math.round(s/3600),'h'] : [Math.round(s/86400),'d'];
  return u[0]+(u[1]==='min'?' min':u[1])+' ago';
}
const DVERB = {stopped:'Stopped a program', 'left running':'Allowed a program to keep running',
  banned:'Blocked an address', unbanned:'Unblocked an address', responded:'Responded to a detected threat',
  quarantined:'Moved a file to the vault', isolated:'Isolated this computer', studied:'Studied a sample'};
const LABELS = {ml_library_installed:'AI library installed', ai_model_enabled:'AI model enabled',
  admin:'Running as administrator', psutil:'Process monitoring', config:'Config file',
  state_dir:'Data folder', log_dir:'Logs folder', run_dir:'Runtime folder', watch:'Watched folders',
  platform:'Operating system', malware_hashes:'Known-bad fingerprints', bad_ips:'Known-bad addresses',
  et_compromised:'ET Compromised (Emerging Threats)', feodo:'Feodo botnet C2', sslbl:'SSL blocklist'};

function toast(msg, ok, sticky){const t=$('toast');t.textContent=msg;t.className='show '+(ok?'ok':(sticky?'':'bad'));
  clearTimeout(t._h);if(!sticky)t._h=setTimeout(()=>t.className='',6000);}

// While an action runs the button shows what's happening and a toast stays up, so a long
// job (a folder scan, a sweep) never looks frozen. The word matches the button's own label.
const BUSY_LABEL = {scan:'Scanning…',spy_scan:'Sweeping…',train:'Training…',audit:'Auditing…',
  intel_update:'Updating…',test:'Testing…',rebaseline:'Rebaselining…',test_alert:'Sending…'};

// The session cookie carries the token; nothing sensitive is kept in the URL or in JS.
async function act(action, args, confirmMsg, btn){
  if(confirmMsg && !confirm(confirmMsg)) return;
  const busy = BUSY_LABEL[action] || 'Working…';
  let orig;
  if(btn){ orig=btn.textContent; btn.textContent=busy; btn.disabled=true; btn.classList.add('busy'); }
  toast(busy+'  This can take a moment — please wait.', true, true);
  try{
    const r = await fetch('api/action',{method:'POST',credentials:'same-origin',
      headers:{'Content-Type':'application/json'}, body:JSON.stringify({action,args})});
    let j = await r.json();
    if(j.job){ j = await waitForJob(j.job, busy); }   // background job: poll until it finishes
    toast((j.ok?'Done — ':'Failed — ')+action+'\n'+(j.out||''), j.ok);
    load();
  }catch(e){toast('Something went wrong: '+e,false);}
  finally{ if(btn){ btn.textContent=orig; btn.disabled=false; btn.classList.remove('busy'); } }
}
// Poll a background job until it finishes; keeps the sticky toast up meanwhile.
async function waitForJob(id, busy){
  for(;;){
    await new Promise(r=>setTimeout(r, 1500));
    let jr;
    try{ jr = await fetch('api/job?id='+encodeURIComponent(id),{credentials:'same-origin'}); }
    catch(e){ continue; }
    if(jr.status===404) return {ok:false, out:'the job disappeared'};
    const j = await jr.json();
    if(j.status==='done') return j;
    toast(busy+'  Still working — this runs in the background, you can keep using the page.', true, true);
  }
}
// Delegated click handler: buttons declare data-act / data-args / data-confirm (no inline JS).
document.addEventListener('click', ev=>{
  if(document.body.classList.contains('customizing')) return;   // ignore actions while editing layout
  const b = ev.target.closest('[data-act]'); if(!b) return;
  const spec = b.getAttribute('data-args');
  const args = {};
  if(spec){ const map=JSON.parse(spec);
    for(const k in map){ const el=$(map[k]); if(el) args[k]= (el.type==='checkbox')?el.checked:el.value.trim(); } }
  act(b.getAttribute('data-act'), args, b.getAttribute('data-confirm')||'', b);
});

// ---- Settings ----
const CH = ['ntfy_url','ntfy_token','discord_webhook','webhook_url','telegram_bot_token','telegram_chat_id'];
async function loadSettings(){
  try{
    const r = await fetch('api/settings',{credentials:'same-origin'});
    if(!r.ok) return;
    const s = await r.json();
    $('set-mode').value = s.mode||'auto';
    $('set-sev').value = s.push_min_severity||'high';
    $('set-dedupe').value = s.dedupe_seconds??600;
    for(const k of CH){ const el=$('ch-'+k); if(el) el.value=(s.channels&&s.channels[k])||''; }
    $('set-watch').value = (s.files_watch||[]).join('\n');
    $('set-ignore').value = (s.ignore_exes||[]).join('\n');
    $('set-nets').value = (s.trusted_networks||[]).join('\n');
    $('set-protected').textContent = (s.protected_paths||[]).join('\n')||'(none)';
  }catch(e){}
}
const lines = id => $(id).value.split('\n').map(x=>x.trim()).filter(Boolean);
async function saveSettings(){
  const payload = {
    mode: $('set-mode').value, push_min_severity: $('set-sev').value,
    dedupe_seconds: parseInt($('set-dedupe').value,10),
    channels: Object.fromEntries(CH.map(k=>[k, $('ch-'+k).value.trim()])),
    files_watch: lines('set-watch'), ignore_exes: lines('set-ignore'), trusted_networks: lines('set-nets'),
  };
  // Client-side validation (the server validates too, but catch mistakes before the round-trip).
  const errs=[];
  for(const n of payload.trusted_networks){ if(!/^[0-9a-fA-F:.\/]+$/.test(n)) errs.push('Not an IP/CIDR: '+n); }
  for(const k of ['ntfy_url','discord_webhook','webhook_url']){ const v=payload.channels[k];
    if(v && !/^https?:\/\//i.test(v)) errs.push(k.replace(/_/g,' ')+' must start with http:// or https://'); }
  if(!(payload.dedupe_seconds>=0 && payload.dedupe_seconds<=86400)) errs.push('De-duplicate window must be 0–86400 seconds');
  $('set-err').textContent = errs.join('  •  ');
  if(errs.length){ toast('Fix the highlighted settings first.',false); return; }
  const msg=$('set-msg');
  try{
    const r = await fetch('api/settings',{method:'POST',credentials:'same-origin',
      headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
    const j = await r.json();
    msg.textContent = j.out || (j.ok?'Saved.':'Failed.');
    toast((j.ok?'OK  ':'FAILED  ')+'settings\n'+(j.out||''), j.ok);
    if(j.ok){ $('restart-badge').hidden=false; loadSettings(); }
  }catch(e){ msg.textContent='error: '+e; toast('error: '+e,false); }
}

function kv(k,val){return `<div class="kv"><span class="mut">${esc(k)}</span><b>${esc(val)}</b></div>`;}
function kvTime(k,ts){ if(!ts) return kv(k,'—');
  return `<div class="kv"><span class="mut">${esc(k)}</span><b title="${esc(ts)}">${esc(timeAgo(ts))}</b></div>`; }
function pretty(k){return LABELS[k] || k.replace(/_/g,' ').replace(/\b\w/g,c=>c.toUpperCase());}
// Plain lowercase label (e.g. "processes seen"), to match the Service card's other keys.
function plainKey(k){return (k||'').replace(/[-_]/g,' ');}
function renderObj(elId, text, caption){
  const el=$(elId); let obj=null;
  try{obj=JSON.parse(text);}catch(e){}
  if(obj && typeof obj==='object' && !Array.isArray(obj)){
    let html = caption?`<small class="note">${esc(caption)}</small>`:'';
    html+='<div class="grid">';
    for(const [k,val] of Object.entries(obj)){
      let disp;
      if(Array.isArray(val)) disp = val.length ? val.map(v=>typeof v==='string'?shortPath(v):v).join(', ') : 'none';
      else if(typeof val==='boolean') disp = val?'yes':'no';
      else if(typeof val==='string' && val.startsWith('/')) disp = shortPath(val);
      else disp = val;
      html+=kv(pretty(k), disp);
    }
    html+='</div>';
    html+=`<details><summary>show the exact technical detail</summary><pre>${esc(text)}</pre></details>`;
    el.innerHTML=html;
  } else { el.textContent = text || '(none)'; }
}

// --- Grafana-style stat tiles + connection banner ---
function tile(cls,num,lbl,sub){return `<div class="tile ${cls}"><div class="num">${esc(num)}</div>`+
  `<div class="lbl">${esc(lbl)}</div>${sub?`<div class="sub">${esc(sub)}</div>`:''}</div>`;}
function renderTiles(s, st){
  const al=st.alerts||{}, stats=st.stats||{};
  const qcount=(String(s.quarantine||'').match(/\d{8}-\d{6}-/g)||[]).length;
  const bans=/no active bans|^\s*$|\(none\)/i.test(String(s.bans||''))?0:(String(s.bans||'').match(/\d+\.\d+\.\d+\.\d+|[0-9a-f:]{3,}/gi)||[]).length;
  const mode=st.mode||s.config_mode||'?';
  const crit=al.critical||0, high=al.high||0;
  let h='';
  h+=tile(s.running?'ok':'crit', s.running?'Active':'DOWN','Protection', s.running?'guarding':'service not running');
  h+=tile(mode==='auto'?'acc':'warn', mode==='auto'?'Auto':'Alert','Response mode', mode==='auto'?'acts automatically':'notify only');
  h+=tile(crit>0?'crit':'ok', crit,'Critical alerts','since start');
  h+=tile(high>0?'bad':'ok', high,'High alerts','since start');
  h+=tile('acc', (stats.processes_seen??'—'),'Processes seen','');
  h+=tile(qcount>0?'warn':'ok', qcount,'In the vault','quarantined');
  h+=tile(bans>0?'warn':'ok', bans,'Firewall bans','active');
  h+=tile(st.isolated_until?'crit':'ok', st.isolated_until?'YES':'No','Isolated', st.isolated_until||'network normal');
  $('tiles').innerHTML=h;
}
function banner(msg){const b=$('banner'); if(msg){b.textContent=msg;b.classList.add('show');} else {b.textContent='';b.classList.remove('show');}}

// --- Live events: filter by severity chips + search, keep newest at top ---
let ALL_EVENTS = [];
const SEV_OFF = new Set();       // severities the user has toggled off
function renderFeed(){
  const q = ($('feed-q').value||'').trim().toLowerCase();
  const rows = ALL_EVENTS.filter(e=>{
    if(SEV_OFF.has(e.severity)) return false;
    if(!q) return true;
    return (humanize(e.title)+' '+humanize(e.detail||'')+' '+(e.category||'')).toLowerCase().includes(q);
  });
  $('feed').innerHTML = rows.map(e=>`<div class="ev ${esc(e.severity)}">
      <div class="t"><span class="sevpill ${esc(e.severity)}">${esc(e.severity)}</span><span title="${esc(e.time)}">${esc(timeAgo(e.time))}</span> · ${esc(e.category)}</div>
      <div class="ti">${esc(humanize(e.title))}</div>${e.detail?`<div class="d">${esc(humanize(e.detail))}</div>`:''}</div>`).join('')
    || (ALL_EVENTS.length ? '<span class="mut">No events match this filter.</span>'
                          : '<span class="mut">No events yet — nothing suspicious has happened.</span>');
}

let FIRST_LOAD = true;
async function load(){
  const ctrl = new AbortController();
  const timer = setTimeout(()=>ctrl.abort(), 8000);   // don't let one slow poll hang the page
  try{
    const r = await fetch('api/state',{credentials:'same-origin', signal:ctrl.signal});
    if(r.status===401){ banner('Session expired — reopen the link Mahoraga printed to sign in again.'); toast('session expired - reopen the URL the dashboard printed',false); $('dot').className='dot off'; return; }
    if(!r.ok){ banner('Cannot reach the dashboard service.'); $('dot').className='dot off'; return; }
    const s = await r.json();
    FIRST_LOAD = false;
    const st = s.status||{};
    $('dot').className='dot '+(s.running?'on':'off');
    if(!s.running) banner('Mahoraga service is not running — start it to see live protection.');
    else if(typeof s.status_age==='number' && s.status_age>30) banner('Live data is '+Math.round(s.status_age)+'s old — the service may be busy or stopped.');
    else banner('');
    renderTiles(s, st);
    $('p-mode').textContent='mode: '+(st.mode||s.config_mode||'?');
    $('p-plat').textContent=(st.platform||'')+' · fw '+(st.firewall||'?');
    $('p-iso').textContent = st.isolated_until ? ('ISOLATED → '+st.isolated_until) : 'not isolated';
    $('p-iso').style.color = st.isolated_until ? 'var(--crit)':'var(--mut)';
    const upd=$('p-upd'); upd.classList.remove('stale');
    if(!s.running){ upd.textContent = 'service not running'; upd.classList.add('stale'); }
    else {
      let t = 'refreshed '+(s.served_at||'');
      if(typeof s.status_age==='number' && s.status_age>30){ t += ' · service snapshot '+Math.round(s.status_age)+'s old'; upd.classList.add('stale'); }
      upd.textContent = t;
    }
    const comp = st.components||{};
    let svc = kv('running', s.running?'yes':'NO');
    svc += kv('version', st.version||'?');
    svc += kv('mode', st.mode||s.config_mode||'?');
    svc += kvTime('started', st.started);
    svc += kv('engines', (st.engines||[]).join(', ')||'heuristics only');
    svc += kv('watching', (st.watched_paths||[]).length+' folders');
    svc += kv('decoys', st.decoys??'—');
    if(st.ai) svc += kv('AI model', st.ai.trained?'on (trained)':(st.ai.enabled?('on (learning '+st.ai.learning_progress+'%)'):'off'));
    svc += kv('auto-response', (st.mode||s.config_mode)==='auto'?'on (acts automatically)':'off (alert only)');
    const stats = st.stats||{}; for(const [k,val] of Object.entries(stats)) svc += kv(plainKey(k), val);
    // Module health: one green line that expands; only failures take space.
    const comps = Object.entries(comp), down = comps.filter(([,v])=>!v);
    if(comps.length){
      const label = down.length ? ('⚠ '+down.length+' of '+comps.length+' modules down') : ('✅ '+comps.length+'/'+comps.length+' modules healthy');
      svc += '<details class="health"'+(down.length?' open':'')+'><summary>'+esc(label)+'</summary>'
        + comps.map(([k,v])=>`<div class="kv"><span class="mut">${esc(plainKey(k))}</span><b class="${v?'':'down'}">${v?'ok':'down'}</b></div>`).join('')
        + '</details>';
    }
    // Alert counters as coloured chips, most-severe first (the engine already orders them).
    const al = st.alerts||{}, chips = Object.entries(al);
    if(chips.length){
      svc += '<div class="kv"><span class="mut">alerts since start</span></div><div class="counts">'
        + chips.map(([k,v])=>`<span class="cchip ${esc(k)}"><span class="d"></span>${esc(k)} <b>${esc(v)}</b></span>`).join('')
        + '</div>';
    }
    $('svc').innerHTML = svc;
    ALL_EVENTS = s.events||[];
    renderFeed();
    const pend = s.details_pending;
    $('quar').textContent = pend ? 'Connecting…' : (s.quarantine||'(empty)');
    $('bans').textContent = pend ? 'Connecting…' : (s.bans||'(none)');
    $('iso').textContent = s.isolation||'';
    $('dec').innerHTML = (s.decisions||[]).map(d=>{
      const verb = DVERB[(d.decision||'').toLowerCase()] ||
        (d.decision?d.decision.charAt(0).toUpperCase()+d.decision.slice(1):'Decision');
      const tgt = humanize(d.target||'');
      const when = d.time?`<div class="dl" title="${esc(d.time)}">${esc(timeAgo(d.time))}</div>`:'';
      // Only show "Why" when the reason adds something beyond the title already shown.
      const whyTxt = (d.because&&d.because.length)?humanize(d.because.join('; ')):'';
      const why = (whyTxt && whyTxt!==tgt)?`<div class="dl">Why: <b>${esc(whyTxt)}</b></div>`:'';
      const did = (d.actions&&d.actions.length)?`<div class="dl">What it did: <b>${esc(humanize(d.actions.join('; ')))}</b></div>`:'';
      return `<div class="dblock">${when}<div class="dh">${esc(verb)}${tgt?': '+esc(tgt):''}</div>${why}${did}</div>`;
    }).join('')||'<span class="mut">Nothing yet — Mahoraga hasn\'t had to step in.</span>';
    $('learned').innerHTML = `<div class="plain">${esc(pend?'Connecting…':(humanize(s.learned)||'Nothing learned yet.'))}</div>`;
    if(pend) $('intel').textContent='Connecting…'; else renderObj('intel', s.intel, 'Lists of known-bad addresses and files downloaded from public security feeds.');
    $('spy').textContent = pend ? 'Connecting…' : (s.spy_devices||'No devices seen yet — press "Sweep now" to look.');
    if(pend) $('platform').textContent='Connecting…'; else renderObj('platform', s.platform, 'What Mahoraga detected about this computer and where it keeps its files.');
    loadAudit();
  }catch(e){
    $('dot').className='dot off';
    banner(e && e.name==='AbortError'
      ? 'Backend not responding — the service is busy or stuck. Retrying…'
      : 'Cannot reach the dashboard service. Retrying…');
  }
  finally{ clearTimeout(timer); }
}
// Single-flight polling: schedule the next poll only after the current one settles,
// so slow responses never pile up. ~3s between polls once things are healthy.
async function pollLoop(){
  while(true){ await load(); await new Promise(r=>setTimeout(r, 3000)); }
}

async function loadAudit(){
  try{
    const r = await fetch('api/audit',{credentials:'same-origin'});
    if(!r.ok) return;
    const rows = await r.json();
    $('auditlog').textContent = (rows||[]).map(a=>{
      const args = a.args && Object.keys(a.args).length ? ' '+JSON.stringify(a.args) : '';
      const res = a.ok?'ok':('FAILED('+(a.code)+')');
      const out = a.out?('  '+a.out.replace(/\n/g,' ').slice(0,120)):'';
      return `${a.time||''}  [${a.who||'?'}]  ${a.action||''}${args}  → ${res}${out}`;
    }).join('\n') || '(no actions recorded yet)';
  }catch(e){}
}

// --- Settings page: the gear opens it (URL #settings so Back works), Back returns to the dashboard ---
function showSettings(on){
  document.body.classList.toggle('show-settings', on);
  if(on){ loadSettings(); if(location.hash!=='#settings') history.pushState('', '', '#settings'); }
  else if(location.hash==='#settings'){ history.pushState('', '', location.pathname); }
  window.scrollTo(0,0);
}
$('gear').addEventListener('click', ()=>showSettings(true));
const _gb = $('gear-back'); if(_gb) _gb.addEventListener('click', ()=>showSettings(false));
window.addEventListener('hashchange', ()=>showSettings(location.hash==='#settings'));

// ---- Customize mode: Grafana-style panel layout (reorder / resize / hide), saved per browser ----
const LKEY='mh.layout.v1';
function panels(){ return [...document.querySelectorAll('main > section:not(.settings-card)')]; }
function slug(s){ return (s||'').toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-+|-+$/g,''); }
function loadLayout(){ try{ return JSON.parse(localStorage.getItem(LKEY))||{}; }catch(e){ return {}; } }
function saveLayout(l){ try{ localStorage.setItem(LKEY, JSON.stringify(l)); }catch(e){} }
function curLayout(){ const l=loadLayout(); l.order=l.order||[]; l.span=l.span||{}; l.hidden=l.hidden||[]; return l; }
function initPanels(){
  panels().forEach(p=>{
    if(!p.dataset.panel){
      const h=p.querySelector('h2');
      p.dataset.panel = p.id || slug(h&&h.textContent) || ('panel-'+Math.random().toString(36).slice(2,7));
      p.dataset.title = p.id==='statrow' ? 'Status tiles' : ((h&&h.textContent.replace(/\s+/g,' ').trim())||p.dataset.panel);
      p.dataset.defspan = p.classList.contains('wide')?'3':(p.classList.contains('span2')?'2':'1');
    }
    if(!p.querySelector('.paneltools')){
      const t=document.createElement('div'); t.className='paneltools';
      t.innerHTML='<span class="grip" title="Drag to move">⠿</span>'+
        '<button class="pt-span" data-span="1" title="One column">1</button>'+
        '<button class="pt-span" data-span="2" title="Two columns">2</button>'+
        '<button class="pt-span" data-span="3" title="Full width">3</button>'+
        '<button class="pt-hide" title="Hide this panel">✕</button>';
      p.appendChild(t);
    }
  });
}
function applyLayout(){
  const main=document.querySelector('main'); const l=curLayout();
  const by={}; panels().forEach(p=>by[p.dataset.panel]=p);
  const order=l.order.filter(k=>by[k]);
  panels().forEach(p=>{ if(!order.includes(p.dataset.panel)) order.push(p.dataset.panel); });
  order.forEach(k=>{ const p=by[k]; if(!p) return;
    p.classList.remove('span2','wide');
    const sp=l.span[k]||p.dataset.defspan;
    if(sp==='2') p.classList.add('span2'); else if(sp==='3') p.classList.add('wide');
    p.classList.toggle('panel-hidden', l.hidden.includes(k));
    p.querySelectorAll('.pt-span').forEach(b=>b.classList.toggle('active', b.dataset.span===sp));
    main.appendChild(p);
  });
  renderTray(l);
}
function renderTray(l){
  const tray=$('edit-tray'); if(!tray) return;
  const chips=(l.hidden||[]).map(k=>{ const p=panels().find(x=>x.dataset.panel===k);
    return p?`<span class="traychip" data-show="${esc(k)}">+ ${esc(p.dataset.title)}</span>`:''; }).join('');
  tray.innerHTML = chips ? ('Hidden: '+chips) : '';
}
function setSpan(k,sp){ const l=curLayout(); l.span[k]=sp; saveLayout(l); applyLayout(); }
function hidePanel(k){ const l=curLayout(); if(!l.hidden.includes(k)) l.hidden.push(k); saveLayout(l); applyLayout(); }
function showPanel(k){ const l=curLayout(); l.hidden=l.hidden.filter(x=>x!==k); saveLayout(l); applyLayout(); }
function saveOrder(){ const l=curLayout(); l.order=panels().map(p=>p.dataset.panel); saveLayout(l); }
function setEditing(on){ document.body.classList.toggle('customizing', on);
  panels().forEach(p=>p.setAttribute('draggable', on?'true':'false')); if(on) applyLayout(); }

document.addEventListener('click', ev=>{
  const sp=ev.target.closest('.pt-span'); if(sp){ setSpan(sp.closest('section').dataset.panel, sp.dataset.span); return; }
  const hd=ev.target.closest('.pt-hide'); if(hd){ hidePanel(hd.closest('section').dataset.panel); return; }
  const sh=ev.target.closest('[data-show]'); if(sh){ showPanel(sh.getAttribute('data-show')); return; }
});
$('customize').addEventListener('click', ()=>setEditing(!document.body.classList.contains('customizing')));
$('edit-done').addEventListener('click', ()=>setEditing(false));
$('edit-reset').addEventListener('click', ()=>{ if(confirm('Reset the dashboard layout to its default?')){ localStorage.removeItem(LKEY); location.reload(); } });

let dragEl=null;
document.addEventListener('dragstart', e=>{ if(!document.body.classList.contains('customizing')) return;
  const p=e.target.closest('main > section'); if(!p||p.classList.contains('settings-card')) return;
  dragEl=p; p.classList.add('dragging'); e.dataTransfer.effectAllowed='move'; });
document.addEventListener('dragend', ()=>{ if(dragEl){ dragEl.classList.remove('dragging'); dragEl=null; saveOrder(); }
  panels().forEach(p=>p.classList.remove('drag-over')); });
document.addEventListener('dragover', e=>{ if(!dragEl) return;
  const p=e.target.closest('main > section'); if(!p||p===dragEl||p.classList.contains('settings-card')) return;
  e.preventDefault();
  panels().forEach(x=>{ if(x!==p) x.classList.remove('drag-over'); }); p.classList.add('drag-over');
  const r=p.getBoundingClientRect(); const after=(e.clientY-r.top)>r.height/2;
  document.querySelector('main').insertBefore(dragEl, after?p.nextSibling:p); });

initPanels(); applyLayout();

// Show/hide the masked secret fields (webhook URLs and tokens are secrets).
const SECRET_IDS=['ch-ntfy_url','ch-ntfy_token','ch-discord_webhook','ch-webhook_url','ch-telegram_bot_token'];
$('show-secrets').addEventListener('change', e=>{
  for(const id of SECRET_IDS){ const el=$(id); if(el) el.type = e.target.checked?'text':'password'; }
});

// Live-events filter bar: severity chips toggle, search box filters as you type.
document.querySelectorAll('.feedbar .fchip').forEach(c=>c.addEventListener('click', ()=>{
  const sev=c.getAttribute('data-sev');
  if(SEV_OFF.has(sev)){ SEV_OFF.delete(sev); c.classList.add('on'); }
  else { SEV_OFF.add(sev); c.classList.remove('on'); }
  renderFeed();
}));
$('feed-q').addEventListener('input', renderFeed);

$('set-save').addEventListener('click', saveSettings);
$('set-reload').addEventListener('click', ()=>{ loadSettings(); $('restart-badge').hidden=true; $('set-msg').textContent=''; });
loadSettings();
if(location.hash==='#settings') showSettings(true);
banner('Connecting to Mahoraga…');
pollLoop();
"""


# ----------------------------------------------------------------------------------------
# Web server
# ----------------------------------------------------------------------------------------
COOKIE = "mh_token"
# Idle lifetime of the login cookie. It is refreshed on every /api/state poll (see
# _session_cookie), so a dashboard left open never expires. This value is only how long
# a CLOSED tab stays signed in: set to 400 days, the maximum a browser will keep a
# persistent cookie (Chrome/HTTP spec cap) - sending more has no effect, so this is as
# close to permanent as a browser allows. The one-time token is the real secret; rotate
# it with --new-token to invalidate every open session at once.
COOKIE_MAX_AGE = 60 * 60 * 24 * 400  # 400 days (browser maximum)


class Handler(BaseHTTPRequestHandler):
    server_version = "Mahoraga"
    sys_version = ""   # don't disclose the Python version in the Server header
    token = ""
    mahoraga = None
    allowed_hosts = {"127.0.0.1", "localhost", "::1", ""}
    secure_cookie = False

    def log_message(self, *a):  # quiet
        pass

    def version_string(self):
        return "Mahoraga"

    def _host_ok(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        return host in self.allowed_hosts

    def _sec_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; "
                         "connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

    def _send(self, code, body, ctype="application/json", cookie=None, no_cache=False):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if no_cache:
            # The page and its CSS/JS are inlined in this file, so a new version takes
            # effect the moment the service restarts - tell the browser never to reuse a
            # stale copy, otherwise a redesign appears to "do nothing" until a hard refresh.
            self.send_header("Cache-Control", "no-store, must-revalidate")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self._sec_headers()
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _redirect(self, location, cookie=None):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self._sec_headers()
        self.end_headers()

    def _token_ok(self, token):
        return bool(self.token) and secrets.compare_digest(str(token or ""), self.token)

    def _cookie_token(self):
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            k, _, val = part.strip().partition("=")
            if k == COOKIE:
                return val
        return ""

    def _authed(self):
        """Request is authorised if it carries the session cookie (or a bearer token)."""
        if self._token_ok(self._cookie_token()):
            return True
        auth = self.headers.get("Authorization") or ""
        return auth.startswith("Bearer ") and self._token_ok(auth[7:])

    def _same_origin(self):
        """SameSite=Strict already blocks cross-site cookies; this rejects cross-site POSTs outright."""
        site = self.headers.get("Sec-Fetch-Site")
        return site in (None, "same-origin", "none")

    def _session_cookie(self):
        """The login cookie, with a fresh Max-Age. Re-sent on every poll so an open
        dashboard keeps renewing itself and never hits 'session expired'."""
        cookie = f"{COOKIE}={self.token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={COOKIE_MAX_AGE}"
        if self.secure_cookie:
            cookie += "; Secure"
        return cookie

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, "forbidden", "text/plain")
        from urllib.parse import urlparse, parse_qs
        u = urlparse(self.path)
        if u.path in ("/", "/index.html"):
            token = (parse_qs(u.query).get("t") or [""])[0]
            if token and self._token_ok(token):
                # Swap the URL token for an HttpOnly cookie and drop it from the address bar.
                return self._redirect("/", cookie=self._session_cookie())
            return self._send(200, PAGE, "text/html; charset=utf-8", no_cache=True)
        if u.path == "/app.css":
            return self._send(200, APP_CSS, "text/css; charset=utf-8", no_cache=True)
        if u.path == "/app.js":
            return self._send(200, APP_JS, "application/javascript; charset=utf-8", no_cache=True)
        if u.path == "/api/state":
            if not self._authed():
                return self._send(401, json.dumps({"error": "not authorised"}))
            # Renew the session on every poll so an open dashboard never times out.
            return self._send(200, json.dumps(self.mahoraga.state()),
                              cookie=self._session_cookie())
        if u.path == "/api/job":
            if not self._authed():
                return self._send(401, json.dumps({"error": "not authorised"}))
            jid = urllib.parse.parse_qs(u.query).get("id", [""])[0]
            job = self.mahoraga.job_status(jid)
            if not job:
                return self._send(404, json.dumps({"ok": False, "out": "no such job (it may have finished)"}))
            return self._send(200, json.dumps(job))
        if u.path == "/api/settings":
            if not self._authed():
                return self._send(401, json.dumps({"error": "not authorised"}))
            try:
                return self._send(200, json.dumps(read_settings(self.mahoraga.config)))
            except Exception as exc:  # noqa: BLE001
                return self._send(500, json.dumps({"error": f"could not read settings: {exc}"}))
        if u.path == "/api/audit":
            if not self._authed():
                return self._send(401, json.dumps({"error": "not authorised"}))
            return self._send(200, json.dumps(read_audit(self.mahoraga.paths)))
        if u.path == "/api/export":
            if not self._authed():
                return self._send(401, json.dumps({"error": "not authorised"}))
            try:
                import mahoraga
                cfg = mahoraga.load_config(self.mahoraga.config)
                return self._send(200, json.dumps(mahoraga.build_export(cfg)))
            except Exception as exc:  # noqa: BLE001
                return self._send(500, json.dumps({"error": f"could not build export: {exc}"}))
        self._send(404, "not found", "text/plain")

    def do_HEAD(self):
        self.do_GET()

    def _who(self):
        return (self.client_address or ["?"])[0] or "?"

    def do_POST(self):
        if not self._host_ok():
            return self._send(403, "forbidden", "text/plain")
        if self.path not in ("/api/action", "/api/settings"):
            return self._send(404, "not found", "text/plain")
        if not self._authed() or not self._same_origin():
            return self._send(401, json.dumps({"ok": False, "out": "not authorised"}))
        try:
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, OSError):
            return self._send(400, json.dumps({"ok": False, "out": "bad request"}))

        if self.path == "/api/settings":
            try:
                write_settings(self.mahoraga.config, body)
            except ValueError as exc:
                return self._send(400, json.dumps({"ok": False, "out": str(exc)}))
            except Exception as exc:  # noqa: BLE001
                return self._send(500, json.dumps({"ok": False, "out": f"could not save: {exc}"}))
            result = {"ok": True, "code": 0, "out": "Saved. Restart Mahoraga for the changes to take effect."}
            audit_write(self.mahoraga.paths, self._who(), "settings_save",
                        {"mode": body.get("mode"), "push_min_severity": body.get("push_min_severity")}, result)
            return self._send(200, json.dumps(result))

        try:
            argv = build_action(body.get("action"), body.get("args"))
        except ValueError as exc:
            self._send(400, json.dumps({"ok": False, "out": str(exc)}))
            audit_write(self.mahoraga.paths, self._who(), str(body.get("action")),
                        body.get("args"), {"ok": False, "code": None, "out": str(exc)})
            return
        # Long-running actions run detached as a background job: respond immediately with a
        # job id the page polls, so a big folder scan can't time out the request. (DEF-026)
        action = str(body.get("action"))
        if action in ("scan", "spy_scan", "audit"):
            job_id = self.mahoraga.start_job(argv, action)
            result = {"ok": True, "code": 0, "job": job_id,
                      "out": "Started in the background — results will appear here when it finishes."}
            audit_write(self.mahoraga.paths, self._who(), action, body.get("args"), result)
            return self._send(200, json.dumps(result))
        result = self.mahoraga.run(argv)
        audit_write(self.mahoraga.paths, self._who(), action, body.get("args"), result)
        self._send(200, json.dumps(result))


def main():
    ap = argparse.ArgumentParser(description="Mahoraga local control dashboard")
    ap.add_argument("--config", default=None, help="path to Mahoraga config.yaml (defaults to this OS's path)")
    ap.add_argument("--host", default="127.0.0.1",
                    help="bind address. 127.0.0.1 = localhost only (default). 0.0.0.0 accepts "
                         "connections from your network or a reverse proxy (also pass --public-url).")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--public-url", default=None,
                    help="external URL the dashboard is reached at, e.g. https://mahoraga.example.com "
                         "(behind a reverse proxy) or http://192.168.1.10:8787. Its host is accepted by "
                         "the anti-DNS-rebinding guard, the start link is printed with it, and an https:// "
                         "URL marks the session cookie Secure.")
    ap.add_argument("--allow-host", action="append", default=[], metavar="HOST",
                    help="extra Host header to accept (repeatable); rarely needed if --public-url is set.")
    ap.add_argument("--token", default=None, help="use a fixed token instead of the saved/random one")
    ap.add_argument("--new-token", action="store_true",
                    help="rotate: generate a fresh token even if one is already saved (invalidates open sessions)")
    args = ap.parse_args()

    paths = load_paths(args.config)
    mahoraga_cli = Mahoraga(args.config, paths)

    # Token stability: reuse the saved token so restarting the dashboard does NOT expire the
    # session you already have open and the printed URL stays bookmarkable. --token forces a
    # specific value; --new-token rotates to a fresh one. It is saved owner-readable either way.
    tok_file = Path(paths["state_dir"]) / "dashboard-token"
    if args.token:
        token = args.token
    elif args.new_token:
        token = secrets.token_urlsafe(18)
    else:
        try:
            token = (tok_file.read_text().strip() or secrets.token_urlsafe(18))
        except OSError:
            token = secrets.token_urlsafe(18)
    try:
        os.makedirs(paths["state_dir"], exist_ok=True)
        tok_file.write_text(token)
        os.chmod(tok_file, stat.S_IRUSR | stat.S_IWUSR)  # owner only
    except OSError:
        pass

    # Allowed Host headers (anti-DNS-rebinding). Localhost is always allowed; --public-url and
    # --allow-host add the names the dashboard is reached at when it is exposed beyond localhost.
    from urllib.parse import urlparse
    allowed = {"127.0.0.1", "localhost", "::1", ""}
    secure_cookie = False
    public_url = (args.public_url or "").rstrip("/")
    if public_url:
        pu = urlparse(public_url if "://" in public_url else "http://" + public_url)
        if pu.hostname:
            allowed.add(pu.hostname)
        secure_cookie = (pu.scheme == "https")
    for h in args.allow_host:
        h = (h or "").strip()
        if h:
            allowed.add(h)

    Handler.token = token
    Handler.mahoraga = mahoraga_cli
    Handler.allowed_hosts = allowed
    Handler.secure_cookie = secure_cookie
    base = public_url or f"http://{args.host}:{args.port}"
    url = f"{base}/?t={token}"
    exposed = args.host not in ("127.0.0.1", "localhost", "::1")
    try:
        httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            print(f"Port {args.port} is already in use.", flush=True)
            print("A Mahoraga dashboard is probably already running - you don't need a second one.", flush=True)
            print(f"Just open it (same saved token, so this link keeps working):\n  {url}", flush=True)
            print("\nIf you want to stop the one that's running, find and stop it with:", flush=True)
            print(f"  sudo ss -ltnp 'sport = :{args.port}'        # shows its PID", flush=True)
            print(f"  sudo fuser -k {args.port}/tcp               # or stop it, then relaunch", flush=True)
            print(f"Or run this one on a different port:  --port {args.port + 1}", flush=True)
            return 1
        raise
    print("Mahoraga control dashboard", flush=True)
    print(f"  config : {paths['config']}", flush=True)
    print(f"  bind   : {args.host}:{args.port}" + ("  (localhost only)" if not exposed else "  (reachable off this machine)"), flush=True)
    print(f"  open   : {url}", flush=True)
    print("  (opening this once sets a session cookie, then the token leaves the URL. "
          f"Token saved owner-readable at {paths['state_dir']}/dashboard-token)", flush=True)
    if exposed:
        print("  WARNING: this is a FULL control panel (isolate, ban, restore, settings) reachable off this machine.", flush=True)
        print("           Anyone who reaches it still needs the one-time token - keep the link above private.", flush=True)
        if not secure_cookie:
            print("           No HTTPS: the token and cookie travel the network in clear text. Prefer a reverse", flush=True)
            print("           proxy with a TLS cert and pass its address as --public-url https://... instead.", flush=True)
    if os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() != 0:
        print("  note   : not running as root - control actions (ban, isolate, restore) may be refused.", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")


if __name__ == "__main__":
    sys.exit(main())
