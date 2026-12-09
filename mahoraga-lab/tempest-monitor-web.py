#!/usr/bin/env python3
"""Launch Tempest's Mahoraga monitor web dashboard directly (no interactive menu).

Loads tempest/integrations/mahoraga.py by file path so it works even without Tempest's
own dependencies installed; the web path is standard-library only.
"""
import argparse
import importlib.util
import os
import sys


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tempest", required=True, help="path to the Tempest project root")
    ap.add_argument("--export", required=True, help="path to Mahoraga's mahoraga-export.json")
    ap.add_argument("--port", type=int, default=8799)
    ap.add_argument("--host", default="127.0.0.1")
    a = ap.parse_args()

    mod_path = os.path.join(a.tempest, "tempest", "integrations", "mahoraga.py")
    if not os.path.isfile(mod_path):
        print(f"Tempest integration not found at {mod_path}", file=sys.stderr)
        return 1
    spec = importlib.util.spec_from_file_location("tempest_mahoraga_feed", mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    feed = mod.MahoragaFeed(export_file=a.export)
    httpd = mod.serve_dashboard(host=a.host, port=a.port, feed=feed)
    print(f"Tempest monitor on http://{a.host}:{a.port}/  (feed: {a.export})", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.shutdown()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
