#!/usr/bin/env python
"""Throwaway AdGuard Home HTTP API stand-in for verification journeys.

Implements only what cf-ddns-sidecar calls:
    GET  /control/rewrite/list
    POST /control/rewrite/add
    POST /control/rewrite/delete
plus GET /state (a JSON list of "domain|answer") and a state file updated on
every change, so a journey can read back what the app wrote.

    python fake_adguard.py --port 18899 --state .dsh/verify-runs/<id>/fake-adguard.json

It prints {"url": ...} on the first line, then serves until you stop the pid you
started. It accepts any Basic auth credentials (the app sends the ones saved in
AdGuard settings). Never point it at, or use it as, the user's real AdGuard.
"""
from __future__ import annotations

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

LOCK = threading.Lock()
PAIR: set[str] = set()
STATE: Path | None = None


def _save() -> None:
    if STATE is not None:
        STATE.write_text(json.dumps(sorted(PAIR), ensure_ascii=False, indent=2), encoding="utf-8")


class Handler(BaseHTTPRequestHandler):
    def _json(self, obj, code: int = 200) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            return {}

    def do_GET(self):
        if self.path.startswith("/control/rewrite/list"):
            with LOCK:
                out = []
                for k in sorted(PAIR):
                    d, a = k.split("|", 1)
                    out.append({"domain": d, "answer": a, "enabled": True})
            return self._json(out)
        if self.path.startswith("/state"):
            with LOCK:
                return self._json(sorted(PAIR))
        self._json({})

    def do_POST(self):
        b = self._body()
        with LOCK:
            key = str(b.get("domain", "")) + "|" + str(b.get("answer", ""))
            if self.path.startswith("/control/rewrite/add"):
                PAIR.add(key)
            elif self.path.startswith("/control/rewrite/delete"):
                PAIR.discard(key)
            _save()
        self._json({})

    def log_message(self, *a):
        pass


def main() -> None:
    global STATE
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--state", default="")
    args = ap.parse_args()
    if args.state:
        STATE = Path(args.state)
        STATE.parent.mkdir(parents=True, exist_ok=True)
        if STATE.exists():
            try:
                for k in json.loads(STATE.read_text(encoding="utf-8")):
                    PAIR.add(k)
            except Exception:
                pass
        _save()
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(json.dumps({"url": f"http://127.0.0.1:{srv.server_address[1]}"}), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
