#!/usr/bin/env python
"""Read-only check: is this verification run worth driving?

    python .dsh/skills/verify-cf-ddns-sidecar/scripts/doctor.py [--run ID]

Checks the recorded process is alive and is the binary we built, /api/health
answers with our build version, the port is owned by that pid, the password in
the data dir logs in, /api/status answers with the token, and the data dir has
config.json. Prints PASS/FAIL per check; exit code 1 when anything failed.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common


def port_owner(port: int):
    """pid LISTENING on 127.0.0.1:<port> (Windows netstat), or None."""
    if os.name != "nt":
        return None
    try:
        out = subprocess.run(["netstat", "-ano", "-p", "tcp"], capture_output=True, text=True, timeout=15).stdout
    except Exception:
        return None
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[0].upper() == "TCP" and parts[1].endswith(f":{port}") and parts[3].upper() == "LISTENING":
            try:
                return int(parts[4])
            except ValueError:
                return None
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", default=None, help="run id or run dir (default: latest)")
    args = ap.parse_args()
    run = common.load_run(args.run)
    pid = int(run.get("pid") or 0)
    port = int(run.get("port") or 0)
    url = run["url"].rstrip("/")
    passed = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        passed.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" - {detail}" if detail else ""))

    print(f"run {run['run_id']}  pid={pid}  url={url}")

    alive = common.pid_alive(pid)
    check("process alive", alive, f"pid {pid}")

    binary = str(Path(run["binary"]).resolve())
    img = common.image_path(pid) if alive else ""
    if os.name == "nt":
        check("process runs the built binary", bool(img) and str(Path(img).resolve()) == binary, img or "(unavailable)")
    else:
        print(f"[PASS] process image check skipped on {os.name} (binary {binary})")
        passed.append(True)

    try:
        status, health = common.http_json(url + "/api/health", timeout=3)
    except Exception as e:
        status, health = 0, None
        health = {"error": str(e)}
    h_ok = status == 200 and isinstance(health, dict) and health.get("status") == "ok"
    check("/api/health answers ok", h_ok, f"HTTP {status} {health}")
    check("/api/health version matches build", h_ok and (health or {}).get("version") == run["version"],
          f"got {(health or {}).get('version')!r}, want {run['version']!r}")

    owner = port_owner(port) if os.name == "nt" else None
    if os.name == "nt":
        check("port is owned by our pid", owner == pid, f"port {port} owner={owner}")
    else:
        print(f"[PASS] port owner check skipped on {os.name} (port {port})")
        passed.append(True)

    login_ok = False
    token = ""
    detail = ""
    try:
        st, body = common.http_json(url + "/api/login", data={"password": run["password"]}, method="POST")
        if st == 200 and isinstance(body, dict) and body.get("token"):
            login_ok, token = True, body["token"]
            detail = "POST /api/login 200"
        else:
            detail = f"POST /api/login -> HTTP {st} {body}"
    except Exception as e:
        detail = str(e)
    check("password from dashboard-password logs in", login_ok, detail)

    if login_ok:
        st, st_body = common.http_json(url + "/api/status", token=token)
        ok = st == 200 and isinstance(st_body, dict) and st_body.get("version") == run["version"]
        check("authenticated /api/status answers with our version", ok,
              f"HTTP {st}, version {(st_body or {}).get('version')!r}")
    else:
        check("authenticated /api/status answers with our version", False, "skipped: no token")

    cfg = Path(run["config_path"])
    check("data dir has config.json", cfg.exists(), str(cfg))

    ok = all(passed)
    print("\nDOCTOR:", "OK - safe to drive" if ok else "FAILED - do not drive this instance; stop.py then relaunch")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
