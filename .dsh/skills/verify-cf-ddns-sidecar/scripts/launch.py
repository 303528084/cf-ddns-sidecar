#!/usr/bin/env python
"""Build cf-ddns-sidecar and start an isolated instance for verification.

    python .dsh/skills/verify-cf-ddns-sidecar/scripts/launch.py [--port N] [--run-id ID]

Creates .dsh/verify-runs/<run-id>/ with data/, backup/, bin/ and server.out.log,
starts the binary on 127.0.0.1:<free port> with its own data dir, waits until
/api/health answers and the generated password file exists, writes run.json and
prints it. The process is detached; stop it with scripts/stop.py.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common

DEFAULT_VERSION = "verify"


def find_go() -> str:
    for cand in (os.environ.get("CFDDNS_GO"), shutil.which("go"), r"D:\tools\go\bin\go.exe"):
        if cand and Path(cand).is_file():
            return str(cand)
    raise SystemExit("Go toolchain not found. Set CFDDNS_GO to go.exe (e.g. D:\\tools\\go\\bin\\go.exe).")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--port", type=int, default=0, help="loopback port (default: pick a free one)")
    ap.add_argument("--run-id", default="", help="run directory name under .dsh/verify-runs")
    ap.add_argument("--version", default=DEFAULT_VERSION, help="value injected into main.version")
    args = ap.parse_args()

    run_id = args.run_id or datetime.now().strftime("%Y%m%d-%H%M%S")
    run_dir = common.RUNS / run_id
    if run_dir.exists():
        raise SystemExit(f"run dir already exists: {run_dir} (use another --run-id or stop that run first)")
    data_dir = run_dir / "data"
    backup_dir = run_dir / "backup"
    bindir = run_dir / "bin"
    for d in (data_dir, backup_dir, bindir):
        d.mkdir(parents=True)

    binary = bindir / ("cf-ddns-sidecar.exe" if os.name == "nt" else "cf-ddns-sidecar")
    go = find_go()
    print(f"[build] {go} build -ldflags '-X main.version={args.version}' -> {binary}", flush=True)
    build = subprocess.run(
        [go, "build", "-ldflags", f"-X main.version={args.version}", "-o", str(binary), "."],
        cwd=str(common.REPO), capture_output=True, text=True,
    )
    if build.returncode != 0:
        print(build.stdout)
        print(build.stderr, file=sys.stderr)
        raise SystemExit("go build failed")

    port = args.port or free_port()
    url = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    env["CFDDNS_CONFIG"] = str(data_dir / "config.json")
    env["CFDDNS_BACKUP_DIR"] = str(backup_dir)
    # These would override the per-run data dir / generated password / wizard seed.
    for k in ("DSA_PASSWORD", "CFDDNS_PORT", "CFDDNS_PASSWORD_SEED"):
        env.pop(k, None)

    out_log = run_dir / "server.out.log"
    creationflags = 0
    if os.name == "nt":
        creationflags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    with open(out_log, "wb") as out:
        proc = subprocess.Popen(
            [str(binary), "-listen", f"127.0.0.1:{port}"],
            cwd=str(common.REPO), env=env, stdin=subprocess.DEVNULL,
            stdout=out, stderr=subprocess.STDOUT, close_fds=True,
            creationflags=creationflags,
        )

    deadline = time.time() + 20
    last_err = ""
    healthy = False
    while time.time() < deadline:
        if not common.pid_alive(proc.pid):
            print(out_log.read_text(encoding="utf-8", errors="replace")[-4000:], file=sys.stderr)
            raise SystemExit("server exited during startup (see output above)")
        try:
            status, body = common.http_json(url + "/api/health", timeout=1)
            if status == 200 and body and body.get("status") == "ok":
                healthy = True
                break
        except Exception as e:  # connection refused while the listener is still coming up
            last_err = str(e)
        time.sleep(0.2)
    if not healthy:
        raise SystemExit(f"server did not become healthy in 20s ({last_err}); see {out_log}")

    pw_file = data_dir / "dashboard-password"
    password = ""
    deadline = time.time() + 5
    while time.time() < deadline and not password:
        if pw_file.exists():
            password = pw_file.read_text(encoding="utf-8").strip()
        if not password:
            time.sleep(0.1)
    if not password:
        raise SystemExit(f"password file missing or empty: {pw_file}")

    run = {
        "run_id": run_id,
        "pid": proc.pid,
        "port": port,
        "url": url,
        "version": args.version,
        "binary": str(binary),
        "run_dir": str(run_dir),
        "data_dir": str(data_dir),
        "backup_dir": str(backup_dir),
        "config_path": str(data_dir / "config.json"),
        "password_file": str(pw_file),
        "password": password,
        "app_log": str(data_dir / "app.log"),
        "server_out": str(out_log),
        "started_at": datetime.now().isoformat(timespec="seconds"),
    }
    (run_dir / "run.json").write_text(json.dumps(run, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(run, ensure_ascii=False, indent=2))
    print(f"\n[ready] {url}  (run id: {run_id})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
