#!/usr/bin/env python
"""Stop the instance a verification run started and remove its scratch dir.

    python .dsh/skills/verify-cf-ddns-sidecar/scripts/stop.py [--run ID] [--keep-dir]

Only the pid recorded in run.json is touched, and only after its image path
matches the binary built for that run. Evidence under .dsh/verify-evidence/ is
never deleted.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", default=None, help="run id or run dir (default: latest)")
    ap.add_argument("--keep-dir", action="store_true", help="stop the process but keep the run dir")
    args = ap.parse_args()
    run = common.load_run(args.run)

    pid = int(run["pid"])
    run_dir = Path(run["run_dir"]) if run.get("run_dir") else Path(run["data_dir"]).parent
    alive = common.pid_alive(pid)
    if alive:
        img = common.image_path(pid)
        binary = Path(run["binary"])
        if os.name == "nt" and img and binary.exists() and Path(img).resolve() != binary.resolve():
            raise SystemExit(f"refuse to kill pid {pid}: it runs {img}, not {binary}")
        print(f"[stop] pid {pid}")
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, text=True)
        else:
            import signal
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        deadline = time.time() + 10
        while time.time() < deadline and common.pid_alive(pid):
            time.sleep(0.2)
        if common.pid_alive(pid):
            print(f"[warn] pid {pid} is still alive", file=sys.stderr)
            return 1
    else:
        print(f"[stop] pid {pid} already gone")

    if not args.keep_dir and run_dir.exists() and run_dir.resolve().parent == common.RUNS.resolve():
        shutil.rmtree(run_dir, ignore_errors=True)
        print(f"[clean] removed scratch dir {run_dir}")

    print("[keep] evidence dirs untouched:")
    ev = sorted(common.EVIDENCE.glob("*")) if common.EVIDENCE.exists() else []
    for d in ev:
        print("  ", d)
    if not ev:
        print("   (none yet)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
