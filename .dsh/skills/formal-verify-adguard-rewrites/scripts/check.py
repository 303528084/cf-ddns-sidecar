#!/usr/bin/env python
"""Run TLC on the AdGuard rewrite-sync model.

    python .dsh/skills/formal-verify-adguard-rewrites/scripts/check.py
        checks the three promise invariants (model/AdGuardRewriteSync.cfg);
        exit 0 = every invariant holds.

    python .dsh/skills/formal-verify-adguard-rewrites/scripts/check.py --finding
        re-checks the known finding F1 (model/NoEmptyWindow.cfg);
        exit 1 = the known counterexample is reproduced.

TLC is pinned to v1.7.4 (tla2tools.jar, sha256 936a2620...).  The script uses
$TLA2TOOLS if set, else D:\\tools\\caches\\tla2tools\\tla2tools.jar, else downloads
it there.  Java comes from $JAVA, else PATH, else D:\\tools\\jdk-21\\bin\\java.exe.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
MODEL = HERE.parent / "model"
SPEC = MODEL / "AdGuardRewriteSync.tla"
JAR_URL = "https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar"
JAR_SHA256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
JAR_DEFAULT = Path(r"D:\tools\caches\tla2tools\tla2tools.jar")


def find_jar() -> Path:
    cand = Path(os.environ["TLA2TOOLS"]) if os.environ.get("TLA2TOOLS") else JAR_DEFAULT
    if cand.is_file():
        return cand
    print(f"[tla] downloading tla2tools.jar v1.7.4 -> {cand}")
    cand.parent.mkdir(parents=True, exist_ok=True)
    tmp = cand.with_suffix(".jar.part")
    with urllib.request.urlopen(JAR_URL, timeout=120) as r, open(tmp, "wb") as f:
        shutil.copyfileobj(r, f)
    digest = hashlib.sha256(tmp.read_bytes()).hexdigest()
    if digest != JAR_SHA256:
        tmp.unlink(missing_ok=True)
        raise SystemExit(f"tla2tools.jar sha256 {digest} != pinned {JAR_SHA256}")
    tmp.replace(cand)
    return cand


def find_java() -> str:
    for cand in (
        os.environ.get("JAVA"),
        shutil.which("java"),
        r"D:\tools\jdk-21\bin\java.exe",
        r"D:\tools\jdk-25\bin\java.exe",
    ):
        if cand and Path(cand).is_file():
            return str(cand)
    raise SystemExit("No Java found. Set JAVA to a Java 11+ java.exe.")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--finding", action="store_true",
                    help="check the known NoEmptyWindow finding (expected to fail) instead of the promises")
    ap.add_argument("--config", default=None, help="override the TLC config file")
    args = ap.parse_args()

    cfg = Path(args.config) if args.config else MODEL / ("NoEmptyWindow.cfg" if args.finding else "AdGuardRewriteSync.cfg")
    jar = find_jar()
    java = find_java()
    print(f"[tla] {os.path.basename(java)} -cp {jar} tlc2.TLC -config {cfg.name} {SPEC.name}")
    with tempfile.TemporaryDirectory(prefix="cfddns-tlc-") as tmp:
        cmd = [
            java, "-XX:+UseParallelGC", "-cp", str(jar), "tlc2.TLC",
            "-workers", "1", "-cleanup", "-metadir", str(Path(tmp) / "states"),
            "-config", str(cfg), str(SPEC),
        ]
        r = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True, timeout=900)
    out = r.stdout + r.stderr
    print(out)

    violating = [ln.strip() for ln in out.splitlines() if "is violated" in ln or "Error:" in ln]
    done = [ln.strip() for ln in out.splitlines() if "No error has been found" in ln or "states generated" in ln]
    print("---- summary ----")
    for ln in dict.fromkeys(done + violating):
        print(ln)

    if r.returncode == 0:
        print(f"RESULT: PASS ({cfg.name})")
        return 0
    if any("is violated" in ln for ln in violating):
        print(f"RESULT: VIOLATION ({cfg.name})")
        return 1
    print(f"RESULT: TLC ERROR (exit {r.returncode})")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
