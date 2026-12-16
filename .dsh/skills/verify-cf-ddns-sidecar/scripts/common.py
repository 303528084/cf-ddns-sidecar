"""Shared helpers for the verify-cf-ddns-sidecar skill scripts (stdlib only).

The dev machine is Windows; a couple of process checks are Windows-only and
report PASS with a note elsewhere. Repo paths are derived from this file:
scripts/ -> verify-cf-ddns-sidecar/ -> skills/ -> .dsh/ -> repo root.
"""
from __future__ import annotations

import ctypes
import json
import os
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
RUNS = REPO / ".dsh" / "verify-runs"
EVIDENCE = REPO / ".dsh" / "verify-evidence"


def load_run(arg: str | None = None) -> dict:
    """Load run.json for one run (id or path), or for the most recent run."""
    if arg:
        cand = Path(arg)
        if not cand.exists():
            cand = RUNS / arg
        rj = cand / "run.json" if cand.is_dir() else cand
        if not rj.exists():
            raise SystemExit(f"run.json not found for --run {arg!r}")
        return json.loads(rj.read_text(encoding="utf-8"))
    runs = sorted(RUNS.glob("*/run.json"), key=lambda p: p.stat().st_mtime)
    if not runs:
        raise SystemExit(f"no verification runs under {RUNS}; run scripts/launch.py first")
    return json.loads(runs[-1].read_text(encoding="utf-8"))


def http(url: str, *, token: str | None = None, data=None, method: str | None = None, timeout: float = 5):
    """Minimal JSON HTTP call. Returns (status_code, body_text)."""
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    body = None
    if data is not None:
        body = data if isinstance(data, (bytes, bytearray)) else json.dumps(data).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def http_json(url: str, **kw):
    """Same as http() but parses the body as JSON (None when it is not JSON)."""
    status, text = http(url, **kw)
    try:
        return status, (json.loads(text) if text else None)
    except ValueError:
        return status, None


if os.name == "nt":
    from ctypes import wintypes

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.OpenProcess.restype = wintypes.HANDLE
    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)
    ]

    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    _STILL_ACTIVE = 259


def pid_alive(pid: int) -> bool:
    """True when the process exists. On Windows never uses os.kill (it would terminate)."""
    pid = int(pid or 0)
    if pid <= 0:
        return False
    if os.name == "nt":
        h = _k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            return False
        try:
            code = wintypes.DWORD()
            if not _k32.GetExitCodeProcess(h, ctypes.byref(code)):
                return False
            return code.value == _STILL_ACTIVE
        finally:
            _k32.CloseHandle(h)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def image_path(pid: int) -> str:
    """Full executable path of a live pid (Windows), or '' when unavailable."""
    if not pid or os.name != "nt":
        return ""
    h = _k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not h:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(32768)
        n = wintypes.DWORD(len(buf))
        if _k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)):
            return buf.value
        return ""
    finally:
        _k32.CloseHandle(h)
