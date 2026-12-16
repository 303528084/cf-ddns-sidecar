#!/usr/bin/env python
"""Reference proof journey for feature `speed-settings-save` (features/speedtest.md).

Changes 自动测速间隔 and 保留候选 IP 数 through the real 测速设置 page, saves with
the header 保存全部设置 button, reloads the page, and checks the values again in
the UI and on disk (data/config.json and data/ddns.env).

    python .dsh/skills/verify-cf-ddns-sidecar/scripts/drive_speed_settings.py --run <run-id>

Exit code 0 = every check passed. Evidence is written to
.dsh/verify-evidence/<run-id>-speed-settings/ and survives scripts/stop.py.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common
import pwdrive
from playwright.sync_api import sync_playwright


def read_env_file(path: Path) -> dict:
    kv = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip().strip('"').strip("'")
    return kv


def speed_of(cfg: dict) -> dict:
    """The measured settings block of config.json ({"speed": {"interval_minutes": ...}})."""
    return cfg.get("speed") or {}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", default=None, help="run id or run dir (default: latest)")
    ap.add_argument("--evidence-dir", default=None)
    args = ap.parse_args()

    run = common.load_run(args.run)
    ev = Path(args.evidence_dir) if args.evidence_dir else common.EVIDENCE / f"{run['run_id']}-speed-settings"
    ev.mkdir(parents=True, exist_ok=True)

    cfg_path = Path(run["config_path"])
    env_path = cfg_path.with_name("ddns.env")
    before_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    before_speed = speed_of(before_cfg)
    new_interval = 30 if before_speed.get("interval_minutes") != 30 else 45
    new_topn = 3 if before_speed.get("top_n") != 3 else 4

    evidence = {
        "run_id": run["run_id"],
        "feature": "speed-settings-save",
        "url": run["url"],
        "captured_at": datetime.now().isoformat(timespec="seconds"),
        "before_disk": {"interval_minutes": before_speed.get("interval_minutes"), "top_n": before_speed.get("top_n")},
        "planned": {"interval_minutes": new_interval, "top_n": new_topn},
    }

    try:
        with sync_playwright() as p:
            browser, _ctx, page = pwdrive.open_dashboard(p, run["url"], run["password"])
            pwdrive.goto(page, "page-speed")
            page.wait_for_function("() => document.getElementById('sp-interval').value !== ''")
            evidence["ui_before"] = {
                "interval": page.input_value("#sp-interval"),
                "top_n": page.input_value("#sp-topn"),
            }
            page.screenshot(path=str(ev / "1-speed-before.png"), full_page=True)

            page.fill("#sp-interval", str(new_interval))
            page.fill("#sp-topn", str(new_topn))
            page.screenshot(path=str(ev / "2-speed-edited.png"), full_page=True)

            toast = pwdrive.save_all(page)
            evidence["save_toast"] = toast
            page.wait_for_timeout(600)  # the toast hides after ~2.2s; screenshot it while visible
            page.screenshot(path=str(ev / "3-saved-toast.png"), full_page=True)

            page.reload(wait_until="domcontentloaded")
            page.wait_for_selector("#app:not(.hidden)", timeout=10000)
            pwdrive.goto(page, "page-speed")
            page.wait_for_function(
                "(v) => document.getElementById('sp-interval').value === v", arg=str(new_interval), timeout=10000
            )
            evidence["ui_after_reload"] = {
                "interval": page.input_value("#sp-interval"),
                "top_n": page.input_value("#sp-topn"),
            }
            evidence["api_config_after_reload"] = pwdrive.get_json(page, "/api/config")
            page.screenshot(path=str(ev / "4-after-reload.png"), full_page=True)
            browser.close()
    except Exception as e:  # keep the evidence of a failed attempt on disk too
        evidence["error"] = repr(e)
        (ev / "evidence.json").write_text(json.dumps(evidence, ensure_ascii=False, indent=2), encoding="utf-8")
        print(evidence["error"], file=sys.stderr)
        return 2

    after_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    after_speed = speed_of(after_cfg)
    after_env = read_env_file(env_path)
    evidence["after_disk"] = {"interval_minutes": after_speed.get("interval_minutes"), "top_n": after_speed.get("top_n")}
    evidence["ddns_env_interval_minutes"] = after_env.get("CFDDNS_INTERVAL_MINUTES")
    evidence["screenshots"] = sorted(p.name for p in ev.glob("*.png"))

    cfg_ui = (evidence.get("api_config_after_reload") or {}).get("body") or {}
    checks = {
        "toast_reports_saved": "已保存" in toast and "失败" not in toast,
        "ui_after_reload_interval": evidence["ui_after_reload"]["interval"] == str(new_interval),
        "ui_after_reload_top_n": evidence["ui_after_reload"]["top_n"] == str(new_topn),
        "api_interval_after_reload": cfg_ui.get("interval_minutes") == new_interval,
        "api_top_n_after_reload": cfg_ui.get("top_n") == new_topn,
        "disk_interval_minutes": after_speed.get("interval_minutes") == new_interval,
        "disk_top_n": after_speed.get("top_n") == new_topn,
        "ddns_env_interval_minutes": after_env.get("CFDDNS_INTERVAL_MINUTES") == str(new_interval),
    }
    evidence["checks"] = checks
    evidence["ok"] = all(checks.values())

    shutil.copyfile(cfg_path, ev / "config.json.after")
    if env_path.exists():
        shutil.copyfile(env_path, ev / "ddns.env.after")
    (ev / "evidence.json").write_text(json.dumps(evidence, ensure_ascii=False, indent=2), encoding="utf-8")

    print(json.dumps(checks, ensure_ascii=False, indent=2))
    print("evidence:", ev)
    if not evidence["ok"]:
        print("FAILED checks:", ", ".join(k for k, v in checks.items() if not v), file=sys.stderr)
        return 1
    print("PASS speed-settings-save")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
