---
name: verify-cf-ddns-sidecar
description: Prove user-facing behavior of cf-ddns-sidecar (the Go web dashboard for Cloudflare-IP optimization, AdGuard Home rewrites and DDNS) in a real running instance. Use for changes that need end-to-end proof in the dashboard rather than unit tests: build, launch an isolated run, run doctor, drive a mapped feature with Playwright, capture evidence, clean up. Feature recipes live in features/README.md.
---

# Verify cf-ddns-sidecar

cf-ddns-sidecar is one Go binary serving one dashboard (`web/static/index.html`, embedded) on
`http://127.0.0.1:<port>/`. There is no CLI. This skill launches an isolated instance with its own
data dir and port, checks it with a read-only doctor, drives a mapped feature in Chromium via
Playwright, keeps the proof artifacts, and tears the instance down without touching them.

All paths below are relative to the repo root `D:\AI\CloudflareDDNS\cf-ddns-sidecar`.
Feature recipes and conventions: `.dsh/skills/verify-cf-ddns-sidecar/features/README.md`.

## Launch

```
python .dsh/skills/verify-cf-ddns-sidecar/scripts/launch.py
```

- Builds the current working tree: `go build -ldflags "-X main.version=verify" -o <run>/bin/cf-ddns-sidecar.exe .`.
  Go 1.22 is at `D:\tools\go\bin\go.exe` (not on PATH); the script tries `CFDDNS_GO`, then `go`, then that path.
  `go.mod` has no external modules, so the build is offline.
- Run id defaults to `YYYYMMDD-HHMMSS`; override with `--run-id <id>` (fails if that dir exists).
  Port defaults to a free loopback port; override with `--port <n>`.
- Run directory: `.dsh/verify-runs/<run-id>/` = `bin/`, `data/` (config.json, ddns.env,
  dashboard-password, app.log, basic only), `backup/`, `server.out.log`, `run.json`.
- Starts `<binary> -listen 127.0.0.1:<port>` with `CFDDNS_CONFIG=<run>/data/config.json` and
  `CFDDNS_BACKUP_DIR=<run>/backup`, and with `DSA_PASSWORD`, `CFDDNS_PORT`,
  `CFDDNS_PASSWORD_SEED` removed from the child env, so the app generates its own password into
  `data/dashboard-password` and the data dir is isolated. Since 1.8 the binary uses its built-in
  Go speed engine (`engine/native.go`, selected in `main.go`): 立即测速 / IPv6 探测 need no Python.
  Only `CFDDNS_SPEED_ENGINE=python` falls back to the old cfnb script, which then needs `python3`
  plus `aiohttp`/`requests`/`brotli` and `CFDDNS_ENGINE` (see Gotchas).
- Ready when `/api/health` returns `{"status":"ok","version":"verify"}` **and**
  `data/dashboard-password` is non-empty (the script waits for both).
- `run.json` holds `pid`, `port`, `url`, `version`, `password`, `config_path`, `data_dir`,
  `backup_dir`, `app_log`, `server_out`. Read it; do not hard-code ports or the password.
- Two runs can coexist (different ports + data dirs).
- Teardown: `python .dsh/skills/verify-cf-ddns-sidecar/scripts/stop.py --run <run-id>`
  (`--keep-dir` stops the process only). Details under Cleanup.

If launch fails, read `<run>/server.out.log` and `<run>/data/app.log`.

## Doctor

```
python .dsh/skills/verify-cf-ddns-sidecar/scripts/doctor.py --run <run-id>
```

Read-only checks, one PASS/FAIL line each; exit 0 only when all pass:

1. the recorded pid is alive;
2. that pid's image path is the binary built for this run (Windows);
3. `GET /api/health` is 200 and `status == "ok"`, and `version == run.version`;
4. port `run.port` is LISTENING and owned by that pid (Windows `netstat -ano`);
5. `POST /api/login` with the password from `data/dashboard-password` returns a token;
6. `GET /api/status` with the token is 200 with the same version;
7. `data/config.json` exists in the run's data dir.

Prints `DOCTOR: OK - safe to drive` or `DOCTOR: FAILED - do not drive this instance; stop.py then relaunch`.
Run it before driving whenever anything looks off (port already taken, wrong build, stale run dir).

## Drive

Harness: Playwright for Python (Python 3.12 at `D:\tools\python-3.12`, `playwright` installed,
browsers under `D:\tools\caches\playwright`). Launch Chromium headless, viewport 1440x1000.

Helper: `.dsh/skills/verify-cf-ddns-sidecar/scripts/pwdrive.py` (add its directory to `sys.path`):

| Helper | What it does |
| --- | --- |
| `open_dashboard(p, url, password)` | opens `/`, fills `#pw`, clicks `#login-go`, waits for `#app:not(.hidden)` and `#ver`; returns `(browser, ctx, page)` |
| `goto(page, "page-speed")` | clicks `nav.nav a[data-page="<id>"]`, waits for `#<id>.on` |
| `save_all(page)` | clears any stale `#toast`, clicks `button[onclick="saveAll()"]`, returns the toast text once it shows `已保存` / `保存失败…` |
| `get_json(page, "/api/config")` | reads an `/api/*` path from the page origin with the page's bearer token (`localStorage.cfddns_token`), for evidence |
| `clear_toast(page)` | empties `#toast` before an action so the next wait cannot match a stale message |

Minimal journey:

```python
import json, sys
from pathlib import Path
sys.path.insert(0, r".dsh/skills/verify-cf-ddns-sidecar/scripts")
import common, pwdrive
from playwright.sync_api import sync_playwright

run = common.load_run("<run-id>")
with sync_playwright() as p:
    browser, ctx, page = pwdrive.open_dashboard(p, run["url"], run["password"])
    pwdrive.goto(page, "page-speed")
    page.fill("#sp-interval", "30")
    print(pwdrive.save_all(page))            # 已保存
    page.reload(wait_until="domcontentloaded")
    browser.close()
```

Stable handles (ids/classes in `web/static/index.html`):

- Login: `#pw`, `#login-go`, `#login-err`; dashboard container `#app`, version badge `#ver`, page title `#page-title`.
- Nav: `nav.nav a[data-page="page-overview|domains|adguard|ddns|speed|history|backup|password"]`; page sections `#page-*`.
- Header: `button[onclick="saveAll()"]` (id `#btn-save-all`, 保存全部设置; the button may be hidden
  until a setting is dirty), `button[onclick="logout()"]` (退出登录).
- Toast `#toast` (gets class `show` for ~2.2 s); global error box `#s-err`; log drawer `#drawer`,
  toggle `#drawer-toggle`, body `#logs`, buttons `#btn-copy-log` / `#btn-clear-log` (清除).
- Per-page control ids and exact selectors are in the feature files; they are the user-visible labels plus these ids.
- HTTP API (same origin): `GET /api/health` and `POST /api/login {"password":"…"}` are open; every other `/api/*` needs `Authorization: Bearer <token>` (token from login, also stored at `localStorage.cfddns_token`, and a cookie is set). Use the API for read-back, drive the page for proof.

Feature recipes: start at `features/README.md`.

## Evidence

- Location: `.dsh/verify-evidence/<run-id>-<feature>/` (gitignored). Never inside `.dsh/verify-runs/<run-id>/` —
  `stop.py` deletes that dir, the evidence dir survives cleanup.
- Reference journey to copy from:
  `python .dsh/skills/verify-cf-ddns-sidecar/scripts/drive_speed_settings.py --run <run-id>`.
  It drives `speed-settings-save` end to end and writes `1-speed-before.png`, `2-speed-edited.png`,
  `3-saved-toast.png`, `4-after-reload.png`, `config.json.after`, `ddns.env.after`, and
  `evidence.json` (planned change, UI values before/after, toast, API read-back, on-disk values,
  per-check booleans). Exit 0 only if every check passed.
- Proof standards: exercise the real user path in the page, not internal setters or test-only
  endpoints; capture the action and the resulting state; verify the side effect on disk
  (`config.json`, `ddns.env`) or in a read-back view as well as what is visible; reload and
  re-read to prove persistence. Mocks are allowed only at production boundaries (AdGuard Home's
  HTTP API can be a local `scripts/fake_adguard.py`; DNS providers are real external APIs — do
  not use real credentials or a real zone). A configuration write done only through
  `POST /api/config` is not UI proof.
- "Dry-run"/"read-only" names are not evidence: 测试密钥 still calls the provider API; verify the
  actual network/store effect, not the label.
- Report missing preconditions honestly (e.g. DDNS provider checks hit the real provider API, or
  立即测速 without outbound network): state the blocked journey, do not substitute a different
  path and call it verified.

## Cleanup

- Stop the run you started:
  `python .dsh/skills/verify-cf-ddns-sidecar/scripts/stop.py --run <run-id>`
  It kills only the pid in `run.json`, after checking that pid's image path equals the run's
  binary, waits for exit, then removes `.dsh/verify-runs/<run-id>/`. Never kill by process name.
- If your journey started extra processes (e.g. `scripts/fake_adguard.py <pid>`), stop exactly
  those pids too.
- Cleanup must not remove evidence: after `stop.py`, confirm the evidence dir is still there
  (`Get-ChildItem .dsh/verify-evidence` or `ls .dsh/verify-evidence`). `stop.py` prints the
  evidence dirs it left alone.
- If you deliberately keep a run for inspection, say so (run id + url).

## Helpers

All scripts under `.dsh/skills/verify-cf-ddns-sidecar/scripts/`; invoke with `python <path> --help`.

| Script | Purpose |
| --- | --- |
| `common.py` | shared paths (`REPO`, `RUNS`, `EVIDENCE`), `load_run`, tiny JSON HTTP, Windows `pid_alive` / `image_path` (never `os.kill` on Windows) |
| `launch.py` | build + start an isolated run, write `run.json` |
| `doctor.py` | read-only health check of a run |
| `stop.py` | stop the recorded pid, remove the run dir, keep evidence |
| `pwdrive.py` | Playwright helpers: `open_dashboard`, `goto`, `save_all`, `get_json`, `api_token` |
| `drive_speed_settings.py` | reference proof journey for `speed-settings-save` |
| `fake_adguard.py` | throwaway AdGuard Home HTTP API stand-in (`--port`, `--state`), used by `adguard.md` |

Trouble-shooting:

- **A journey fails mid-way.** `stop.py`, relaunch, rerun; never reuse a half-driven run for a
  clean result. Evidence of the failed attempt stays in the evidence dir as history.
- **Login says `未登录` / 401.** Since 1.8 sessions live in a server-side in-memory table: a process
  restart (relaunch) drops the row, 退出登录 drops the current row, and a password change clears
  all rows. Log in again with `run.json`'s password; never carry a token across a relaunch.
- **Port or pid mismatch.** Run `doctor.py`; if the recorded pid is gone the run is dead, stop and relaunch.
- **Go not found.** Set `CFDDNS_GO=D:\tools\go\bin\go.exe`.
- **`verify` skill tests run against a shared machine.** Defaults keep the instance on
  127.0.0.1 and in its own data dir; keep it that way so the user's real service is untouched.

## Gotchas

- Default `interval_minutes` is 60: a run living longer than that will start a real speed test
  (which also writes AdGuard/DDNS if configured). Keep runs short, or set interval `0` through
  the UI early.
- 立即测速 / IPv6 探测 use the built-in Go engine by default and need outbound network only. A
  round takes ~3–5 s but really downloads ~40–64 MB (README: 5–8 finalists × 8 MB), so start one
  deliberately. `CFDDNS_SPEED_ENGINE=python` falls back to `python3 third_party/cfnb/main.py`
  (needs `aiohttp`, `requests`, `brotli`; `CFDDNS_ENGINE` points at the script) — this box has
  neither, so that fallback path reports an unmet precondition.
- `DSA_PASSWORD` in the environment overrides the password file and disables password changes
  (`登录密码由环境变量 DSA_PASSWORD 指定，这里改不了`). `launch.py` removes it from the child env;
  unset it yourself if you run the binary by hand.
- The page polls `/api/status` every 3 s; the 运行日志 drawer refreshes too. Waits on specific
  elements (not fixed sleeps) avoid reading stale values.
- `.scratch/` is gitignored and may contain real tokens/config snapshots from earlier work; do
  not read secrets from it or copy it into evidence.
