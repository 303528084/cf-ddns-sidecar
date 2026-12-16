# cf-ddns-sidecar verification map

This directory is the maintained source for verifying the user-facing behavior of cf-ddns-sidecar.
Read this index before driving the app, then use the matching feature file as the recipe.
The app is a single Go binary that serves one web dashboard (embedded `web/static/index.html`) at
`http://127.0.0.1:<port>/` — there is no CLI, no desktop UI and no second surface.

## Baseline preconditions

- Work from the repo root `D:\AI\CloudflareDDNS\cf-ddns-sidecar`.
- Start a fresh isolated instance: `python .dsh/skills/verify-cf-ddns-sidecar/scripts/launch.py`.
  It builds the binary with `-X main.version=verify`, gives the run its own loopback port, data
  dir (`data/config.json`, `data/ddns.env`, `data/dashboard-password`, `data/app.log`) and backup
  dir, and writes `.dsh/verify-runs/<run-id>/run.json` with `url`, `password`, `pid`, paths.
- Require `python .dsh/skills/verify-cf-ddns-sidecar/scripts/doctor.py --run <run-id>` to print
  `DOCTOR: OK` before driving.
- Never drive an instance that was not started by this verification run (check `run.json`).
- The login password is the one in `run.json` (read from the run's `data/dashboard-password`).
- Defaults of a fresh run: no AdGuard address, no domains, no DDNS credentials, no last speed
  result, `interval_minutes=60`, `top_n=5`, `bandwidth_candidates=100`, IPv4 source mode
  `builtin`, IPv6 source mode `off`, hosts source empty, `hosts_sync_minutes=0`.

## Driving conventions

- Start every recipe from the baseline state unless its preconditions say otherwise.
- Let `run.json` supply `url` and `password`; never hard-code a port or the generated password.
- Browser work is Playwright for Python (`python` 3.12, browsers under
  `D:\tools\caches\playwright`). Use `.dsh/skills/verify-cf-ddns-sidecar/scripts/pwdrive.py`
  (`open_dashboard`, `goto`, `save_all`, `get_json`) and the stable handles in `SKILL.md`.
- Prefer real UI actions for the proof (fills, clicks, reload). Use `/api/*` reads only to
  record the resulting state; writing settings through the API instead of the page is not UI proof.
- The page keeps the session token in `localStorage.cfddns_token` and also sends a cookie; a
  `page.reload()` inside the same browser context stays signed in.
- After a mutation, verify the persisted result from a second view: reload the page and re-read
  the control, and/or read `data/config.json` / `data/ddns.env` on disk.
- Treat every command as literal. Keep quoted names and flags unchanged.
- Do not delete proof artifacts during cleanup; `scripts/stop.py` removes only the run dir.

## Proof and skip reporting

- Capture the action and the resulting state, not only the final screen.
- UI proof includes a screenshot with the dashboard identity visible (brand / page title) plus
  the observed control values (or API read-back of the same state).
- Mutation proof includes a read-only second view of the stored value (reload, or `config.json`).
- Record the feature ID and entry point used with every artifact.
- External systems are production boundaries: a local `scripts/fake_adguard.py` may stand in for
  AdGuard Home, but never point verification at the user's real AdGuard, real DNS records or real
  provider credentials. A journey that needs a boundary the run does not have reports the missing
  precondition; it is not evidence that the feature works.
- Report an unreachable path with the attempted command and the unmet precondition.
- Do not report a skipped entry point as verified through a different path.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the user-visible behavior.
It then uses exactly four H2 sections in this order.

1. `Sub-features` lists short IDs with one line for each behavior.
2. `How to get to it (user POV)` lists every user entry point.
3. `Driving it with Playwright` starts with `Preconditions:` and uses labeled bullets that pair
   each user action with the exact selector/command and observable result.
4. `Gotchas` lists traps that can waste or invalidate a verification run.

Keep implementation details out of the map. Name only user paths, stable handles, required state,
commands, and observable proof.

## Features

- [Login and password](./login-and-password.md) covers signing in, the wrong-password error, signing out, and changing the dashboard password.
- [Speed settings, runs and history](./speedtest.md) covers saving 测速设置, 立即测速, IPv6 探测, and the 历史测速 page. The reference journey proves `speed-settings-save`.
- [Domains to accelerate](./domains.md) covers 检测 / 添加 / 包含子域 / 删除 / 全部删除 on 要加速的域名.
- [AdGuard Home rewrites](./adguard.md) covers the connection info, the rewrite preview (读取重写), and the GitHub hosts source (including its own 同步间隔).
- [DDNS record updates](./ddns.md) covers 域名解析 settings, saving credentials, 测试密钥, and 立即更新一次.
- [Backup and restore](./backup.md) covers 导出配置文件 and 从文件恢复.
- [Run logs drawer](./logs.md) covers the 运行日志 drawer: view, 复制全部, 清除.
