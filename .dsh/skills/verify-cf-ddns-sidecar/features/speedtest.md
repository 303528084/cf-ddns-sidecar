# Speed settings, runs and history

测速设置 controls how often a speed test runs, how many candidates are kept and where candidates come from; the header 保存全部设置 persists those values into the data dir. 立即测速 on 概览 runs the engine now, IPv6 探测 tests v6 nodes, and 历史测速 lists the last 20 rounds with per-round detail.

## Sub-features

- `speed-settings-save` edits 自动测速间隔 / 保留候选 IP 数 / 进入带宽测速的候选数 on 测速设置 and persists them with 保存全部设置.
- `speed-settings-reload` shows the saved values again after a page reload, and the same values are on disk (`config.json`, `ddns.env`).
- `speed-source-modes` switches IPv4 `优选 IP 段` between 内置 / 自定义 / 关闭 (and IPv6 段设置) and enforces the custom-source rule.
- `speed-advanced-overrides` changes an engine option in 高级设置 and keeps it in `engine_overrides`.
- `run-now` runs one speed test from 概览 and renders the resulting node table.
- `v6-probe` runs the IPv6-only probe from 概览; it never writes DNS records.
- `history-list` lists the recent rounds on 历史测速; `history-detail` opens one round's node table.

## How to get to it (user POV)

- Choose `测速设置` in the left navigation (`page-speed`) for interval, candidate counts, IP source modes, and 高级设置.
- Choose `概览` (`page-overview`) and click `立即测速` (`#btn-run`), or `开始探测` (`#btn-v6probe`) in the IPv6 节点 card.
- Choose `历史测速` (`page-history`); click a row of the 最近 20 轮 table to open its detail modal.
- Click `保存全部设置` in the header from any page.

## Driving it with Playwright

Preconditions:

- `scripts/doctor.py --run <run-id>` prints `DOCTOR: OK`.
- A fresh run has `interval_minutes=60`, `top_n=5`, `bandwidth_candidates=100`, IPv4 source mode `builtin`, IPv6 source mode `off`.
- For `run-now` / `v6-probe` only: outbound network. Since 1.8 the default engine is the built-in Go engine (`engine/native.go`; no Python needed) and a round takes ~3–5 s while really downloading ~40–64 MB — run it deliberately. `CFDDNS_SPEED_ENGINE=python` falls back to `third_party/cfnb/main.py` (then `python3` + `aiohttp`/`requests`/`brotli` + `CFDDNS_ENGINE` are needed).

- **Save settings (reference journey).** Run `python .dsh/skills/verify-cf-ddns-sidecar/scripts/drive_speed_settings.py --run <run-id>`. It opens 测速设置, fills `#sp-interval` with `30` and `#sp-topn` with `3`, clicks `button[onclick="saveAll()"]`, waits for the toast `已保存`, reloads, reopens 测速设置 and asserts the two inputs still read `30` / `3`; it also asserts `config.json` has `speed.interval_minutes=30`, `speed.top_n=3` and `ddns.env` has `CFDDNS_INTERVAL_MINUTES=30`. Exit code 0 and `PASS speed-settings-save`.
- **Manual save.** `pwdrive.goto(page, "page-speed")`, wait until `#sp-interval` is non-empty, `page.fill("#sp-interval", "0")`, `pwdrive.save_all(page)` returns `已保存`, then `page.reload()` and re-read the input (`0` = 不自动测速).
- **Interval zero.** Leaving `#sp-interval` at `0` and saving is valid; `config.json` then has `speed.interval_minutes: 0` and 概览 下次测速 shows no scheduled run.
- **Candidate count guard.** `#sp-topn` below 1 is ignored by the backend (`top_n` keeps its old value); use a value ≥ 1.
- **Source mode — custom requires sources.** Select `#sp-src-mode` = `custom` with empty `#sp-sources`, click `保存全部设置`: the API answers 400 and the toast shows `保存失败：` plus the message about 自定义 having no source. The saved value stays unchanged.
- **Source mode — valid custom.** Fill `#sp-sources` with one CIDR per line (e.g. `104.16.0.0/13`) and save; `config.json` shows `speed.source_mode: "custom"` and `speed.extra_sources: ["104.16.0.0/13"]`. Setting `off` saves `speed.source_mode: "off"`. IPv6 source mode is top-level `ipv6_source_mode` with links in `ipv6_probe_url`.
- **Advanced option.** On 测速设置, 高级设置 renders controls from `#adv-panel` (generated from the backend schema; `#adv-count` shows how many are modified); toggle one switch, click 保存全部设置, reload and confirm it stayed; `config.json` then contains `speed.engine_overrides` with the key you changed. On `7c0cd84` a plain save with untouched advanced settings leaves `speed.engine_overrides` absent/empty (verified in the reference journey; the earlier country-list ordering quirk is gone). `全部恢复默认` clears the overrides.
- **Run now.** On 概览 click `#btn-run`. While running `#s-state` is not `空闲` and `#btn-run-label` changes; when it finishes, `#ip-list` has rows (or `#s-err` explains the failure) and `#s-time` is set. Reload the page: 概览 still shows the last result.
- **IPv6 probe.** On 概览 click `#btn-v6probe`; `#v6probe-note` changes and `#v6probe-list` fills with v6 nodes. Nothing is written to AdGuard or DDNS.
- **History.** Open 历史测速: `#hist-list` has one row per completed round (empty state `还没有历史记录` after a fresh start). Click a row: `#round-modal` opens (`#rm-title` has the round time) and shows the node table. If no round has finished in this run, the precondition is the missing network / no run, not a broken page.
- **Proof.** Screenshots of 测速设置 before/after (see the reference journey's `1-speed-before.png` … `4-after-reload.png`) and `evidence.json` with UI values, API read-back, and on-disk values.

## Gotchas

- The toast disappears about 2 seconds after it appears. Screenshot it quickly or rely on `evidence.json`; `pwdrive.save_all` clears a stale toast before clicking so it cannot match the previous one.
- The header 保存全部设置 posts every visible setting. Edit only the field you intend to test in that run, and expect `ddns.env` to be rewritten with `CFDDNS_INTERVAL_MINUTES` too.
- 保存全部设置 does not submit domains (domains are managed by the 要加速的域名 page).
- 立即测速 and 开始探测 use the built-in Go engine (`engine/native.go`) by default; they need outbound network and really download ~40–64 MB per round. Only with `CFDDNS_SPEED_ENGINE=python` do they copy `third_party/cfnb/main.py` and spawn `python3` (this box lacks `aiohttp`/`requests`/`brotli`, so that fallback errors into `#s-err` and the 运行日志 drawer). Do not report a failed engine start as a speed-test result.
- The default interval is 60 minutes. A long-lived verification run would start a real speed test by itself; keep runs short or set interval `0`.
- `#sp-src-mode` / `#sp-v6-mode` change the hint text through `renderSourceMode()`; after changing a select programmatically the hint may not refresh, in normal Playwright use `page.select_option` which fires the change event.
- On `7c0cd84` a plain save writes no `speed.engine_overrides`; the old `BLOCKED_COUNTRIES` default-order write is gone. If you see an override after a plain save, that is new — record it as a finding instead of ignoring it.
