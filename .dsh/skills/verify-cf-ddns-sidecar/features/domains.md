# Domains to accelerate

The 要加速的域名 page keeps the list of sites whose DNS answers should point at the best Cloudflare IP. A user types a domain, runs 检测 (it must resolve to a Cloudflare edge), then 添加; each row can toggle 含子域/仅本域 or be deleted, and 全部删除 clears the list. Changes apply immediately (no 保存 needed) and try to sync AdGuard at once.

## Sub-features

- `domain-check` runs 检测 on a typed domain and reports 可以添加 / 没验成，但可以照样添加 / 不能添加.
- `domain-add` adds the domain to the list and persists it in `config.json`.
- `domain-wildcard-toggle` switches a row between 仅本域 and 含子域.
- `domain-delete` removes one row; `domain-clear` removes all rows.

## How to get to it (user POV)

- Choose `要加速的域名` in the left navigation (`page-domains`).
- Type in the `例如 openai.com` field, click `检测`, then `添加`.
- Tick `同时匹配所有子域名` before adding, or click the `仅本域` / `含子域` chip on a row to toggle it.
- Click the ✕ on a row to delete it, or `全部删除` to clear the list.

## Driving it with Playwright

Preconditions:

- `scripts/doctor.py --run <run-id>` prints `DOCTOR: OK`.
- `domain-check` / `domain-add` need outbound DNS (and possibly HTTPS HEAD): the app resolves the domain and asks whether it is behind Cloudflare. Without network the check falls back to `unknown`, which still allows adding with a warning.
- No AdGuard address is configured in the baseline run, so adding a domain ends with a note that AdGuard is not configured yet — that is expected and still proves storage.

- **Detect — Cloudflare domain.** Fill `#dom-input` with a Cloudflare-proxied site (e.g. `openai.com`), click `#dom-check`. `#dom-msg` shows `正在检查 …` then a conclusion; when `passed`, it reads `可以添加：…` and `#dom-add` becomes enabled.
- **Detect — not Cloudflare.** Fill a non-Cloudflare host (e.g. `example.com` if it resolves to a non-CF IP), click `#dom-check`. `#dom-msg` reads `不能添加：…` with the resolved IPs, and `#dom-add` stays disabled.
- **Add.** With the check passed, click `#dom-add`. `#dom-msg` reads `已添加 <domain>。` plus a note like `已保存；还没填 AdGuard 地址，填好后才会写进去`; `#dom-input` is cleared; `#dom-list` shows a `.dom-item` with the domain; `config.json` now lists it under `domains`.
- **No check, no add.** Type a domain into `#dom-input` and click `#dom-add` without clicking 检测: the button is disabled. If the input changes after a check, `#dom-add` is disabled again (`domChanged()`).
- **Wildcard.** Tick `#dom-wild` before adding, or click the row's `.wchip` button. The chip text toggles between `含子域` (class `on`) and `仅本域`; `config.json` keeps `domain_meta` with the flag, and 概览 status `domains` does not change.
- **Delete.** Click the row's `.del` button. A confirm dialog appears (`从列表里删掉 <domain>？…`); accept it (`page.on("dialog", lambda d: d.accept())` before clicking). The row disappears from `#dom-list` and the domain leaves `config.json`.
- **Clear all.** With at least one row, `#dom-clear` is visible; click it and accept the confirm; `#dom-list` is empty and `domains` in `config.json` is `[]`.
- **Proof.** Screenshot `#dom-msg` with the check conclusion, `#dom-list` after adding, and the row chip state; record the check response, the list before/after, and the `config.json` domains/domain_meta.

## Gotchas

- `检测` runs in the backend; when offline the result is `unknown` (`没验成，但可以照样添加`), not a pass and not a failure. Say which one you saw.
- The add button is disabled until a check has been made for the exact current input; any edit resets it.
- Deleting and clearing ask for confirmation via the browser `confirm()` dialog. Register the dialog handler before the click, otherwise the click waits forever.
- Adding without any speed result and without AdGuard configured is still a success for this feature: the note only says AdGuard was not written.
- If an AdGuard address is configured and reachable, add/delete also rewrites AdGuard entries; verify that effect in `adguard.md`, not here.
- Domain input is normalized (lowercased, protocol stripped); assert the normalized form.
