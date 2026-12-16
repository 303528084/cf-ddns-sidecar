# AdGuard Home rewrites

The AdGuard Home page stores the AdGuard address and account, shows which DNS rewrite entries the app has written (看看现在写了哪几条), and can sync a GitHub hosts list into the rewrite table (GitHub hosts 源).

## Sub-features

- `adguard-config` saves address / user / password and reports the saved state (password left blank keeps the stored one).
- `adguard-rewrites-view` lists the current rewrite entries with what the app keeps, what it will change, and what it will not touch.
- `adguard-sync-note` reports whether adding/deleting a domain actually reached AdGuard.
- `adguard-host-source` stores hosts-list URLs and turns on syncing them into AdGuard (打开即同步一次).

## How to get to it (user POV)

- Choose `AdGuard Home` in the left navigation (`page-adguard`).
- Fill 地址 / 用户名 / 密码 and click `保存全部设置` in the header.
- Click `看看现在写了哪几条` to open the rewrite preview (`#rw-box`, `#rw-list`).
- Under `GitHub hosts 源`, fill `hosts 列表链接` and turn on `启用（打开即同步一次，之后跟着每轮测速）`.

## Driving it with Playwright

Preconditions:

- `scripts/doctor.py --run <run-id>` prints `DOCTOR: OK`.
- A reachable AdGuard Home HTTP API (or a local stand-in). For the stand-in, start `python .dsh/skills/verify-cf-ddns-sidecar/scripts/fake_adguard.py --port <port> --state <run-dir>/fake-adguard.json` as a separate process you own and remember its pid; it prints `{"url": "http://127.0.0.1:<port>"}`. Use that URL as the AdGuard 地址, user `admin`, any password. Never point this feature at the user's real AdGuard.
- Domains only appear in the preview when they exist in the list and a best IP exists; a fresh run has neither.

- **Save connection info.** On `page-adguard` fill `#ag-url`, `#ag-user`, `#ag-pass`, click 保存全部设置 (`pwdrive.save_all(page)` → `已保存`). Reload and check `#ag-url`/`#ag-user` stayed and `#ag-pass` is cleared with placeholder `已保存，留空不修改`. `config.json` has `adguard.url` and `adguard.username` (the UI API `/api/config` exposes them as `adguard_url` / `adguard_user` and only `has_adguard_password`); saving again with a blank password keeps `has_adguard_password: true`.
- **View rewrites.** Click `button:has-text("看看现在写了哪几条")`. `#rw-box` loses class `hidden` and `#rw-list` fills with one entry per rewrite (green = kept, yellow = will be changed, grey = not managed). With no domains and no best IP the list shows the fake's existing entries (or an empty state). Without an AdGuard address the request fails with `还没填 AdGuard 地址` and the UI reports it in the page.
- **Write through a domain.** Add a domain (see `domains.md`) after a best IP exists (needs a finished speed test): the toast / note after adding reads `已写入 AdGuard：N 条` (or `已保存；写 AdGuard 失败（…）`). Read `GET http://127.0.0.1:<fake-port>/state` from the stand-in and confirm the `domain|answer` lines; then delete the domain and confirm they disappear.
- **Hosts source.** Fill `#hs-src` with a URL that returns a hosts list (must be reachable; host entries like `0.0.0.0 bad.example` are skipped), click 保存全部设置, then tick `#hs-enabled`. The page calls `/api/switch` immediately: a toast/message reports what was pulled, and `#hs-state` shows `上次同步：…，已写进 AdGuard N 条` after a reload. Turning the box off again removes those entries at once.
- **Proof.** Screenshot the AdGuard page with the saved connection and the open preview; record `#rw-list` text, the fake's `/state` (or the provider's confirmed state), the toast texts, and the relevant state: `config.json` `adguard.url`, `adguard.username`, `hosts_enabled`, `hosts_source`, `hosts_entries`, and `/api/config` `hosts_entry_count` / `hosts_synced_at`.

## Gotchas

- The preview and sync only talk to AdGuard when `#ag-url` is set. "已保存；还没填 AdGuard 地址…" after adding a domain is honest, not a success of the AdGuard sync.
- The AdGuard client retries failed requests 3 times; point it at a stand-in that answers `/control/rewrite/list` (GET), `/control/rewrite/add` and `/control/rewrite/delete` (POST JSON `{domain, answer, enabled}`), otherwise saves appear to hang for several seconds.
- Saving the page with a blank `#ag-pass` keeps the old password; an empty field is not "clear password".
- `hosts 列表链接` must be a direct list URL; a project homepage returns HTML and is rejected/ignored with a note in the log.
- The rewrite table is shared: the app treats every record under a managed domain as its own and will delete records it did not create. Never run this against an AdGuard the user relies on.
- Turning `hosts_enabled` on calls AdGuard immediately and stores the pulled entries; do this only with the stand-in running.
