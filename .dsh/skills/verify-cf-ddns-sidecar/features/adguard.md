# AdGuard Home rewrites

The AdGuard Home page stores the AdGuard address and account, shows the current DNS rewrite table annotated with what the app keeps / will change / will not touch (读取重写), and can sync a GitHub hosts list into the rewrite table (GitHub hosts 源) on its own schedule (同步间隔).

## Sub-features

- `adguard-config` saves address / user / password and reports the saved state (password left blank keeps the stored one).
- `adguard-rewrites-view` lists the current rewrite entries with what the app keeps (`保留`), what it will change (`会被改掉` / `会清掉`), and what it will not touch (`不归这个程序管`), with counts in `#rw-count`.
- `adguard-sync-note` reports whether adding/deleting a domain actually reached AdGuard.
- `adguard-host-source` stores hosts-list URLs and turns on syncing them into AdGuard (打开即同步一次).
- `adguard-host-schedule` sets 同步间隔（分钟） (`#hs-interval`): 0 = follow each speed-test round; >0 = an independent timer that only syncs hosts.

## How to get to it (user POV)

- Choose `AdGuard Home` in the left navigation (`page-adguard`).
- Fill 地址 / 用户名 / 密码 and click `保存全部设置` in the header.
- Click `读取重写` to load the rewrite preview (`#rw-box`, `#rw-list`, counts `#rw-count`); `收起 / 展开` (`#rw-toggle`) hides it again once loaded.
- Under `GitHub hosts 源`, fill `hosts 列表链接`, optionally `同步间隔（分钟）`, and turn on `启用（打开即同步一次，之后按下面的间隔同步）`.

## Driving it with Playwright

Preconditions:

- `scripts/doctor.py --run <run-id>` prints `DOCTOR: OK`.
- A reachable AdGuard Home HTTP API (or a local stand-in). For the stand-in, start `python .dsh/skills/verify-cf-ddns-sidecar/scripts/fake_adguard.py --port <port> --state <run-dir>/fake-adguard.json` as a separate process you own and remember its pid; it prints `{"url": "http://127.0.0.1:<port>"}`. Use that URL as the AdGuard 地址, user `admin`, any password. Never point this feature at the user's real AdGuard.
- Domains only appear in the preview when they exist in the list and a best IP exists; a fresh run has neither.

- **Save connection info.** On `page-adguard` fill `#ag-url`, `#ag-user`, `#ag-pass`, click 保存全部设置 (`pwdrive.save_all(page)` → `已保存`). Reload and check `#ag-url`/`#ag-user` stayed and `#ag-pass` is cleared with placeholder `已保存，留空不修改`. `config.json` has `adguard.url` and `adguard.username` (the UI API `/api/config` exposes them as `adguard_url` / `adguard_user` and only `has_adguard_password`); saving again with a blank password keeps `has_adguard_password: true`.
- **View rewrites.** Click `button:has-text("读取重写")`. The list first shows a skeleton, then `#rw-list` fills with one `.rw-item` per rewrite (`.mark` = `保留` / `会被改掉` / `会清掉` / `不归这个程序管`; `.i` shows the answer, adding `· 已停用` for disabled entries) and `#rw-count` reads `保留 N · 将改 M · 不归本程序 K`. `#rw-toggle` becomes a visible `收起 / 展开` link. An empty table shows `.rw-empty` (`重写表现在是空的。…`); without an AdGuard address the list shows `读不到：还没填 AdGuard 地址` with a `重试` link. `#rw-box` is visible by default in 1.8 — only the toggle hides it after loading.
- **Write through a domain.** Add a domain (see `domains.md`) after a best IP exists (needs a finished speed test): the toast / note after adding reads `已写入 AdGuard：N 条` (or `已保存；写 AdGuard 失败（…）`). Read `GET http://127.0.0.1:<fake-port>/state` from the stand-in and confirm the `domain|answer` lines; then delete the domain and confirm they disappear.
- **Hosts source.** Fill `#hs-src` with a URL that returns a hosts list (must be reachable; host entries like `0.0.0.0 bad.example` are skipped), click 保存全部设置, then tick `#hs-enabled`. The page calls `/api/switch` immediately: a toast reports what was pulled, and after a reload `#hs-state` shows `上次同步：…，已写进 AdGuard N 条；跟着每轮测速同步。` (or `…；每 <n> 分钟单独同步一次，下次 <time>。`). Turning the box off again removes those entries at once.
- **Hosts schedule.** Fill `#hs-interval` with `1440`, click 保存全部设置, reload: the input reads `1440` and `config.json` has `hosts_sync_minutes: 1440` (0 = follow speed tests, max 43200). With `>0` the independent timer only syncs hosts and the speed round no longer pulls the list; `#hs-state` and `/api/status` (`hosts_next_run_at`, `hosts_next_run_in_sec`) show the next sync time.
- **Proof.** Screenshot the AdGuard page with the saved connection and the loaded preview; record `#rw-list` / `#rw-count` text, the fake's `/state` (or the provider's confirmed state), the toast texts, and the relevant state: `config.json` `adguard.url`, `adguard.username`, `hosts_enabled`, `hosts_source`, `hosts_sync_minutes`, `hosts_entries`; `/api/config` `hosts_entry_count` / `hosts_synced_at` / `hosts_sync_minutes`; `/api/status` `hosts_next_run_at` / `hosts_next_run_in_sec`.

## Gotchas

- The preview and sync only talk to AdGuard when `#ag-url` is set. "已保存；还没填 AdGuard 地址…" after adding a domain is honest, not a success of the AdGuard sync.
- The AdGuard client retries failed requests 3 times; point it at a stand-in that answers `/control/rewrite/list` (GET), `/control/rewrite/add` and `/control/rewrite/delete` (POST JSON `{domain, answer, enabled}`), otherwise saves appear to hang for several seconds.
- Saving the page with a blank `#ag-pass` keeps the old password; an empty field is not "clear password".
- `hosts 列表链接` must be a direct list URL; a project homepage returns HTML and is rejected/ignored with a note in the log.
- The rewrite table is shared: the app treats every record under a managed domain as its own and will delete records it did not create. Never run this against an AdGuard the user relies on.
- Turning `hosts_enabled` on calls AdGuard immediately and stores the pulled entries; do this only with the stand-in running.
- `同步间隔` > 0 switches hosts syncing to an independent timer that only syncs hosts (no speed test needed); 0 keeps the old "pull with every speed round" behaviour.
- Fetching a real hosts URL needs outbound network; offline, the fetch fails, the note goes to the log, and the switch stays on with no entries written.
