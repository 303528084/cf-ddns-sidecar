# DDNS record updates

The 域名解析（DDNS）page configures pushing the best IP into a self-owned domain's A/AAAA records at Cloudflare, 阿里云, DNSPod or 华为云: provider, 优选域名, credentials, 记录类型, 同步几条 IP, 最低下载速度, TTL. 测试密钥 checks credentials read-only; 立即更新一次 performs the write immediately.

## Sub-features

- `ddns-settings-save` persists provider, domain, record type, IP count, TTL and minimum speed into `config.json` (and provider/domain into `ddns.env`).
- `ddns-credentials-save` stores provider secrets into `ddns.env` and never echoes them back (`/api/credentials` reports presence only).
- `ddns-check` (测试密钥) validates credentials/zone for the configured record families and reports current answers, without writing.
- `ddns-update` (立即更新一次) writes the current best IPs and reports per-family results.

## How to get to it (user POV)

- Choose `域名解析 DDNS` in the left navigation (`page-ddns`).
- Fill 服务商 / 优选域名 / credentials / 记录类型 / 同步几条 IP / 最低下载速度 / TTL and click `保存全部设置`.
- Click `测试密钥` (`button[onclick="checkDDNS()"]`) or `立即更新一次` (`button[onclick="pushDDNS()"]`); results render in `#dd-result`.

## Driving it with Playwright

Preconditions:

- `scripts/doctor.py --run <run-id>` prints `DOCTOR: OK`.
- No provider credentials are set in the baseline run; `测试密钥` / `立即更新一次` immediately report the missing configuration, which is a valid check of the guard path.
- Never use real provider credentials or a real zone for verification. `ddns-check` and `ddns-update` call public provider APIs (`api.cloudflare.com`, `alidns`, `dnspod`, `huaweicloud`); with no fake/endpoint override available in the app, only the configuration and missing-credential paths are locally verifiable.

- **Save provider settings without keys.** Set `#dd-provider` to `cloudflare`, fill `#dd-domain` with `cf.example.com`, set `#dd-record-type` to `A+AAAA`, `#dd-count` `2`, `#dd-ttl` `600`, `#dd-min-speed` `1.5`, click 保存全部设置. Toast `已保存`. Reload: values are back; the `config.json` `ddns` block has `provider`, `domain`, `record_type`, `ip_count`, `ttl`, `min_speed_mbps`; `ddns.env` has `CFDDNS_PROVIDER` / `CFDDNS_DOMAIN`.
- **Validation guard.** Set `#dd-ttl` to `30` and save: the toast shows `保存失败：TTL 请填 0（用各服务商默认）或 60 到 86400 之间的秒数…`; the stored value is unchanged. Same for `#dd-count` above 20 and `#dd-min-speed` above 1000.
- **Credentials save.** With provider `cloudflare` select, `#cred-fields` renders inputs with `data-cred` attributes (`CF_API_TOKEN`, `CF_ZONE_ID`). Fill them with dummy values, save, reload: the inputs are empty again and placeholders indicate a stored secret (`renderProvider` shows stored state); `ddns.env` contains the dummy values. (Clean up by deleting the run's data dir; never put real keys there.)
- **测试密钥 without config.** Click `button[onclick="checkDDNS()"]`: `#dd-result` shows the missing-configuration error from the backend (no network call), and no credential is sent anywhere.
- **立即更新一次 asks first (1.8).** Clicking `button[onclick="pushDDNS()"]` opens a browser `confirm()` (`现在就把当前最优 IP 写进域名解析？…这会在服务商那边真的改动记录，不是只读。`); register `page.on("dialog", lambda d: d.accept())` (or `d.dismiss()` for the cancel path) before clicking, otherwise the click hangs. After accepting without credentials, `#dd-result` shows the missing-configuration error instead of a write result.
- **测试密钥 / 更新 with keys (not locally provable).** With credentials saved they call the live provider API. This repo has no endpoint override for providers; without a sandboxed zone or injected fake, record the journey as blocked on the provider boundary rather than claiming success.
- **Proof.** Screenshot the saved settings and the `#dd-result` message; record the toast, the `/api/config` ddns fields, `config.json` `ddns` block, and the presence (not value) of each credential in `ddns.env`.

## Gotchas

- `测试密钥` and `立即更新一次` use the **saved** settings; unsaved form edits are ignored until 保存全部设置.
- `立即更新一次` opens a confirm dialog in 1.8; without an accepted dialog the request never runs. The cancel path changes nothing.
- `立即更新一次` uses the last successful speed result; a fresh run has none, so even with credentials it would report nothing to write.
- `ddns.env` is rewritten by 保存全部设置 with provider/domain/interval keys; keys you put in `ddns.env` for providers other than the selected one are preserved by the file updater.
- `ddns_enabled` / `ddns_provider` etc. are only honoured for the scheduler when 启用 is ticked (`#dd-enabled`), but saving credentials/values does not need it.
- Record type `A+AAAA` deletes the other family's records too when switching to a single family; never run the update path against a domain you don't own.
- The DDNS page's warning box says out loud that a sync aligns the record count (deletes other same-name records) — verification must not "test" this against a live zone.
