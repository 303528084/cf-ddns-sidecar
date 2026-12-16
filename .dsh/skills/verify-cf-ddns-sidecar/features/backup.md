# Backup and restore

备份与恢复 exports the whole configuration (including credentials) as a JSON file and restores from one. Restoring overwrites settings from the file, ignores settings absent from older files (reporting them as kept), and leaves the dashboard password untouched.

## Sub-features

- `export-config` generates the JSON backup and exposes it as a download plus a manual-copy textarea.
- `import-config` replaces the saved settings from an uploaded backup file and reports restored / kept / warning lists.

## How to get to it (user POV)

- Choose `备份与恢复` in the left navigation (`page-backup`).
- Click `导出配置文件`; the browser downloads `cf-ddns-sidecar-<stamp>.json`, and `#export-manual` appears with the JSON in `#export-text`.
- Click `从文件恢复…`, pick a `.json` file, confirm the browser dialog; the result renders in `#import-result`.

## Driving it with Playwright

Preconditions:

- `scripts/doctor.py --run <run-id>` prints `DOCTOR: OK`.
- Some setting exists that you can change to tell the backup apart (e.g. save interval `30` on 测速设置 first).

- **Export.** On `page-backup` click `button:has-text("导出配置文件")`. Use `with page.expect_download() as d: ...` so the download is captured to a file (or read `#export-text` after the call, which is always filled). `#export-manual` loses class `hidden`; `#export-text` parses as JSON with config fields and no plaintext password of the dashboard. Record the file name and size, and copy the file next to the evidence.
- **Change then restore.** Save a different interval (e.g. `0`), then on `page-backup` register a `page.on("dialog", lambda d: d.accept())` handler and call `page.set_input_files("#import-file", "<path to exported json>")`. `#import-result` becomes visible and starts `已按文件恢复 N 项设置`; `config.json` now has interval `30` again.
- **Confirm in UI.** Reload, open 测速设置: `#sp-interval` shows `30` (the backed-up value). `#import-result` is hidden after the reload.
- **Login password untouched.** After import, the current password from `run.json` still logs in (the backup carries no dashboard password).
- **Proof.** Screenshot `#export-manual` and the `#import-result` box; record the backup file path, restored/kept lists from the response, the settings before/after (interval), and the `/api/config` values after reload.

## Gotchas

- `#import-file` is a hidden file input (`display:none`); `set_input_files` works, but clicking `从文件恢复…` without an editor dialog handler just opens the OS picker. Don't rely on the file chooser; set the file directly for automation (that is the same change event the picker triggers).
- Import asks for confirmation with a browser `confirm()` before uploading; without an accepted dialog the request never happens.
- A missing/old backup field keeps the current value and is listed under `kept` — check the box, not only the toast.
- Exported JSON contains secrets from `ddns.env` in plaintext; keep the evidence copy local (the evidence dir is gitignored) and never attach real credentials.
- Restoring from a backup with domains re-runs the Cloudflare domain check for those domains; offline they are kept with `kept`/warning instead of failing the import.
