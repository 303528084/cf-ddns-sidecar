# Run logs drawer

Every page has a 运行日志 drawer at the bottom. It shows the app's live log (newest line first), can copy the whole log, and can clear it after a confirmation; clearing wipes the in-memory lines and the run's `data/app.log` (+ rotated history).

## Sub-features

- `logs-open` opens and closes the drawer from its header button or the header bar.
- `logs-view` shows the live log lines, newest first; after a restart the drawer shows the tail of the saved log.
- `logs-copy` (复制全部) copies the shown lines in display order.
- `logs-clear` (清除) asks for confirmation, calls `POST /api/logs/clear`, empties the view and the files on disk.

## How to get to it (user POV)

- Click the `运行日志` header at the bottom of the page (button `#drawer-toggle`, or the header bar outside the buttons).
- Click `复制全部` (`#btn-copy-log`) or `清除` (`#btn-clear-log`) inside the drawer header.

## Driving it with Playwright

Preconditions:

- `scripts/doctor.py --run <run-id>` prints `DOCTOR: OK` and you are signed in (`pwdrive.open_dashboard`).
- The login overlay and the round-detail modal are closed (`#drawer` is `inert` while either is open).
- `data/app.log` in the run dir is disposable; never clear logs of a real installation.

- **Open.** `page.click("#drawer-toggle")`. `#drawer` loses class `collapsed`, `#drawer-toggle` gets `aria-expanded="true"`, and `#logs` is visible. Clicking it again collapses the drawer (`aria-expanded="false"`).
- **View.** Read `#logs` text: it contains the recent log lines, newest first (after a fresh launch this is the saved startup log; `暂无日志` only when nothing has been logged). `/api/status` → `logs` is the same array.
- **Copy.** Click `#btn-copy-log`: a toast reports `已复制 N 行（顺序与显示一致）` (or, if the clipboard is blocked, `复制失败，请直接拖选后按 Ctrl+C`). Clipboard access is best-effort under headless Chromium; treat toast + non-empty `#logs` as the observation, not the system clipboard.
- **Clear.** Registers a dialog handler (`page.on("dialog", lambda d: d.accept())`), click `#btn-clear-log`: the confirm text starts `清除运行日志？`; after accepting, the toast `日志已清除` appears, `#logs` reads `暂无日志`, and `data/app.log` has been emptied (the rotated `app.log.1`, if any, is gone too). `/api/status` then returns an empty `logs` list.
- **Stays cleared.** Reload the page (or wait for the 3 s `/api/status` poll): the drawer still shows `暂无日志`.
- **Proof.** Screenshot the open drawer with lines; record the toast text, the `#logs` text before and after clearing, `data/app.log` size before/after, and `/api/status` `logs` length.

## Gotchas

- 清除 is destructive and asks for a browser `confirm()`; register the dialog handler before clicking or the click hangs.
- While the login overlay is up or the round-detail modal (`#round-modal.on`) is open, `#drawer` has `inert` set: keyboard focus and clicks do nothing until it is closed.
- The list is newest-first; when asserting order, compare with `/api/status` `logs` (chronological) reversed.
- The drawer updates from the 3 s `/api/status` poll; wait for text or reload rather than sleeping a fixed short time.
- Clearing removes `data/app.log` history for this run; it is not restorable, and the `app.log` hint text in the drawer says where the file lives.
