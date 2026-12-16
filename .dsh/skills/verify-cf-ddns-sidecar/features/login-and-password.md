# Login and password

The dashboard is password-protected. A user signs in from the full-screen login form, sees an inline error for a wrong password, signs out from the header, and can change the password on the 登录密码 page; the new password then applies immediately without a restart.

## Sub-features

- `login-submit` signs in with the current password and lands on 概览.
- `login-wrong-password` keeps the user on the login screen and explains the failure under the input.
- `logout` clears the session and returns to the login screen.
- `password-change` replaces the password, keeps the user signed in, and makes the old password unusable for the next login.

## How to get to it (user POV)

- Open `http://127.0.0.1:<port>/` — the login screen with the 管理密码 field and 登录 button.
- Choose `退出登录` in the dashboard header.
- Choose `登录密码` in the left navigation.

## Driving it with Playwright

Preconditions:

- `scripts/doctor.py --run <run-id>` prints `DOCTOR: OK`.
- `run.json` provides `url` and `password` (the value the app generated into `data/dashboard-password`).
- At most one wrong-password attempt in this run (five consecutive failures lock the source IP for 5 minutes).

- **Sign in.** Run `pwdrive.open_dashboard(p, run["url"], run["password"])`. The login overlay gets class `hidden`, `#app` becomes visible, the nav is present, and `#ver` shows `vverify`.
- **Wrong password.** In a new browser context open the URL, fill `#pw` with a value that is not the password, click `#login-go`. `#login-err` becomes non-empty (text like `密码错误，请核对「应用设置」里的登录密码`), `#app` still has class `hidden`, and the input gets class `bad`.
- **Password change.** Go to `登录密码` (`nav.nav a[data-page="page-password"]`), fill `#pw-old` with the current password, `#pw-new` and `#pw-new2` with a new password (at least 8 characters, not a common weak one, e.g. `verify-pass-2026`), click `button[onclick="savePassword()"]`. The toast reads `密码已更新，下次用新密码登录`; the three password inputs are cleared; the dashboard stays signed in.
- **Confirm from a second view.** Sign out (`button[onclick="logout()"]` → `#login:not(.hidden)`), then try the old password on `#pw`: `#login-err` is non-empty. Try the new password: `#app` becomes visible again. `data/dashboard-password` on disk contains the new password.
- **Sign out.** Click `button[onclick="logout()"]`. `#login` is visible and `#app` has class `hidden`. Reload the page (`page.reload()`): the login screen is still shown and `#app` stays hidden.
- **Proof.** Screenshot the login screen, the inline wrong-password error, and the page after the password change; in `evidence.json` record the toast text, the login error text, the old-password failure and the new-password success, plus whether `data/dashboard-password` matches the new password.

## Gotchas

- Each wrong password triggers a 500 ms server delay and a failure count. After five consecutive failures from the same IP the login is locked with HTTP 429 (`密码错误次数过多，请 N 秒后再试`); the lock is held in memory, so relaunching the run clears it.
- The login button text changes to `登录中…` while the request is in flight; wait for `#app:not(.hidden)` or `#login-err`, not for the button label.
- A run started with `DSA_PASSWORD` in the environment ignores `dashboard-password` and rejects password changes with `登录密码由环境变量 DSA_PASSWORD 指定，这里改不了…`. `scripts/launch.py` removes that variable; a manually started process must too.
- Changing the password invalidates all old tokens (the signing key derives from it). The page swaps in the new token by itself, but any separate token you captured earlier stops working.
- Do not change the password inside a shared/long-lived run you still need the original password for; use `run.json` or a fresh run.
