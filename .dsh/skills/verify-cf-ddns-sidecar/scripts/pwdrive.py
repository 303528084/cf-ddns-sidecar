"""Playwright helpers for driving the cf-ddns-sidecar dashboard.

Use from a journey script after putting this directory on sys.path:

    import pwdrive
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        browser, ctx, page = pwdrive.open_dashboard(p, run["url"], run["password"])
        pwdrive.goto(page, "page-speed")
        toast = pwdrive.save_all(page)
        browser.close()

The selectors are the stable handles listed in SKILL.md.
"""
from __future__ import annotations

DEFAULT_VIEWPORT = {"width": 1440, "height": 1000}


def open_dashboard(p, base_url: str, password: str, viewport=None):
    """Open the login page, sign in, and return (browser, context, page) once the app has loaded."""
    browser = p.chromium.launch(headless=True)
    ctx = browser.new_context(viewport=viewport or DEFAULT_VIEWPORT)
    page = ctx.new_page()
    page.goto(base_url.rstrip("/") + "/", wait_until="domcontentloaded")
    page.wait_for_selector("#login:not(.hidden)", timeout=10000)
    page.fill("#pw", password)
    page.click("#login-go")
    page.wait_for_selector("#app:not(.hidden)", timeout=10000)
    page.wait_for_function(
        "() => { const el = document.getElementById('ver'); return !!el && el.textContent.trim() !== ''; }",
        timeout=10000,
    )
    return browser, ctx, page


def goto(page, page_id: str) -> None:
    """Open a dashboard page by its section id: page-overview|domains|adguard|ddns|speed|history|backup|password."""
    page.click(f'nav.nav a[data-page="{page_id}"]')
    page.wait_for_selector(f"#{page_id}.on", timeout=5000)


def clear_toast(page) -> None:
    """Drop any toast still on screen so the next wait cannot match a stale one."""
    page.evaluate(
        "() => { const t = document.getElementById('toast'); if (t) { t.textContent = ''; t.classList.remove('show'); } }"
    )


def save_all(page, timeout: int = 15000) -> str:
    """Click 保存全部设置 and return the toast text once it reports a save result."""
    clear_toast(page)
    page.click('button[onclick="saveAll()"]')
    page.wait_for_function(
        "() => { const t = document.getElementById('toast');"
        " return !!t && t.classList.contains('show') && (t.textContent.includes('已保存')"
        " || t.textContent.includes('保存失败') || t.textContent.includes('密钥保存失败')); }",
        timeout=timeout,
    )
    return page.inner_text("#toast").strip()


def api_token(page) -> str:
    """The session token the page keeps in localStorage (key cfddns_token)."""
    return page.evaluate("() => { try { return localStorage.getItem('cfddns_token') || ''; } catch (e) { return ''; } }")


def get_json(page, path: str, **fetch_opts):
    """Read an /api path from the page origin with the page's bearer token (for evidence)."""
    tok = api_token(page)
    return page.evaluate(
        """async ([path, tok, opts]) => {
            const res = await fetch(path, Object.assign({ headers: tok ? { Authorization: 'Bearer ' + tok } : {} }, opts || {}));
            const text = await res.text();
            try { return { status: res.status, body: JSON.parse(text) }; } catch (e) { return { status: res.status, text }; }
        }""",
        [path, tok, fetch_opts],
    )
