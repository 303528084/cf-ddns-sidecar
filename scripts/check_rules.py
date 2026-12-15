#!/usr/bin/env python3
"""docs/rules.md 的静态检查（对应 docs/rule-checks.md 的 CK-01 ~ CK-22，纯标准库）。

用法：
  python3 scripts/check_rules.py                # 默认 --warn：只报告，始终退出 0
  python3 scripts/check_rules.py --strict       # 低误报项（FAIL）出现时退出 1
  python3 scripts/check_rules.py --only CK-09,CK-15
  python3 scripts/check_rules.py --list
  python3 scripts/check_rules.py --update-snapshot   # CK-13 基线快照重新生成
  python3 scripts/check_rules.py --base origin/main   # CK-16 拿哪次提交做 diff

分级：
  FAIL  低误报项，--strict 下挡住合并。
  WARN  启发式项（CK-04、11、12、13、14、15、16、20、22），只提示，不参与退出码。
  INFO  只报告的统计（CK-12），没有通过/失败的含义。
所以默认的 --warn 跑出来永远是 0，先看一两轮误报再决定打开哪些。

CK-15 的计数口径（换口径就会假失败，改动前先看这里）：
  !important       全文出现次数，基线 1（.hidden）。
  内联 style         `style="` 出现次数，基线 21。
  font-size:11.5px  全文出现次数，基线 20；字号下限还没拍板，只记不动。
  font-weight:700   全文出现次数，基线 1。
  var(--font)       全文出现次数，基线 1；--font 根本没定义，是存量 bug。
  令牌块外十六进制   这里取的是 `<style>` 内的十六进制颜色总数（基线 83），
                    不是“排除 :root 之后”的数量（那样是 59，ui-spec 的 59 就是这个口径）。
                    两个数一起打印，规则只对 83 做“不得增加”，因为它覆盖了组件里
                    新写的硬编码色，也不受令牌改名影响。品牌 SVG 的 4 处固定蓝在
                    `<style>` 外，不计入——规则本来就允许它们不跟令牌走。
"""
import argparse
import contextlib
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INDEX = ROOT / "web" / "static" / "index.html"
SNAPSHOT = ROOT / "scripts" / "ui-identifiers.json"
MODULE = "github.com/303528084/cf-ddns-sidecar"

# 附录 C 的接口白名单。新增 /api/* 端点时必须改这里，检查会当场报“多出来的路径”。
API_WHITELIST = {
    "/api/adguard/rewrites",
    "/api/candidates",
    "/api/config",
    "/api/config/export",
    "/api/config/import",
    "/api/credentials",
    "/api/ddns/check",
    "/api/ddns/update",
    "/api/domains",
    "/api/domains/check",
    "/api/domains/wildcard",
    "/api/health",
    "/api/history",
    "/api/ipv6",
    "/api/ipv6/candidates",
    "/api/ipv6/probe",
    "/api/ipv6/probe/result",
    "/api/login",
    "/api/logout",
    "/api/logs/clear",
    "/api/password",
    "/api/run",
    "/api/status",
    "/api/switch",
}

# CK-15 的基线计数，来自 357fd0c 的 index.html。
BASELINE_COUNTS = {
    "!important": 1,
    "内联 style": 21,
    "font-size:11.5px": 20,
    "font-weight:700": 1,
    "var(--font)": 1,
    "style 内十六进制": 83,
}

# M-21/M-22 允许的例外：.hidden、动态宽度、隐藏文件选择框。
HEURISTIC = {
    "CK-04", "CK-11", "CK-12", "CK-13", "CK-14",
    "CK-15", "CK-16", "CK-20", "CK-22",
}

_text_cache = {}


def read_text(path):
    p = Path(path)
    if p not in _text_cache:
        _text_cache[p] = p.read_text(encoding="utf-8")
    return _text_cache[p]


def rel(path):
    try:
        return str(Path(path).relative_to(ROOT))
    except ValueError:
        return str(path)


def git(*args):
    """跑一条 git 命令，失败返回 None（脚本在无 .git 的目录里也要能跑完）。"""
    try:
        p = subprocess.run(["git", *args], cwd=str(ROOT),
                           capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return p.stdout if p.returncode == 0 else None


def tracked_files():
    out = git("ls-files", "-z")
    if out is None:
        return []
    return [f for f in out.split("\0") if f]


def go_imports(path):
    """返回 [(行号, import 路径)]，只认 import 块和单行 import。

    不引 go/parser：这里只需要“这行 import 了什么”，正则够用，也避免脚本依赖 Go 环境。
    """
    out = []
    in_block = False
    for no, line in enumerate(read_text(path).splitlines(), 1):
        s = line.strip()
        if in_block:
            if s.startswith(")"):
                in_block = False
                continue
            m = re.match(r'^(?:[A-Za-z_.]\w*\s+)?"([^"]+)"', s)
            if m:
                out.append((no, m.group(1)))
            continue
        if re.match(r"^import\s*\($", s):
            in_block = True
            continue
        m = re.match(r'^import\s+(?:[A-Za-z_.]\w*\s+)?"([^"]+)"', s)
        if m:
            out.append((no, m.group(1)))
    return out


class Check:
    def __init__(self, code, title, level="fail"):
        self.code = code
        self.title = title
        self.level = level          # fail / warn / info
        self.lines = []             # 命中的位置，一条一行
        self.notes = []             # 统计说明，PASS 时也打印

    def hit(self, msg):
        self.lines.append(msg)

    def note(self, msg):
        self.notes.append(msg)

    @property
    def status(self):
        if self.level == "info":
            return "INFO"
        if self.lines:
            return "WARN" if self.level == "warn" else "FAIL"
        return "PASS"


# ---------------- CK-01 ----------------

def ck01(c):
    mod = read_text(ROOT / "go.mod").splitlines()
    if not any(l.strip() == "go 1.22" for l in mod):
        c.hit("go.mod: 没有 `go 1.22` 指令")
    for no, line in enumerate(mod, 1):
        if re.match(r"^\s*require\b", line):
            c.hit(f"go.mod:{no}: 出现 require（{line.strip()}），纯标准库约束被破坏")
    gosum = ROOT / "go.sum"
    if not gosum.exists():
        c.hit("go.sum 不存在（规则写的是“为空”，删掉也算偏离）")
    elif gosum.stat().st_size:
        c.hit(f"go.sum: {gosum.stat().st_size} 字节，应为空")

    # go list -m all 需要 Go 环境；没有就跳过，go.mod 文本已经能判主要问题。
    if shutil.which("go"):
        try:
            p = subprocess.run(["go", "list", "-m", "all"], cwd=str(ROOT),
                               capture_output=True, text=True, timeout=60)
            mods = [l.strip() for l in p.stdout.splitlines() if l.strip()]
            extra = [m for m in mods if m != "github.com/303528084/cf-ddns-sidecar"]
            for m in extra:
                c.hit(f"go list -m all: 多出模块 {m}")
        except (OSError, subprocess.SubprocessError) as e:
            c.note(f"跳过 go list -m all：{e}")
    else:
        c.note("跳过 go list -m all：本机没有 go")


# ---------------- CK-02 ----------------

def ck02(c):
    forbidden = {"ddns", "dns", "config", "web"}
    for path in sorted((ROOT / "engine").glob("*.go")):
        for no, imp in go_imports(path):
            if not imp.startswith(MODULE + "/"):
                continue
            pkg = imp[len(MODULE) + 1:]
            if pkg in forbidden:
                c.hit(f"{rel(path)}:{no}: import {pkg}，engine 不该依赖它")
    c.note("只看直接 import，测试文件也扫（测试把自己包进来不算违规）")


# ---------------- CK-03 ----------------

def ck03(c):
    writes = re.compile(r"\bos\.(WriteFile|Create|OpenFile)\b")
    for pkg in ("ddns", "dns"):
        for path in sorted((ROOT / pkg).glob("*.go")):
            for no, imp in go_imports(path):
                if not imp.startswith(MODULE + "/"):
                    continue
                inner = imp[len(MODULE) + 1:]
                if pkg == "ddns":
                    c.hit(f"{rel(path)}:{no}: ddns 出现本仓库内部 import {inner}")
                elif inner != "config":
                    c.hit(f"{rel(path)}:{no}: dns 只允许依赖 config 类型，实际 import {inner}")
            for no, line in enumerate(read_text(path).splitlines(), 1):
                if line.lstrip().startswith("//"):
                    continue
                m = writes.search(line)
                if m:
                    c.hit(f"{rel(path)}:{no}: {m.group(0)}，{pkg} 包不写文件")
    c.note("dns -> config 是已接受的依赖（AdguardInstance 类型），单独记录不判违规")


# ---------------- CK-04 ----------------

SIGN_WHITELIST = {
    ("web/server.go", "hmac.New"),          # 会话令牌签名，只用于登录态
    ("web/sources.go", "base64.StdEncoding"),  # 解优选源里的 base64 正文，与签名无关
}


def ck04(c):
    pat = re.compile(r"\bhmac\.New\b|\bsha1\.Sum\b|\bbase64\.StdEncoding\b|\bSignature\b")
    for path in sorted((ROOT / "web").glob("*.go")):
        if path.name.endswith("_test.go"):
            continue
        for no, line in enumerate(read_text(path).splitlines(), 1):
            code = line.split("//")[0]
            for m in pat.finditer(code):
                token = m.group(0)
                if (rel(path), token) in SIGN_WHITELIST:
                    continue
                c.hit(f"{rel(path)}:{no}: {token}（确认不是服务商签名，签名应落在 ddns/signers.go）")


# ---------------- CK-05 ----------------

def ck05(c):
    dock = read_text(ROOT / "Dockerfile")
    if not re.search(r"pip install[^\n]*brotli", dock):
        c.hit("Dockerfile: 没有 `pip install ... brotli`，Python 引擎会解析出 0 节点")
    if not (ROOT / "third_party" / "cfnb" / "main.py").exists():
        c.hit("third_party/cfnb/main.py 不存在，但镜像仍在 COPY 它")
    if "COPY third_party/cfnb/main.py" not in dock:
        c.hit("Dockerfile: 没有 COPY third_party/cfnb/main.py，回退引擎不会进镜像")


# ---------------- CK-06 ----------------

def ck06(c):
    dock = read_text(ROOT / "Dockerfile")
    m = re.search(r"^HEALTHCHECK\b.*?(?=^ENTRYPOINT)", dock, re.S | re.M)
    if not m:
        c.hit("Dockerfile: 找不到 HEALTHCHECK 到 ENTRYPOINT 之间的段落")
        return
    seg = m.group(0)
    if "CFDDNS_PORT" not in seg:
        c.hit("Dockerfile HEALTHCHECK: 没有读 CFDDNS_PORT，端口写死了")
    if "127.0.0.1:8080" in seg:
        c.hit("Dockerfile HEALTHCHECK: 出现 127.0.0.1:8080 固定端口")


# ---------------- CK-07 ----------------

def ck07(c):
    eol = git("ls-files", "--eol")
    if eol is None:
        c.note("跳过：当前目录不是 git 工作区")
        return
    bad = [l for l in eol.splitlines() if "i/crlf" in l or "i/mixed" in l]
    for line in bad:
        parts = line.split("\t")
        c.hit(f"{parts[-1]}: 索引里不是 LF（{parts[0]}）")
    modes = git("ls-files", "-s", "fpk/template/cmd")
    if modes is None:
        c.hit("fpk/template/cmd 没有可查的索引条目")
        return
    for line in modes.splitlines():
        mode, _, rest = line.partition(" ")
        name = rest.split("\t")[-1]
        if mode != "100755":
            c.hit(f"{name}: 模式是 {mode}，fpk/template/cmd/* 必须是 100755")


# ---------------- CK-08 ----------------

SECRET_NAMES = re.compile(
    r"^(\.env|config\.json|config\.yaml|ddns\.env|dashboard-password)$"
)
DOCKERIGNORE_REQUIRED = [
    ".env", "config.json", "config.yaml", "ddns.env", "dashboard-password",
    "dist-fpk/", "*.fpk", "fnpack*", "data/", "backup/",
]


def ck08(c):
    for f in tracked_files():
        base = f.rsplit("/", 1)[-1]
        if SECRET_NAMES.match(base) and base != ".env.example":
            c.hit(f"{f}: 敏感文件名不该进 git")
        elif base.endswith(".fpk") or f.startswith("dist-fpk/") or base.startswith("fnpack"):
            c.hit(f"{f}: 打包产物/工具不该进 git")
    di = ROOT / ".dockerignore"
    if not di.exists():
        c.hit(".dockerignore 不存在，构建上下文没有任何过滤")
        return
    entries = {l.strip().lstrip("/") for l in read_text(di).splitlines()
               if l.strip() and not l.strip().startswith("#")}
    missing = [e for e in DOCKERIGNORE_REQUIRED if e not in entries]
    if missing:
        c.hit(".dockerignore 缺条目: " + ", ".join(missing)
              + "（compose 把 ./data、./backup 挂在构建上下文里）")


# ---------------- CK-09 ----------------

def ck09(c):
    src = read_text(ROOT / "web" / "server.go")
    routes = set(re.findall(r'HandleFunc\("(/api/[^"]*)"', src))
    if len(routes) != 24:
        c.hit(f"web/server.go: 解析到 {len(routes)} 个 /api 路由，白名单是 24 个")
    for p in sorted(routes - API_WHITELIST):
        c.hit(f"web/server.go: 新端点 {p} 不在白名单，冻结接口需要评审后更新脚本")
    for p in sorted(API_WHITELIST - routes):
        c.hit(f"web/server.go: 白名单里的 {p} 已不存在")

    html = read_text(INDEX)
    calls = {p.split("?")[0] for p in re.findall(
        r'\b(?:api|fetch)\(\s*["\'](/api/[^"\']*)["\']', html)}
    for p in sorted(calls - API_WHITELIST):
        c.hit(f"web/static/index.html: 前端调用了白名单外的 {p}")
    c.note(f"前端实际调用 {len(calls)} 个接口，后端注册 {len(routes)} 个")


# ---------------- CK-10 ----------------

def ck10(c):
    for name in ("package.json", "package-lock.json", "node_modules", "yarn.lock", "pnpm-lock.yaml"):
        if (ROOT / name).exists():
            c.hit(f"{name}: 前端单文件约束不允许存在构建链文件")
    html = read_text(INDEX)
    for tag in re.findall(r"<script\b[^>]*>", html, re.I):
        if re.search(r'\ssrc\s*=', tag, re.I):
            c.hit(f"index.html: 外链脚本 {tag.strip()}")
    for tag in re.findall(r"<link\b[^>]*>", html, re.I):
        m = re.search(r'href\s*=\s*"([^"]*)"', tag, re.I)
        if m and re.match(r"(https?:)?//", m.group(1)):
            c.hit(f"index.html: 外链样式/图标 {m.group(1)}")
    if "@import" in html:
        c.hit("index.html: 出现 @import，等于引入外部样式依赖")
    for pat in (r"\bnew\s+Vue\b", r"\bnew\s+React\b", r"\bAlpine\.", r"\bhtmx\."):
        m = re.search(pat, html)
        if m:
            c.hit(f"index.html: 出现框架引用 `{m.group(0)}`")


# ---------------- CK-11 ----------------

def css_of(html):
    m = re.search(r"<style>(.*?)</style>", html, re.S)
    return m.group(1) if m else ""


def ck11(c):
    css = css_of(read_text(INDEX))
    for feat in (":has(", "@layer", "@container"):
        if feat in css:
            c.hit(f"index.html: 出现 {feat}，超出浏览器基线（U-09）")
    widths = {int(w) for w in re.findall(r"@media\s*\(max-width:\s*(\d+)px\)", css)}
    for w in (1080, 900, 700, 480):
        if w not in widths:
            c.hit(f"index.html: 缺 @media (max-width: {w}px)")
    missing = [f"--sp-{n}" for n in range(1, 11)
               if not re.search(r"--sp-%d\s*:" % n, css)]
    if missing:
        c.hit("index.html: 缺间距令牌 " + ", ".join(missing))
    if not re.search(r"--(?:r|radius)[a-z0-9-]*\s*:", css):
        c.hit("index.html: 缺圆角令牌（4/6/8/12/999）")
    if not re.search(r"--z[a-z-]*\s*:", css):
        c.hit("index.html: 缺层级令牌（20/40/60/80/150/200/300）")
    if "prefers-reduced-motion" not in css:
        c.hit("index.html: 没有 prefers-reduced-motion 处理")
    c.note("现有断点: " + (", ".join(str(w) for w in sorted(widths)) or "无"))


# ---------------- CK-12 ----------------

FORM_CONTROL = re.compile(r"<(input|select|textarea)\b[^>]*>", re.I)


def ck12(c):
    html = read_text(INDEX)
    css = css_of(html)
    # (名称, 在 CSS 还是 HTML 里找, 正则)
    markers = [
        ("min-height:44px", css, r"min-height\s*:\s*44px"),
        ("table-layout:fixed", css, r"table-layout\s*:\s*fixed"),
        ("tabular-nums", css, r"tabular-nums"),
        ('scope="col"', html, r'scope="col"'),
        ("colspan", html, r"colspan"),
        ("aria-current", html, r"aria-current"),
        ('role="status|alert"', html, r'role="(?:status|alert)"'),
    ]
    for label, where, pat in markers:
        if not re.search(pat, where):
            c.hit(f"index.html: 缺 {label}")

    tabs = re.findall(r'tabindex="(-?\d+)"', html)
    for t in tabs:
        if int(t) > 0:
            c.hit(f'index.html: 出现正 tabindex="{t}"')

    controls = FORM_CONTROL.finditer(html)
    total = 0
    no_id = []
    unlabeled = []
    labels = set(re.findall(r'<label\b[^>]*\bfor="([^"]+)"', html))
    for m in controls:
        total += 1
        tag = m.group(0)
        idm = re.search(r'\bid="([^"]+)"', tag)
        if not idm:
            no_id.append(m.group(1))
            continue
        cid = idm.group(1)
        if cid in labels:
            continue
        if re.search(r'\baria-label\s*=', tag):
            continue
        unlabeled.append(cid)
    aria = len(re.findall(r'aria-label="', html)) + len(re.findall(r'setAttribute\("aria-label"', html))
    c.note(f"控件 {total} 个，label for {len(labels)} 个，aria-label {aria} 个")
    if no_id:
        c.hit("没有 id 的控件（标签关联必须先有 id）: " + ", ".join(no_id))
    if unlabeled:
        c.hit("缺 label/aria-label 关联的 id: " + ", ".join(unlabeled))


# ---------------- CK-13 ----------------

def ui_identifiers(html):
    pages = sorted(re.findall(r'<section\b[^>]*class="page[^"]*"[^>]*id="([^"]+)"', html)
                   + re.findall(r'<section\b[^>]*id="([^"]+)"[^>]*class="page[^"]*"', html))
    onclick = sorted({m for m in re.findall(r'onclick="([A-Za-z_$][\w$]*)\s*\(', html)})
    meta_m = re.search(r"const PAGE_META = \{(.*?)\n\};", html, re.S)
    page_meta = sorted(re.findall(r'"([^"]+)"\s*:\s*\[', meta_m.group(1))) if meta_m else []
    js_ids = sorted(set(re.findall(r'\$\("([^"]+)"\)', html)))
    selectors = sorted(set(re.findall(r'querySelector(?:All)?\("([^"]+)"\)', html)))
    data_attrs = sorted(set(re.findall(r"dataset\.([A-Za-z0-9]+)", html)))
    return {
        "source": "web/static/index.html",
        "pages": pages,
        "onclick": onclick,
        "page_meta": page_meta,
        "js_ids": js_ids,
        "js_selectors": selectors,
        "data_attrs": data_attrs,
    }


def ck13(c):
    current = ui_identifiers(read_text(INDEX))
    if not SNAPSHOT.exists():
        c.hit(f"{rel(SNAPSHOT)} 不存在，先跑一次 --update-snapshot 建立基线")
        return
    base = json.loads(read_text(SNAPSHOT))
    for key in ("pages", "onclick", "page_meta", "js_ids", "js_selectors", "data_attrs"):
        old = set(base.get(key, []))
        new = set(current.get(key, []))
        for name in sorted(old - new):
            c.hit(f"{key}: 删除了 {name}（页面上已没有，需人工确认）")
        added = sorted(new - old)
        if added:
            c.note(f"{key}: 新增 " + ", ".join(added))


# ---------------- CK-14 ----------------

def ck14(c):
    html = read_text(INDEX)
    css = css_of(html)
    hits = list(re.finditer(r"@media[^{]*prefers-color-scheme[^{]*\{", css))
    component = 0
    for m in hits:
        head = css[m.end():m.end() + 120]
        if not re.match(r"\s*:root\s*\{", head):
            component += 1
    if component > 5:
        c.hit(f"index.html: 令牌块外的 prefers-color-scheme 有 {component} 处，基线 5 处，只允许下降")
    elif component < 5:
        c.note(f"组件内 dark media 已从 5 降到 {component}")

    roots = []
    for m in re.finditer(r":root\s*\{", css):
        depth, j = 1, m.end()
        while j < len(css) and depth:
            if css[j] == "{":
                depth += 1
            elif css[j] == "}":
                depth -= 1
            j += 1
        roots.append(css[m.end():j - 1])
    if not roots:
        c.hit("index.html: 找不到 :root 令牌块")
    keys = ["--bg", "--card", "--text", "--muted", "--line", "--accent", "--ok", "--warn", "--err"]
    for idx, body in enumerate(roots, 1):
        missing = [k for k in keys if not re.search(re.escape(k) + r"\s*:", body)]
        if missing:
            c.hit(f"index.html: 第 {idx} 个 :root 缺令牌 " + ", ".join(missing))


# ---------------- CK-15 ----------------

def count_style_hex(html):
    m = re.search(r"<style>(.*?)</style>", html, re.S)
    return len(re.findall(r"#[0-9a-fA-F]{3,8}\b", m.group(1) if m else ""))


def count_hex_outside_root(html):
    body, i = [], 0
    while True:
        m = re.search(r":root\s*\{", html[i:])
        if not m:
            body.append(html[i:])
            break
        start = i + m.start()
        j = i + m.end()
        depth = 1
        while j < len(html) and depth:
            if html[j] == "{":
                depth += 1
            elif html[j] == "}":
                depth -= 1
            j += 1
        body.append(html[i:start])
        i = j
    return len(re.findall(r"#[0-9a-fA-F]{3,8}\b", "".join(body)))


def ck15(c):
    html = read_text(INDEX)
    current = {
        "!important": len(re.findall(r"!important", html)),
        "内联 style": len(re.findall(r'style="', html)),
        "font-size:11.5px": len(re.findall(r"font-size:\s*11\.5px", html)),
        "font-weight:700": len(re.findall(r"font-weight:\s*700", html)),
        "var(--font)": len(re.findall(r"var\(--font\)", html)),
        "style 内十六进制": count_style_hex(html),
    }
    for key, base in BASELINE_COUNTS.items():
        now = current[key]
        if now > base:
            c.hit(f"index.html: {key} 从基线 {base} 增加到 {now}")
        elif now < base:
            c.note(f"{key}: {base} → {now}，下降后可以下调基线")
    c.note(f"令牌块外十六进制（排除 :root）当前 {count_hex_outside_root(html)} 处，基线 59")


# ---------------- CK-16 ----------------

def ck16(c, base="HEAD"):
    diff = git("diff", "-U0", "--no-color", base)
    if diff is None:
        c.note(f"跳过：拿不到 git diff {base}")
        return
    path = ""
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            path = line[6:]
            continue
        if not line.startswith("+") or line.startswith("+++"):
            continue
        code = line[1:]
        if "!important" in code and ".hidden" not in code:
            c.hit(f"{path}: 新增 !important → {code.strip()[:100]}")
        if 'style="' in code and "width:${" not in code and "display:none" not in code:
            c.hit(f"{path}: 新增内联 style → {code.strip()[:100]}")
    c.note(f"diff 基线：{base}")


# ---------------- CK-17 ----------------

def ck17(c):
    y = read_text(ROOT / ".github" / "workflows" / "release.yml")
    m = re.search(r"^\s*platforms:\s*(\S.*)$", y, re.M)
    if not m:
        c.hit("release.yml: 没有 platforms 行")
    else:
        got = {p.strip() for p in m.group(1).split(",")}
        want = {"linux/amd64", "linux/arm64"}
        if got != want:
            c.hit(f"release.yml: platforms = {m.group(1)}，应为 linux/amd64,linux/arm64")
    fm = re.search(r"^([ \t]*)files:\s*\|\s*\n((?:[ \t]+\S.*\n)+)", y, re.M)
    if not fm:
        c.hit("release.yml: 没有 files: | 段落")
    else:
        # 只取比 files: 缩进更深的行，否则会把同级的 fail_on_unmatched_files 算成附件。
        indent = len(fm.group(1))
        files = [l.strip() for l in fm.group(2).splitlines()
                 if len(l) - len(l.lstrip()) > indent]
        if files != ["dist-fpk/*.fpk"]:
            c.hit(f"release.yml: Release 附件是 {files}，只允许 dist-fpk/*.fpk")


# ---------------- CK-18 ----------------

def ck18(c):
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        import build_fpk
    except Exception as e:  # 导入失败本身就是打包脚本坏了
        c.hit(f"scripts/build_fpk.py 无法导入: {e}")
        return
    src = read_text(ROOT / "scripts" / "build_fpk.py")
    if 'os.environ.get("DOCKERHUB_REPO"' not in src:
        c.hit("build_fpk.py: 没有校验 DOCKERHUB_REPO 必填")
    if "发现多个新增" not in src:
        c.hit("build_fpk.py: 没有“产物必须唯一”的检查")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "template"
        shutil.copytree(ROOT / "fpk" / "template", work)
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                build_fpk.validate_wizards(work)
                build_fpk.validate_entry(work)
        except Exception as e:
            c.hit(f"fpk/template 校验失败: {e}")


# ---------------- CK-19 ----------------

def ck19(c):
    src = read_text(ROOT / "scripts" / "build_fpk.py")
    if "fullmatch" not in src or "\\d+" not in src:
        c.hit("build_fpk.py: FPK_VERSION 没有过 X.Y.Z 正则（目前只靠文档要求，本地打包不拦）")
    y = read_text(ROOT / ".github" / "workflows" / "release.yml")
    if not re.search(r"grep -Eq '\^\[0-9\]\+\\\.\[0-9\]\+\\\.\[0-9\]\+\$'", y):
        c.hit("release.yml: 解析出的 version 没有过 X.Y.Z 正则")


# ---------------- CK-20 ----------------

def ck20(c):
    pat = re.compile(r"console\.log|\bTODO\b|\bFIXME\b|\bdataManager\b|\bhandleUltimate\b|\bsmart[A-Z]")
    skip = {str(ROOT / "scripts" / "check_rules.py")}
    for f in tracked_files():
        if not re.search(r"\.(go|py|sh|html)$", f) and f != "docker-entrypoint.sh":
            continue
        path = ROOT / f
        if str(path) in skip or not path.exists():
            continue
        for no, line in enumerate(read_text(path).splitlines(), 1):
            for m in pat.finditer(line):
                c.hit(f"{f}:{no}: {m.group(0)} → {line.strip()[:80]}")


# ---------------- CK-21 ----------------

def env_keys_from_config():
    src = read_text(ROOT / "config" / "ddns.go")
    keys = set()
    for var in ("RequiredEnvByProvider", "OptionalEnvByProvider"):
        m = re.search(var + r"\s*=\s*map\[string\]\[\]string\{(.*?)\n\}", src, re.S)
        if not m:
            continue
        keys |= set(re.findall(r'"([A-Z][A-Z0-9_]+)"', m.group(1)))
    return keys


def env_keys_from_example():
    keys = set()
    for line in read_text(ROOT / ".env.example").splitlines():
        s = line.strip()
        if s.startswith("#"):
            s = s[1:].strip()
        m = re.match(r"([A-Z][A-Z0-9_]*)=", s)
        if m:
            keys.add(m.group(1))
    return keys


def ck21(c):
    cfg = env_keys_from_config()
    ex = env_keys_from_example()
    if not cfg:
        c.hit("config/ddns.go: 没解析到凭据键集合（抽查 RequiredEnvByProvider 的写法）")
        return
    for k in sorted(cfg - ex):
        c.hit(f".env.example: 缺 {k}（config 里有）")
    for k in sorted(ex - cfg):
        c.hit(f".env.example: 多出 {k}（config 里没有）")
    c.note(f"config 凭据键 {len(cfg)} 个，.env.example 声明 {len(ex)} 个")
    c.note("被注释掉的 `# KEY=` 也算声明，.env.example 用它记录可选键")


# ---------------- CK-22 ----------------

def ck22(c):
    cmd = ROOT / "fpk" / "template" / "cmd"
    if not cmd.is_dir():
        c.hit("fpk/template/cmd 目录不存在")
        return
    for path in sorted(cmd.iterdir()):
        if not path.is_file():
            continue
        text = read_text(path)
        for no, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            if re.search(r"/vol[0-9]", line):
                c.hit(f"{rel(path)}:{no}: 代码行硬编码 /vol 路径")
        if "fail()" not in text and "TRIM_TEMP_LOGFILE" not in text and ">&2" not in text:
            c.hit(f"{rel(path)}: 没有 fail()/TRIM_TEMP_LOGFILE/>&2 兜底，失败时看不出原因")


# ---------------- 调度 ----------------

CHECKS = [
    ("CK-01", "go.mod 保持 go 1.22、无第三方依赖", ck01),
    ("CK-02", "engine 不依赖 ddns/dns/config/web", ck02),
    ("CK-03", "ddns/dns 不写文件、不越界 import", ck03),
    ("CK-04", "web 里没有服务商签名", ck04),
    ("CK-05", "Python 回退镜像装了 brotli", ck05),
    ("CK-06", "健康检查跟随 CFDDNS_PORT", ck06),
    ("CK-07", "索引里全是 LF、cmd 脚本可执行", ck07),
    ("CK-08", "密钥与产物不入库、不进构建上下文", ck08),
    ("CK-09", "/api 路由与前端调用都在白名单内", ck09),
    ("CK-10", "前端单文件、无外链、无框架", ck10),
    ("CK-11", "CSS 特性与断点/令牌存在性", ck11),
    ("CK-12", "表格/表单/ARIA 静态覆盖情况（只报告）", ck12),
    ("CK-13", "页面标识符快照无删除", ck13),
    ("CK-14", "组件内 dark media 不增加、关键令牌齐全", ck14),
    ("CK-15", "UI 存量计数不得增加", ck15),
    ("CK-16", "diff 新增行不含 !important / 内联 style", ck16),
    ("CK-17", "release.yml 平台与附件符合规则", ck17),
    ("CK-18", "fpk 模板能过打包前校验", ck18),
    ("CK-19", "FPK_VERSION 有 X.Y.Z 校验", ck19),
    ("CK-20", "没有调试残留与模板化命名", ck20),
    ("CK-21", ".env.example 与 config 凭据键一致", ck21),
    ("CK-22", "fpk 脚本不硬编码 /vol、失败有日志兜底", ck22),
]


def main():
    ap = argparse.ArgumentParser(description="docs/rules.md 静态检查（默认只报警）")
    ap.add_argument("--all", action="store_true", help="跑全部检查（默认行为）")
    ap.add_argument("--only", default="", help="只跑指定编号，如 CK-09,CK-15")
    ap.add_argument("--warn", action="store_true", help="只报告，退出码 0（默认）")
    ap.add_argument("--strict", action="store_true", help="FAIL 项出现时退出 1")
    ap.add_argument("--base", default="HEAD", help="CK-16 的 diff 基线，默认 HEAD")
    ap.add_argument("--list", action="store_true", help="列出检查项")
    ap.add_argument("--update-snapshot", action="store_true", help="重新生成 CK-13 快照")
    args = ap.parse_args()

    if args.list:
        for code, title, _ in CHECKS:
            print(f"{code}  {title}")
        return 0

    if args.update_snapshot:
        data = ui_identifiers(read_text(INDEX))
        SNAPSHOT.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"已写入 {rel(SNAPSHOT)}")
        return 0

    wanted = {c.strip().upper() for c in args.only.split(",") if c.strip()}
    results = []
    for code, title, fn in CHECKS:
        if wanted and code not in wanted:
            continue
        c = Check(code, title, "warn" if code in HEURISTIC else "fail")
        if code == "CK-12":
            c.level = "info"
        if code == "CK-16":
            fn(c, args.base)
        else:
            fn(c)
        results.append(c)

    counts = {"PASS": 0, "WARN": 0, "FAIL": 0, "INFO": 0}
    for c in results:
        counts[c.status] += 1
        print(f"{c.code} {c.status}  {c.title}")
        for line in c.lines:
            print(f"    - {line}")
        for note in c.notes:
            print(f"    · {note}")

    total = len(results)
    print()
    print(f"共 {total} 项：PASS {counts['PASS']}，WARN {counts['WARN']}，"
          f"FAIL {counts['FAIL']}，INFO {counts['INFO']}")

    failed = [c.code for c in results if c.status == "FAIL"]
    strict = args.strict and not args.warn
    if strict and failed:
        print("--strict: 以下检查未通过 → " + ", ".join(failed))
        return 1
    if failed:
        print("默认 --warn 只报告；加 --strict 后以上 FAIL 会返回 1：" + ", ".join(failed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
