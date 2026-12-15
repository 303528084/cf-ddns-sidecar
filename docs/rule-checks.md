# P1 规则检查清单（供开发实现）

日期：2026-12-15
基线：`357fd0c`
对应规则：`docs/rules.md`
盘点依据：`docs/rule-audit-2026-12-15.md`

这份清单只描述怎么检查，不要求在 P0 改 CI。P1 的目标是先以 `--warn` 跑通、校准误报，再决定哪些改成失败。

## 1. 落地分工

| 落点 | 放什么 | 不做什么 |
|---|---|---|
| `scripts/check_rules.py` | 跨文件、跨目录的静态检查：go.mod、import、Dockerfile、git 属性、workflow 文本、UI 计数、接口字符串 | 不替代 `go test`，不在脚本里解析复杂 Go AST |
| `scripts/test_fpk_template.py` | 临时复制 `fpk/template`，调用 `build_fpk.py` 的 `validate_wizards` / `validate_entry`；检查版本号格式 | 不调用 `fnpack`，不生成 fpk |
| `go test` | 依赖 Go 包图或路由注册的检查：Dockerfile COPY、`/api/*` 白名单、`.env.example` 键名 | 不把浏览器检查塞进 Go 测试 |
| CI workflow | 调用上面三类检查；release 相关文本检查可放在脚本里 | 不在 YAML 里堆业务判断 |
| 人工/浏览器 | 对比度、六宽度、键盘、主题、Release 清理、图标几何 | 不为了自动化引入 npm/Playwright |

建议脚本接口：

```bash
python3 scripts/check_rules.py --all
python3 scripts/check_rules.py --only CK-09,CK-15
python3 scripts/check_rules.py --all --warn   # 只报告，退出码 0
```

约定：`--warn` 时只打印 `WARN`；不加 `--warn` 时，`FAIL` 返回 1，`WARN` 不阻断。脚本只依赖 Python 标准库。

## 2. 22 项检查

| 编号 | 覆盖规则 | 检查方式 | 误报风险 | 落点 | 实现备注 |
|---|---|---|---|---|---|
| CK-01 | M-07（A-08） | 检查 `go.mod` 有 `go 1.22`、没有 `require`；`go list -m all` 只输出本模块 | 低。未来引入工具链依赖要同步改规则 | `scripts/check_rules.py` + CI | 解析 `go.mod` 文本，不依赖 `go` 命令也能做基本检查；`go list -m all` 需要 Go 环境 |
| CK-02 | M-03（A-03） | 用 `go list -f '{{join .Imports "\n"}}' ./engine` 或 `go/parser` 读直接 import；不得出现 `ddns`、`dns`、`config`、`web` | 低。只看直接依赖，避免 transitive 误报 | `scripts/check_rules.py` + CI | 建议按目录做允许列表，不按完整 import path 硬编码 |
| CK-03 | M-04（A-04） | `ddns` 无本仓库内部 import；`dns` 只允许 `config` 类型依赖；`ddns`、`dns` 中不得出现 `os.WriteFile`、`os.Create`、`os.OpenFile` | 低。未来加磁盘缓存会命中，需要人工确认 | `scripts/check_rules.py` + CI | 文件写入用三个名字分别 grep；`dns -> config` 单独列一行说明是已接受依赖 |
| CK-04 | M-02（A-02） | 在 `web/*.go` 里找 `hmac.New`、`sha1.Sum`、`base64.StdEncoding`、`Signature`；对 `web/server.go` 的会话签名做白名单；新增签名必须出现在 `ddns/signers.go` | 中。密码/会话也会用 HMAC，必须按文件/函数白名单 | `scripts/check_rules.py`，warn；人工复核 | 建议先输出命中位置，不做自动失败；P2 再收紧 |
| CK-05 | M-35（R-03） | `Dockerfile` 必须包含 `pip install` 且包含 `brotli` | 低 | `scripts/check_rules.py` + CI | 同时检查 `third_party/cfnb/main.py` 存在 |
| CK-06 | M-25（R-14） | `Dockerfile` 的 `HEALTHCHECK` 段必须包含 `CFDDNS_PORT`，不得出现 `127.0.0.1:8080/api/health` | 低 | `scripts/check_rules.py` + CI | 用文本截取 `HEALTHCHECK` 到 `ENTRYPOINT` 之间 |
| CK-07 | M-31（R-19） | `git ls-files --eol` 不得出现 `i/crlf` 或 `i/mixed`；`git ls-files -s fpk/template/cmd` 必须全是 `100755` | 低。Windows 检出可能临时干扰，CI 用 Linux | `scripts/check_rules.py` + CI | 只在 CI 的 Linux 环境跑；本地可 `--warn` |
| CK-08 | M-32（R-20） | `git ls-files` 不得命中 `.env`、`config.json`、`config.yaml`、`ddns.env`、`dashboard-password`、`*.fpk`、`dist-fpk/`、`fnpack*`；`.dockerignore` 覆盖同类条目 | 低。`.env.example` 要显式排除 | `scripts/check_rules.py` + CI | 用精确文件名和 glob，不用宽泛的 `*env*` |
| CK-09 | M-29（U-02） | 提取 `web/server.go` 的 `mux.HandleFunc("/api/...")` 得到 24 个路径，与白名单逐项比较；再提取前端 `api('...')`、`fetch('...')`，确认是白名单子集 | 中。注释/测试里的 `/api/` 字符串会误命中 | 建议做 Go 测试，随 `go test` 跑 | 白名单放测试文件常量；新增端点必须同时改白名单 |
| CK-10 | M-08（U-01、U-08） | 仓库无 `package.json`、`package-lock.json`、`node_modules`；`index.html` 无外链 `script` / `link` / `@import`；不出现 `vue`、`react`、`alpine`、`htmx` 框架引用 | 低。变量名里出现 `react` 会误报，按标签/导入匹配 | `scripts/check_rules.py` + CI | 外链检查用标签匹配，不用全文 grep `http` |
| CK-11 | S-14（U-09、U-25、U-26、U-35、U-38） | `:has(`、`@layer`、`@container` 必须为空；检查 `@media (max-width: 1080/900/700/480px)` 存在；检查 `--sp-1..10`、圆角、层级变量存在 | 中。新增合法媒体查询要更新白名单；CSS 可能压缩成一行 | `scripts/check_rules.py`，warn；稳定后失败 | 先做“存在性”检查，不做“值必须等于多少” |
| CK-12 | M-14、M-16、M-17（U-30、U-36、U-37、U-40、U-43、U-46、U-48） | 检查 `min-height:44`、`table-layout:fixed`、`tabular-nums`、`scope="col"`、`colspan`、`aria-current`、`aria-label`、`role="status / alert"`；统计 `label for` 与输入数量的覆盖率；`tabindex` 不得为正数 | 高。HTML 由 JS 拼接，正则容易漏；覆盖率只能报告 | `scripts/check_rules.py`，仅报告；S8 后再定阈值 | 先输出“缺 label 的输入 id 列表”，不要直接失败 |
| CK-13 | M-09（U-03、U-05、U-16） | 从基线 `index.html` 提取页面 ID、`onclick` 函数名、`PAGE_META` 键、被 JS 引用的 `id`/`class`/`data-*`，存快照 JSON；每次比较新增/删除 | 中。合法新增 ID 要更新快照；删除必须人工确认 | `scripts/check_rules.py` + 快照文件 | 快照放 `scripts/ui-identifiers.json`；每次变更在 PR 里看 diff |
| CK-14 | M-13（U-12、X-11） | 统计令牌块外 `prefers-color-scheme` 数量（基线 5 处），只允许下降；检查 `:root` 和 dark 块的关键令牌都存在 | 中。令牌块边界用正则可能识别错 | `scripts/check_rules.py`，warn | 建议用 HTML 解析器取 `<style>`，再按 `:root{` 配对 |
| CK-15 | M-21、M-22、S-13（U-27、X-09、X-12） | 维护基线计数：`!important` 1、内联 style 21、`font-size:11.5px` 20、`font-weight:700` 1、`var(--font)` 1、令牌块外十六进制 83；规则是“不得增加”，不是“当前为 0” | 高。计数口径变化会产生假失败；必须把口径写进脚本注释 | `scripts/check_rules.py`，warn → 分阶段收紧 | S0/S1 结束后再把目标改成 0；字号下限待拍板，先不要卡 11.5 |
| CK-16 | M-22（U-55） | `git diff` 新增行不得出现 `!important`（`.hidden` 除外）和 `style="`（动态宽度、`display:none` 白名单） | 中。模板字符串里的动态宽度需白名单 | CI diff 检查 | 用 `git diff -U0` 只看新增行，避免被存量卡住 |
| CK-17 | M-27（R-12） | 解析 `release.yml`：`platforms` 含 `linux/amd64,linux/arm64`；`files` 只匹配 `dist-fpk/*.fpk` | 低。YAML 缩进变化会误判，用简单文本匹配 | `scripts/check_rules.py` + CI | 不引入 YAML 第三方库 |
| CK-18 | M-30（R-21、R-23） | 临时复制 `fpk/template`，调用 `build_fpk.validate_wizards` 与 `validate_entry`；检查 `DOCKERHUB_REPO` 必填、产物唯一 | 低。需要 `fnpack` 的步骤不要放进快速校验 | `scripts/test_fpk_template.py` + CI | 用 `tempfile` + `shutil.copytree`；导入 `scripts/build_fpk` 前确认没有顶层副作用 |
| CK-19 | M-30（R-22） | `re.fullmatch(r'\d+\.\d+\.\d+', FPK_VERSION)`；`release.yml` 解析出的 `version` 也要过同一正则 | 低 | `scripts/build_fpk.py` + CI | P0 已在 release workflow 加 shell 校验；P1 再把同一规则放进 Python 测试 |
| CK-20 | S-05、S-06（C-04、C-05） | grep `TODO`、`FIXME`、`console.log`、`dataManager`、`handleUltimate`、`smart[A-Z]`；排除测试里的说明性字符串 | 中。`smart` 开头的正常变量可能误报；只保留明确词表 | `scripts/check_rules.py` + CI | 先只查 `console.log` 和 `TODO/FIXME`，命名词表后加 |
| CK-21 | M-05（R-26） | 提取 `.env.example` 的 `KEY=` 与 `config/ddns.go` 的凭据键集合，做差集 | 低。注释行要跳过 | `scripts/check_rules.py` | 也可以做成 `config/env_keys_test.go`，更稳 |
| CK-22 | M-31、S-21（R-27、R-28） | `fpk/template/cmd/*` 的代码行不得出现 `/vol[0-9]`；每个脚本必须有 `fail()` 或等价日志兜底 | 中。注释里出现 `/vol` 是允许的，必须只扫非注释行 | `scripts/check_rules.py`，warn | 先查 `/vol`，日志兜底先人工 |

## 3. 基线计数

这些数字来自 `357fd0c` 的 `web/static/index.html`，供 CK-12、CK-13、CK-15 使用。S0/S1 开始后需要更新一次基线。

| 项 | 基线值 | 对应检查 |
|---|---:|---|
| `!important` | 1（`.hidden`） | CK-15、CK-16 |
| 内联 `style` | 21 | CK-15、CK-16 |
| `font-size:11.5px` | 20 | CK-15 |
| `font-weight:700` | 1（517 行） | CK-15 |
| `var(--font)` | 1（407 行） | CK-15 |
| 令牌块外十六进制颜色 | 83（本次脚本口径） | CK-15 |
| 组件内 `prefers-color-scheme` | 5（167、272、288、478、627 行） | CK-14 |
| 输入控件 | 29 | CK-12 |
| `label for` | 3 | CK-12 |
| `aria-label` | 2 | CK-12 |

## 4. 建议实现顺序

1. **先做低误报的**：CK-01、CK-02、CK-03、CK-05、CK-06、CK-07、CK-08、CK-17、CK-19、CK-21。这些基本能一次跑准。
2. **再做需要快照/白名单的**：CK-09、CK-10、CK-13、CK-18。先把白名单和快照落下来，再谈失败。
3. **最后做启发式的**：CK-04、CK-11、CK-12、CK-14、CK-15、CK-16、CK-20、CK-22。先 `--warn` 观察 1–2 个 PR。
4. **浏览器/人工项不进脚本**：对比度、六宽度、键盘、主题、Release 清理、图标几何，继续用 `docs/rule-audit-2026-12-15.md` §5 的人工清单。

## 5. CI 接线草案（P1 再改）

```yaml
      - name: 规则检查
        run: python3 scripts/check_rules.py --all

      - name: fpk 模板校验
        run: python3 scripts/test_fpk_template.py
```

建议先加 `continue-on-error: true` 或 `--warn`，观察一轮日志再改成阻断。不要在同一 PR 里既加脚本又打开全部硬门禁。

## 6. 验收标准

- 本地 `python3 scripts/check_rules.py --all --warn` 能列出全部命中位置，不抛异常。
- 不带 `--warn` 时，低误报项（第 4 节第 1 组）返回 0；启发式项只输出 `WARN`。
- `scripts/test_fpk_template.py` 能在没有 `fnpack` 的环境跑通。
- CI 日志能看出是哪条 CK 失败，而不是只给一个总退出码。
- 新增 `/api/*` 端点、Go 包、fpk 向导字段时，对应检查会提醒更新白名单/快照，而不是静默通过。
