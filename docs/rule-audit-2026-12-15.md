# cf-ddns-sidecar 规则盘点与自动校验方案

日期：2026-12-15
盘点基线：`357fd0c`（`origin/main`，工作区干净；当前检出分支指向同一提交）
盘点方式：只读。未改代码、未改团队知识、未动 `web/static/index.html`。
配套规则：`rules.md`（合并去重后的“必须/建议”规则，共 37 条必须、21 条建议）。

## 0. 结论

1. 去重后共有 **104 条可执行规则**：53 条可自动校验，51 条需人工对照。另有 18 条重复、11 条无效/过时、8 组互相矛盾、6 条判定成本过高，单列在 §6，不重复计数。
2. 现有 CI/发版工作流已经覆盖 5 类硬约束：`gofmt`、`go vet`、`go test -race`、Dockerfile 逐包 COPY、release 只挂 fpk。缺口主要在模块 import 边界、接口冻结、UI 静态约束、fpk 模板校验和权限矩阵。
3. 最大的问题不是“规则太少”，而是同一件事写在四个地方且口径不完全一致：团队知识、ui-spec、README/CI、代码注释。典型冲突是 `11.5px` 字号、主题切换排期、`api()` 能否改动、权限 2770/0777/0644 的表述与 fallback。
4. 建议先做只读静态检查，再做 UI 令牌清理，最后才把 UI 规则设成 CI 硬门禁。UI 的对比度、六宽度、键盘路径不适合在“前端无 npm/无构建链”的约束下硬塞进 CI，保留人工清单更稳。
5. 最需要先改文档、不需要写代码的 4 件事：统一 `11.5px` 与主题切换口径；把 README 的数据目录、ui-spec 的接口数量改成当前事实；决定 `native-engine-image.yml` 是删除还是改成手动触发；把“2770/0640/0600”补成带 fallback 的完整矩阵。

## 1. 范围与基线

### 1.1 规则来源

| 编号 | 来源 | 具体位置 | 说明 |
|---|---|---|---|
| S1 | 团队知识 | 仓库指引、写作规范、代码风格三节 | 以本次任务提供的团队知识为准 |
| S2 | 界面规范 | `/trae/shared/agv2_a5cf8731c78226c80f7f5d1d59bb66a798e49dbc/ui-spec/ui-redesign-spec.md` | v1.0，2026-12-15，基线 `357fd0c` |
| S3 | 仓库文档 | `README.md` | 用户说明里夹带的运行约束 |
| S4 | CI | `.github/workflows/ci.yml`、`release.yml`、`native-engine-image.yml` | 已执行的门禁与发版规则 |
| S5 | 构建与部署 | `Dockerfile`、`docker-entrypoint.sh`、`docker-compose.yml`、`.dockerignore` | 镜像、权限、端口、数据卷 |
| S6 | 打包 | `scripts/build_fpk.py`、`scripts/make_icon.py`、`fpk/template/**` | 飞牛 fpk 的结构与校验 |
| S7 | 仓库属性 | `.gitattributes`、`.gitignore`、`.env.example` | 换行、密钥、变量名 |
| S8 | 代码注释中的成文约束 | `dockerfile_test.go`、`engine/cfnb.go`、`fpk/template/cmd/main` 等 | 以“必须/不能/否则会”写明的约束 |

盘点前仓库没有 `AGENTS.md`、`CONTRIBUTING.md`、`docs/` 目录或独立的规则文件；也没有 `Makefile`。

### 1.2 基线事实

| 项 | 实测值 | 用途 |
|---|---|---|
| Git 基线 | `357fd0c`，`git status` 干净 | 所有行号、计数以此为准 |
| `web/static/index.html` | 3440 行 | ui-spec 写“约 3440 行”，一致 |
| 后端 `/api/*` 路由 | 24 个（`web/server.go:253-288`） | ui-spec 附录 C 也是 24 个 |
| 前端实际调用的接口 | 20 个 | `/api/ipv6`、`/api/ipv6/candidates`、`/api/candidates`、`/api/health` 不由页面调用 |
| `go.mod` | `go 1.22`，无 `require` | 纯标准库约束成立 |
| `font-size` 声明 | 92 处，其中 `11.5px` 20 处 | 用于判断字号规则是否可执行 |
| 令牌块外十六进制颜色 | 本次脚本口径 83 处 | ui-spec 写 59 处，差异来自统计口径；结论不变：仍有硬编码 |
| 内联 `style` | 21 处 | 其中动态宽度、`display:none` 属于规范允许的例外 |
| `!important` | 1 处，`.hidden` | 与规范的唯一例外一致 |
| 组件内 `prefers-color-scheme` | 5 处（第 167、272、288、478、627 行） | 规范要求只在令牌块覆盖 |
| 输入控件 | 29 个；`label for` 3 个；`aria-label` 2 个 | 无障碍规则目前不达标，只能先报告 |
| `TODO` / `console.log` | 0 / 0 | 代码风格规则当前未被违反 |

### 1.3 判定口径

- **可自动校验**：机器能在本地或 CI 给出稳定的是/否，允许有明确白名单。启发式检查标为“可自动”，但会注明误报风险。
- **需人工对照**：需要判断语义、视觉、交互或架构意图，机器只能给线索。
- **重复**：与另一条规则同义，保留一个 canonical 条目。
- **无效或过时**：与当前代码/平台事实不符，或按原文无法执行；在 §6 给出删除、合并或改写理由。

## 2. 规则总览

| 来源 | 条目数 | 可自动校验 | 需人工对照 |
|---|---:|---:|---:|
| 团队知识（仓库指引 14、写作规范 7、代码风格 8） | 29 | 14 | 15 |
| 界面规范 ui-spec（去重后） | 46 | 20 | 26 |
| 仓库文档与配置（去重后） | 29 | 19 | 10 |
| **合计** | **104** | **53** | **51** |

§6 另列：重复 18 条、无效/过时 11 条、矛盾 8 组、判定成本过高 6 条。它们不计入上表，避免同一句话被统计两次。

## 3. 规则清单

以下表格按来源分组，表标题即该行的来源；判断依据列给出具体文件、章节或实测值。重复、无效、矛盾和不可执行的条目统一放在 §6，不在本节重复列出。

### 3.1 团队知识

#### 仓库指引

| 编号 | 规则原文摘要 | 类型 | 判断依据 | 建议动作 |
|---|---|---|---|---|
| A-01 | 单容器同进程完成测速、AdGuard、DDNS、后台；无内置数据库或中间件；状态只落 `/app/data` 的 JSON/env 与自动备份 | 需人工对照 | `docker-compose.yml` 只有 1 个 service；`go.mod` 无第三方依赖；状态文件在 `config/`、`applog/` | 写入草案 M-01；新增外部中间件/独立服务必须评审 |
| A-02 | `web/` 只做 HTTP、鉴权、编排、DDNS 写入工具、日志与界面；不得直接实现服务商签名或底层测速 | 需人工对照 | `web/server.go:245,537` 的 `hmac/sha256` 只用于会话签名；服务商签名在 `ddns/signers.go`；测速在 `engine/` | 评审 + 半自动 grep；草案 M-02 |
| A-03 | `engine/` 只负责测量，不得写 AdGuard 或 DDNS | 可自动校验 | `go list` 显示 `engine` 没有本仓库内部 import | 加 import 边界检查；草案 M-03 |
| A-04 | `ddns/`、`dns/` 只调用外部 API，不持久化配置 | 可自动校验 | `ddns`、`dns` 中没有 `os.WriteFile/os.Create/os.OpenFile`；`ddns` 无内部 import，`dns` 只 import `config` 的类型 | 加 grep + import 检查；`dns -> config` 的类型依赖记录为风险，不判违规 |
| A-05 | `ddns/`、`dns/` 不写 UI 文案 | 需人工对照 | 两个包不生成 HTML/JS；错误字符串由 `web` 决定是否直接展示 | 评审错误文案归属；草案 M-04 |
| A-06 | 新增配置项必须在 `config` 定义，并由 `web` 暴露 | 需人工对照 | 配置字段集中在 `config/config.go`，但字段、JSON tag、`/api/config`、前端输入之间没有自动注册表 | 做成 PR 检查项；草案 M-05 |
| A-07 | 改动 Go 包必须同步 Dockerfile 里的逐包 COPY | 可自动校验 | `dockerfile_test.go:20-57` 已遍历目录并检查 `COPY <pkg>/ <pkg>/` | 保持；草案 M-06 |
| A-08 | Go 1.22，纯标准库，`go.mod` 无 `require` | 可自动校验 | `go.mod` 只有 `module` 与 `go 1.22`；`go.sum` 为空；CI 用 `go-version-file` | 加 `go.mod` 与 `go list -m all` 检查；草案 M-07 |
| A-09 | CI 用 `go test -race ./...` 强校验数据竞争 | 可自动校验 | `.github/workflows/ci.yml:46-48` | 保持；草案 M-28 |
| A-10 | 单容器 host 网络；端口由 `ddns.env` 的 `CFDDNS_PORT` 决定（默认 8080，可热切换）；数据卷 `/app/data`、`/app/backup` | 可自动校验 | `docker-compose.yml` 的 `network_mode: host`；`main.go:257-352`；`docker-entrypoint.sh:23-24` | 静态检查 + 真机冒烟；草案 M-25、M-26 |
| A-11 | 分发为 Docker 多架构镜像与飞牛 `.fpk`；GitHub Release 只挂 `.fpk` | 可自动校验 | `release.yml` 的 `platforms: linux/amd64,linux/arm64` 与 `files: dist-fpk/*.fpk` | workflow grep；草案 M-27 |
| A-12 | 外部依赖固定为 Cloudflare speed、局域网 AdGuard API、四家 DNS OpenAPI、经代理的 GitHub raw 优选源 | 需人工对照 | 代码只走 `net/http`，没有依赖清单文件 | 新增外部域名/服务时评审；草案 S-19 |
| A-13 | 目录权限敏感：2770 setgid / 0640 / 0600 | 可自动校验 | `docker-entrypoint.sh:68-91` 实际是条件矩阵：有 package 组时 2770/0640，无组时 0777/0600，属主改不动时 0644 并告警 | 原文是简化表述，按代码补全后写入草案 M-26；见 §6.1 X-07 |
| A-14 | 前端是 `go:embed` 的单页原生 HTML/CSS/JS，无框架、无构建步骤 | 可自动校验 | `index.html` 3440 行；无 `package.json`；无外链 `script`/`link` | 加静态检查；草案 M-08 |

#### 写作规范

| 编号 | 规则原文摘要 | 类型 | 判断依据 | 建议动作 |
|---|---|---|---|---|
| B-01 | 先给结论和事实，再解释；不写“总的来说”“综上所述”“值得注意的是”“不难发现” | 可自动校验 | README 与 ui-spec 未出现这些词；可维护词表 | 放进文档检查脚本，先 warn；草案 S-01 |
| B-02 | 不用空泛形容词与黑话：强大、优雅、极致、丝滑、赋能、闭环、抓手、打造 | 可自动校验 | README、`index.html` 未命中；ui-spec 未命中 | 同上；草案 S-02 |
| B-03 | 少用三点式排比和连续小标题，句子跟着意思走 | 需人工对照 | 无机械判据 | 评审时抽查；草案 S-01、S-03 |
| B-04 | 每个判断给具体依据：数字、文件、行为、结果；没验证就直说 | 需人工对照 | README/CI 注释大多带日期、行号、实测数字，可作为正例 | 评审；草案 S-03 |
| B-05 | 允许承认没做完、有风险、有取舍，不粉饰 | 需人工对照 | 规范本身要求，无法自动判定 | 评审；草案 S-03 |
| B-06 | 界面文案短、直白、动词开头；不写宣传语，不堆感叹号 | 需人工对照 | 当前页面未见营销词/emoji；按钮长度可 grep 辅助 | 人工 + grep；草案 S-08 |
| B-07 | 不滥用破折号和引号，中文标点正常用 | 需人工对照 | 只能统计频次，不能判语义 | 评审；不单独设规则 |

#### 代码风格

| 编号 | 规则原文摘要 | 类型 | 判断依据 | 建议动作 |
|---|---|---|---|---|
| C-01 | 跟着仓库现有写法走：命名、缩进、注释密度、函数组织；不另起一套“最佳实践” | 需人工对照 | 本仓库注释偏“事故记录 + 原因”，与通用模板不同 | 评审；草案 S-04、S-07 |
| C-02 | 注释只写代码看不出来的原因、坑、边界、兼容性；不复述代码，不加分隔线横幅、emoji、作者签名、“注意：”模板话 | 需人工对照 | 反例：`Dockerfile:1` 的 `# ===== 阶段 1 =====`、`index.html:2249` 的 `// === ... ===`、`config/config.go:565` 的“注意：” | 清理注释或明确存量豁免；草案 S-04；见 §6.2 X-18 |
| C-03 | 不为单处使用拆多层函数/配置项；不加没人用的参数、开关、兼容分支 | 需人工对照 | 无机械判据 | 评审；草案 S-05 |
| C-04 | 命名具体朴素，避免 `dataManager`、`handleUltimate`、`smartXxx` 这类大词 | 可自动校验 | 当前 0 命中 | 正则 warn；草案 S-05 |
| C-05 | 不留无意义防御代码、重复 try/catch、调试 `console.log`、占位 TODO、示例数据 | 可自动校验 | `console.log` 0 处、`TODO/FIXME` 0 处；防御代码需人工 | grep + 人工；草案 S-06 |
| C-06 | 格式自然，不追求每段对齐、每个函数都套完整注释模板 | 需人工对照 | 无机械判据 | 评审；不单独设规则 |
| C-07 | 界面不套通用模板：不用 emoji 图标，不堆大渐变、玻璃拟态、悬浮光效，不写“欢迎回来”“开始你的旅程” | 可自动校验 | 当前 README/index 无 emoji、无营销词；渐变/玻璃需 grep + 人工 | grep 词表 + 视觉；草案 S-12 |
| C-08 | 改动尽量小，能在原结构里改就不重构；清理旧代码先保证行为不变、测试通过 | 需人工对照 | 无机械判据 | diff 评审 + `go test`；草案 S-07 |

### 3.2 界面规范 ui-spec

> 只列去重后的 canonical 条目。原文中被合并的重复项见 §6.3；按原文无法执行或被判定为矛盾的见 §6.1/§6.2。

| 编号 | 规则原文摘要 | 类型 | 判断依据 | 建议动作 |
|---|---|---|---|---|
| U-01 | 只改 `web/static/index.html`；原生单文件、`go:embed`、无框架/npm/构建链、无外链字体/图标/CDN | 可自动校验 | 文件头约束、§1.1、附录 D；实测无 `package.json`、无外链 `script/link` | 加文件存在性与外链检查；草案 M-08 |
| U-02 | 不改 `/api/*` 的路径、方法、请求字段；接口冻结清单 24 个 | 可自动校验 | 附录 C 与 `web/server.go:253-288` 的 24 个路由一致 | 加接口契约快照测试；草案 M-29 |
| U-03 | 保留 8 个页面 ID、现有 `onclick`、`PAGE_META`、`goPage` 调用方式 | 可自动校验 | §2.5、§3.2、§8 S5 | 建立标识符快照；草案 M-09 |
| U-05 | 不重命名 JS 已引用的类名/ID/`data-*` | 可自动校验 | §1.1 | 与 U-03 同一套快照；草案 M-09 |
| U-06 | 不把业务判断（阈值、签名、写入名单）搬到前端 | 需人工对照 | §1.1；grep 只能找可疑分支 | 评审 + 前端 magic number 抽查；草案 M-10 |
| U-08 | 不引入外链字体、图标库、CDN 资源 | 可自动校验 | §1.1、附录 D；实测 0 个外链资源 | 静态检查；草案 M-08 |
| U-09 | 浏览器基线 Chrome/Edge 109+、Safari 15.4+、Firefox 110+；不用 CSS 嵌套、`:has()`、容器查询、`@layer` | 可自动校验 | §1.1；grep 无 `:has(`、`@layer`、`@container`；版本兼容只能真浏览器 | CSS 特性 grep 进 CI，浏览器版本人工；草案 M-08 |
| U-10 | 每步 `go build ./...`、`go test ./...` 通过；页面无新增 console error | 可自动校验 | §1.2；CI 已编译/测试；console 需浏览器 | CI + 浏览器抽查；草案 M-28 |
| U-12 | 深浅两套主题都检查；登录页、后台、抽屉、弹层全覆盖 | 需人工对照 | §1.2；当前有 5 处组件内 dark media | 人工清单 H-07；草案 M-13 |
| U-13 | 1440/1280/1080/900/700/390 六个宽度无横向滚动 | 需人工对照 | §1.2；当前只有 1080/900/700 三个断点 | 浏览器检查 H-08；草案 M-15 |
| U-14 | 键盘可走完：登录→切页→改设置→保存→历史明细→Esc | 需人工对照 | §1.2；规范 §2.4 指出导航当前是无 `href` 的 `<a>` | 人工 H-09；草案 M-16 |
| U-15 | 文案只改“说法”不改含义；数字、阈值、后果描述必须与后端一致 | 需人工对照 | §1.2、§2.5 | 对照 `config` 默认值；草案 M-20 与 S-08 |
| U-16 | 保留品牌标记几何、favicon 内联 SVG、固定品牌蓝 `#3b5bdb`，不随主题 | 可自动校验 | §2.5；`index.html` 内联 SVG；`scripts/make_icon.py` 共用几何 | grep + 视觉；草案 M-08、S-16 |
| U-20 | 保留“扁平 + 1px 线”风格，不改成大阴影卡片 | 需人工对照 | §2.5、§5.4；`box-shadow` 只用于浮层 | 视觉评审；草案 S-12 |
| U-21 | 导航 8 项分 4 组；页面 DOM 顺序与 ID 不变，只重排导航显示顺序 | 需人工对照 | §3.1；ID 可用快照，分组需看页面 | 人工 + 快照；草案 M-09 |
| U-22 | 每页加 `location.hash`；不改 `goPage(el)` 签名与调用；无 hash 默认概览；未知 hash 回概览 | 需人工对照 | §3.2；可浏览器验证，但不引入前端测试框架 | 人工 H-09；草案 M-12 |
| U-23 | 页头动作矩阵：退出/保存全部按页显示；设置页 primary 是“保存全部”，其他页 primary 是页内提交；一屏一个 primary | 需人工对照 | §3.3 | 浏览器逐页检查；草案 M-11 |
| U-24 | 文案口径：导航名与页面标题一致；按钮动词开头且 ≤6 字；状态词固定 4 个；风险句三段式 | 需人工对照 | §3.5；可 grep 状态词和按钮文本，语义需人工 | 人工 + grep；草案 M-18、M-20、S-08 |
| U-25 | 壳层最大宽 1440、侧栏 216、内容 1160、页头 72、卡片间距 16、内容内边距 32/24/16 | 可自动校验 | §4.1；CSS 值与变量可 grep | 静态检查；草案 S-14 |
| U-26 | 断点用 `@media (max-width: …)`；保留 1080/900/700，新增 480；不用容器查询 | 可自动校验 | §4.2；当前有 1080/900/700，无 480 | grep；草案 S-14 |
| U-27 | 间距按 4px 基准的 `--sp-1..10`；旧值按映射收敛；不保留 1px 级间距 | 需人工对照 | §4.3；“1px 级间距”与 1px 边框容易混淆 | 人工 + CSS 抽查；草案 S-14 |
| U-28 | 卡片：无阴影、1px 线、圆角 8、间距 16；卡内不嵌套卡片；一页内容卡 ≤3 张 | 需人工对照 | §4.4 | 视觉评审；草案 S-12 |
| U-30 | 表格：表头 40、行高 44、数值 `tabular-nums`、最佳行不只靠颜色、空行 64、移动端折叠、列宽百分比 + `table-layout:fixed` | 可自动校验 | §4.6、§6.5；CSS 可查尺寸/属性，颜色语义需人工 | 静态检查 + 灰度截图；草案 M-14 |
| U-33 | 改 `--ok/--warn/--err` 前，先把圆点、速度条、渐变切到 `--ok-solid`/`--accent-bar-2` | 需人工对照 | §5.2 的注意事项；涉及视觉判断 | 评审 + 视觉；草案 M-21 |
| U-35 | 圆角 4/6/8/12/999；阴影只用于浮层；结构边框 1px；动效 120/180ms；层级 20/40/60/80/150/200/300；`prefers-reduced-motion` 处理 | 可自动校验 | §5.4；令牌与 media 可 grep | 静态检查；草案 S-14 |
| U-36 | 按钮尺寸 sm/md/lg/icon、5 种变体、hover 不位移、active 下移 1px、disabled 不用 opacity、focus-visible 3px、loading 宽度变化 ≤8px、图标按钮有 `aria-label`/`title`、触屏热区 ≥40 | 可自动校验 | §6.1；尺寸/属性可 grep，视觉状态需人工 | 静态 + 人工；草案 M-16 |
| U-37 | 每个控件有 `id` 与 `<label for>` 关联；无可见标签用 `aria-label`；保留 `min/max/step`；不用 placeholder 代替标签；原生 `select`；密码可显示 | 可自动校验 | §6.2；实测 29 个输入、3 个 `label for`、2 个 `aria-label`，当前不达标 | 先报告后门禁；S8 修；草案 M-17 |
| U-38 | 开关轨道 36×20、滑块 14、选中位移 16、整行可点、focus/disabled 规则 | 可自动校验 | §6.3；CSS 可查 | 静态检查；草案 S-14 |
| U-39 | 标签/状态胶囊：tag 20、pill 22、count 20；状态必须带文字，不能只有颜色 | 需人工对照 | §6.4 | 视觉评审；草案 M-18 |
| U-40 | 表格结构 `thead th[scope=col]`、`tbody`；加载/空/错误占 `colspan=全列` 一行；可点击行 `tabindex=0`、Enter/Space；复制按钮触屏常显 | 可自动校验 | §6.5；结构可 grep，交互需人工 | 静态 + 人工；草案 M-14、M-16 |
| U-41 | 卡片/分区/`<details>` 规范：分区标题 14/600、上 24 下 12、1px 分隔线；summary 高 44；组内 `1fr 152px`；问号说明可聚焦 | 需人工对照 | §6.6 | 视觉评审；草案 S-14 |
| U-42 | 提示条/结果块：需要用户处理的信息留页面，toast 只报完成；错误三段式；400 与 5xx 分开说 | 需人工对照 | §6.7 | 人工 H-04；草案 M-19、M-20 |
| U-43 | Toast：位置、尺寸、4 种变体、时长 2400/3200/4000ms、同屏 1 条、`role=status/alert`、禁止承载需照抄的错误 | 可自动校验 | §6.8；时长/角色可 grep，使用场景需人工 | 静态 + 人工；草案 M-19 |
| U-44 | 日志抽屉：桌面右 20 下 20、宽 560（收起 300）、最大高 70vh；头部可键盘开合；Esc 收起；默认收起，仅“立即测速”后展开 | 需人工对照 | §6.9 | 人工 H-09；草案 M-16 |
| U-45 | 弹层：遮罩 `--overlay`、最大宽 780、最大高 84vh、圆角 12；`role=dialog`、`aria-modal`、焦点进面板、Tab 循环、Esc 关闭、焦点回到触发元素；危险确认三段式 | 需人工对照 | §6.10 | 人工 H-09；草案 M-16、M-20 |
| U-46 | 导航：桌面项高 36、13.5/500；≤1080 顶栏、导航换行；用 `<a href="#…">` 或 `<button>`、`aria-current="page"`、Tab 可达 | 可自动校验 | §6.11；`aria-current` 可 grep，实际可达性需人工 | 静态 + 人工；草案 M-16 |
| U-47 | 状态规范：骨架 3 行、空态 64、列表空 96、读取失败 64 + 重试、操作中 loading、断线 banner、未登录、部分成功；轮询连续失败 2 次出 banner，成功 1 次消失；请求超时 15s 用 `AbortController` | 需人工对照 | §6.12 | 人工 H-08/H-09；草案 S-10、S-11 |
| U-48 | 焦点/键盘/ARIA：focus-visible 3px；触控 ≥40；Tab 顺序 = 视觉顺序；不用正 `tabindex`；抽屉头/表格行/导航/问号/复制可聚焦；`scope=col`；label 关联；装饰图标 `aria-hidden`；200% 缩放无横向滚动 | 可自动校验 | §6.13；静态可查部分属性，键盘/缩放需人工 | 静态报告 + 人工 H-09；草案 M-16、M-17 |
| U-49 | 视觉层级：每屏一个 L1、一个 primary；字号每屏 ≤6 种；强调只用 accent、语义色、字重 | 需人工对照 | §7.1 | 视觉评审；草案 M-11、S-13 |
| U-52 | 每一步只动一层，单独 commit，可单步 revert；后一步不依赖前一步的未完成状态 | 需人工对照 | §8 开头 | PR 评审；草案 M-24 |
| U-53 | `<style>` 顺序：令牌→重置/基础→布局壳层→通用组件→页面专用→响应式；页面专用不得早于通用组件 | 需人工对照 | §9.1 | 评审；草案 S-15 的样式部分 |
| U-54 | 新样式优先加修饰类，不改旧类名：`.btn.danger`、`.banner.info`、`.pill.warn`、`.field.invalid`、`.is-loading`、`.is-dirty` | 需人工对照 | §9.3 | diff 评审；草案 M-23 |
| U-55 | 不新增 `!important`（`.hidden` 除外） | 可自动校验 | §9.4；当前 1 处，正好是 `.hidden` | diff 检查；草案 M-22 |
| U-57 | 每步一个 commit，提交信息 `ui(scope): …`；回滚用 `git revert`，不 force push | 需人工对照 | §9.6 | PR/CI 提示；草案 M-24 |
| U-58 | 预览必须重新构建（`go:embed`）；浏览器强刷，因为静态文件无内容哈希 | 需人工对照 | §9.7 | 开发流程；草案 S-20 |
| U-59 | 附录 B 功能回归清单：登录、概览、域名、AdGuard、DDNS、测速、历史、备份、密码、日志、主题/宽度 | 需人工对照 | 附录 B | 每步执行；草案 S-21 |

### 3.3 仓库文档与配置

| 编号 | 规则原文摘要 | 类型 | 判断依据 | 建议动作 |
|---|---|---|---|---|
| R-02 | 默认使用内置 Go 测速引擎；设 `CFDDNS_SPEED_ENGINE=python` 可回退 Python 引擎 | 可自动校验 | `main.go:146-170` 读环境变量；Dockerfile 保留 `/app/cfnb/main.py` | 静态检查 + 两种模式冒烟；草案 M-35 相关 |
| R-03 | Python 回退镜像必须装 `brotli`，否则外部数据源解析为 0 节点 | 可自动校验 | `Dockerfile:31-47` 明确写“不是可选项”，`pip install ... brotli` | grep + 容器冒烟；草案 M-35 |
| R-04 | 测速必须直连；程序自己清代理 | 需人工对照 | native 引擎用自定义 `DialContext`（`engine/native.go:562`），不读代理；Python 侧 `FORCE_DIRECT`（`engine/cfnb.go:216`） | 评审 + 真机测速；草案 M-37 |
| R-05 | 密钥留空表示“不修改已保存的值” | 需人工对照 | `web/cred_test.go` 有凭据保存用例；语义需看 handler | 用例 + 手工操作；草案 M-34 |
| R-06 | “同步几条 IP”是对齐不是追加；测不出 IP 时一条都不删 | 可自动校验 | `ddns/clear_test.go`、`ddns/record_options_test.go` 覆盖清理与跳过 | 保持测试；草案 M-33 |
| R-07 | AdGuard 只动自己认领的域名，其他记录不碰 | 可自动校验 | `dns/adguard_test.go:82-155` 的 `TestReplaceRewritesNeverWipesForeignRecords` 等 | 保持测试；草案 M-33 |
| R-08 | 保存自动留备份；启动时只剩备份会搬回并挂红条提醒 | 可自动校验 | `config/backup_test.go`、`config/restore_test.go`；红条需 UI 检查 | 测试 + 人工；草案 M-26 的备份部分 |
| R-10 | 后台端口默认 8080，可在“应用设置”里改，保存即生效 | 可自动校验 | `main.go:307-352` 的 `defaultListen`/`watchPortChange`；`config/ddns_env_test.go` | 静态 + 真机改端口；草案 M-25 |
| R-11 | CI 必须跑 `gofmt`（有输出即失败）、`go vet ./...`、`go test -race ./...` | 可自动校验 | `.github/workflows/ci.yml:32-48` | 保持；草案 M-28 |
| R-12 | tag `v*` 触发 buildx 多架构镜像 + fnpack + GitHub Release，附件只放 `.fpk` | 可自动校验 | `release.yml` 的 `platforms`、`files: dist-fpk/*.fpk` | workflow 检查；草案 M-27 |
| R-13 | 发版后旧 Release 只留最近 3 个正式 `vX.Y.Z`；保护当前版；不碰 draft/prerelease/其他 tag | 需人工对照 | `release.yml` 的清理脚本只能运行时验证 | 发版后检查；草案 M-36 |
| R-14 | 健康检查不能写死 8080，必须跟随 `ddns.env` 的 `CFDDNS_PORT` | 可自动校验 | `Dockerfile:68-70` 先读 `CFDDNS_PORT`，空或非数字才回落 8080 | grep；草案 M-25 |
| R-15 | 入口脚本以 root 修正数据/备份目录所有权后降权到 `app`；数据目录有 package 组时 2770 setgid，无组时 0777；敏感文件 0640/0600，属主改不动时 0644 | 可自动校验 | `docker-entrypoint.sh:48-151` | grep + 真机 `ls -l`；草案 M-26 |
| R-16 | 备份目录只保证目录可写，不放开里面文件的权限 | 需人工对照 | `docker-entrypoint.sh:125-148`；备份文件由 `writeSnapshot` 写 | 真机检查；草案 M-26 |
| R-17 | 旧备份只在新位置一份都没有时搬迁；老目录只读挂载、搬完不删 | 需人工对照 | `docker-entrypoint.sh:93-123` | 升级演练；草案 S-21 |
| R-18 | Docker 覆盖升级不执行宿主机生命周期脚本，升级迁移逻辑必须放 `docker-entrypoint.sh`，不能只放 `cmd/*` | 需人工对照 | `docker-entrypoint.sh:100-104` 的事故说明 | 评审部署改动；草案 S-21 |
| R-19 | 仓库内一律 LF；脚本/配置模板 LF；`fpk/template/cmd/*` 必须可执行 | 可自动校验 | `.gitattributes:1-14`；`git ls-files -s` 显示 `cmd/*` 为 100755 | CI 检查；草案 M-31 |
| R-20 | 含密钥的 `.env`/`config.yaml`、数据目录、`dist-fpk`、`*.fpk`、`fnpack`、`.scratch` 不进仓库；也不进 Docker 构建上下文 | 可自动校验 | `.gitignore`、`.dockerignore` | CI 检查；草案 M-32 |
| R-21 | fpk 打包前校验 `wizard/install`、`wizard/config` 存在且是合法 JSON 数组；输入项要有 `field`、`rules`，`initValue` 必须是字符串；`app/ui/config` 合法且端口用 `${wizard_port}` | 可自动校验 | `scripts/build_fpk.py:26-153` 已有实现，但只在打包时跑 | 抽成 CI 快速校验；草案 M-30 |
| R-22 | `FPK_VERSION` 必须是 `X.Y.Z`（飞牛要求） | 可自动校验 | `scripts/build_fpk.py:8` 写明要求，但 `main()` 没有正则校验 | 补校验并进 CI；见 §6.2 X-16 |
| R-23 | 打包必须有 `DOCKERHUB_REPO`；必须找到 `fnpack`；只能产出一个 `.fpk` | 可自动校验 | `scripts/build_fpk.py:165-245` | 保持；草案 M-30 |
| R-24 | `scripts/make_icon.py` 的图标几何必须与 `index.html` 三个内联 SVG 同步 | 需人工对照 | `make_icon.py` 文件头写明“改这里必须同步改那边”；几何无自动比对 | 视觉/几何抽查；草案 S-19 |
| R-25 | 第三方许可证保留：`cf-dns-select` GPL-3.0、`cfnb` MIT；README 标注 | 可自动校验 | `third_party/*/LICENSE`、`LICENSE.UPSTREAM`、README 许可证节 | 文件存在性检查；草案 M-27 相关 |
| R-26 | `.env.example` 的变量名固定，不要改 | 可自动校验 | `.env.example` 与 `config/ddns.go` 的键名集合 | 键名 diff 检查；草案 M-05 相关 |
| R-27 | fpk 生命周期脚本用 `TRIM_PKGVAR`，不硬编码 `/vol1/...` 路径 | 可自动校验 | `fpk/template/cmd/main:18-27`；现有 `/vol` 只出现在注释 | 代码行 grep；草案 M-31 |
| R-28 | fpk 生命周期脚本失败时优先写 `TRIM_TEMP_LOGFILE`，再退 stderr，不能静默 | 需人工对照 | `fpk/template/cmd/main` 的 `fail()` 有双兜底 | 逐脚本评审；草案 M-31 |
| R-29 | 本地/自定义部署用单 service、host 网络、一个数据目录；端口由程序监听 | 可自动校验 | `docker-compose.yml` | 静态检查；草案 M-01、M-25 |
| R-30 | 发版说明通用介绍固定，正文只写当前版一节，不堆历史 | 需人工对照 | `release.yml` 的 `body` 注释 | 发版评审；草案 M-36 |
| R-31 | fpk `manifest` 的 `service_port=8080`、`platform=x86` 与镜像多架构能力是否一致 | 需人工对照 | `fpk/template/manifest`；Docker 镜像同时构建 amd64/arm64 | 确认飞牛 ARM 支持策略；见 §8 剩余风险 |

## 4. 可自动校验清单

### 4.1 已有 CI/测试覆盖

| 检查项 | 覆盖规则 | 现状 | 结论 |
|---|---|---|---|
| `gofmt -l` 有输出即失败 | A-08、U-10 | `ci.yml:32-39` | 保持 |
| `go vet ./...` | A-08、U-10 | `ci.yml:41-42` | 保持 |
| `go test -race ./...` | A-09、U-10 | `ci.yml:46-48` | 保持 |
| Dockerfile 逐包 COPY | A-07 | `dockerfile_test.go:20-57` | 保持；新增 Go 包自动被扫到 |
| 行为回归（AdGuard 只动认领域名、DDNS 对齐/清空、备份恢复） | R-06、R-07、R-08、M-33 | `dns/adguard_test.go`、`ddns/clear_test.go`、`config/backup_test.go`、`config/restore_test.go` | 保持；改动相关包时必须跑 |

### 4.2 建议新增的静态检查

建议把逻辑集中到一个 Python 标准库脚本 `scripts/check_rules.py`，本地和 CI 共用；不要把十几条 shell 片段散落在 workflow 里。脚本先支持 `--warn`，校准 1–2 个 PR 后再改成失败。

下面 22 个检查项覆盖 53 条可自动校验规则；一条规则可能由多个检查项覆盖，一个检查项也可能覆盖多条规则。分工原则：

- **`scripts/check_rules.py`**：跨文件、跨目录的静态检查（go.mod、import、Dockerfile、git 属性、UI 计数、workflow 文本）。本地可跑，CI 只负责调用。
- **`go test`**：依赖 Go 包图或路由注册的检查（Dockerfile COPY、接口白名单、配置键名）。不要用外部 grep 重写 Go 已经能判断的事。
- **CI workflow**：只调用脚本/测试，外加 release 这类只能在 GitHub 上验证的检查；不在 YAML 里堆业务判断。
- **浏览器/人工**：对比度、六宽度、键盘、主题。当前约束下不进 CI。

| 编号 | 覆盖规则 | 检查方式 | 误报风险 | 落点 |
|---|---|---|---|---|
| CK-01 | A-08 | `grep -qE '^go 1\.22$' go.mod`；`! grep -q '^require' go.mod`；`go list -m all` 只有本模块 | 低。未来若引入工具链依赖需同步改规则 | `scripts/check_rules.py` + CI |
| CK-02 | A-03 | `go list -f '{{join .Imports "\n"}}' ./engine` 不得出现 `ddns`、`dns`、`config`、`web`；或用 `go/parser` 读 direct imports | 低。只看直接依赖，避免 transitive 误报 | `scripts/check_rules.py` + CI |
| CK-03 | A-04 | 同上检查 `ddns` 无内部 import；`dns` 只允许 `config` 类型依赖；分别 grep `os.WriteFile`、`os.Create`、`os.OpenFile`，结果必须为空 | 低。若未来加磁盘缓存会命中，需要人工确认 | `scripts/check_rules.py` + CI |
| CK-04 | A-02 | grep `hmac.New`、`sha1.Sum`、`base64.StdEncoding`、`Signature`（`web/*.go`），对 `web/server.go` 的会话签名做白名单；新增签名逻辑必须出现在 `ddns/signers.go` | 中。密码/会话也会用 HMAC，必须按文件/函数白名单 | `scripts/check_rules.py`，warn；人工复核 |
| CK-05 | R-03 | `grep -qE 'pip install .*brotli' Dockerfile` | 低 | `scripts/check_rules.py` + CI |
| CK-06 | R-14、M-25 | `awk '/HEALTHCHECK/,/ENTRYPOINT/' Dockerfile` 必须包含 `CFDDNS_PORT`，且不得出现 `127.0.0.1:8080/api/health` 固定端口 | 低 | `scripts/check_rules.py` + CI |
| CK-07 | R-19 | `git ls-files --eol` 不得出现 `i/crlf` 或 `i/mixed`；`git ls-files -s fpk/template/cmd` 必须全是 `100755` | 低。Windows 检出可能临时干扰，CI 用 Linux 跑 | `scripts/check_rules.py` + CI |
| CK-08 | R-20、M-32 | `git ls-files` 不得命中 `.env`、`config.json`、`config.yaml`、`ddns.env`、`dashboard-password`、`*.fpk`、`dist-fpk/`、`fnpack*`；`.dockerignore` 必须覆盖同类条目 | 低。`.env.example` 要显式排除 | `scripts/check_rules.py` + CI |
| CK-09 | U-02、M-29 | 用正则提取 `web/server.go` 的 `mux.HandleFunc("/api/...")` 得到 24 个路径，与附录 C 白名单逐项比较；再提取前端 `api('...')`/`fetch('...')`，确认是白名单子集 | 中。注释/测试里的 `/api/` 字符串会误命中，需只扫 `HandleFunc` 与 `api(` 调用 | 建议做成 Go 测试，随 `go test` 跑 |
| CK-10 | U-01、U-08、M-08 | 仓库无 `package.json`/`package-lock.json`/`node_modules`；`index.html` 不得有 `<script src>`、`<link href="http">`；grep `vue`、`react`、`alpine`、`htmx` 不得出现框架引用 | 低。变量名里出现 `react` 会误报，按标签/导入匹配 | `scripts/check_rules.py` + CI |
| CK-11 | U-09、U-25、U-26、U-35、U-38、S-14 | grep `:has(`、`@layer`、`@container` 必须为空；检查 `@media (max-width: 1080/900/700/480px)` 存在；检查 `--sp-1..10`、圆角、层级变量存在 | 中。新增合法媒体查询需要更新白名单；CSS 值可能被压缩成一行 | `scripts/check_rules.py`，warn；稳定后失败 |
| CK-12 | U-30、U-36、U-37、U-40、U-43、U-46、U-48、M-14、M-16、M-17 | 检查 `min-height:44`、`table-layout:fixed`、`tabular-nums`、`scope="col"`、`colspan`、`aria-current`、`aria-label`、`role="status / alert"`、`tabindex` 不得为正数；统计 `label for` 与输入数量的覆盖率 | 高。HTML 由 JS 拼接，正则容易漏；覆盖率只能报告不能判失败 | `scripts/check_rules.py`，仅报告；S8 后再定阈值 |
| CK-13 | U-03、U-05、U-16、M-09 | 从基线 `index.html` 提取页面 ID、`onclick` 函数名、`PAGE_META` 键、被 JS 引用的 `id`/`class`/`data-*`，存成快照 JSON；每次 diff 比较新增/删除 | 中。合法新增 ID 需要更新快照；删除必须人工确认 | `scripts/check_rules.py` + 快照文件 |
| CK-14 | U-12、X-11、M-13 | 统计令牌块外 `prefers-color-scheme` 数量（基线 5 处），只允许下降；检查 `:root` 和 dark 块的关键令牌都存在 | 中。令牌块边界用正则可能识别错，建议用 HTML 解析器取 `<style>` 后按 `:root{` 配对 | `scripts/check_rules.py`，warn |
| CK-15 | U-27、X-09、X-12、M-21、M-22、S-13 | 维护基线计数：`!important` 1、内联 style 21、`font-size:11.5px` 20、`font-weight:700` 1、`var(--font)` 1、令牌块外十六进制 83。规则是“不得增加”，不是“当前为 0”；S0/S1 结束后再把目标改成 0 | 高。计数口径变化会产生假失败；必须把口径写进脚本注释 | `scripts/check_rules.py`，warn → 分阶段收紧 |
| CK-16 | U-55、M-22 | `git diff` 新增行不得出现 `!important`（`.hidden` 除外）和 `style="`（`width:${`、`display:none` 白名单） | 中。模板字符串里的动态宽度需白名单 | CI diff 检查 |
| CK-17 | R-12、M-27 | 解析 `release.yml`：`platforms` 含 `linux/amd64,linux/arm64`；`files` 只匹配 `dist-fpk/*.fpk` | 低。YAML 缩进变化会误判，用简单文本匹配即可 | `scripts/check_rules.py` + CI |
| CK-18 | R-21、R-23、M-30 | 临时复制 `fpk/template`，调用 `build_fpk.validate_wizards` 与 `validate_entry`；检查 `DOCKERHUB_REPO` 必填、产物唯一 | 低。需要 `fnpack` 的步骤不要放进快速校验 | `scripts/test_fpk_template.py` + CI |
| CK-19 | R-22 | `re.fullmatch(r'\d+\.\d+\.\d+', FPK_VERSION)`；`release.yml` 解析出的 `version` 也要过同一正则 | 低 | `scripts/build_fpk.py` + CI |
| CK-20 | C-04、C-05、S-05、S-06 | grep `TODO`、`FIXME`、`console.log`、`dataManager`、`handleUltimate`、`smart[A-Z]`；排除测试里的说明性字符串 | 中。`smart` 开头的正常变量可能误报；只保留明确词表 | `scripts/check_rules.py` + CI |
| CK-21 | R-26、M-05 | 提取 `.env.example` 的 `KEY=` 与 `config/ddns.go` 的凭据键集合，做差集 | 低。注释行要跳过 | `scripts/check_rules.py` |
| CK-22 | R-27、R-28、M-31 | `fpk/template/cmd/*` 的代码行不得出现 `/vol[0-9]`；每个脚本必须有 `fail()` 或等价日志兜底 | 中。注释里出现 `/vol` 是允许的，必须只扫非注释行 | `scripts/check_rules.py`，warn |

### 4.3 适合放进 `go test` 的检查

| 检查 | 原因 | 建议文件 |
|---|---|---|
| Dockerfile 逐包 COPY | 已有，纯 Go，秒级 | `dockerfile_test.go` |
| `/api/*` 路由白名单 | 路由是 Go 代码，跑测试比外部 grep 稳 | 新增 `web/api_contract_test.go` 或根目录 `api_contract_test.go` |
| 配置字段/凭据键名与 `.env.example` 一致 | 可读 `config` 包导出常量，避免 Python 猜键名 | `config/env_keys_test.go` |
| fpk 版本号格式 | 若不想引入 Python 测试，可在 Go 测试里读 `release.yml`/`build_fpk.py` 文本；但不如 Python 直接 | 优先 `scripts/test_fpk_template.py` |

### 4.4 不适合硬塞进 CI 的“自动”候选

| 规则 | 原因 | 替代做法 |
|---|---|---|
| 对比度 ≥4.5:1 / 非文本 ≥3:1（M-13） | 需要真实渲染和颜色计算；当前仓库无 npm/Playwright，硬加会破坏“无构建链”约束 | DevTools 对比度检查 + 截图留证；等 UI 稳定后再评估是否引入独立浏览器任务 |
| 六宽度无横向滚动（M-15） | 需要浏览器视口 | 人工 H-08，记录 `scrollWidth <= innerWidth` 结果 |
| 键盘全流程（M-16） | 需要真实焦点行为 | 人工 H-09 |
| 深浅主题全覆盖（M-13、S-09） | 需要系统主题切换 | 人工 H-07 |
| 发版后只留 3 个 Release（R-13） | 依赖 GitHub 运行时状态 | 发版后人工核对，或单独定时任务 |
| 图标几何同步（R-24） | 需要比对 SVG 路径与 PNG 生成逻辑 | 人工 H-15 |

## 5. 需人工对照清单

20 个检查项覆盖 51 条需人工对照规则。每条都给出步骤和正反例；正例取自当前仓库或规范原文，反例是为了说明判定边界，不代表仓库里一定存在。

### H-01 文案数字/阈值与后端一致（U-15、S-08）

步骤：在 `index.html` 搜“默认”“最多”“至少”“秒”“分钟”“条”；对照 `config/config.go` 的默认值和 `README.md` 的行为说明；改文案时同时看后端是否真的这样。

- 正例：`默认 60 分钟，填 0 = 只在手动点时测`，与配置默认 60、0 关闭调度的实现一致。
- 反例：页面写“默认 30 分钟”，代码默认 60；或写“最多 5 条”，后端实际允许 10 条。

### H-02 业务判断不在前端（U-06、M-10）

步骤：在前端搜 `if (`、`Math.`、`parseInt`，看是否出现 TTL、最低速度、记录类型、写入名单等业务阈值；确认最终决定发生在 Go handler。

- 正例：前端只提交 `record_type`，A/AAAA 的归一化由 `ddns.NormalizeRecordMode` 决定。
- 反例：JS 里 `if (speed < 5) return;` 决定是否写入 DDNS；或前端自己拼要删除的记录名单。

### H-03 状态词统一（U-24、M-18）

步骤：搜状态文案；对照规范规定的 4 个词；看颜色是否只是辅助。

- 正例：`空闲`、`测速中`、`成功`、`失败`。
- 反例：同一页混用“正常 / 完成 / OK / 成功”。

### H-04 错误/危险提示三段式（U-42、M-20）

步骤：触发一次失败（400 和 5xx 各一次）和一次危险操作；看文案是否包含“发生了什么 + 影响范围/数量 + 能否撤销”。

- 正例：`将删除 example.com 下 3 条同名 A 记录；删除后无法自动恢复。`
- 反例：`确定要删除吗？` 或 `操作失败`。

### H-05 注释质量（C-02、S-04）

步骤：抽查新增/修改的注释；问“删掉这句，读者会失去什么信息”。只解释代码字面意思的注释不合格。

- 正例：`Dockerfile:31-37` 解释缺 `brotli` 时响应变成二进制乱码、日志表现为“0 节点”的原因。
- 反例：`// 设置 url 为 url`、`// 循环数组`、`// ===== 工具函数 =====`。

### H-06 抽象/命名/改动范围（C-03、C-08、S-05、S-07）

步骤：看 diff 是否为一个单处使用的逻辑新增了多层函数、配置项或开关；看是否顺手重构了无关代码。

- 正例：在现有 handler 内加 10 行完成需求，命名 `normalizeAPIURL` 这种一眼知道装什么的名字。
- 反例：为一个调用点新增 `dataManager`、`handleUltimate`、`smartSync` 三层封装；或修 A 功能时重排 B 文件。

### H-07 深浅主题（U-12、S-09）

步骤：DevTools 切换 light/dark；覆盖登录、后台、抽屉、弹层、Toast；确认组件内没有自己的 `@media (prefers-color-scheme)`。

- 正例：组件颜色全部来自 `:root` 与 dark 令牌块。
- 反例：组件内再写一段 dark media，硬编码 `#171c24`。

### H-08 六宽度无横向滚动（U-13、M-15）

步骤：在 1440、1280、1080、900、700、390 六个宽度执行 `document.documentElement.scrollWidth <= window.innerWidth`；同时看表格、导航、弹层。

- 正例：六个宽度都返回 `true`。
- 反例：390 宽度下表格把页面撑宽，返回 `false`。

### H-09 键盘全流程（U-14、U-22、U-44、U-45、M-16）

步骤：只用键盘完成登录→切页→改一项设置→保存→打开历史明细→Esc 关闭；检查焦点环、Tab 顺序、Esc、焦点是否回到触发元素。

- 正例：导航是 `<a href="#...">` 或 `<button>`，有 `aria-current`，Tab 可达。
- 反例：导航是无 `href`、无 `tabindex` 的 `<a>`，键盘无法到达。

### H-10 对比度（M-13）

步骤：用 DevTools 取正文、提示、表头、状态胶囊的前景/背景；正文和小字 ≥4.5:1，非文本 ≥3:1，深浅主题都测。

- 正例：`--muted` 在浅色下 7.2:1。
- 反例：基线 `--dim` 浅色 2.43:1，提示和表头读不清。

### H-11 新配置项链路（A-06、M-05）

步骤：新增字段时确认 5 处都改：`config` 结构体与 JSON tag、加载/保存、`GET/POST /api/config`、前端输入与回填、至少一个测试。

- 正例：字段在 `config` 有定义，保存后重启仍在，`/api/config` 能读回。
- 反例：只在前端 `localStorage` 存值；或只加在 `ddns.env` 但 `/api/config` 不返回。

### H-12 模块边界（A-02、A-03、A-04）

步骤：`go list -f '{{join .Imports "\n"}}' ./engine ./ddns ./dns`；grep `os.WriteFile`；grep `web/*.go` 的 `hmac|sha256` 并确认用途。

- 正例：`engine` 无内部依赖；`ddns/dns` 无文件写入；`web/server.go` 的 HMAC 只用于会话。
- 反例：`web/ddns_tools.go` 里手写阿里云签名；`engine` 里直接 POST AdGuard。

### H-13 产品行为（R-06、R-07、M-33）

步骤：跑 `dns`/`ddns` 相关测试；在真实 AdGuard 里放一条不归本程序的记录，执行一次同步；DDNS 填 3 条，检查同名旧记录是否被对齐；断网测速，检查旧记录是否保留。

- 正例：AdGuard 里其他记录原样保留；DDNS 只留 3 条；无 IP 时不删。
- 反例：同步时清空整个 rewrite 表；测不出 IP 时把旧 A 记录删掉。

### H-14 部署链路（A-07、A-10、R-15、M-25、M-26、M-31）

步骤：新增 Go 包后 `docker build`；改端口后看健康检查是否跟随；装一次 fpk；在 NAS 上 `ls -l` 数据目录和敏感文件；检查 `fpk/template/cmd/*` 换行与执行位。

- 正例：`docker build` 通过；`/app/data` 2770 setgid，`config.json` 0640；健康检查读 `CFDDNS_PORT`。
- 反例：本地 `go build` 过、`docker build` 报“no required module provides package”；健康检查固定 8080。

### H-15 图标几何同步（R-24、S-19）

步骤：对比 `scripts/make_icon.py` 的 `RADIUS`、`BOLT` 与 `index.html` 三个内联 SVG 的 `viewBox`/路径；生成 PNG 后看桌面图标与网页品牌位是否一致。

- 正例：同一套 24×24 画布与闪电顶点。
- 反例：网页是 SVG 闪电，桌面图标是纯色块画的一根斜条。

### H-16 发版说明（R-30、M-36）

步骤：看 `release.yml` 的 `body`；确认通用介绍固定、正文只有当前版一节，旧版本留在各自 Release 页。

- 正例：`### v1.7.22` 只写这一版的变化。
- 反例：把 v1.7.0 到 v1.7.22 的历史全堆进当前说明。

### H-17 写作风格（B-01 至 B-05、S-01 至 S-03）

步骤：抽查 README、报告、提交说明；先看结论是否有依据，再看有没有套话、空泛形容词、三点式排比。

- 正例：`一轮 600 个候选通常 3~5 秒；每轮真实下载约 40~64MB。`
- 反例：`总的来说，该方案优雅、强大，赋能了整个链路，打造了闭环。`

### H-18 Release 清理（R-13、M-36）

步骤：发版后列出 Release；正式 `vX.Y.Z` 不超过 3 个，当前版一定在；draft、prerelease、其他命名 tag 不动。

- 正例：保留最近 3 个正式版 + 当前补发版。
- 反例：误删当前补发的旧版本；或删掉 prerelease。

### H-19 外部依赖评审（A-12、S-19）

步骤：看新增的 `http://`/`https://` 常量、`net/http` 请求目标；确认只复用白名单服务，或说明新增理由。

- 正例：继续用 `speed.cloudflare.com` 和 AdGuard 局域网地址。
- 反例：新增一个第三方统计/遥测端点，未在 README 和规则里说明。

### H-20 FPK 失败日志（R-28、M-31）

步骤：看 `fpk/template/cmd/*` 的 `fail()`；确认优先写 `TRIM_TEMP_LOGFILE`，写不了再退 stderr，不能静默 `exit 1`。

- 正例：`fail()` 两段兜底，安装失败能在飞牛界面看到原因。
- 反例：只 `exit 1`，用户只看到“安装失败”。

## 6. 无效、重复、矛盾与无法执行的规则

### 6.1 互相矛盾或口径不一致（8 组）

| 编号 | 冲突点 | 原文位置 | 判断依据 | 建议动作 |
|---|---|---|---|---|
| X-01 | 字号 `11.5px` | ui-spec §3.1 “组标题 11.5px/16” vs §5.3 “不再新增 11.5 这类半像素字号” | 规范自己要求 11.5；基线实际有 20 处 | 统一为 12px；§3.1 改写；存量在 S2 收敛。见 §6.2 X-12（同类存量豁免） |
| X-02 | 3 列短字段的断点 | §4.2 `≥1281` 写“2 列（或 3 列短字段）”，`1081–1280` 写“2 列”；§4.5 写“3 列……≥1100 生效” | 1100–1280 区间两条规则给出不同列数 | 以 §3.4/§4.5 的“≥1100 三列”为准，修 §4.2 |
| X-03 | “不改业务逻辑” | 文件头“不改业务逻辑” vs §8 S5 加 hash、S7 加脏状态/断线 banner/引导卡、P2 换确认弹层 | 这些都会改变前端行为 | 改成“不改后端业务规则与 `/api` 契约；前端交互增强按 S5/S7 执行” |
| X-04 | “不改 `api()`” | §9.5 “不改 `api()`” vs §6.12 “请求超时 15s，P1 用 `AbortController`” | 加超时通常要改 `api()` 包装 | 改成“`api()` 的签名、路径、方法、请求体不变；内部可加超时/中断” |
| X-05 | 手动主题切换排期 | 附录 D “主题手动切换（P2 可选，非本期）” vs §7.3 把“手动主题切换”列为 P2 | 一处说非本期，一处列 P2，读者无法判断 | 统一为“本期不做，P2 再评估”；从 §7.3 的 P2 行加同样备注 |
| X-06 | 最小字号例外 | §5.3 “最小字号 12（微型标签 11 例外）” vs §6.9 “live 胶囊 11” | live 胶囊不属于“IPv4 微型标签” | 把例外改成“11 仅用于 IPv4 标签、日志 live 胶囊等微型标签” |
| X-07 | 权限口径 | 团队知识“2770 setgid / 0640 / 0600” vs `docker-entrypoint.sh:68-91` 的 0777/0644 fallback | 原文是简化，代码有兼容分支 | 按 entrypoint 写成条件矩阵；草案 M-26 |
| X-08 | 回归宽度集合 | §1.2 六个宽度含 1280；附录 B 只写 390/700/900/1080/1440 | 回归清单少一档，1280 可能漏测 | 附录 B 补 1280，保持六档一致 |

### 6.2 无效、过时、按原文不可执行（11 条）

| 编号 | 条目 | 问题 | 依据 | 建议动作 |
|---|---|---|---|---|
| X-09 | “令牌块外十六进制颜色应为 0”（§9.2） | 按原文现在就不合格，无法作为门禁 | 本次统计 83 处；规范自己也承认基线有 59 处 | 改成两阶段：S0/S1 期间只禁止新增；S1 结束后目标为 0。检查用 diff + 基线计数 |
| X-10 | “不新增内联 style”（§1.1、§9.4） | 原文容易被读成“现在必须为 0” | 基线 21 处，其中动态宽度、`display:none` 是允许例外，`margin-top`、`grid-column` 不是 | 明确“只约束新增行”；S1/S2 把非例外内联样式迁到类 |
| X-11 | “组件内禁止 `prefers-color-scheme`”（§5.1） | 按原文现在不合格 | 基线 5 处组件内 dark media（167、272、288、478、627） | 改成“新增样式禁止；存量在 S0 收敛到令牌块” |
| X-12 | “字重不用 700”（§5.3） | 绝对规则与存量冲突 | `index.html:517` 有 1 处 `font-weight:700` | 改成 600，或写明“存量 1 处待 S2 清理” |
| X-13 | README 数据目录路径 | 与 v1.5 起的平台目录不一致 | README:63 写“存储空间根目录下的 `cf-ddns-sidecar-data`”；`fpk/template/cmd/main` 优先用 `TRIM_PKGVAR`（`/vol{n}/@appdata/<app>`） | 更新 README，写清“默认/旧版/自定义部署”三种路径 |
| X-14 | `native-engine-image.yml` | 触发分支已不存在，工作流休眠 | `git branch -r` 只有 `origin/main`；工作流只服务 `feat/native-engine` | 删除，或改成 `workflow_dispatch` 手动预览；不要保留一个永远不会跑的分支触发器 |
| X-15 | Dockerfile `EXPOSE 8080` | 与“端口可配置”的表述不一致 | `EXPOSE` 只是元数据，不决定监听；健康检查已跟随 `CFDDNS_PORT` | 加注释“仅文档用途，实际端口由 `CFDDNS_PORT` 决定”，或删除该行 |
| X-16 | `FPK_VERSION` 必须 `X.Y.Z` | 文档写了，脚本没校验 | `build_fpk.py:8` 写明要求；`main()` 直接使用 `version` | 加正则校验，release workflow 解析出的版本也走同一校验 |
| X-17 | ui-spec §0 “20 多个接口” | 不精确，评审时无法当基线 | 实际 24 个（`web/server.go:253-288`） | 改成“24 个”，或直接引用附录 C |
| X-18 | 团队代码风格“禁分隔线横幅、禁‘注意：’” | 存量有多处，按原文全量执行会制造无关 diff | `Dockerfile:1`、`index.html:2249` 有横幅；`config/config.go:565`、`web/server.go:1318` 等有“注意：” | 只约束新增代码；存量在单独注释清理 commit 处理，不和功能改动混在一起 |
| X-25 | 根目录 `docker-compose.yml` 未挂载 `/app/backup` | 本地/自定义部署的自动备份落在容器层，重建容器即丢；与 README 的“自动留备份/恢复”承诺不一致 | 根 compose 只有 `./data:/app/data`；`fpk/template/app/docker/docker-compose.yaml` 有 `${TRIM_PKGVAR}/backup:/app/backup` | 给根 compose 加 `./backup:/app/backup`，或明确写“持久备份只在 fpk 部署提供” |

### 6.3 重复条目（18 条）

| 编号 | 重复内容 | 出现位置 | 建议 |
|---|---|---|---|
| D-01 | 单文件、无框架、无构建 | ui-spec 文件头、§1.1、§2.5、附录 D；团队 A-14 | 保留 U-01/M-08，其余删除或引用 |
| D-02 | `/api/*` 冻结 | §1.1、§3.2、§9.5、附录 C | 保留 U-02/M-29；附录 C 作为白名单数据 |
| D-03 | 页面 ID/`goPage`/`PAGE_META` | §2.5、§3.2、§8 S5 | 保留 U-03/M-09 |
| D-04 | 业务文案事实 | §1.2、§2.5、§3.5、§7.2 | 保留 U-15/M-20；其余引用 |
| D-05 | 内联 style | §1.1、§9.4 | 保留 X-10 的改写版/M-22 |
| D-06 | 颜色令牌 | §5.2、§9.2 | 保留 X-09 的改写版/M-21 |
| D-07 | 浏览器宽度 | §1.2、§8 S0–S3、附录 B | 保留 U-13/M-15；附录 B 补 1280 |
| D-08 | 200% 缩放 | §6.13、附录 B | 合并进 U-48/M-16 |
| D-09 | 状态词 | §3.5、§6.12 | 合并进 U-24/M-18 |
| D-10 | Toast 使用场景 | §6.7、§6.8 | 合并进 U-42/M-19 |
| D-11 | 主题切换 | §7.3 P2、附录 D | 按 X-05 统一 |
| D-12 | 权限 | 团队 A-13、`docker-entrypoint.sh`、release body | 保留 M-26；其余引用 |
| D-13 | brotli | README、Dockerfile、R-03 | 保留 R-03/M-35；README 保留用户说明 |
| D-14 | Dockerfile 逐包 COPY | 团队 A-07、Dockerfile 注释、`dockerfile_test.go` | 保留 A-07/M-06；测试是执行手段 |
| D-15 | 端口 | 团队 A-10、README R-10、`main.go` | 保留 M-25；README 保留用户说明 |
| D-16 | 数据卷 | 团队 A-10、compose R-29、entrypoint | 保留 M-26；其余引用 |
| D-17 | 分发与 Release | 团队 A-11、release.yml R-12 | 保留 M-27 |
| D-18 | CI 三件套 | 团队 A-09、ci.yml R-11 | 保留 M-28 |

### 6.4 判定成本过高、不适合做成门禁（6 条）

| 编号 | 条目 | 为什么不适合自动判定 | 建议 |
|---|---|---|---|
| X-19 | 写作规范：少用三点式排比、判断有依据、不粉饰 | 语义判断，词表只能抓最明显的套话 | 保留人工抽查 H-17；只把明确词表放进 warn |
| X-20 | 代码风格：跟现有写法、不过度抽象、格式自然 | 依赖上下文和作者意图 | 保留评审 H-06；不设 CI |
| X-21 | 对比度、六宽度、键盘路径 | 需要真实浏览器；当前约束不允许引入 npm/Playwright | 人工 H-08/H-09/H-10；UI 稳定后再评估独立浏览器任务 |
| X-22 | Release 只留 3 个 | 依赖 GitHub 运行时状态 | 发版后人工 H-18，或单独定时任务 |
| X-23 | 图标几何同步 | 需要比对 SVG 路径与 PNG 生成逻辑 | 人工 H-15；可加一张并排截图作为发版检查 |
| X-24 | fpk 生命周期日志兜底 | 需要逐脚本看失败路径 | 人工 H-20；可加简单 grep 提示，不能判语义 |

## 7. 实施顺序建议

原则：先文档、后检查；先只读、后门禁；先低风险 UI 令牌、后 DOM/JS。每一步都能单独回滚。

| 阶段 | 做什么 | 涉及规则 | 影响面 | 验证方式 | 回滚 |
|---|---|---|---|---|---|
| P0 文档（只改文档） | 修 8 组矛盾；更新 README 数据目录/接口数量；决定 native workflow；把权限口径补成矩阵；补根 compose 的备份挂载说明；发布规则草案 | X-01 至 X-18、X-25 | 文档、评审口径 | 对照本报告 §6 逐条勾掉 | `git revert` 文档 commit |
| P1 只读检查（warn） | 新增 `scripts/check_rules.py`，覆盖 CK-01 至 CK-22 中不依赖浏览器的部分；CI 先 `--warn` | A-03、A-04、A-08、R-03、R-14、R-19、R-20、R-21、R-22、R-26、R-27、U-01、U-08、U-09、U-55、C-04、C-05 | 只读，不改产品代码 | 本地跑一遍；CI 日志无新增失败；人工看 warn 是否合理 | 删除 CI step/脚本 |
| P2 小型测试（开发） | 加 `/api/*` 白名单测试；fpk 模板快速校验；`FPK_VERSION` 正则；`.env.example` 键名 diff | U-02、R-21、R-22、R-26 | `go test`、打包前置 | `go test ./...`；`python3 scripts/test_fpk_template.py` | 单独 revert 测试/脚本 commit |
| P3 UI S0–S1（开发，低风险） | 令牌重估值、修 `var(--font)`、图形色换 solid、字号/字重收敛；然后打开颜色/11.5/700 的严格检查 | U-25、U-26、U-35、M-13、M-21、S-13、S-14、X-01、X-09、X-12 | 只动 `index.html` 的 `<style>` 与少量类 | 单文件 diff；对比度；六宽度；`go test` | 每步一个 commit，`git revert` |
| P4 UI S2–S8（开发，中风险） | 壳层/卡片/表格/反馈层/IA/可访问性；按 ui-spec 原顺序 | U-12 至 U-59 的剩余项 | DOM、少量 JS；不改 API | 附录 B 回归 + 人工 H-07/H-08/H-09/H-10 | 每步一个 commit；不 force push |
| P5 人工常态化（流程） | 把 §5 清单挂到 PR 模板/发版检查；每步跑附录 B | H-01 至 H-20 | 评审流程 | 每个 UI PR 附检查结果 | 不需要回滚 |

### 7.1 只改文档就能完成的

- 统一 `11.5px`、主题切换、`api()`、权限矩阵、宽度集合的口径（X-01 至 X-08）。
- 更新 README 数据目录、ui-spec 接口数量（X-13、X-17）。
- 决定 `native-engine-image.yml` 的去留（X-14）。
- 把本报告 §3 的 canonical 条目合并成团队规则（已落 `rules.md`）。
- 把团队知识里的权限描述补全（需要团队知识 owner 操作，本任务未改）。

### 7.2 需要开发实现的小改动

- `scripts/check_rules.py` 与 CI 接线。
- `/api/*` 白名单 Go 测试。
- fpk 模板快速校验与版本正则。
- `.env.example` 键名一致性测试。
- UI S0/S1 的令牌与字号清理。

### 7.3 需要按 ui-spec 逐步落地的

- S2 壳层/卡片/导航视觉。
- S3 表格与三态。
- S4 反馈层。
- S5 信息架构与 hash。
- S6 页面结构拆分。
- S7 脏状态、断线 banner、骨架屏。
- S8 可访问性回归。

## 8. 剩余风险

1. **`index.html` 正在被另一个任务改造**。本报告所有行号、计数都以 `357fd0c` 为准；一旦 S0 开始，`font-size`/颜色/行号会变化。UI 规则应尽量用类名、函数名、令牌名定位，不要继续引用行号。
2. **53 条“可自动校验”里有 8 条是启发式**（CK-04、CK-11、CK-12、CK-13、CK-15、CK-16、CK-20、CK-22）。建议先 warn 1–2 个 PR，确认误报率后再改失败；否则第一次上线就会被大量历史存量卡住。
3. **UI 的视觉与交互规则无法在当前约束下进 CI**。仓库明确不引入 npm/构建链，硬加 Playwright 会违反另一条规则。短期只能靠人工清单；如果以后要自动化，应单独立项，不要混在本次改造里。
4. **权限、端口、Release 清理需要真机/平台验证**。静态检查只能证明代码里写了 2770/0640、健康检查读了 `CFDDNS_PORT`、workflow 里 `files` 只有 fpk，不能证明 NAS 上实际生效。
5. **规则分散在四个地方**。本报告和 `rules.md` 只是合并稿，团队知识、ui-spec、README 仍是各自 owner 的文本；如果不更新源文档，下次还会分叉。
6. **两个依赖方向值得单独评审，但不属于本次违规**：`config` 包反向依赖 `ddns`（`config/config.go:125` 使用 `ddns.NormalizeRecordMode`）；`dns` 包依赖 `config`（`dns/adguard.go:47` 使用 `config.AdguardInstance`）。两者都不违反“ddns/dns 不持久化配置”，但会让 `config` 与 `ddns` 更难拆。建议后续单独评估，不要在这次规则盘点里改。
7. **`fpk/template/manifest` 的 `platform=x86` 与镜像同时构建 arm64 的关系没有文档说明**。如果飞牛 ARM 设备要装，需要确认平台字段和镜像标签；本次只记录，不判断。
