# cf-ddns-sidecar 规则（v1）

日期：2026-12-15
基线：`357fd0c`（`origin/main`）
来源：团队知识三节、`ui-redesign-spec.md` v1.0、README、CI、Dockerfile、`docker-entrypoint.sh`、`scripts/`、`fpk/template`、`.gitattributes`、`.gitignore`、`.env.example`。逐条出处见 `rule-audit-2026-12-15.md` 的 §3。

用法：

- **必须** 是评审/CI 的硬约束，违反要改回来或说明理由。
- **建议** 是默认做法，允许按场景取舍，但取舍要写进 PR 说明。
- 每条都给了判定方式。标“人工判定”的，不放进 CI 门禁。
- 原文有矛盾或按原文不可执行的地方，已按盘点报告 §6 收窄；没有新增原文没提过的要求。
- 字号下限（11.5px / 12px）与主题手动切换是否列入 P2 尚未拍板，文中已标“待拍板”，拍板前按现状执行。

## A. 进程、模块与边界

### M-01 单容器、单进程、无中间件
一个容器、一个进程内完成测速、AdGuard 写入、DDNS 推送和后台；不引入内置数据库、消息队列或新的独立服务（外部 AdGuard 与 DNS 服务商 API 除外）。运行状态只落 `/app/data` 的 JSON/env 文件和 `/app/backup` 备份。
判定：新增 service、数据库、Redis/MQ 依赖即违反；`go.mod` 出现第三方模块要评审。来源：A-01、R-29。

### M-02 `web` 只做编排
`web/` 负责 HTTP、鉴权、调度、测速编排、DDNS 写入工具、日志与界面；不直接实现服务商签名，不直接实现底层测速。
判定：新增服务商签名只能落在 `ddns/signers.go`；新增测速算法只能落在 `engine/`。`web/server.go` 的 HMAC 只允许用于会话/密码，不得用于服务商 API。来源：A-02。

### M-03 `engine` 只测量
`engine/` 只负责 TCP、TLS/TTFB、带宽测量与排序；不得写 AdGuard，不得写 DDNS，不得读业务配置。
判定：`go list -f '{{join .Imports "\n"}}' ./engine` 不得出现 `ddns`、`dns`、`config`、`web`。来源：A-03。

### M-04 `ddns`/`dns` 只调外部 API
`ddns/`、`dns/` 只发外部请求；不持久化配置，不写 UI 文案，不决定页面怎么展示。
判定：两个包里不得出现 `os.WriteFile`、`os.Create`、`os.OpenFile`；用户可见文案由 `web` 组装。`dns -> config` 只允许用于 `AdguardInstance` 这类类型。来源：A-04、A-05。

### M-05 新配置项四处齐全
新增配置项必须在 `config` 定义，并通过 `web` 暴露：结构体与 JSON tag、加载/保存、`GET/POST /api/config`、前端输入与回填，至少一个测试。
判定：只在前端 `localStorage` 或只写 `ddns.env` 都算未完成。来源：A-06。

### M-06 Dockerfile 逐包 COPY
新增 Go 包必须在 `Dockerfile` 加一行 `COPY <pkg>/ <pkg>/`。
判定：`go test ./...` 中的 `TestDockerfileCopiesEveryGoPackage` 通过；`docker build` 能过。来源：A-07、R-17。

### M-07 Go 1.22，纯标准库
`go.mod` 保持 `go 1.22` 且无 `require`；不引入第三方 Go 依赖。
判定：`go list -m all` 只输出本模块；`go.sum` 为空。来源：A-08。

## B. 前端单文件与交互

### M-08 前端单文件、无构建链
后台只改 `web/static/index.html`，通过 `go:embed` 内嵌；不引入框架、npm、构建链、外链字体/图标/CDN。
判定：无 `package.json`/`node_modules`；页面无外链 `script`/`link`；无 Vue/React/Alpine/htmx 引用。来源：U-01、U-08。

### M-09 页面标识符冻结
保留 8 个页面 ID、现有 `onclick` 调用、`PAGE_META`、`goPage(el)` 调用方式；不重命名 JS 已引用的类名、ID、`data-*`。
判定：基线标识符快照无删除；新增可加，删除要评审。来源：U-03、U-05、U-21。

### M-10 业务判断留在后端
阈值、签名、写入名单、记录类型归一化都在 Go 侧；前端只展示和提交。
判定：前端没有决定“是否写入/写几条/写哪些”的分支；这类逻辑能在 Go 代码里指出唯一出处。来源：U-06。

### M-11 一屏一个 primary
每屏只有一个 primary 动作；“保存全部设置”只在 AdGuard、DDNS、测速页出现，其他页隐藏。
判定：按 ui-spec §3.3 的动作矩阵逐页检查。来源：U-23、U-49。

### M-12 hash 深链
每页写 `location.hash`；无 hash 默认概览，未知 hash 回概览；不改 `goPage(el)` 的签名与调用方式。
判定：刷新、后退、直接打开 `#history` 都停在正确页面，不报错。来源：U-22。

### M-13 对比度
正文和小字对比度 ≥4.5:1，非文本 ≥3:1，深浅主题都过。
判定：DevTools 对比度检查；登录、后台、抽屉、弹层都看。来源：U-12、ui-spec §1.2/§5.1。

### M-14 表格尺寸与可读性
表格行最小高 44，表头 40；数值用 `tabular-nums`；最佳行不能只靠颜色区分；空态/加载/错误占整行。
判定：CSS 值 + 灰度截图；移动端表头隐藏后仍能读出主信息。来源：U-30、U-40。

### M-15 六宽度无横向滚动
1440、1280、1080、900、700、390 六个宽度下 `document.documentElement.scrollWidth <= window.innerWidth`。
判定：浏览器逐档执行；表格、导航、弹层都看。来源：U-13、X-08。

### M-16 键盘与焦点
纯键盘可完成登录→切页→改设置→保存→历史明细→Esc；所有可交互元素有 3px `focus-visible`；移动端触控目标 ≥40×40；不用正 `tabindex`。
判定：拔掉鼠标走一遍；检查焦点环、Esc、焦点回到触发元素。来源：U-14、U-36、U-44、U-45、U-48。

### M-17 表单标签
每个输入有 `id` 且 `<label for>` 关联；没有可见标签时用 `aria-label`；不用 placeholder 代替标签；保留 `min/max/step`。
判定：抽查 29 个输入；静态覆盖率只能报告，S8 后要求全部关联。来源：U-37。

### M-18 状态必须带文字
状态不能只有颜色；状态词固定为“空闲、测速中、成功、失败”。
判定：观察页面与文案 grep；灰度截图下仍能区分状态。来源：U-24、U-39。

### M-19 页面消息与 Toast 分工
需要用户照抄、处理或多条明细的信息留在页面（banner/result panel）；Toast 只报“已完成”；400（本机检查）与 5xx（远端失败）分开说。
判定：触发一次 400、一次 5xx、一次导入失败；看信息是否留在页面。来源：U-42、U-43。

### M-20 错误与危险提示三段式
文案包含“会发生什么 + 影响范围/数量 + 能否撤销”；服务商原文放 `<code>`，不改写。
判定：删除域名、全部删除、DDNS 立即更新、导入配置、清除日志逐项检查。来源：U-24、U-42、U-45。

### M-21 颜色只用令牌
颜色只出现在令牌块；令牌块外不新增十六进制/rgb 颜色（favicon 和品牌 SVG 的固定品牌蓝除外）。
判定：S0/S1 期间只查新增行；S1 结束后目标为令牌块外 0。来源：ui-spec §5.2/§9.2、X-09。

### M-22 `!important` 与内联样式
不新增 `!important`（`.hidden` 除外）；不新增内联 `style`（动态宽度、隐藏文件输入除外）。
判定：`git diff` 新增行检查；存量 21 处内联样式在 S1/S2 迁移。来源：U-55、X-10。

### M-23 加修饰类，不改旧类名
新样式优先加 `.btn.danger`、`.banner.info`、`.pill.warn`、`.field.invalid`、`.is-loading`、`.is-dirty` 这类修饰类；不改 JS 已引用的旧类名。
判定：diff 中删除旧类名要说明调用点；新增样式优先落在新类上。来源：U-54。

### M-24 小步提交与回滚
每一步只动一层，单独 commit，可单步 revert；提交信息用 `ui(scope): …`；不 force push。
判定：PR 里能按 S0–S8 逐条 revert；提交信息可检索。来源：U-52、U-57。

## C. 运行时、部署与数据

### M-25 端口只有一个来源
后台端口由 `ddns.env` 的 `CFDDNS_PORT` 决定，默认 8080，支持热切换；健康检查必须跟随该端口，不能写死。
判定：`main.go` 的 `defaultListen`/`watchPortChange` 逻辑不被绕过；`Dockerfile` 的 `HEALTHCHECK` 含 `CFDDNS_PORT`。来源：A-10、R-10、R-14。

### M-26 数据目录与权限矩阵
数据目录 `/app/data`、备份目录 `/app/backup`；每种部署方式都要把这两个目录挂到持久化位置。入口脚本以 root 修属主后降权到 `app`；有 package 组时目录 2770 setgid、敏感文件 0640；无组时 0777/0600；属主改不动时 0644 并输出告警。
判定：NAS 上 `ls -ld /app/data`、`ls -l config.json ddns.env dashboard-password` 与矩阵一致；不得静默放宽权限。来源：A-13、R-15、R-16。

### M-27 分发与 Release 附件
分发 Docker 多架构镜像（amd64/arm64）和飞牛 `.fpk`；GitHub Release 的附件只放 `.fpk`。Docker 镜像仍单独推 DockerHub。
判定：`release.yml` 的 `platforms` 与 `files` 匹配；“只挂 fpk”指 Release 附件，不指分发渠道。来源：A-11、R-12。

### M-28 CI 三件套
CI 必须通过 `gofmt`（有输出即失败）、`go vet ./...`、`go test -race ./...`。
判定：`ci.yml` 三步存在且失败会挡住合并。来源：A-09、R-11。

### M-29 后端接口冻结
`/api/*` 的路径、方法、请求字段保持不变；新增或修改端点先改规范并评审。前端不猜、不补接口没有的数据。
判定：24 个路由与附录 C 白名单一致；前端调用的路径是白名单子集。来源：U-02。

### M-30 FPK 打包前置校验
打包前 `wizard/install`、`wizard/config`、`app/ui/config` 必须通过 `build_fpk.py` 的校验；`FPK_VERSION` 必须是 `X.Y.Z`。
判定：`python3 scripts/build_fpk.py` 不报模板错误；版本正则通过。来源：R-21、R-22、R-23。

### M-31 脚本换行、执行位与路径
仓库与脚本一律 LF；`fpk/template/cmd/*` 必须可执行；生命周期脚本用 `TRIM_PKGVAR`，不硬编码 `/vol1/...`。
判定：`git ls-files --eol` 无 `i/crlf`；`git ls-files -s fpk/template/cmd` 全是 `100755`；代码行不含 `/vol[0-9]`。来源：R-19、R-27。

### M-32 密钥与产物不入库
`.env`、`config.yaml`、`config.json`、`ddns.env`、`dashboard-password`、数据目录、`dist-fpk/`、`*.fpk`、`fnpack*` 不进 git，也不进 Docker 构建上下文。
判定：`git ls-files` 不命中这些文件；`.dockerignore` 覆盖同类条目。来源：R-20。

### M-33 AdGuard 与 DDNS 的写入边界
AdGuard 只改本程序认领的域名，其他记录不碰；DDNS 的“同步几条 IP”是对齐不是追加；测不出 IP 时不删除旧记录。
判定：`dns/adguard_test.go`、`ddns/clear_test.go` 通过；真实 AdGuard 里放一条外部记录做对照。来源：R-06、R-07。

### M-34 密钥留空不覆盖
DDNS 密钥输入留空表示“不修改已保存的值”，不得写成空字符串覆盖。
判定：凭据保存用例通过；改域名不重填密钥后仍能工作。来源：R-05。

### M-35 Python 回退镜像必须有 brotli
保留 Python 回退引擎时，镜像必须安装 `brotli`；缺了会导致数据源解析出 0 节点。
判定：`Dockerfile` 有 `pip install ... brotli`；容器内跑一次 Python 引擎能拉到节点。来源：R-02、R-03。

### M-36 发版说明与旧 Release 清理
发版说明只写当前版本一节，不堆历史；发版后正式 `vX.Y.Z` Release 只保留最近 3 个，当前版必须保留，draft/prerelease/其他命名 tag 不碰。
判定：`release.yml` 的 `body` 与清理脚本符合；发版后人工核对。来源：R-13、R-30。

### M-37 测速必须直连
测速量的是本机到 Cloudflare 边缘的链路，不能被代理污染；native 引擎用自定义 Dial，不读代理环境变量；Python 回退保持 `FORCE_DIRECT`。
判定：`engine/native.go` 的 Transport 不设置 `Proxy`/`ProxyFromEnvironment`；`engine/cfnb.go` 保持 `FORCE_DIRECT: true`；真机对比一次直连与代理环境下的结果。来源：R-04。

## D. 建议

### S-01 先结论后解释
文档、报告、提交说明先给结论和事实，再解释；不写“总的来说”“综上所述”“值得注意的是”“不难发现”。
判定：人工抽查 + 词表 warn。来源：B-01。

### S-02 不用空泛词
不用“强大、优雅、极致、丝滑、赋能、闭环、抓手、打造”这类词。
判定：词表 grep；命中后人工确认是否引用原文。来源：B-02。

### S-03 判断带依据，允许写风险
每个判断尽量给数字、文件、行为或结果；没验证就直说；允许承认没做完、有风险、有取舍。
判定：人工判定。来源：B-04、B-05。

### S-04 注释写原因
注释只写代码看不出来的原因、坑、边界、兼容性；不复述代码，不加分隔线横幅、emoji、作者签名、“注意：”模板话。
判定：人工抽查；新增代码不得出现横幅和“注意：”。来源：C-02。

### S-05 不过度抽象，命名朴素
只在一个地方用的逻辑不拆多层函数或配置项；不加没人用的参数、开关、兼容分支；命名具体，不用 `dataManager`、`handleUltimate`、`smartXxx`。
判定：人工评审 + 明确词表 grep。来源：C-03、C-04。

### S-06 不留调试残留
不留无意义防御代码、重复 try/catch、调试 `console.log`、占位 TODO、示例数据。
判定：`console.log`/`TODO`/`FIXME` grep；防御代码人工看。来源：C-05。

### S-07 改动尽量小
能在原结构里改就不重构；清理旧代码先保证行为不变、测试通过，不大拆大改。
判定：diff 大小与范围人工评审；`go test` 必须通过。来源：C-08。

### S-08 文案短、直白、动词开头
按钮 ≤6 字，动词开头；导航名与页面标题一致；风险句按三段式；不堆感叹号。
判定：人工读页面 + 文案 grep。来源：B-06、U-24。

### S-09 两套主题都检查
深浅主题都检查登录页、后台、抽屉、弹层；组件内不写 `prefers-color-scheme`，只在令牌块覆盖。
判定：人工切换系统主题；新增样式不得出现组件级 dark media。来源：U-12、X-11。

### S-10 三态统一
加载、空、错误三态统一：骨架 3 行、空态 64、列表空 96、读取失败带重试。
判定：概览、历史、重写预览逐页检查。来源：U-47。

### S-11 断线与超时
轮询连续失败 2 次显示断线 banner，成功 1 次后消失；请求超时 15s，用 `AbortController`，不改接口路径/字段。
判定：停后台 6 秒看 banner；恢复后 3 秒内消失并刷新数据。来源：U-47、X-04。

### S-12 扁平 + 1px 线
卡片、表格保持扁平 + 1px 线；不用大阴影、渐变、玻璃拟态、装饰插画。
判定：视觉评审；`box-shadow` 只用于浮层。来源：C-07、U-20、U-28。

### S-13 字号与字重收敛
字号按规范表；字号下限待拍板（A 保留 11.5px 现状，B 统一 12px），拍板前不新增其他半像素字号；字重只用 400/500/600；数字 `tabular-nums`；IP/速度/时间用 mono。
判定：CSS 统计；拍板前只检查“不新增半像素字号”，拍板后再定 11.5/12 的收敛目标；存量 1 处 700 在 S2 收敛。来源：ui-spec §5.3、X-01、X-12。

### S-14 圆角、间距、层级用令牌
间距按 4px 基准的 `--sp-1..10`；圆角 4/6/8/12/999；结构边框 1px；层级 20/40/60/80/150/200/300；`prefers-reduced-motion` 下关闭动画。
判定：CSS 变量与 media 检查。来源：U-25、U-26、U-27、U-35、U-38。

### S-15 样式顺序固定
`<style>` 按“令牌→重置/基础→布局壳层→通用组件→页面专用→响应式”组织；页面专用不得早于通用组件。
判定：人工看 `<style>` 段落顺序。来源：U-53。

### S-16 图标几何同步
`scripts/make_icon.py` 的 `RADIUS`、`BOLT` 与 `index.html` 三个内联 SVG 保持一致。
判定：人工比 SVG `viewBox`/路径与 PNG 生成结果。来源：R-24。

### S-17 预览重新构建
改 `index.html` 后重新编译（`go:embed`），浏览器强刷；静态文件无内容哈希。
判定：开发流程检查。来源：U-58。

### S-18 升级迁移放入口脚本
Docker 覆盖升级不执行宿主机生命周期脚本；旧备份搬迁、权限修正这类每次启动必须做的事放 `docker-entrypoint.sh`，不能只放 `cmd/*`。
判定：部署改动评审；升级演练。来源：R-17、R-18。

### S-19 外部依赖沿用白名单
继续用 Cloudflare speed、局域网 AdGuard API、四家 DNS OpenAPI、经代理的 GitHub raw 优选源；新增外部服务/域名要评审。
判定：新增 `http(s)://` 常量时人工确认。来源：A-12。

### S-20 权限 fallback 要告警
无 package 组或属主改不动时，按 entrypoint 的 fallback 执行，并输出警告，不静默放宽权限。
判定：真机看启动日志；`ls -l` 对照。来源：R-15、R-16。

### S-21 每步跑回归清单
每个 UI 步骤跑附录 B：登录、概览、域名、AdGuard、DDNS、测速、历史、备份、密码、日志、主题/宽度。
判定：PR 附检查结果；发版前再跑一遍。来源：U-59。
