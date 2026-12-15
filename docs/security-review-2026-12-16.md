# cf-ddns-sidecar 安全与权限复查（2026-12-16）

基线：`origin/main` = `acbcfb2`（chore(ci): 加 check_rules --strict 门禁，补生命周期脚本失败兜底 #11）。
只读复查，未改任何代码、未提交。

## 0. 与 v1.8.0 的差异说明

本地这份 clone 是**单提交浅克隆**（`git rev-list --count HEAD` = 1，`git tag --list` 为空，`.git/shallow` 存在），
147 个文件全部以「新增」出现在 `acbcfb2` 里。因此**无法在本地计算 v1.8.0 与 main 的实际 diff**，
下面关于 PR #11 的范围只能依据提交说明，不能算作已核实：

- 说明里写的是：新增 CI job `rules` 跑 `scripts/check_rules.py --strict`；给 `config_init`、
  `install_init`、`install_callback`、`uninstall_init`、`uninstall_callback`、`upgrade_init`、
  `upgrade_callback` 补 `fail()`；把 `|| true` 与静默失败的 docker 调用改成留痕。
- 按内容核对：`.github/workflows/ci.yml:49-60`、`scripts/check_rules.py:821-828` 与 7 个生命周期脚本的
  `fail()` 与这段说明一致。CK-22 属于 `HEURISTIC`（`scripts/check_rules.py:87`），只报 WARN，
  `--strict` 不会因它退出 1——即这道门禁对「脚本里有没有 fail()」没有强制力。

**对结论的影响**：本文所有发现都落在文件权限、会话、转发头、外部请求这些与 PR #11 无关的代码上；
PR #11 改动的 CI 门禁与 `fail()` 兜底本身不引入新的攻击面（`fail()` 只是把错误写进
`TRIM_TEMP_LOGFILE` 或 stderr）。唯一的差别是：v1.8.0 的生命周期脚本里没有 `fail()`，
出错时更安静——属于可观测性差异，不影响下面任何一条的严重级别。

## 1. 威胁模型与假设

| 对手 | 能力 | 本报告相关面 |
|---|---|---|
| A 局域网内其他设备 | 能访问 `http://NAS:端口`，没有登录密码 | 登录接口、限流、未鉴权端点、明文 HTTP |
| B 本机其他用户 / 同机其他容器 | 能读宿主 `/vol*/@appdata/...`、能连 `127.0.0.1` | 文件权限、`/api/candidates` 口令、密码文件 |
| C 经反代 / Cloudflare Tunnel 的公网访问者 | 请求在程序眼里来自 127.0.0.1，可自带任意请求头 | 转发头信任、限流、会话、证书 |
| D 构建与分发链 | 能影响镜像、依赖、Actions | 基础镜像、pip、fnpack、workflow 权限 |

假设（不成立时部分结论要重估）：

1. 后台端口没有在路由器上做公网端口映射（README 也是这么建议的），公网访问只经反代或隧道。
2. NAS 是多用户环境，`/vol*` 下其他目录对其他本地用户可读是常态。
3. 程序以容器内 uid 1000（`app`）运行，入口脚本以 root 先修目录属主（`docker-entrypoint.sh:48-151`）。
4. `config.json` / 备份文件**可能被用户手工改过**（README 明确说备份可以手改），所以导入路径按不可信输入对待。

## 2. 发现列表

严重级别的口径：Critical = 未认证即可拿到密钥或改解析；High = 认证可在合理时间内被绕过后直接接管后台，
或密钥对本机其他用户可见；Medium = 需要额外前置条件（同机写权限、明文链路、用户误操作）；
Low = 需要较高前置条件或影响有限。

### SEC-01 登录限流可被伪造的转发头绕过（High）

- 位置：`web/guard.go:43-59`（`clientIP`），限流器在 `web/guard.go:130-150`；调用点
  `web/server.go:573-577`、`web/server.go:656-660`。
- 证据：连接来自 loopback 时，`clientIP` **无条件**采信 `CF-Connecting-IP`，其次取
  `X-Forwarded-For` 的**第一段**（`guard.go:45-53`），既不校验是不是合法 IP，也不校验请求是否真的
  经 Cloudflare。而 `isTrustedProxy` 只判 `RemoteAddr` 是否 loopback（`guard.go:27-30`）。
- 影响：按本仓库自己描述的主流部署（cloudflared / Nginx / Caddy 反代在宿主机，请求到程序时全是 127.0.0.1），
  攻击者每次请求换一个 `CF-Connecting-IP` 或 `X-Forwarded-For` 就能让 `loginThrottle` 每次都看到新 key，
  「连续失败 5 次锁 5 分钟」形同不存在。500ms 的 `loginFailDelay` 只能把单路速度压到 2 次/秒，并发 20 路
  就是 40 次/秒，与代码注释（`guard.go:111-116`）想防的场景完全一致，但没防住。
  同时 `failState` 按任意字符串建键，唯一性可控 → map 无上限增长（清理要等某条记录
  `lastSeen` 超过 24 小时且恰好第 256 次调用，`guard.go:137-139`、`190-196`）。
- 验证方式：起服务，`curl -X POST 127.0.0.1:8080/api/login -H 'CF-Connecting-IP: 1.1.1.1' -d '{"password":"x"}'`
  连续 20 次，每次换 IP，观察是否始终返回 401 而从不返回 429；对照组不带该头，第 6 次应得 429。
- 修复建议：引入 `CFDDNS_TRUSTED_PROXY`（默认只信 loopback）+ 只取 `X-Forwarded-For` **最后一跳**
  或与 `CF-Connecting-IP` 交叉校验；对取到的值做 `net.ParseIP` 校验，非法则退回 `RemoteAddr`；
  `failState` 加条数上限（如 10k，超了先清最旧）。
- 工作量：半天（含测试 `guard_test.go` 补两个用例）。

### SEC-02 数据目录回退到 0777、密钥文件回退到 0644（High，条件触发）

- 位置：`docker-entrypoint.sh:71-75`（无 `.package-gid` 时 `chmod 0777 "$DATA_DIR"`）、
  `docker-entrypoint.sh:80-91`（`chown` 失败时对 `ddns.env`/`config.json`/`dashboard-password`
  一律 `chmod 0644`）；生成端在 `fpk/template/cmd/main:227-231`（`chmod 0777 "$DATA_REAL"`）与
  `fpk/template/cmd/main:290`（`chmod 0644 ddns.env`）。
- 证据：数据目录里放的是 `config.json`（含 AdGuard 密码）、`ddns.env`（含四家 DNS 密钥）、
  `dashboard-password`（后台明文密码）。正常路径是 2770 + 0640（`docker-entrypoint.sh:54-62`、`80-87`），
  但两条回退分支会退到「任何人可读/可写」。触发条件是 `.package-gid` 不存在（生命周期脚本没跑过、
  或用户自己写 compose 部署）。
- 影响：本机任意用户或同机任意容器可直接读走全部密钥与后台密码；0777 还允许替换
  `config.json`（把 DDNS 指向攻击者域名、把 AdGuard 地址指向自己的服务器）。同一个目录下的
  `/app/data/cfnb/main.py` 是 Python 回退引擎每次启动前从镜像复制过来再执行的文件
  （`engine/cfnb.go:92-105`），目录对所有人可写时存在「复制后、执行前被换掉」的窗口。
- 验证方式：在无 `.package-gid` 的目录上启动容器，`ls -ld /app/data` 应为 `drwxrwxrwx`；
  `stat -c %a /app/data/ddns.env` 在 `chown` 失败场景下为 644。
- 修复建议：回退时不要放开到 0777，改为 0770 并在日志里明确告警「同组用户可读写」；
  密钥类文件回退上限设成 0640（至少不是 0644），密码文件保持 0600；
  在 `config.Save` 里对已存在文件做一次「不比 0640 更宽」的收紧（目前是直接覆盖成 0640，方向是对的，
  `config/config.go:506-510`）。
- 工作量：1 天（容器入口 + 两个 fpk 脚本 + 手工验证三种安装路径）。

### SEC-03 生命周期脚本把后台密码写成 0644（Medium）

- 位置：`fpk/template/cmd/config_callback:181-194`（`chmod 0644 "$tmp"` 后 `mv`）。
- 证据：注释写「0644 是给容器里的 app 用户读的；数据目录本身由入口收紧为 2770」，但入口脚本**只在容器
  启动时**跑一次；用户每次在「应用设置」里存一次密码，文件就回到 0644 并保持到下次重启。
  同一脚本对 `ddns.env` 也是 0644（`config_callback:145`）。
- 影响：宿主机上任何能穿过数据目录的用户都能读到后台登录密码（以及经 `set_kv` 写入的密钥）。
  若数据目录是 2770，威胁被削弱为「package 组内可读」；若走了 SEC-02 的 0777 回退，则是任意用户可读。
- 验证方式：装包后在「应用设置」改一次密码，`stat -c %a <data>/dashboard-password` 应为 644。
- 修复建议：改写 0640 并使用 `app` 所在组的 GID（脚本已能从 `.package-gid` 拿到）；
  或干脆不 chmod，靠 `mv` 保留 `mktemp` 的 0600。
- 工作量：2 小时。

### SEC-04 升级前备份的副本被显式放开成其他人可读（Medium）

- 位置：`fpk/template/cmd/upgrade_init:162-178`。
- 证据：为了让容器内 uid 1000 能读，脚本对备份目录 `chmod o+x`，并对每个备份文件在「属主不是 1000
  且其他人不可读」时 `chmod o+r`。备份内容是 `config.json`、`ddns.env`、`dashboard-password`
  的完整副本（`upgrade_init:126`）。
- 影响：升级窗口里，宿主机上任意本地用户可读全部密钥与密码；这与程序自己写快照时刻意用 0600
  （`config/backup.go:46-56`）的策略相反，等于给同一条数据留了更宽的一扇门。
- 验证方式：`ls -l <backup>/<时间戳>/` 在升级后检查是否出现 `-rw-r--r--`。
- 修复建议：改为 `chgrp` 到数据目录的组 + `chmod g+r`（配合 2770 的 setgid 目录已经能继承组），
  只有在组也对不上时才退到 `o+r`，并把回退写进日志。
- 工作量：半天（含真机升级一次验证）。

### SEC-05 会话是 30 天固定令牌，登出不能吊销，令牌落在 localStorage（Medium）

- 位置：`web/server.go:502-505`（`sessionTTL = 30 * 24h`）、`web/server.go:530-552`（签名与校验）、
  `web/server.go:607-617`（Cookie）、`web/server.go:619-623`（登出只清 Cookie）、
  `web/static/index.html:1884-1893`（令牌存 `localStorage`）。
- 证据：令牌 = `过期时间戳.HMAC(密码派生密钥)`，服务端不存会话；`handleLogout` 只下发一个过期 Cookie，
  服务端没有任何吊销手段。令牌有效期只受 30 天绝对时间约束，没有空闲超时，也没有「每次登录换发」。
- 影响：令牌一旦泄露（浏览器插件、共用浏览器、localStorage 被读到），30 天内一直可用，用户「退出登录」
  并不失效；只有在后台改密码才会让旧令牌全部失效（`server.go:684-687` 依赖密码派生密钥）。
  令牌放在 localStorage 而非 HttpOnly Cookie，意味着任何 XSS 都能直接取走（本文件 SEC-10 说明当前
  XSS 面很小，但 CSP 里有 `script-src 'unsafe-inline'`，`web/guard.go:213-221`，没有第二道防线）。
- 验证方式：登录后取出 token，点「退出登录」，再带同一 token 请求 `/api/status` → 仍 200。
- 修复建议：TTL 收到 7 天并加空闲超时（如在令牌里带 `iat`，每次请求滑动续签）；登出时把令牌指纹
  写进一个短 TTL 的吊销表（内存即可，重启失效可接受）；前端优先用 HttpOnly Cookie 携带会话。
- 工作量：1 天（涉及前端登录态与 `guard_test.go` / `password_test.go` 的既有断言）。

### SEC-06 全链路明文 HTTP，AdGuard 凭据走 Basic over http（Medium）

- 位置：`main.go:202-209`（`http.Server`，无 TLS）、`docker-compose.yml:17` /
  `fpk/template/app/docker/docker-compose.yaml:14`（`network_mode: host`）、
  `dns/adguard.go:52,59-62`（缺协议时自动补 `http://`，随后用 Basic Auth）、
  `web/guard.go:82-88`（`isHTTPS`）。
- 证据：程序自身不提供 TLS；登录密码、会话令牌、导出文件（含全部密钥）全部以明文经过局域网。
  AdGuard 地址若不带协议会被补成 `http://`，用户名/密码以 Basic 头发出去（`dns/adguard.go:84-86`）。
- 影响：局域网内嗅探（同网段设备、被入侵的 IoT）可拿到后台密码与全部 DNS 密钥。用户按 README 建议用
  Tailscale/ZeroTier 时链路是加密的，风险下降；直接用 `http://NAS:8080` 则是明文。
- 验证方式：`tcpdump -i any -A port 8080` 抓一次登录，能看到 `"password":"..."` 明文。
- 修复建议：不引入证书体系的前提下，至少在文档与启动横幅里写明「本服务只应经内网或加密隧道访问」
  （横幅目前只说「访问限制: 无」，`main.go:457`）；AdGuard 支持 https 时优先用 https 地址；若要彻底解决，
  增加 `CFDDNS_TLS_CERT`/`KEY` 可选配置（属于新功能，需按 config 边界加字段）。
- 工作量：文档/横幅半天；可选 TLS 2~3 天。

### SEC-07 任意站点可以 iframe 嵌入后台（Medium）

- 位置：`web/guard.go:206-224`，关键是 `frame-ancestors *`（`guard.go:221`），并显式不加
  `X-Frame-Options`（注释解释了原因：飞牛桌面用 iframe 嵌入）。
- 证据：CSP 的 `frame-ancestors *` 允许任何来源把后台页面嵌进 iframe。
- 影响：点击劫持。攻击者页面可以叠一层透明 iframe，诱导已登录用户点到「立即测速」「删除域名」「保存」
  这类按钮。因为同源策略，攻击者读不到响应，但「让用户点一下」足以造成解析被改、AdGuard 记录被清。
- 验证方式：本地起一个页面 `<iframe src="http://nas:8080/">`，能正常加载即为成立。
- 修复建议：把 `frame-ancestors` 收窄到飞牛桌面的实际来源（需要先确认真机上桌面 iframe 的 origin），
  拿不到就退一步用 `frame-ancestors 'self' http://*.*.*.*:*`（不如精确 origin，但显著减少暴露面）。
  属于取舍，需产品确认，见第 4 节。
- 工作量：确认 origin 半天；改一行 + 回归半天。

### SEC-08 hosts 定时同步绕过 cfgMu，可能丢保存（Medium，并发/一致性，非攻击面）

- 位置：`web/hosts.go:394-421`（`syncHostsNow`），对照 `web/domains.go:222-258`、
  `web/server.go:1171-1296`、`web/switch.go:37-79` 的「`cfgMu` → 克隆 → 落盘 → 替换」协议。
- 证据：`syncHostsNow` 只持 `s.mu` 就直改 `s.cfg.HostsEntries` / `s.cfg.HostsSyncedAt`，然后
  `toSave.Save()`，全程没有 `s.cfgMu`，也不检查/递增 `cfgGen`。`s.cfgMu` 的注释（`server.go:95-98`）
  明确要求这一段必须串行化，否则「两个并发保存都从旧快照出发，后写的把前一个的改动整段丢掉」。
- 影响：用户保存设置的同一时刻 hosts 定时同步落盘，磁盘上的 `config.json` 可能是「hosts 新账本 +
  用户旧设置」，而内存里是用户的新设置；重启后用户刚改的设置消失。不是提权，但属于用户可见的数据丢失，
  且正好落在这份复查的第 6 项范围内。
- 验证方式：`go test -race` 抓不到（都持 `s.mu`），需要按顺序构造：把 hosts 间隔设为 1 分钟、
  在同步临界点调 `/api/config` 保存，比对磁盘与界面的 `interval_minutes`。
- 修复建议：`syncHostsNow` 改成与 `rememberRewritten`（`server.go:1665-1698`）同一套：
  `cfgMu.Lock()` → 取快照 → 检查 `configGeneration` → 保存 → 只在指针未变时回写 → `Unlock`。
- 工作量：半天（含一个顺序测试）。

### SEC-09 导出全部密钥的接口是 GET（Low）

- 位置：`web/transfer.go:452-476`。
- 证据：`/api/config/export` 用 `GET` 返回含 AdGuard 密码与四家密钥的 JSON（`transfer.go:137-223`），
  只加了 `Cache-Control: no-store`。
- 影响：跨站顶层的 GET 导航会带上 Cookie（`SameSite=Lax` 不拦顶级导航），攻击者可以诱导已登录用户
  访问该地址，把包含全部密钥的文件存到用户下载目录；攻击者读不到内容，属于「制造泄露机会」而非直接窃取。
  其它写接口都是 POST/PUT/DELETE + `Content-Type: application/json`，跨站会被预检拦住，这一点是好的。
- 验证方式：从另一个站点页面 `window.location = "http://nas:8080/api/config/export"`，观察是否直接下载。
- 修复建议：改成 POST（前端本来就是按钮触发），或要求二次输入当前密码。
- 工作量：2 小时。

### SEC-10 `escapeHtml` 不转义单引号，且被拼进内联 `onclick` 的 JS 字符串（Low）

- 位置：`web/static/index.html:3095-3097`（只替换 `& < > "`）、`web/static/index.html:3215-3221`
  （`onclick="...copyIP('${escapeHtml(v)}')"`）。
- 证据：`v` 会进入单引号包裹的 JS 字符串字面量，而 `escapeHtml` 不处理 `'`。当前 `v` 来自
  `node.ip`（引擎解析出的 IP）与历史记录的 IP，正常路径下是 `net.ParseIP` 的产物，不含引号，
  所以现在打不通；但这是「输入校验撑着、编码层没兜住」的结构，任何一处放宽 IP 校验就会变成 XSS。
  好在其它渲染点做对了：`placeParts` 对 `place/full/code` 都做了 `escapeHtml`
  （`index.html:2963-2979`），列表项、域名、日志分别用 `textContent`（`index.html:517` 的注释、
  `2195`、`2202`）。
- 影响：潜在存储型 XSS → 直接取走 localStorage 里的会话令牌（见 SEC-05）。
- 验证方式：临时把某条 `last_ips` 改成 `1'"><img src=x onerror=alert(1)>`，页面加载即触发。
- 修复建议：`escapeHtml` 增加 `'` → `&#39;`；`ipCell` 不用内联 `onclick`，改成
  `addEventListener` + `dataset`（顺带能去掉对 `'` 的依赖）。
- 工作量：2 小时。

### SEC-11 外部响应体没有大小上限（Low）

- 位置：`dns/adguard.go:92`、`ddns/aliyun.go:225`、`ddns/cloudflare.go:251`、`ddns/dnspod.go:255`、
  `ddns/huawei.go:176`，全部是 `io.ReadAll(resp.Body)`。
- 证据：源列表下载有 8MB 上限（`web/sources.go:216`），测速 trace 有 32KB（`engine/native.go:628`），
  EIV 8KB（`web/eiv.go:167`），域名校验 4KB（`web/cfcheck.go:139`）；只有 AdGuard 与四家 DNS 的响应
  是无上限读取，且错误信息会把响应原文写进日志（如 `ddns/dnspod.go:260`）。
- 影响：AdGuard 地址是可配置的（`/api/config` 或导入的备份），一个被指向恶意/异常服务的配置可以让
  进程按对方给的体积吃内存；响应原文进日志还允许对方塞换行伪造日志行。
- 验证方式：用 `nc -l` 起一个无限吐字节的服务，把 AdGuard 地址指过去，观察 RSS。
- 修复建议：统一 `io.LimitReader(resp.Body, 1<<20)`；进日志的响应原文先做换行截断。
- 工作量：半天。

### SEC-12 Python 回退引擎的子进程继承全部环境变量（Low）

- 位置：`engine/cfnb.go:105-107`。
- 证据：`cmd.Env = append(os.Environ(), ...)`，而进程环境里可能有 `DSA_PASSWORD`、`CF_API_TOKEN`、
  `ALIYUN_ACCESS_KEY_SECRET` 等（`main.go:162-166`、`config/ddns.go:212-225` 优先读进程环境）。
  另外 `CandidatesURL` 里带着本轮候选口令，会被写进 `/app/data/cfnb/config.json`（`engine/cfnb.go:97-100`，
  0600，随 unstage 失效）。
- 影响：`third_party/cfnb/main.py`（2000 行第三方脚本 + `aiohttp`/`requests`）及其依赖能读到全部密钥；
  默认走 Go 引擎（`main.go:170-174`）时不触发，只有 `CFDDNS_SPEED_ENGINE=python` 或排障回退时成立。
- 验证方式：`CFDDNS_SPEED_ENGINE=python` 启动，在 `main.py` 里 `print(os.environ)` 可见密钥。
- 修复建议：子进程用白名单环境（`PATH`、`PYTHONUNBUFFERED`、`PYTHONIOENCODING`、`TZ`、`HOME`、`TMPDIR`）。
- 工作量：2 小时。

### SEC-13 供应链：镜像、依赖、Actions、fnpack 都没有固定到不可变版本（Low）

- 位置：`Dockerfile:2`（`golang:1.22-alpine`，无 digest）、`Dockerfile:29`（`python:3.12-alpine`，无 digest）、
  `Dockerfile:45-46`（`apk add` + `pip install aiohttp requests brotli`，无版本约束）、
  `.github/workflows/*.yml`（`actions/checkout@v4`、`docker/build-push-action@v6`、
  `softprops/action-gh-release@v2` 等按 tag 引用）、`.github/workflows/release.yml:70-87`
  （`curl` 下载 fnpack，仅用 `file` 判断是不是 ELF）。
- 证据：`FNPACK_URL` 来自仓库 Variables，默认直链 `https://static2.fnnas.com/fnpack/fnpack-1.2.3-linux-amd64`；
  没有 sha256 校验。基础镜像每次构建都会拿到新的 patch 版本。
- 影响：任一环节被替换都会进入发版产物（fpk 里装的是 DockerHub 镜像）。风险主要落在维护者侧，
  与终端用户权限无关。
- 验证方式：`docker build --no-cache` 两次对比 `docker image inspect` 的 digest 会不同。
- 修复建议：基础镜像按 digest 固定；`pip install 'aiohttp==x.y.z'` 等；Actions 按 commit SHA 固定；
  fnpack 增加 sha256 校验（把值写进 workflow 或仓库 Variables）。
- 工作量：半天，之后每季度手动升一次。

### SEC-14 测速/校验探针不校验证书；用户可配置任意外部来源（Low，设计取舍）

- 位置：`engine/native.go:566-570` 与 `684-688`、`web/eiv.go:145`、`web/exitgeo.go:107`
  （`InsecureSkipVerify: true`）；来源链接校验在 `web/server.go:970-990`、抓取在 `web/sources.go:192-221`。
- 证据：探针要连「任意候选 IP + 用户域名做 SNI」，校验证书会让绝大多数候选直接失败，所以关校验是必要的
  （注释也写明了「只读公开的 trace，不传任何凭据」）。来源链接只允许 http/https，8MB / 20s / 4 并发。
- 影响：1) 链路中间人可以伪造 trace 的 `colo`，进而影响「按国家筛」的结果（会把候选错误剔除或保留），
  但拿不到任何凭据；2) 已登录用户可以让程序请求任意 http(s) 地址（含内网），响应只被当作 IP 文本解析，
  最多把少量内容写进日志——属于「管理员本来就有的能力」，不是越权。
- 验证方式：改 hosts 把 `speed.cloudflare.com` 指到本地伪造服务，观察 `/cdn-cgi/trace` 的 colo 被采纳。
- 修复建议：无需改探针；可以在日志里区分「机房来自未校验的 trace」，并给来源抓取加「禁止私网地址」开关
  （默认关，避免影响用户自建源）。
- 工作量：0（接受）/ 可选半天。

### SEC-15 `/api/health` 匿名返回版本号（Low）

- 位置：`web/server.go:253-254`、`web/server.go:2539-2541`。
- 证据：这个端点不鉴权，返回 `{"status":"ok","version":"v1.8.0"}`。Dockerfile 的 HEALTHCHECK 依赖它
  （`Dockerfile:71-72`）。
- 影响：局域网内可无害探测版本，便于针对已知问题。信息价值低。
- 验证方式：`curl http://nas:8080/api/health`。
- 修复建议：保留 `status`，把 `version` 去掉或改为需要登录的 `/api/status` 里才返回。
- 工作量：1 小时。

### SEC-16 入口每次启动递归 chown 整个数据目录（Low）

- 位置：`docker-entrypoint.sh:53-62`（`chown -R app:... "$DATA_DIR"`）。
- 证据：`/app/data` 里除了配置文件，还有测速工作目录（`main.go:150-153`，`/app/data/cfnb`，
  含 8MB 下载缓存 `native-cache-v4.json`、`ip.txt`、`main.py`）。
- 影响：目录大时启动变慢；还会把用户自己放进数据目录的文件属主一并改掉（脚本注释说「只针对目录本身」，
  但 `-R` 是递归的，与注释不符）。
- 验证方式：在数据目录里放一个 10 万文件的子目录，测启动耗时。
- 修复建议：只对固定的几个文件名做 chown，不递归；工作目录单独处理。
- 工作量：2 小时。

### SEC-17 升级前恢复不校验备份目录名（Low）

- 位置：`config/restore.go:73-87`。
- 证据：程序自己的快照用 `snapshotPattern` 严格匹配 `YYYYMMDD-HHMMSS`（`config/backup.go:37`、
  `newestSnapshot` 在 `config/backup.go:154-173`），但升级前恢复这条路径只要求「目录里有 config.json」，
  再按目录名字典序取最大。
- 影响：只要数据目录为空（升级删目录、用户误删），`/app/backup` 下任意名字的目录只要排序靠后就会被采用。
  结合 SEC-02 的 0777，同机其他用户可预先放一个「时间戳很靠后」的目录，等下次空目录启动时被恢复。
- 验证方式：在备份根目录建 `zzz/`（含一份 config.json），清空数据目录后启动。
- 修复建议：复用 `snapshotPattern`（或明确接受任意目录名但在日志里点名来源，目前只记录来源路径）。
- 工作量：1 小时。

## 3. 已检查、未发现问题的项

- **全部 `/api/*` 鉴权覆盖**：`web/server.go:250-298` 的 mux 里，除 `/api/health`、`/api/login`、
  `/api/logout` 外全部套了 `s.auth`；`/api/candidates` 与 `/api/ipv6/candidates` 走
  `candidatesGuard`（登录态，或「loopback + 无转发头 + 本轮随机口令」，`server.go:300-343`），
  口令用 `subtle.ConstantTimeCompare`，每轮现生成并在 `unstageCandidates` 失效。
- **密码校验与空密码**：`subtle.ConstantTimeCompare`（`server.go:590`、`661`、`673`）；密码为空时
  `/api/*` 一律 503 而不是放行（`server.go:512-515`）；启动时读不到密码会生成 18 位十六进制而不是免登录
  （`main.go:508-528`、`server.go:2597-2604`）。
- **密码文件写入**：同目录临时文件 + `Sync` + `chmod 0600` + `rename`（`server.go:694-719`），
  不会读到写了一半的密码。
- **改密**：校验强度（`web/password.go:37-58`）、走同一套登录限流（`server.go:654-667`）、
  改完旧令牌因密钥派生而全部失效（`server.go:240-247`）。
- **配置保存原子性**：`config/config.go:476-524`，临时文件 + `Sync` + `chmod 0640` + 先写 `.bak` + `rename`；
  `ddns.env` 同样（`config/ddns.go:151-182`，且保留原文件权限、只改未注释的最后一条同名行）。
- **配置备份快照**：临时目录写完再改名，失败不发布；`0600`（`config/backup.go:46-56`）；
  只保留 3 份；只删匹配自身命名的目录，不碰用户放进去的东西（`backup.go:175-206`）。
- **导入/导出**：只读请求体到内存、1MB 上限（`transfer.go:485-493`）、只接受本应用格式与已知格式版本
  （`transfer.go:229-242`）、没有压缩包所以不存在压缩炸弹、文件名由程序生成（`transfer.go:470-472`）、
  `Cache-Control: no-store`。密钥只写白名单键（`transfer.go:128-135`、`config/ddns.go:253-270`），
  未知键明确报错而不静默丢。`/api/credentials` 的 POST 同样走白名单（`server.go:1360-1386`），
  这条比早期版本是收紧的。
- **路径穿越**：备份/恢复/日志/历史全部使用固定文件名或 `filepath.Join` 到已知目录，
  没有用户可控的文件名或路径进入文件系统调用；`/` 由 `http.FileServer(http.FS(embed))` 提供，
  不触碰真实文件系统（`server.go:290-294`）。
- **日志下载**：不存在「下载 app.log」的端点。界面日志来自 `/api/status` 的内存副本（最多 300 行，
  `server.go:2517-2537`），`app.log` 以 0600 打开并在每次 reopen 时重新收紧（`applog/applog.go:186-202`）。
- **启动横幅里的自动密码**：只打在控制台；写进 `app.log` 前被替换成「已隐藏」（`main.go:211-228`）。
  `install-debug.log` 只记录变量长度不记录内容（`config_callback:229-236`）。
- **外部请求超时**：源列表 20s（`sources.go:192`）、AdGuard 15s（`dns/adguard.go:52`）、四家 DNS 15s
  （`ddns/*.go`）、域名校验 3s+6s+8s 分批（`cfcheck.go:37-46`）、出口探测有独立预算（`server.go:2019-2023`）。
- **重定向**：探针类请求一律 `ErrUseLastResponse` 不跟跳（`native.go:579-581`、`eiv.go:153-154`）；
  域名校验最多跟 3 跳（`cfcheck.go:114-123`）；源列表跟默认 10 跳（可接受，因为它只解析文本）。
- **DNS 服务商证书校验**：四家都用默认 `http.Client`，走系统根证书，没有 `InsecureSkipVerify`。
- **命令执行**：Go 侧唯一的 `exec` 是固定 argv 的 `python3 main.py`（`engine/cfnb.go:105`），
  没有 shell 拼接；脚本路径来自 `CFDDNS_ENGINE` 环境变量（部署者控制）。
- **进程降权**：入口 root 修完属主后 `su-exec app:app`（`docker-entrypoint.sh:150-153`），镜像内 uid 1000
  （`Dockerfile:47`）。
- **Docker 构建上下文**：`.dockerignore` 排除了 `.env`、`config.json`、`ddns.env`、`dashboard-password`、
  `data/`、`backup/`、`.git/`、`.github/`。
- **CI 的 PR 触发方式**：`ci.yml` 用 `pull_request`（不是 `pull_request_target`），权限
  `contents: read`，不引用任何 secret，PR 代码最多跑 `go test`；`release.yml` 只在 tag push 与
  `workflow_dispatch` 触发，`permissions: contents: write` 仅用于发版与清理旧 Release。
- **并发基础**：`cfgMu → mu` 的固定锁顺序（`server.go:95-98`）在 `saveConfig`、`handleImport`、
  `rememberRewritten`、`domains.go`、`switch.go` 里都遵守；测速结果落地前用 `cfgGen` 判断配置是否被改过
  （`server.go:2183-2187`、`2353-2359`）；`Clone()` 对 map/slice 做了深拷贝（`config/config.go:562-626`）——
  唯一例外见 SEC-08。

## 4. 按优先级排序的修复清单

### P0（做完再对外暴露后台）

1. **SEC-01** 转发头信任：`clientIP` 只信配置过的代理 + 校验 IP 格式 + 取 XFF 最后一跳；限流表加上限。
2. **SEC-02** 去掉数据目录 0777 与密钥文件 0644 的回退；回退时至少 0770 / 0640 并明确告警。

### P1（一轮迭代内）

3. **SEC-03** `config_callback` 写密码改 0640（配合 `.package-gid` 的组）。
4. **SEC-04** `upgrade_init` 的 `o+r` 改 `g+r`，只在组也对不上时才退到 `o+r` 并记日志。
5. **SEC-05** 会话加空闲超时、缩短 TTL、登出写吊销表。
6. **SEC-06** 横幅与 README 明确「只经内网/加密隧道访问」；AdGuard 支持 https 时优先用 https。
7. **SEC-08** `syncHostsNow` 补齐 `cfgMu` 与 `cfgGen` 检查。

### P2（可排期）

8. **SEC-07** 收窄 `frame-ancestors`（需先确认飞牛桌面 origin）。
9. **SEC-09** 导出接口改 POST 或二次确认。
10. **SEC-10** `escapeHtml` 补单引号；`ipCell` 去掉内联 `onclick`。
11. **SEC-11** 外部响应统一 `LimitReader`，日志里的响应原文截断换行。
12. **SEC-12** Python 子进程环境白名单。
13. **SEC-13** 镜像 digest、pip 版本、Actions SHA、fnpack sha256。
14. **SEC-17** 恢复路径复用 `snapshotPattern`。
15. **SEC-15 / SEC-16** 健康检查去掉版本号；入口只对固定文件 chown。

## 5. 不确定 / 需要确认的点

1. **PR #11 的真实 diff**：本地是浅克隆单提交、无 tag，无法核对 v1.8.0 与 main 的逐文件差异。
   上面的「不影响结论」是基于提交说明与文件内容的判断，若要严谨复核，需要在有完整历史的 clone 上
   `git diff v1.8.0..main`。
2. **`fpk/template/manifest:16` 的 `disable_authorization_path=true`**：我无法从仓库内确认这个字段在飞牛
   平台上的确切语义。如果它的意思是「关闭平台对应用的访问鉴权」，那么后台只剩自己那道密码（与 SEC-06
   叠加后风险上升）；如果只是「不启用某个授权回调路径」，则无关。需要查飞牛应用框架文档或问平台。
3. **实际部署里 `.package-gid` 是否总存在**：这决定 SEC-02 是「极端回退」还是「常见路径」。若真机上生命周期
   脚本经常不执行（仓库注释多处提到覆盖升级时不执行），0777 回退就是主路径，SEC-02 应上调为 P0 第一项。
4. **反向代理的实际形态**：SEC-01 的危害取决于用户是直连后台还是走 Nginx/cloudflared。如果团队确认
   「不提供反代配置、也不支持公网」，可以把这条降为 Medium 并在文档里禁止暴露端口；但只要有人加了反代，
   限流就是失效的。
5. **飞牛桌面 iframe 的来源**：SEC-07 的修复需要它，否则只能保持 `frame-ancestors *`。
6. **密码强度策略**：`config_callback:169-171` 与 `main.go:508-528` 都不强校验（用户 2026-11-17 明确要求
   砍掉提醒）。这是产品决定，不是缺陷，但意味着 SEC-01 一旦成立，弱密码是现实风险。
7. **备份与数据同根**（`fpk/template/app/docker/docker-compose.yaml:70-86`）：卸载时备份与数据同归于尽。
   这是可用性取舍，不是安全问题，未列入发现；如果团队认为「备份应当活过卸载」，需要单独排期。

## 6. 复查覆盖范围

已按代码路径逐项读过：`README.md`、`config/`（config、ddns、backup、restore、atomic、location）、
`main.go`、`web/`（server、guard、password、transfer、domains、hosts、switch、cfcheck、sources、eiv、
exitgeo、ddns_tools、history、ipv6、candidates、ipv6_probe、logs 相关测试断言）、`web/static/index.html`
（鉴权、令牌存储、渲染转义、导出/导入交互）、`ddns/`（四家 provider 与 signers）、`dns/adguard.go`、
`ipv6/local.go`、`applog/applog.go`、`engine/cfnb.go`、`engine/native.go`（HTTP/TLS 部分）、
`Dockerfile`、`docker-entrypoint.sh`、`docker-compose.yml`、`.dockerignore`、`.github/workflows/`（3 个）、
`fpk/template/`（manifest、privilege、resource、全部 cmd 脚本）、`scripts/build_fpk.py`、
`scripts/check_rules.py`（strict 退出语义与 CK-22 分级）。

未做：未实际运行程序或容器（只读复查，没有启动服务、没有抓包、没有在真机上验证权限位）；
测试套件未运行（`go test -race ./...` 需要 Go 1.22 与 CGO，本地环境未准备）。文中「验证方式」都是
可执行的复核步骤，不代表已经验证过。
