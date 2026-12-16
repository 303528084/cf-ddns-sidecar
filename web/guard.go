package web

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 来源识别、登录限流、安全响应头这三件事，跟业务无关，但一改就得一起想清楚：
//   1) 分清「真本机调用」和「经反代/隧道进来的请求」；
//   2) 登录失败限流（没有它，密码就是唯一的一道门，而爆破脚本是并行的）；
//   3) 安全响应头。
//
// 为什么单独一个文件：这三样散在 server.go 里容易被后来的人漏看。

// ---------- 来源识别 ----------

// trustedProxyNets 是允许我们采信转发头的地址范围。
//
// 默认只信回环：cloudflared / Nginx / Caddy 通常跟本程序跑在同一台机器上，
// 转发过来就是 127.0.0.1。反代在别的机器或另一个容器里时用
// CFDDNS_TRUSTED_PROXY 指定（逗号分隔的 IP 或 CIDR）。注意它是「替换」而不是
// 「追加」：写了这个变量，回环就不再自动可信，需要的话把 127.0.0.1/8 也写上。
var trustedProxyNets = parseTrustedProxies(os.Getenv("CFDDNS_TRUSTED_PROXY"))

// parseTrustedProxies 解析 CFDDNS_TRUSTED_PROXY。空值用回环兜底；
// 显式写了但一条都不合法时返回空表——一个转发头都不信，比悄悄退回默认值
// 更容易让人发现配置写错了。
func parseTrustedProxies(spec string) []*net.IPNet {
	if strings.TrimSpace(spec) == "" {
		return []*net.IPNet{
			{IP: net.IPv4(127, 0, 0, 0).To4(), Mask: net.CIDRMask(8, 32)},
			{IP: net.ParseIP("::1"), Mask: net.CIDRMask(128, 128)},
		}
	}
	nets := make([]*net.IPNet, 0, 4)
	for _, item := range strings.Split(spec, ",") {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if _, n, err := net.ParseCIDR(s); err == nil {
				nets = append(nets, n)
			}
			continue
		}
		ip := net.ParseIP(s)
		if ip == nil {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			nets = append(nets, &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)})
		} else {
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)})
		}
	}
	return nets
}

// isTrustedProxy 判断这条连接是不是「我们自己的反代/隧道」发起的，也就是
// 转发头能不能采信。
//
// 为什么重要：cloudflared（Cloudflare Tunnel）和反向代理通常都跑在同一台机器上，
// 于是**所有**外部请求在程序眼里都来自 127.0.0.1。
// 如果代码只看 RemoteAddr 判断「是不是本机」，那就等于对外网敞开。
func isTrustedProxy(r *http.Request) bool {
	ip := net.ParseIP(hostOnly(r.RemoteAddr))
	if ip == nil {
		return false
	}
	for _, n := range trustedProxyNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func hostOnly(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// normalizeIP 把转发头里的值变成规范 IP；不合法（乱填的字符串、域名）返回空串。
//
// 必须校验：这个值会被当成限流表的 key，任意字符串既能用来绕过「连续失败 5 次
// 锁定」，也能把 map 撑大。规范化（ip.String()）顺带把 ::1 这类不同写法归一，
// 免得同一个地址因为写法不同分成两条记录。
func normalizeIP(v string) string {
	v = strings.TrimSpace(strings.Trim(v, `"`))
	if v == "" {
		return ""
	}
	if ip := net.ParseIP(hostOnly(v)); ip != nil {
		return ip.String()
	}
	return ""
}

// forwardedIP 从转发头里取客户端 IP，取不到可信值就返回空串。
//
// 顺序有讲究：X-Forwarded-For 的**最后一跳**是离我们最近的那台代理自己写进去的，
// 前面几段全是客户端带进来的，可以随便填。Nginx 默认会把客户端自带的
// CF-Connecting-IP 原样转发，所以不能优先信它，否则伪造一个头就绕过去了。
// XFF 在但最后一跳不合法时不退回去看别的头：那多半是链路上有人塞了垃圾，
// 继续采信剩下的头等于给了另一条伪造路径。
func forwardedIP(r *http.Request) string {
	if v := r.Header.Get("X-Forwarded-For"); v != "" {
		hops := strings.Split(v, ",")
		return normalizeIP(hops[len(hops)-1])
	}
	if ip := normalizeIP(r.Header.Get("CF-Connecting-IP")); ip != "" {
		return ip
	}
	return normalizeIP(r.Header.Get("X-Real-IP"))
}

// clientIP 取「真实访问者的 IP」。
//
// 只有在连接来自可信代理时才采信转发头，且值必须是合法 IP。原因：攻击者直连
// 端口时可以随便伪造转发头，每次换一个「IP」，限流就形同虚设。
func clientIP(r *http.Request) string {
	if isTrustedProxy(r) {
		if ip := forwardedIP(r); ip != "" {
			return ip
		}
	}
	return hostOnly(r.RemoteAddr)
}

// throttleKey 是登录限流表的 key：连接地址 + 规范化后的转发来源。
//
// 只用连接地址：同一个反代后面的所有访问者共用一份计数，一个人输错 5 次就把
// 别人一起锁住。只用转发头：直连本机端口的进程每换一个头就是一条新记录，
// 锁定永远不触发。两者都带上，但只有可信代理给出的合法转发 IP 才会进入后半段。
func throttleKey(r *http.Request) string {
	remote := hostOnly(r.RemoteAddr)
	if ip := clientIP(r); ip != remote {
		return remote + "|" + ip
	}
	return remote
}

// isLocalRequest 判断这是不是真正的「进程内调用」，目前只有测速引擎
// （cfnb 子进程）回调 /api/candidates 这一处。
//
// 只看 RemoteAddr 不够：加了隧道或反代之后，公网请求在程序眼里同样是 127.0.0.1。
// 所以这里坚持只认回环地址（不跟随 CFDDNS_TRUSTED_PROXY 放宽），并额外要求
// 「没有任何转发头」：真正的进程内 HTTP 调用不会加这些头，
// 而 cloudflared / Caddy / Nginx 一定会加。
func isLocalRequest(r *http.Request) bool {
	ip := net.ParseIP(hostOnly(r.RemoteAddr))
	if ip == nil || !ip.IsLoopback() {
		return false
	}
	for _, h := range []string{"X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP", "Forwarded"} {
		if r.Header.Get(h) != "" {
			return false
		}
	}
	return true
}

// isHTTPS 判断「用户浏览器到本服务」这一段是不是加密的。
// 用于决定要不要给会话 Cookie 打 Secure 标记：HTTP 下打了 Secure 浏览器就不发 Cookie，
// 会导致「登录成功但下一个请求又 401」。
func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	// Cloudflare Tunnel / 常见反代都会带这个头标明原始协议。
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// loginFailDelay 是密码错误时故意拖的时间。抽成变量是为了测试能把它调成 0，
// 否则测「连续失败 5 次被锁」要等 2.5 秒。
var loginFailDelay = 500 * time.Millisecond

// ---------- 登录失败限流 ----------

const (
	throttleMaxFail    = 5               // 连续失败几次开始锁
	throttleBaseLock   = 5 * time.Minute // 第一次锁多久
	throttleMaxLock    = time.Hour       // 锁定时间的上限
	throttleForget     = 24 * time.Hour  // 这么久没动静就丢掉这条记录
	throttleSweepEvery = 256             // 每这么多次调用顺手清理一遍过期记录
	// throttleMaxEntries 是表的上限。key 里有请求头参与，不封顶的话
	// 换着花样伪造转发头就能让 map 一直长。
	throttleMaxEntries = 10000
)

type failState struct {
	fails    int       // 本轮连续失败次数
	level    int       // 已经锁过几次，决定下次锁多久（指数退避）
	lockedTo time.Time // 锁到什么时候
	lastSeen time.Time
}

// loginThrottle 按来源 IP 限制登录失败次数。
//
// 为什么必须有：原来只在密码错误时 sleep 500ms。单线程爆破确实会被拖慢，
// 但爆破脚本是并发的，同时开 20 路，每秒就能试 40 个密码。
// 这台机器要是摆在反代或隧道后面，弱密码几分钟就会被猜中，而拿到后台
// 等于把 DNS 解析和各家 API 密钥一起交出去。
type loginThrottle struct {
	mu    sync.Mutex
	state map[string]*failState
	calls int
	// now 可注入，测试里用来「快进时间」，否则锁 5 分钟这种逻辑没法验证。
	now func() time.Time
}

func newLoginThrottle() *loginThrottle {
	return &loginThrottle{state: make(map[string]*failState), now: time.Now}
}

// allow 返回是否放行；被锁时同时给出还要等多久。
func (t *loginThrottle) allow(ip string) (bool, time.Duration) {
	now := t.now()

	t.mu.Lock()
	defer t.mu.Unlock()

	t.calls++
	if t.calls%throttleSweepEvery == 0 {
		t.sweepLocked(now)
	}

	st := t.state[ip]
	if st == nil {
		return true, 0
	}
	st.lastSeen = now
	if now.Before(st.lockedTo) {
		return false, st.lockedTo.Sub(now)
	}
	return true, 0
}

// fail 记一次失败；攒够阈值就锁，之后每再失败一轮锁定时间翻倍。
func (t *loginThrottle) fail(ip string) {
	now := t.now()

	t.mu.Lock()
	defer t.mu.Unlock()

	st := t.state[ip]
	if st == nil {
		if len(t.state) >= throttleMaxEntries {
			t.sweepLocked(now)
			t.evictLocked(len(t.state) - throttleMaxEntries + 1)
		}
		st = &failState{}
		t.state[ip] = st
	}
	st.lastSeen = now
	st.fails++
	if st.fails < throttleMaxFail {
		return
	}

	lock := throttleBaseLock
	for i := 0; i < st.level; i++ {
		lock *= 2
		if lock >= throttleMaxLock {
			lock = throttleMaxLock
			break
		}
	}
	st.lockedTo = now.Add(lock)
	st.fails = 0
	st.level++
}

// reset 在登录成功后清掉这个 IP 的记录，正常用户不该因为偶尔手滑被越锁越久。
func (t *loginThrottle) reset(ip string) {
	t.mu.Lock()
	delete(t.state, ip)
	t.mu.Unlock()
}

func (t *loginThrottle) sweepLocked(now time.Time) {
	for ip, st := range t.state {
		if now.Sub(st.lastSeen) > throttleForget {
			delete(t.state, ip)
		}
	}
}

// evictLocked 在表满时按 lastSeen 从旧到新丢掉 n 条，给新记录腾位置。
// 只有真的到上限才会走到这里，平时不做这次排序。
func (t *loginThrottle) evictLocked(n int) {
	if n <= 0 {
		return
	}
	type bucket struct {
		ip   string
		seen time.Time
	}
	all := make([]bucket, 0, len(t.state))
	for ip, st := range t.state {
		all = append(all, bucket{ip: ip, seen: st.lastSeen})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].seen.Before(all[j].seen) })
	for i := 0; i < n && i < len(all); i++ {
		delete(t.state, all[i].ip)
	}
}

// ---------- 安全响应头 ----------

// securityHeaders 给所有响应加安全头。
//
// 关于嵌入：飞牛桌面是用 iframe 嵌本后台的（fpk/template/app/ui/config 里
// type=iframe），父页面是桌面自己、子和父同主机不同端口。所以不能写
// frame-ancestors 'self'（桌面图标点开变成白屏），也不能继续用 *（任何站点
// 都能套一层透明 iframe 骗点击）。默认放行「同源 + 同主机任意端口」，
// 父页面跟本后台不同主机时用 CFDDNS_FRAME_ANCESTORS 精确指定。
//
// 仍然不加 X-Frame-Options：它只认 SAMEORIGIN/DENY 这种粗粒度值，
// 挡不住桌面入口，约束统一交给 CSP 的 frame-ancestors。
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		// 前端是单文件、内联 <style>/<script>（见 web/static/index.html），
		// 所以必须放开 inline；其余一律限同源，挡住外部脚本。
		h.Set("Content-Security-Policy",
			"default-src 'self'; "+
				"script-src 'self' 'unsafe-inline'; "+
				"style-src 'self' 'unsafe-inline'; "+
				"img-src 'self' data:; "+
				"connect-src 'self'; "+
				"base-uri 'self'; "+
				"form-action 'self'; "+
				"frame-ancestors "+frameAncestors(r))
		next.ServeHTTP(w, r)
	})
}

// frameAncestors 生成 CSP 的 frame-ancestors。
//
// 默认值 = 'self' + 当前请求的主机名（端口不限）。端口只能这么写：桌面和
// 本后台不是同一个端口，CSP 里没有「同主机任意端口」的语法。主机名来自
// Host 头，它是客户端给的，但浏览器算来源用的是自己地址栏里的地址，
// 这里回显什么改不了别人的来源；只是不能把奇怪字符原样拼进响应头。
func frameAncestors(r *http.Request) string {
	if v := strings.TrimSpace(os.Getenv("CFDDNS_FRAME_ANCESTORS")); v != "" {
		return v
	}
	host := hostOnly(r.Host)
	if host == "" || !plainHost(host) {
		return "'self'"
	}
	scheme := "http"
	if isHTTPS(r) {
		scheme = "https"
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]" // IPv6 字面量在 CSP 里要带方括号
	}
	return "'self' " + scheme + "://" + host + ":*"
}

// plainHost 只放行像主机名的值，挡掉空格、分号这类能拼出别的 CSP 指令的字符。
func plainHost(h string) bool {
	for _, c := range h {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.' || c == '-' || c == ':' || c == '_':
		default:
			return false
		}
	}
	return true
}

// ---------- 登录限流用到的响应辅助 ----------

func writeTooManyAttempts(w http.ResponseWriter, wait time.Duration) {
	secs := int(wait.Seconds()) + 1
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeJSON(w, http.StatusTooManyRequests, map[string]string{
		"error": fmt.Sprintf("密码错误次数过多，请 %d 秒后再试", secs),
	})
}
