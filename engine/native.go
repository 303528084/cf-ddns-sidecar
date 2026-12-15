package engine

// 原生 Go 高速优选引擎。
//
// 旧方案把 cfnb 的 Python 脚本整段跑一遍：600 个候选光 TCP 就要 6 秒，反代验证
// 固定 3 轮 × 3 次内重试（本机直连时这个判断还会全部误杀，白烧 30 秒），最后
// 带宽测速只用 3 个并发、每个 1MB，三个下载互相抢同一条家宽，测出来的「速度」
// 是真实值的 1/3 左右，排序噪声也大。
//
// 这里用同一个测速思路重写了一遍，但把三件事做对了：
//
//  1. 全并发：TCP 连通、TLS 握手、HTTPS 首字节全部并行探测，600 个候选 1 秒内
//     出结果；不再启动 Python、不再每条候选 spawn 一个 curl。
//  2. 测真实体验：延迟用「HTTPS 首字节时间（TTFB）」而不是 TCP 握手；同一条
//     候选采样多次取中位数 + 极差（抖动），一次侥幸成功的节点会被成功率惩罚。
//  3. 带宽串行测：只对最有希望的 5~8 个节点做真实下载，而且一个一个来，避免
//     并发互抢把每一条都压到 1/N。每个节点下一次 8MB，慢网在 2 秒窗口内
//     能下多少算多少，单节点耗时稳定在几百毫秒到 2 秒。
//
// 机房代码（colo）顺手从 /cdn-cgi/trace 里拿到，省掉测速后单独再探一轮的
// 10~20 秒；真实出口和测速用的是同一次连接，不会出现「测速一个机房、显示另一个」。

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// nativeDefaultHost 是测速用的 Cloudflare 域名。它同时提供 /cdn-cgi/trace
	// （校验 + 读机房）和 /__down（真实下载），和旧引擎保持一致。
	nativeDefaultHost = "speed.cloudflare.com"

	nativeDefaultConnectTimeout   = 900 * time.Millisecond
	nativeDefaultHandshakeTimeout = 3 * time.Second
	nativeDefaultSamples          = 2
	nativeDefaultConcurrency      = 1024
	nativeDefaultBandwidthWindow  = 2 * time.Second
	nativeDefaultBandwidthMaxByte = 8 << 20
	nativeDefaultBandwidthTop     = 5
)

// errRateLimited 表示 speed.cloudflare.com 对这次下载回了 429/403。
// 连续遇到两次就停止本轮带宽实测，避免继续加压把限流窗口拖得更长。
var errRateLimited = errors.New("cloudflare 限流")

// NativeOptions 是原生引擎的可调参数。零值全部有默认值兜底。
type NativeOptions struct {
	// Candidates 是候选节点文本，格式与 /api/candidates 一致：`1.2.3.4:443#US`
	// 或 `[2606:4700::1]:443#US`。不带端口时按 443 处理。
	Candidates []string
	// Warm 是上一轮验证过的最优节点，会排在候选池最前面，并且无论延迟排名
	// 如何都会进入带宽实测。它不改变「只用当前来源」这条边界：调用方负责
	// 先按用户填的段/链接过滤，引擎不猜。
	Warm []string

	// PreTCP 是调用方已经做过的 TCP 预筛结果（IP → 建连耗时）。
	// 非 nil 时 RunNative 跳过第一段 TCP 拨号；map 里没有的候选按不可用处理。
	// 这样 web 层可以先做 TCP 预筛、只对活着的 IP 做 EIV，再复用结果进引擎。
	PreTCP map[string]time.Duration

	TopN         int // 最终保留几条，默认 5
	BandwidthTop int // 进入带宽实测的节点数，默认 10
	Host         string

	Concurrency      int           // 并发探测数，默认 1024
	ConnectTimeout   time.Duration // TCP 握手超时，默认 900ms
	HandshakeTimeout time.Duration // 单次 TLS+HTTP 探测超时，默认 3s
	Samples          int           // 每条候选的 TTFB 采样次数，默认 2

	BandwidthWindow   time.Duration // 带宽测量窗口，默认 2s
	BandwidthMaxBytes int64         // 单节点单次下载字节数，默认 8MB

	// CachePath 是历史平滑（EWMA）缓存的落盘路径。为空表示不用缓存。
	// 同一个 IP 每轮测出的速度会以 65% 旧值 + 35% 新值平滑，单次抖动不会
	// 把排名带跑；条目超过 7 天自动忽略。
	CachePath string

	// Logf 接收进度日志（可为 nil）。
	Logf func(string)
}

// NativeStats 是一次原生测速的量化结果，给日志和基准测试用。
type NativeStats struct {
	Candidates int
	Warm       int
	TCPAlive   int
	Verified   int
	Measured   int

	Stage1         time.Duration // TCP 连通
	Stage2         time.Duration // TLS + HTTPS TTFB
	Stage3         time.Duration // 带宽实测
	Total          time.Duration
	TCPPrefiltered bool // Stage1 是否复用了调用方的 TCP 预筛结果
}

type nativeCandidate struct {
	ip   string
	port int
	node string

	tcpOK   bool
	connect time.Duration

	ok      bool
	tls     time.Duration
	ttfb    time.Duration
	jitter  time.Duration
	colo    string
	success int
	samples int

	speed float64
	score float64
	warm  bool

	// 历史平滑值（来自 CachePath）。histRuns 为 0 表示这个 IP 第一次测。
	histSpeed  float64
	histDelay  float64
	histJitter float64
	histRuns   int

	// 本轮展示/排序用的平滑值（历史 65% + 本轮 35%）。
	smoothSpeed  float64
	smoothDelay  float64
	smoothJitter float64
}

// nativeHistoryEntry 是一个 IP 的历史平滑结果。
type nativeHistoryEntry struct {
	Speed  float64 `json:"speed"`  // Mbps
	Delay  float64 `json:"delay"`  // ms
	Jitter float64 `json:"jitter"` // ms
	Runs   int     `json:"runs"`
	At     int64   `json:"at"` // Unix 秒
}

type nativeHistory struct {
	Entries map[string]nativeHistoryEntry `json:"entries"`
}

const (
	nativeHistoryAlpha    = 0.35 // 新测量占 35%，旧值占 65%
	nativeHistoryTTL      = 7 * 24 * time.Hour
	nativeHistoryMaxEntry = 800
)

// RunNative 执行一次原生优选。返回的 Result 里 Nodes 带 TTFB、抖动、机房和
// 成功率；IPs 与 Nodes 一一对应，已按综合质量排好序。
func RunNative(ctx context.Context, opt NativeOptions) (*Result, NativeStats, error) {
	started := time.Now()
	stats := NativeStats{}
	logf := opt.Logf
	if logf == nil {
		logf = func(string) {}
	}
	applyNativeDefaults(&opt)
	res := &Result{}

	seen := make(map[string]bool, len(opt.Candidates)+len(opt.Warm))
	cands := make([]nativeCandidate, 0, len(opt.Candidates)+len(opt.Warm))
	add := func(s string, warm bool) {
		c, ok := parseNativeCandidate(s)
		if !ok || seen[c.ip] {
			return
		}
		seen[c.ip] = true
		c.warm = warm
		cands = append(cands, c)
	}
	for _, s := range opt.Warm {
		add(s, true)
	}
	stats.Warm = len(cands)
	for _, s := range opt.Candidates {
		add(s, false)
	}
	stats.Candidates = len(cands)
	if len(cands) == 0 {
		return res, stats, errors.New("没有可测的候选地址")
	}

	hist := loadNativeHistory(opt.CachePath)
	histHits := 0
	for i := range cands {
		if e, ok := hist.Entries[cands[i].ip]; ok && time.Since(time.Unix(e.At, 0)) < nativeHistoryTTL {
			cands[i].histSpeed = e.Speed
			cands[i].histDelay = e.Delay
			cands[i].histJitter = e.Jitter
			cands[i].histRuns = e.Runs
			histHits++
		}
	}
	logf(fmt.Sprintf("本地高速引擎：%d 条候选（上一轮优选 %d 条，历史平滑命中 %d 条）",
		len(cands), stats.Warm, histHits))

	// ---- 第一段：TCP 连通。只回答「443 端口通不通」，不排序。 ----
	t := time.Now()
	if opt.PreTCP != nil {
		stats.TCPPrefiltered = true
		for i := range cands {
			if d, ok := opt.PreTCP[cands[i].ip]; ok {
				cands[i].tcpOK = true
				cands[i].connect = d
			}
		}
	} else {
		runNativePool(ctx, len(cands), opt.Concurrency, func(i int) {
			c := &cands[i]
			if d, err := nativeTCP(ctx, c.ip, c.port, opt.ConnectTimeout); err == nil {
				c.tcpOK = true
				c.connect = d
			}
		})
	}
	stats.Stage1 = time.Since(t)
	alive := make([]int, 0, len(cands))
	for i := range cands {
		if cands[i].tcpOK {
			alive = append(alive, i)
		}
	}
	stats.TCPAlive = len(alive)
	if stats.TCPPrefiltered {
		logf(fmt.Sprintf("TCP 连通筛选：复用预筛结果，%d → %d（用时 %.2fs）", len(cands), len(alive), stats.Stage1.Seconds()))
	} else {
		logf(fmt.Sprintf("TCP 连通筛选：%d → %d（用时 %.2fs）", len(cands), len(alive), stats.Stage1.Seconds()))
	}
	if len(alive) == 0 {
		return res, stats, errors.New("所有候选 IP 都连不上 443 端口")
	}

	// ---- 第二段：TLS + HTTPS 首字节。这条才是用户真正感知的延迟。 ----
	t = time.Now()
	runNativePool(ctx, len(alive), min(opt.Concurrency, len(alive)), func(j int) {
		nativeVerify(ctx, &cands[alive[j]], opt)
	})
	stats.Stage2 = time.Since(t)
	verified := make([]int, 0, len(alive))
	for _, i := range alive {
		if cands[i].ok {
			verified = append(verified, i)
		}
	}
	stats.Verified = len(verified)
	logf(fmt.Sprintf("HTTPS 真连通校验：%d → %d（每条采样 %d 次，用时 %.2fs）",
		len(alive), len(verified), opt.Samples, stats.Stage2.Seconds()))
	if len(verified) == 0 {
		return res, stats, errors.New("没有节点通过 HTTPS 校验（本机到 Cloudflare 可能不通）")
	}

	// 先按「TTFB + 抖动」排一个初选名单，再对最有希望的节点做真实下载。
	sort.SliceStable(verified, func(a, b int) bool {
		x, y := &cands[verified[a]], &cands[verified[b]]
		return nativePrelim(*x) < nativePrelim(*y)
	})
	finalists := selectNativeFinalists(cands, verified, opt.BandwidthTop)
	logf(fmt.Sprintf("带宽实测：%d 个最有希望的节点（串行测量，避免互相抢带宽）", len(finalists)))

	t = time.Now()
	bestMbps := 0.0
	measured := 0
	limited := 0
	for _, i := range finalists {
		if ctx.Err() != nil {
			break
		}
		c := &cands[i]
		// 每个节点下一次 8MB：足够跨过 TCP 慢启动，又不会像 32MB/64MB 那样
		// 触发 speed.cloudflare.com 的大文件限流（实测 10MB 就回 429 并锁一小时）。
		mbps, ttfb, err := nativeDownload(ctx, c.ip, c.port, opt.Host, opt.BandwidthMaxBytes, opt.BandwidthWindow)
		if err == nil && mbps > 0 {
			c.speed = mbps
			measured++
			if mbps > bestMbps {
				bestMbps = mbps
			}
			if ttfb > 0 {
				c.ttfb = time.Duration(ttfb * float64(time.Millisecond))
			}
		} else if errors.Is(err, errRateLimited) {
			limited++
			if limited >= 2 {
				logf("带宽实测被 Cloudflare 限流（HTTP 429），本轮改用 HTTPS 延迟排序")
				break
			}
		}
	}
	stats.Stage3 = time.Since(t)
	stats.Measured = measured
	logf(fmt.Sprintf("带宽实测完成：%d/%d 个节点测出速度（用时 %.2fs）",
		measured, len(finalists), stats.Stage3.Seconds()))

	// ---- 综合排序：速度为主，TTFB 和抖动做惩罚，成功率做可靠性折扣。 ----
	for _, i := range verified {
		nativeApplySmoothing(&cands[i])
		cands[i].score = nativeScore(cands[i])
	}
	sort.SliceStable(verified, func(a, b int) bool {
		x, y := cands[verified[a]], cands[verified[b]]
		if x.score != y.score {
			return x.score > y.score
		}
		if x.smoothDelay != y.smoothDelay {
			return x.smoothDelay < y.smoothDelay
		}
		return x.connect < y.connect
	})

	topN := opt.TopN
	if topN > len(verified) {
		topN = len(verified)
	}
	for _, i := range verified[:topN] {
		c := cands[i]
		res.Nodes = append(res.Nodes, Node{
			IP:      c.ip,
			Speed:   round2(c.smoothSpeed),
			Delay:   round2(c.smoothDelay),
			Jitter:  round2(c.smoothJitter),
			Colo:    c.colo,
			Success: c.success,
		})
		res.IPs = append(res.IPs, c.ip)
	}

	// 把这一轮的平滑结果写回历史缓存。只写真正测出速度的节点：没测到的
	// 节点（限流/下载失败）不该把上一轮的好成绩冲掉。
	if opt.CachePath != "" {
		now := time.Now().Unix()
		for _, i := range verified {
			c := cands[i]
			if c.smoothSpeed <= 0 {
				continue
			}
			hist.Entries[c.ip] = nativeHistoryEntry{
				Speed:  c.smoothSpeed,
				Delay:  c.smoothDelay,
				Jitter: c.smoothJitter,
				Runs:   c.histRuns + 1,
				At:     now,
			}
		}
		saveNativeHistory(opt.CachePath, hist)
	}

	stats.Total = time.Since(started)
	if len(res.Nodes) > 0 {
		n := res.Nodes[0]
		logf(fmt.Sprintf("本地高速引擎完成：最优 %s（%.1f Mbps / %.1f ms，机房 %s），总用时 %.2fs",
			n.IP, n.Speed, n.Delay, unknownIfEmpty(n.Colo), stats.Total.Seconds()))
	}
	return res, stats, nil
}

func applyNativeDefaults(opt *NativeOptions) {
	if opt.TopN <= 0 {
		opt.TopN = 5
	}
	if opt.BandwidthTop <= 0 {
		opt.BandwidthTop = max(nativeDefaultBandwidthTop, opt.TopN*2)
	}
	if opt.Host == "" {
		opt.Host = nativeDefaultHost
	}
	if opt.Concurrency <= 0 {
		opt.Concurrency = nativeDefaultConcurrency
	}
	if opt.ConnectTimeout <= 0 {
		opt.ConnectTimeout = nativeDefaultConnectTimeout
	}
	if opt.HandshakeTimeout <= 0 {
		opt.HandshakeTimeout = nativeDefaultHandshakeTimeout
	}
	if opt.Samples <= 0 {
		opt.Samples = nativeDefaultSamples
	}
	if opt.BandwidthWindow <= 0 {
		opt.BandwidthWindow = nativeDefaultBandwidthWindow
	}
	if opt.BandwidthMaxBytes <= 0 {
		opt.BandwidthMaxBytes = nativeDefaultBandwidthMaxByte
	}
}

// parseNativeCandidate 解析 `1.2.3.4:443#US` / `[2606:4700::1]:443#US` / `1.2.3.4`。
func parseNativeCandidate(s string) (nativeCandidate, bool) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return nativeCandidate{}, false
	}
	host := raw
	if i := strings.IndexByte(host, '#'); i >= 0 {
		host = strings.TrimSpace(host[:i])
	}
	port := 443
	switch {
	case strings.HasPrefix(host, "["):
		h, p, err := net.SplitHostPort(host)
		if err != nil {
			return nativeCandidate{}, false
		}
		host = h
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n < 65536 {
			port = n
		} else {
			return nativeCandidate{}, false
		}
	case strings.Count(host, ":") == 1:
		h, p, err := net.SplitHostPort(host)
		if err != nil {
			return nativeCandidate{}, false
		}
		host = h
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n < 65536 {
			port = n
		} else {
			return nativeCandidate{}, false
		}
	case strings.Count(host, ":") > 1:
		// 裸 IPv6 带端口拆不开，拒绝；裸 IPv6 不带端口（合法地址）走下面的 ParseAddr。
		if _, err := netip.ParseAddr(host); err != nil {
			return nativeCandidate{}, false
		}
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return nativeCandidate{}, false
	}
	return nativeCandidate{ip: addr.String(), port: port, node: raw}, true
}

// nativeTCP 只测一次 TCP 握手，返回耗时。
func nativeTCP(ctx context.Context, ip string, port int, timeout time.Duration) (time.Duration, error) {
	d := &net.Dialer{Timeout: timeout}
	t := time.Now()
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return 0, err
	}
	elapsed := time.Since(t)
	_ = conn.Close()
	return elapsed, nil
}

// CandidateIP 返回候选行里的规范化 IP。web 层用它把 TCP 预筛结果套回原始行，
// 解析规则与 RunNative/FilterTCP 完全一致。
func CandidateIP(s string) (string, bool) {
	c, ok := parseNativeCandidate(s)
	if !ok {
		return "", false
	}
	return c.ip, true
}

// TCPFilterResult 是 TCP 预筛结果。Alive 只包含连通的 IP，Total 是去重后的
// 可解析候选数；调用方用 Alive 过滤候选，再把同一份 map 传给 RunNative.PreTCP。
type TCPFilterResult struct {
	Alive map[string]time.Duration
	Total int
}

// FilterTCP 只做 443 端口连通性预筛，不排序、不测 TLS。
// 它和 RunNative 的第一段使用同一套解析、去重和并发池，因此预筛结果可以直接复用。
func FilterTCP(ctx context.Context, candidates []string, concurrency int, timeout time.Duration) TCPFilterResult {
	if concurrency <= 0 {
		concurrency = nativeDefaultConcurrency
	}
	if timeout <= 0 {
		timeout = nativeDefaultConnectTimeout
	}

	seen := make(map[string]bool, len(candidates))
	parsed := make([]nativeCandidate, 0, len(candidates))
	for _, s := range candidates {
		c, ok := parseNativeCandidate(s)
		if !ok || seen[c.ip] {
			continue
		}
		seen[c.ip] = true
		parsed = append(parsed, c)
	}

	res := TCPFilterResult{Alive: make(map[string]time.Duration, len(parsed)), Total: len(parsed)}
	var mu sync.Mutex
	runNativePool(ctx, len(parsed), concurrency, func(i int) {
		if d, err := nativeTCP(ctx, parsed[i].ip, parsed[i].port, timeout); err == nil {
			mu.Lock()
			res.Alive[parsed[i].ip] = d
			mu.Unlock()
		}
	})
	return res
}

type nativeProbe struct {
	connect time.Duration
	tls     time.Duration
	ttfb    time.Duration
	colo    string
	ok      bool
}

// nativeVerify 对一条候选做多次 TLS + HTTPS 探测，取中位数并记录抖动。
// 多次采样复用同一条连接：握手只付一次，TTFB 仍按每次请求单独计时。
func nativeVerify(ctx context.Context, c *nativeCandidate, opt NativeOptions) {
	c.samples = opt.Samples
	var connects, tlss, ttfbs []time.Duration
	var colo string
	for _, p := range nativeHTTPSProbeN(ctx, c.ip, c.port, opt.Host, opt.HandshakeTimeout, opt.Samples) {
		if !p.ok {
			continue
		}
		c.success++
		if p.connect > 0 {
			connects = append(connects, p.connect)
		}
		if p.tls > 0 {
			tlss = append(tlss, p.tls)
		}
		ttfbs = append(ttfbs, p.ttfb)
		if colo == "" {
			colo = p.colo
		}
	}
	if c.success == 0 {
		return
	}
	c.ok = true
	c.connect = medianDuration(connects)
	c.tls = medianDuration(tlss)
	c.ttfb = medianDuration(ttfbs)
	c.jitter = spreadDuration(ttfbs)
	c.colo = colo
}

// nativeHTTPSProbeN 连到指定 IP，却用 host 当 SNI/Host 连续请求 n 次
// /cdn-cgi/trace。第一次付 TCP/TLS 握手成本，后续复用同一条连接；返回的
// ttfb 是「写完请求 → 收到第一个响应字节」的时间，和浏览器感知一致。
func nativeHTTPSProbeN(ctx context.Context, ip string, port int, host string, timeout time.Duration, n int) []nativeProbe {
	if n <= 0 {
		n = 1
	}
	dialer := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
		},
		TLSClientConfig: &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: true, // 只读公开的 trace，不传任何凭据
			NextProtos:         []string{"http/1.1"},
		},
		DisableKeepAlives:   false,
		MaxIdleConnsPerHost: 1,
		ForceAttemptHTTP2:   false,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	out := make([]nativeProbe, 0, n)
	var firstConnect, firstTLS time.Duration
	for i := 0; i < n; i++ {
		if ctx.Err() != nil {
			break
		}
		var connect, tlsDur, ttfb time.Duration
		var connStart, tlsStart, wrote time.Time
		trace := &httptrace.ClientTrace{
			ConnectStart: func(_, _ string) { connStart = time.Now() },
			ConnectDone: func(_, _ string, err error) {
				if err == nil && !connStart.IsZero() {
					connect = time.Since(connStart)
				}
			},
			TLSHandshakeStart: func() { tlsStart = time.Now() },
			TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
				if err == nil && !tlsStart.IsZero() {
					tlsDur = time.Since(tlsStart)
				}
			},
			WroteRequest: func(httptrace.WroteRequestInfo) { wrote = time.Now() },
			GotFirstResponseByte: func() {
				if !wrote.IsZero() {
					ttfb = time.Since(wrote)
				}
			},
		}
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace),
			http.MethodGet, "https://"+host+"/cdn-cgi/trace", nil)
		if err != nil {
			out = append(out, nativeProbe{})
			continue
		}
		req.Host = host
		req.Header.Set("User-Agent", "cf-ddns-sidecar")
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Accept-Encoding", "identity")

		resp, err := client.Do(req)
		if err != nil {
			out = append(out, nativeProbe{})
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
		_ = resp.Body.Close()

		p := nativeProbe{connect: connect, tls: tlsDur, ttfb: ttfb, ok: resp.StatusCode == http.StatusOK}
		if i == 0 {
			firstConnect, firstTLS = connect, tlsDur
		} else {
			// 复用连接时不会再触发握手回调，沿用第一条的握手耗时，
			// 避免中位数被 0 拉低。
			if p.connect == 0 {
				p.connect = firstConnect
			}
			if p.tls == 0 {
				p.tls = firstTLS
			}
		}
		if p.ok {
			for _, line := range bytes.Split(body, []byte("\n")) {
				k, v, ok := bytes.Cut(bytes.TrimSpace(line), []byte("="))
				if ok && string(k) == "colo" {
					p.colo = string(bytes.TrimSpace(v))
				}
			}
			p.ok = p.colo != ""
		}
		out = append(out, p)
	}
	return out
}

type downloadMark struct {
	bytes int64
	at    time.Time
}

// nativeDownload 通过指定 IP 真实下载一段数据，返回稳定段带宽（Mbps）和 TTFB（毫秒）。
//
// 只下一次 8MB，量整段正文的平均速度。为什么不是多下几个请求：第一个请求
// 包含 TCP 慢启动，平均速度最接近用户真实下载一个 8MB 文件的体验，也和
// curl 的 8MB 测量一致（实测 560~745Mbps）。连接跑热后，cwnd 和内核接收
// 缓冲区进入「热」状态，同样 8MB 会量到 1.4~1.7Gbps 的排空速度，反而虚高。
// 8MB 也足够让千兆线跑过慢启动，数据量只有旧方案（100 个候选 × 1MB 并发
// 互抢）的十分之一，单节点约 0.2 秒。

func nativeDownload(ctx context.Context, ip string, port int, host string, chunkBytes int64, window time.Duration) (float64, float64, error) {
	pctx, cancel := context.WithTimeout(ctx, window+8*time.Second)
	defer cancel()

	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	d := &net.Dialer{Timeout: 3 * time.Second}
	raw, err := d.DialContext(pctx, "tcp", addr)
	if err != nil {
		return 0, 0, err
	}
	defer raw.Close()

	tc := tls.Client(raw, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
	})
	if err := tc.HandshakeContext(pctx); err != nil {
		return 0, 0, err
	}

	req := func(closeConn bool) string {
		conn := "keep-alive"
		if closeConn {
			conn = "close"
		}
		return fmt.Sprintf("GET /__down?bytes=%d HTTP/1.1\r\n", chunkBytes) +
			"Host: " + host + "\r\n" +
			"User-Agent: cf-ddns-sidecar\r\n" +
			"Accept: */*\r\n" +
			"Accept-Encoding: identity\r\n" +
			"Connection: " + conn + "\r\n\r\n"
	}
	t0 := time.Now()
	br := bufio.NewReaderSize(tc, 64<<10)
	_ = tc.SetReadDeadline(t0.Add(window))

	var total int64
	var firstAt time.Time
	var marks []downloadMark
	if _, err := io.WriteString(tc, req(true)); err != nil {
		return 0, 0, err
	}
	n, status, err := readNativeResponseBody(br, chunkBytes, &total, &firstAt, &marks)
	if status == http.StatusTooManyRequests || status == http.StatusForbidden {
		return 0, 0, errRateLimited
	}
	if status != 0 && status != http.StatusOK {
		return 0, 0, fmt.Errorf("下载返回 HTTP %d", status)
	}
	if err != nil && n == 0 {
		return 0, 0, err
	}
	if firstAt.IsZero() {
		return 0, 0, errors.New("没有收到正文")
	}
	ttfb := float64(firstAt.Sub(t0)) / float64(time.Millisecond)
	if n < 4096 || len(marks) < 2 {
		return 0, ttfb, errors.New("下载到的数据太少")
	}
	elapsed := marks[len(marks)-1].at.Sub(marks[0].at)
	if elapsed <= 0 {
		return 0, ttfb, errors.New("测量窗口为 0")
	}
	mbps := float64(total) * 8 / elapsed.Seconds() / 1e6
	return mbps, ttfb, nil
}

// readNativeResponseBody 读一个 HTTP/1.1 响应（头 + 指定长度的正文），把正文
// 字节数和时间点累计到 total/marks 里。返回本次读到的正文字节数和状态码。
func readNativeResponseBody(br *bufio.Reader, limit int64, total *int64, firstAt *time.Time, marks *[]downloadMark) (int64, int, error) {
	var head []byte
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			head = append(head, line...)
		}
		if err != nil {
			return 0, 0, err
		}
		if bytes.HasSuffix(head, []byte("\r\n\r\n")) {
			break
		}
		if len(head) > 64<<10 {
			return 0, 0, errors.New("响应头过大")
		}
	}
	status := 0
	if i := bytes.Index(head, []byte("\r\n")); i >= 0 {
		f := bytes.Fields(head[:i])
		if len(f) >= 2 {
			status, _ = strconv.Atoi(string(f[1]))
		}
	}
	if status != http.StatusOK {
		return 0, status, nil
	}

	body := head[bytes.Index(head, []byte("\r\n\r\n"))+4:]
	n := int64(0)
	if len(body) > 0 {
		take := body
		if int64(len(take)) > limit {
			take = take[:limit]
		}
		n = int64(len(take))
		if firstAt.IsZero() {
			*firstAt = time.Now()
		}
		*total += n
		*marks = append(*marks, downloadMark{bytes: *total, at: time.Now()})
	}

	buf := make([]byte, 64<<10)
	for n < limit {
		want := limit - n
		if want > int64(len(buf)) {
			want = int64(len(buf))
		}
		m, err := br.Read(buf[:want])
		if m > 0 {
			if firstAt.IsZero() {
				*firstAt = time.Now()
			}
			n += int64(m)
			*total += int64(m)
			*marks = append(*marks, downloadMark{bytes: *total, at: time.Now()})
		}
		if err != nil {
			return n, status, err
		}
	}
	return n, status, nil
}

func selectNativeFinalists(cands []nativeCandidate, verified []int, limit int) []int {
	if limit <= 0 {
		limit = nativeDefaultBandwidthTop
	}
	out := make([]int, 0, limit)
	seen := make(map[int]bool, limit)
	// 上一轮优选先测：它们已经证明过自己，优先拿到实测数据可以避免「缓存里的
	// 好节点因为这一轮采样没抽到就被丢掉」。
	warmAdded := 0
	for _, i := range verified {
		if cands[i].warm && warmAdded < 4 {
			out = append(out, i)
			seen[i] = true
			warmAdded++
		}
	}
	for _, i := range verified {
		if len(out) >= limit {
			break
		}
		if seen[i] {
			continue
		}
		out = append(out, i)
		seen[i] = true
	}
	return out
}

func nativePrelim(c nativeCandidate) time.Duration {
	// 抖动按一半权重计入初选，避免「一次特别快、其余都慢」的节点挤掉稳定的。
	return c.ttfb + c.jitter/2
}

// nativeApplySmoothing 把历史值与本轮测量按 65/35 混合。没有历史的节点
// 直接用本轮值；历史过期由加载阶段过滤。
func nativeApplySmoothing(c *nativeCandidate) {
	speed := c.speed
	delay := durationMS(c.ttfb)
	jitter := durationMS(c.jitter)
	if c.histRuns > 0 && c.speed > 0 {
		old := 1 - nativeHistoryAlpha
		speed = c.histSpeed*old + speed*nativeHistoryAlpha
		delay = c.histDelay*old + delay*nativeHistoryAlpha
		jitter = c.histJitter*old + jitter*nativeHistoryAlpha
	}
	c.smoothSpeed, c.smoothDelay, c.smoothJitter = speed, delay, jitter
}

func nativeScore(c nativeCandidate) float64 {
	reliability := float64(c.success) / float64(max(1, c.samples))
	if c.smoothSpeed > 0 {
		score := c.smoothSpeed * reliability / (1 + 0.01*c.smoothDelay + 0.02*c.smoothJitter)
		if c.warm {
			// 上一轮已经验证过的节点给 3% 的续用优先：新节点要明显更快才换，
			// 避免每轮都在几个速度相近的节点之间来回跳。
			score *= 1.03
		}
		return score
	}
	// 没测出速度的节点（带宽实测失败）排在所有测出速度的节点后面，但仍然
	// 保留一个按 TTFB 的次序，方便界面展示「能连但下载不行」的备胎。
	return 0.0001 * reliability / (1 + c.smoothDelay/100)
}

func loadNativeHistory(path string) *nativeHistory {
	h := &nativeHistory{Entries: make(map[string]nativeHistoryEntry)}
	if path == "" {
		return h
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return h
	}
	if err := json.Unmarshal(b, h); err != nil || h.Entries == nil {
		h.Entries = make(map[string]nativeHistoryEntry)
	}
	return h
}

func saveNativeHistory(path string, h *nativeHistory) {
	if path == "" || h == nil {
		return
	}
	now := time.Now()
	for ip, e := range h.Entries {
		if now.Sub(time.Unix(e.At, 0)) > nativeHistoryTTL {
			delete(h.Entries, ip)
		}
	}
	if len(h.Entries) > nativeHistoryMaxEntry {
		type kv struct {
			ip string
			e  nativeHistoryEntry
		}
		list := make([]kv, 0, len(h.Entries))
		for ip, e := range h.Entries {
			list = append(list, kv{ip, e})
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].e.Runs != list[j].e.Runs {
				return list[i].e.Runs > list[j].e.Runs
			}
			return list[i].e.Speed > list[j].e.Speed
		})
		keep := make(map[string]nativeHistoryEntry, nativeHistoryMaxEntry)
		for _, it := range list[:nativeHistoryMaxEntry] {
			keep[it.ip] = it.e
		}
		h.Entries = keep
	}
	b, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
}

func runNativePool(ctx context.Context, n, workers int, fn func(int)) {
	if n <= 0 {
		return
	}
	if workers <= 0 {
		workers = 1
	}
	if workers > n {
		workers = n
	}
	jobs := make(chan int, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if ctx.Err() != nil {
					continue
				}
				fn(i)
			}
		}()
	}
loop:
	for i := 0; i < n; i++ {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break loop
		}
	}
	close(jobs)
	wg.Wait()
}

func medianDuration(v []time.Duration) time.Duration {
	if len(v) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), v...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	return cp[len(cp)/2]
}

func spreadDuration(v []time.Duration) time.Duration {
	if len(v) < 2 {
		return 0
	}
	lo, hi := v[0], v[0]
	for _, d := range v[1:] {
		if d < lo {
			lo = d
		}
		if d > hi {
			hi = d
		}
	}
	return hi - lo
}

func durationMS(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}

func unknownIfEmpty(s string) string {
	if s == "" {
		return "未知"
	}
	return s
}
