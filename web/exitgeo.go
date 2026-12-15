package web

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/303528084/cf-ddns-sidecar/engine"
)

// 这一组做的是「这些 IP 的真实出口在哪儿」。
//
// 候选列表里的 `#US` 不是引擎算出来的，是我们为满足引擎解析格式填的占位值（没有国家
// 标签时引擎会逐条探测，既慢又会把探测失败的节点直接丢掉）。那个国家过滤在本产品里
// 是关掉的，占位值对结果没有影响，但原样显示会让人以为「程序认为这些 IP 都在美国」，
// 而实际出口可能在日本 NRT。
//
// 真实出口用引擎同一套办法取得：穿过这个 IP 请求 Cloudflare 的 /cdn-cgi/trace，读
// loc（国家）与 colo（机房）。主域名用测速同款 speed.cloudflare.com，这批 IP 刚用它
// 测过速、证明连得上，问位置命中率最高；失败再换 cloudflare-ech.com 补一次。
const (
	// traceHost 是问位置的主域名，和测速用的一样；这批 IP 刚证明连得上它。
	traceHost = "speed.cloudflare.com"
	// traceHostFallback 是备用域名：主域名失败时换它再试一次。
	traceHostFallback = "cloudflare-ech.com"
	tracePath         = "/cdn-cgi/trace"
	traceWorkers      = 8

	// traceTimeout 从 5 秒放宽到 8 秒：实测 5 秒时只有亚洲近端机房（SIN/CGK/
	// MNL）问得出来，欧美远端在 5 秒内握不完手就被掐断，一律显示位置未知。
	traceTimeout = 8 * time.Second
	// traceFallbackTimeout 是备用域名的超时，短一些：主域名已经失败，备用
	// 只是补一次机会（多用于主域名 SNI/证书被拦），不用再等满 8 秒。
	traceFallbackTimeout = 4 * time.Second
	// probeAttemptMax 是单个 IP 两次尝试的耗时上限，预算按它算。
	probeAttemptMax = traceTimeout + traceFallbackTimeout

	// exitProbesMax 是机房位置探测的硬上限。早期写死 5，因为那时界面只显示 5 条；
	// 后来「保留候选 IP 数」可以调大，第 6 条往后就全是「位置未知」了。现在跟着实际
	// 结果走，但必须有上限：每探一个都是一次真实外部请求，用户填 100 时不能真发 100 次
	// 把等待拖成几分钟。20 覆盖常见的 10/15/20，再多只探前 20 并在日志里说明。
	exitProbesMax = 20
)

// exitProbePlan 算「这次探几个、给多久预算」。条数 = 实际结果条数（已按「保留候选 IP 数」
// 截好），封顶 exitProbesMax。预算按并发轮数算：8 个并发一轮，每个 IP 最坏先试主域名
// 8 秒、失败再试备用 4 秒，再留 2 秒建连收尾。只在这一处算，调用方（超时）和被调方
// （截断）才不会各算各的、再次对不上。
func exitProbePlan(total int) (probes int, budget time.Duration) {
	if total <= 0 {
		return 0, 0
	}
	probes = total
	if probes > exitProbesMax {
		probes = exitProbesMax
	}
	rounds := (probes + traceWorkers - 1) / traceWorkers
	return probes, time.Duration(rounds)*probeAttemptMax + 2*time.Second
}

// traceThroughIP 穿过指定 IP 取一次 trace，返回国家代码与机房代码。先问主域名（测速
// 同款，命中率最高），失败再换备用域名补一次。两个域名各自带独立超时，任一次成功就
// 返回，两次都失败才把最后一次的错误交上去。hosts 参数只为测试可注入。
func traceThroughIP(ctx context.Context, ip string, port int) (loc, colo string, err error) {
	return traceThroughHosts(ctx, ip, port, traceHost, traceHostFallback)
}

func traceThroughHosts(ctx context.Context, ip string, port int, mainHost, fbHost string) (loc, colo string, err error) {
	// 主域名：单独给 traceTimeout（8 秒）。
	mainCtx, cancelMain := context.WithTimeout(ctx, traceTimeout)
	loc, colo, err = traceVia(mainCtx, mainHost, ip, port)
	cancelMain()
	if err == nil {
		return loc, colo, nil
	}
	// 主域名失败（连不上、超时、返回里没 loc），换备用域名补一次，只给更短的
	// traceFallbackTimeout（4 秒），它只是补漏，不值得再占满 8 秒。
	fbCtx, cancelFb := context.WithTimeout(ctx, traceFallbackTimeout)
	defer cancelFb()
	return traceVia(fbCtx, fbHost, ip, port)
}

// traceThrough 是实际探测入口。单独提出来是为了单测能换成假函数，
// 验证「到底探了几个 IP」不必真连 Cloudflare（本机容器连不上）。
var traceThrough = traceThroughIP

// traceVia 是探测本体：穿过 ip 建连，却拿 host 当 SNI 和 Host 头去问 trace。
// host 单独开一个参数有两个用处：一是主域名失败后换备用域名重试，二是单测里
// 指向本地假服务器，不必真连 Cloudflare。超时完全由传入 ctx 的 deadline 控制。
func traceVia(ctx context.Context, host, ip string, port int) (loc, colo string, err error) {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	tr := &http.Transport{
		// 关键：不管对方要连谁，一律连到这个候选 IP 上。
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
		},
		// 证书是 host 的，但我们连的是 IP，主机名对不上，只能跳过校验。
		// 这里只读一个「你在哪个机房」的公开信息，不传任何凭据，风险可控。
		// （引擎自己也是 ssl=False，做法一致。）
		TLSClientConfig:   &tls.Config{ServerName: host, InsecureSkipVerify: true},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Transport: tr, Timeout: traceTimeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+tracePath, nil)
	if err != nil {
		return "", "", err
	}
	req.Host = host

	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", "", err
	}
	return parseTrace(string(body))
}

// parseTrace 从 trace 的正文里取 loc / colo。正文是形如 `key=value` 的一行一项，
// 例如 loc=JP、colo=NRT。没拿到 loc 就当失败：只拿到 colo（甚至什么都没拿到）时说
// 「这个 IP 在 NRT」同样会误导人，而这一行的存在意义就是不误导。
func parseTrace(body string) (loc, colo string, err error) {
	for _, line := range strings.Split(body, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "loc":
			loc = strings.ToUpper(strings.TrimSpace(v))
		case "colo":
			colo = strings.ToUpper(strings.TrimSpace(v))
		}
	}
	if loc == "" {
		return "", "", fmt.Errorf("返回里没有 loc")
	}
	return loc, colo, nil
}

// exitInfo 是「这个节点落在哪儿」的一句话描述。用 colo（机房代码）而不是 loc（国家
// 代码）：2026-11-17 实测 6 个优选 IP，返回的 loc 全部是 CN，那是我们自己宽带出口的
// 国家，不是节点的。真正跟着 IP 变的是 colo，同一个网络下不同 IP 分别落到 FRA / LAX /
// NRT。所以「这个 IP 把我送进了哪个机房」才是能解释速度差异的那条事实。
func exitInfo(colo string) string {
	if colo == "" {
		return "位置未知"
	}
	if g, ok := coloGeo[colo]; ok {
		return g.country + "·" + g.city + "(" + colo + ")"
	}
	// 表里没有就老实说「位置未知」，只给代码。两百多个机房铺全没必要，
	// 而随手编一个国家比不给更糟。
	return "机房 " + colo + "（位置未知）"
}

// place 是机房代码到「国家 + 城市」的对照表。只收常见的那批：Cloudflare 有 300 多个
// 机房，实际被优选到的就那十几个，查不到时调用方显示「位置未知」，不瞎猜。
// 香港/台湾按国内口径写成「中国香港」「中国台湾」。
// code 是两位国家代码（ISO 3166-1 alpha-2），只给「按国家筛」用：引擎和界面那套筛选
// 都认两位代码，而 country 是中文名，拿中文名去比 HK/JP 永远对不上。放同一张表而不是
// 另起一张：两张表各自维护早晚会出现「这里改了那里没改」，而这张表已经有测试盯着。
type place struct{ code, country, city string }

var coloGeo = map[string]place{
	// 亚洲
	"NRT": {"JP", "日本", "东京"}, "HND": {"JP", "日本", "东京"}, "KIX": {"JP", "日本", "大阪"},
	"ICN": {"KR", "韩国", "首尔"}, "HKG": {"HK", "中国香港", "香港"}, "TPE": {"TW", "中国台湾", "台北"},
	"SIN": {"SG", "新加坡", "新加坡"}, "BKK": {"TH", "泰国", "曼谷"}, "KUL": {"MY", "马来西亚", "吉隆坡"},
	"CGK": {"ID", "印度尼西亚", "雅加达"}, "MNL": {"PH", "菲律宾", "马尼拉"},
	"HAN": {"VN", "越南", "河内"}, "SGN": {"VN", "越南", "胡志明市"},
	"DEL": {"IN", "印度", "新德里"}, "BOM": {"IN", "印度", "孟买"}, "MAA": {"IN", "印度", "金奈"},
	"CMB": {"LK", "斯里兰卡", "科伦坡"}, "DAC": {"BD", "孟加拉国", "达卡"},
	"KTM": {"NP", "尼泊尔", "加德满都"}, "ISB": {"PK", "巴基斯坦", "伊斯兰堡"},
	"ALA": {"KZ", "哈萨克斯坦", "阿拉木图"}, "TAS": {"UZ", "乌兹别克斯坦", "塔什干"},

	// 北美
	"LAX": {"US", "美国", "洛杉矶"}, "SJC": {"US", "美国", "圣何塞"}, "SFO": {"US", "美国", "旧金山"},
	"SEA": {"US", "美国", "西雅图"}, "PDX": {"US", "美国", "波特兰"}, "DEN": {"US", "美国", "丹佛"},
	"ORD": {"US", "美国", "芝加哥"}, "DFW": {"US", "美国", "达拉斯"}, "IAH": {"US", "美国", "休斯顿"},
	"IAD": {"US", "美国", "华盛顿"}, "EWR": {"US", "美国", "纽瓦克"}, "ATL": {"US", "美国", "亚特兰大"},
	"MIA": {"US", "美国", "迈阿密"}, "BOS": {"US", "美国", "波士顿"}, "PHX": {"US", "美国", "凤凰城"},
	"YYZ": {"CA", "加拿大", "多伦多"}, "YVR": {"CA", "加拿大", "温哥华"},
	"MEX": {"MX", "墨西哥", "墨西哥城"}, "PTY": {"PA", "巴拿马", "巴拿马城"},

	// 欧洲
	"FRA": {"DE", "德国", "法兰克福"}, "MUC": {"DE", "德国", "慕尼黑"}, "BER": {"DE", "德国", "柏林"},
	"DUS": {"DE", "德国", "杜塞尔多夫"}, "HAM": {"DE", "德国", "汉堡"},
	"AMS": {"NL", "荷兰", "阿姆斯特丹"}, "BRU": {"BE", "比利时", "布鲁塞尔"},
	"LHR": {"GB", "英国", "伦敦"}, "LGW": {"GB", "英国", "伦敦"}, "MAN": {"GB", "英国", "曼彻斯特"},
	"CDG": {"FR", "法国", "巴黎"}, "MRS": {"FR", "法国", "马赛"},
	"MAD": {"ES", "西班牙", "马德里"}, "BCN": {"ES", "西班牙", "巴塞罗那"},
	"LIS": {"PT", "葡萄牙", "里斯本"}, "FCO": {"IT", "意大利", "罗马"}, "MXP": {"IT", "意大利", "米兰"},
	"ZRH": {"CH", "瑞士", "苏黎世"}, "VIE": {"AT", "奥地利", "维也纳"},
	"ARN": {"SE", "瑞典", "斯德哥尔摩"}, "CPH": {"DK", "丹麦", "哥本哈根"}, "OSL": {"NO", "挪威", "奥斯陆"},
	"HEL": {"FI", "芬兰", "赫尔辛基"}, "WAW": {"PL", "波兰", "华沙"}, "PRG": {"CZ", "捷克", "布拉格"},
	"BUD": {"HU", "匈牙利", "布达佩斯"}, "OTP": {"RO", "罗马尼亚", "布加勒斯特"},
	"SOF": {"BG", "保加利亚", "索非亚"}, "BEG": {"RS", "塞尔维亚", "贝尔格莱德"},
	"ATH": {"GR", "希腊", "雅典"}, "DUB": {"IE", "爱尔兰", "都柏林"},
	"IST": {"TR", "土耳其", "伊斯坦布尔"}, "SVO": {"RU", "俄罗斯", "莫斯科"},
	"DME": {"RU", "俄罗斯", "莫斯科"}, "LED": {"RU", "俄罗斯", "圣彼得堡"},

	// 大洋洲 / 中东 / 非洲 / 南美
	"SYD": {"AU", "澳大利亚", "悉尼"}, "MEL": {"AU", "澳大利亚", "墨尔本"},
	"BNE": {"AU", "澳大利亚", "布里斯班"}, "PER": {"AU", "澳大利亚", "珀斯"},
	"AKL": {"NZ", "新西兰", "奥克兰"},
	"DXB": {"AE", "阿联酋", "迪拜"}, "TLV": {"IL", "以色列", "特拉维夫"},
	"RUH": {"SA", "沙特阿拉伯", "利雅得"}, "KWI": {"KW", "科威特", "科威特城"},
	"JNB": {"ZA", "南非", "约翰内斯堡"}, "CPT": {"ZA", "南非", "开普敦"},
	"LOS": {"NG", "尼日利亚", "拉各斯"}, "NBO": {"KE", "肯尼亚", "内罗毕"},
	"GRU": {"BR", "巴西", "圣保罗"}, "GIG": {"BR", "巴西", "里约热内卢"},
	"EZE": {"AR", "阿根廷", "布宜诺斯艾利斯"}, "SCL": {"CL", "智利", "圣地亚哥"},
	"LIM": {"PE", "秘鲁", "利马"}, "BOG": {"CO", "哥伦比亚", "波哥大"},
}

// countryCode 返回机房所在国家的两位代码；表里查不到返回空串。
//
// 「查不到」和「不是你要的国家」必须能区分开：白名单要剔掉查不到的，
// 黑名单却该留着它（不能因为查不到就假定它违规）。调用方各自决定，
// 所以这里只给空串，不替调用方下结论。
func countryCode(colo string) string {
	if g, ok := coloGeo[colo]; ok {
		return g.code
	}
	return ""
}

// logExitCountries 探测这一轮选出来的 IP 实际落在哪个机房，写一行日志，
// 并把「IP → 机房代码」的结果返回给调用方。
//
// 返回值是这次改造新加的：位置信息以前只写进日志（用户得自己去那一长行里
// 对序号），现在界面每个节点要显示「日本·东京 NRT」。同一次探测的结果
// 两处都要用，不能各探一遍，那是两倍的外部请求，还可能给出两个答案。
//
// 探几个由 exitProbePlan 决定：跟着实际结果条数走（界面有几条就探几条），
// 封顶 exitProbesMax。这些正是列表里排在最前面的那几条，所以输出的序号
// 和界面一一对应（1 对 1、2 对 2）。超出上限时写一行日志说明，不让后半段
// 突然变成「位置未知」却没人解释。
//
// 探不到的 IP 不会出现在返回的 map 里，查不到就说查不到，不编。
func (s *Server) logExitCountries(ctx context.Context, ips []string) map[string]string {
	return s.logExitColos(ctx, ips, "")
}

// colosFromResult 把引擎结果里已经带回来的机房代码抽出来。
//
// 原生引擎在 HTTPS 校验阶段读的是同一个 IP、同一条连接上的 /cdn-cgi/trace，
// 拿到的 colo 和后面单独探测完全等价，所以能省掉一整轮请求（10~20 秒）。
// Python 引擎的 Node 没有 Colo 字段，这里返回空 map，调用方会自动退回探测。
func colosFromResult(res *engine.Result) map[string]string {
	if res == nil {
		return nil
	}
	out := make(map[string]string, len(res.Nodes))
	for _, n := range res.Nodes {
		if n.IP != "" && n.Colo != "" {
			out[n.IP] = n.Colo
		}
	}
	return out
}

// logExitColosWithKnown 优先使用引擎已经带回来的 colo；只有缺失时才探测。
//
// 日志格式必须和 logExitColos 完全一致（编号、中文、结论句），因为界面上的
// 表格就是按「第 N 条」和这行日志对号的。全部已知时一条请求都不发。
func (s *Server) logExitColosWithKnown(ctx context.Context, ips []string, known map[string]string, tag string) map[string]string {
	n, _ := exitProbePlan(len(ips))
	if n == 0 {
		return map[string]string{}
	}
	head := ips[:n]
	for _, ip := range head {
		if known[ip] == "" {
			return s.logExitColos(ctx, ips, tag)
		}
	}
	if len(ips) > n {
		s.appendLog(tag + fmt.Sprintf("机房位置只探前 %d 个（共 %d 个结果），其余显示位置未知", n, len(ips)))
	}
	results := make([]string, n)
	out := make(map[string]string, n)
	for i, ip := range head {
		results[i] = fmt.Sprintf("%d. %s→%s", i+1, ip, exitInfo(known[ip]))
		out[ip] = known[ip]
	}
	s.appendLog(tag + "各节点实际出口（对应上面同样序号那一条）：" + strings.Join(results, "、"))
	return out
}

// logExitColos 是 logExitCountries 的带标签版本：tag 会插在日志开头。
//
// 为什么要多这个参数：v6 那一轮也要探机房位置（用户要求「IPv6 的真实机房
// 位置也展示出来」），而一次测速里 v4 先探、v6 后探，两行日志去掉标签是
// 一模一样的中文，用户看到两条相同的「各节点实际出口」根本分不清哪条
// 对应哪张表。tag 传空串时输出和历史完全一致（v4 那条路径行为不变）。
func (s *Server) logExitColos(ctx context.Context, ips []string, tag string) map[string]string {
	colos := make(map[string]string, len(ips))
	n, _ := exitProbePlan(len(ips))
	if n == 0 {
		return colos
	}
	head := ips[:n]
	if len(ips) > n {
		s.appendLog(tag + fmt.Sprintf("机房位置只探前 %d 个（共 %d 个结果），其余显示位置未知", n, len(ips)))
	}

	results := make([]string, n)
	okCount := make([]bool, n)
	// 每个 goroutine 只写自己那个下标，所以不用加锁。
	probed := make([]string, n)
	var wg sync.WaitGroup
	sem := make(chan struct{}, traceWorkers)
	for i, ip := range head {
		wg.Add(1)
		go func(i int, ip string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			// 单个 IP 的窗口 = 主域名 8 秒 + 备用 4 秒。若沿用 traceTimeout，
			// 主域名用满后备用就没时间了，重试形同虚设。
			cctx, cancel := context.WithTimeout(ctx, probeAttemptMax)
			defer cancel()
			_, colo, err := traceThrough(cctx, ip, 443)
			if err != nil {
				results[i] = fmt.Sprintf("%d. %s→探测不到", i+1, ip)
				return
			}
			okCount[i] = true
			probed[i] = colo
			results[i] = fmt.Sprintf("%d. %s→%s", i+1, ip, exitInfo(colo))
		}(i, ip)
	}
	wg.Wait()

	for i, ip := range head {
		if probed[i] != "" {
			colos[ip] = probed[i]
		}
	}

	known := 0
	for _, ok := range okCount {
		if ok {
			known++
		}
	}
	// 一个都没探到就只留一句结论，别把 5 条「探测不到」铺开，那既占地方，
	// 又像是出了问题（其实只是这个网络到那个域名不通，和测速结果无关）。
	if known == 0 {
		s.appendLog(tag + "各节点实际出口：探测不到（连不上 " + traceHost + "，与测速结果无关）")
		return colos
	}
	s.appendLog(tag + "各节点实际出口（对应上面同样序号那一条）：" + strings.Join(results, "、"))
	return colos
}
