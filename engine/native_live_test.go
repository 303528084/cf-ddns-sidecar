package engine

// 真机基准测试。默认跳过，只有显式设置 CFDDNS_LIVE_BENCH=1 才跑，避免 CI
// 和普通 `go test ./...` 去连真实 Cloudflare。
//
// 跑法：
//   CFDDNS_LIVE_BENCH=1 go test ./engine -run TestLive -v -timeout 30m
//
// 三件事：
//   1. 同一批 600 个候选，旧 Python 引擎 vs 原生引擎，比较墙钟时间；
//   2. 用 curl 独立测两边的最优节点（连续两个 8MB，取第二个的稳定速度），
//      验证「引擎自报的速度是不是真的」；
//   3. 同一批小候选集，用 curl 做地面真值，比较两套引擎排序的 Spearman。

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func liveCandidates(t *testing.T) []string {
	t.Helper()
	path := os.Getenv("CFDDNS_LIVE_CANDIDATES")
	if path == "" {
		path = "/tmp/bench/candidates.txt"
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读候选文件 %s 失败: %v", path, err)
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	if len(out) == 0 {
		t.Fatal("候选文件是空的")
	}
	return out
}

func pythonEngineReady(t *testing.T) bool {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		return false
	}
	return exec.Command("python3", "-c", "import aiohttp, requests").Run() == nil
}

// runPythonEngine 把候选挂到本地 HTTP 服务上，完整复现产品里的调用路径。
func runPythonEngine(t *testing.T, candidates []string, topN, bandwidthN int) (*Result, time.Duration) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, c := range candidates {
			_, _ = fmt.Fprintln(w, c)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	start := time.Now()
	res, err := Run(context.Background(), filepath.Join("..", "third_party", "cfnb", "main.py"), dir, Options{
		TopN:                topN,
		BandwidthCandidates: bandwidthN,
		CandidatesURL:       srv.URL,
		UseBuiltinSources:   false,
	}, nil)
	dur := time.Since(start)
	if err != nil {
		t.Fatalf("旧引擎失败: %v", err)
	}
	return res, dur
}

func runNativeEngineWithOpts(t *testing.T, candidates, warm []string, topN, bandwidthN int, cachePath string, chunkBytes int64) (*Result, NativeStats, time.Duration) {
	t.Helper()
	start := time.Now()
	res, stats, err := RunNative(context.Background(), NativeOptions{
		Candidates:        candidates,
		Warm:              warm,
		TopN:              topN,
		BandwidthTop:      bandwidthN,
		BandwidthMaxBytes: chunkBytes,
		CachePath:         cachePath,
	})
	dur := time.Since(start)
	if err != nil {
		t.Fatalf("原生引擎失败: %v", err)
	}
	return res, stats, dur
}

func runNativeEngine(t *testing.T, candidates, warm []string, topN, bandwidthN int) (*Result, NativeStats, time.Duration) {
	t.Helper()
	return runNativeEngineWithOpts(t, candidates, warm, topN, bandwidthN, "", 0)
}

// curlSteadySpeed 是独立于两套引擎的地面真值。
//
// 连续发两个请求（curl --next 复用连接），只取第二个的 speed_download：
// 第一个负责把 TCP 慢启动和 DNS/TLS 走完，第二个才是持续速度。单个短请求
// 会被 curl 自己的启动开销拖低（实测 4MB 只有 200Mbps，64MB 能到 1.1Gbps）。
func curlSteadySpeed(t *testing.T, ip string, bytes int64) float64 {
	t.Helper()
	url := fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", bytes)
	var vals []float64
	for i := 0; i < 2; i++ {
		cmd := exec.Command("curl", "-s", "-o", os.DevNull,
			"--resolve", "speed.cloudflare.com:443:"+ip,
			"--noproxy", "*", "--insecure", "--http2",
			"--connect-timeout", "3", "--max-time", "10", url,
			"--next", "-s", "-o", os.DevNull,
			"-w", "%{speed_download}",
			"--resolve", "speed.cloudflare.com:443:"+ip,
			"--noproxy", "*", "--insecure", "--http2",
			"--connect-timeout", "3", "--max-time", "10", url)
		out, err := cmd.Output()
		if err != nil {
			continue
		}
		f := strings.Fields(string(out))
		if len(f) < 1 {
			continue
		}
		if v, err := strconv.ParseFloat(f[len(f)-1], 64); err == nil && v > 0 {
			vals = append(vals, v*8/1e6) // B/s → Mbps
		}
	}
	if len(vals) == 0 {
		return 0
	}
	sort.Float64s(vals)
	return vals[len(vals)/2]
}

func spearman(a, b []float64) float64 {
	n := len(a)
	if n < 3 || n != len(b) {
		return math.NaN()
	}
	rank := func(v []float64) []float64 {
		idx := make([]int, n)
		for i := range idx {
			idx[i] = i
		}
		sort.Slice(idx, func(i, j int) bool { return v[idx[i]] > v[idx[j]] })
		r := make([]float64, n)
		for pos, i := range idx {
			r[i] = float64(pos + 1)
		}
		return r
	}
	ra, rb := rank(a), rank(b)
	var d2 float64
	for i := range ra {
		d := ra[i] - rb[i]
		d2 += d * d
	}
	return 1 - 6*d2/float64(n*(n*n-1))
}

// TestLiveNativeVsPython 是主基准：600 候选、同样 TopN，比较时间和准确度。
func TestLiveNativeVsPython(t *testing.T) {
	if os.Getenv("CFDDNS_LIVE_BENCH") == "" {
		t.Skip("设置 CFDDNS_LIVE_BENCH=1 才跑真机基准")
	}
	if !pythonEngineReady(t) {
		t.Skip("python3/aiohttp/requests 不可用，跳过旧引擎对比")
	}
	cands := liveCandidates(t)
	t.Logf("候选数: %d", len(cands))

	oldRes, oldDur := runPythonEngine(t, cands, 5, 100)
	t.Logf("旧引擎: %s，最优 %s（自报 %.1f Mbps / %.1f ms）",
		oldDur.Round(time.Millisecond), oldRes.Best(), oldRes.Nodes[0].Speed, oldRes.Nodes[0].Delay)

	newRes, stats, newDur := runNativeEngine(t, cands, nil, 5, 6)
	t.Logf("原生引擎: %s（TCP %.2fs + HTTPS %.2fs + 带宽 %.2fs），最优 %s（自报 %.1f Mbps / %.1f ms）",
		newDur.Round(time.Millisecond), stats.Stage1.Seconds(), stats.Stage2.Seconds(), stats.Stage3.Seconds(),
		newRes.Best(), newRes.Nodes[0].Speed, newRes.Nodes[0].Delay)

	oldTruth := curlSteadySpeed(t, oldRes.Best(), 8<<20)
	newTruth := curlSteadySpeed(t, newRes.Best(), 8<<20)
	t.Logf("curl 稳定速度: 旧 %s = %.1f Mbps，新 %s = %.1f Mbps",
		oldRes.Best(), oldTruth, newRes.Best(), newTruth)
	t.Logf("自报 vs curl: 旧 %.1f vs %.1f（误差 %.0f%%），新 %.1f vs %.1f（误差 %.0f%%）",
		oldRes.Nodes[0].Speed, oldTruth, absPct(oldRes.Nodes[0].Speed, oldTruth),
		newRes.Nodes[0].Speed, newTruth, absPct(newRes.Nodes[0].Speed, newTruth))

	speedup := oldDur.Seconds() / newDur.Seconds()
	t.Logf("端到端加速: %.1fx", speedup)

	if speedup < 3 {
		t.Errorf("原生引擎至少应快 3 倍，实际只有 %.1fx", speedup)
	}
	if newTruth > 0 && oldTruth > 0 && newTruth < oldTruth*0.75 {
		t.Errorf("原生引擎选出的节点反而更慢: 新 %.1f Mbps < 旧 %.1f Mbps 的 75%%", newTruth, oldTruth)
	}
}

// TestLiveAccuracyAgainstCurl 用 10 个候选做受控实验：curl 多次测量当
// 地面真值，比较两套引擎的排序相关系数。原生这边用 2MB×4 请求，
// 总流量 80MB；真值 4MB×2×3 次，约 240MB。都在可接受范围内。
func TestLiveAccuracyAgainstCurl(t *testing.T) {
	if os.Getenv("CFDDNS_LIVE_BENCH") == "" {
		t.Skip("设置 CFDDNS_LIVE_BENCH=1 才跑真机基准")
	}
	if !pythonEngineReady(t) {
		t.Skip("python3/aiohttp/requests 不可用，跳过旧引擎对比")
	}
	all := liveCandidates(t)
	// 600 条里大半是连不上的死 IP，直接抽 10 条会让 curl 真值大半是 0。
	// 先跑一遍原生引擎，拿它选出的 10 个「确实活着且测出速度」的节点做受控
	// 实验；再用 curl 独立测这 10 个节点，比较两套引擎的排序相关性。
	pre, _, _ := runNativeEngineWithOpts(t, all, nil, 10, 10, "", 8<<20)
	if len(pre.Nodes) < 5 {
		t.Skipf("存活节点太少（%d 个），跳过排序相关性对比", len(pre.Nodes))
	}
	var cands []string
	for _, n := range pre.Nodes {
		cands = append(cands, n.IP+":443#US")
	}
	t.Logf("受控候选（原生预筛后仍存活）: %d 个", len(cands))

	truth := make(map[string]float64, len(cands))
	for _, c := range cands {
		ip := strings.SplitN(c, ":", 2)[0]
		truth[ip] = curlSteadySpeed(t, ip, 8<<20)
	}

	oldRes, oldDur := runPythonEngine(t, cands, len(cands), len(cands))
	newRes, _, newDur := runNativeEngineWithOpts(t, cands, nil, len(cands), len(cands), "", 8<<20)

	var oldX, oldY, newX, newY []float64
	for _, n := range oldRes.Nodes {
		if v, ok := truth[n.IP]; ok && v > 0 {
			oldX = append(oldX, n.Speed)
			oldY = append(oldY, v)
		}
	}
	for _, n := range newRes.Nodes {
		if v, ok := truth[n.IP]; ok && v > 0 {
			newX = append(newX, n.Speed)
			newY = append(newY, v)
		}
	}
	oldRho := spearman(oldX, oldY)
	newRho := spearman(newX, newY)
	oldMAE := meanAbsPct(oldX, oldY)
	newMAE := meanAbsPct(newX, newY)
	t.Logf("旧引擎: %s，Spearman = %.3f，自报速度平均误差 = %.0f%%（%d 个可比节点）",
		oldDur.Round(time.Millisecond), oldRho, oldMAE, len(oldX))
	t.Logf("原生引擎: %s，Spearman = %.3f，自报速度平均误差 = %.0f%%（%d 个可比节点）",
		newDur.Round(time.Millisecond), newRho, newMAE, len(newX))
	// 同一机房内各节点速度很接近，8MB 单次测量本身的抖动就能把 Spearman
	// 打到 0 附近，所以不拿它当硬指标；真正能区分两套引擎的是「自报速度
	// 离 curl 真值有多远」。
	if newMAE > oldMAE {
		t.Errorf("原生引擎自报速度的平均误差不应高于旧引擎: %.0f%% > %.0f%%", newMAE, oldMAE)
	}
	if newMAE > 30 {
		t.Errorf("原生引擎自报速度平均误差 %.0f%% 超过 30%%", newMAE)
	}
}

func meanAbsPct(got, want []float64) float64 {
	if len(got) == 0 || len(got) != len(want) {
		return math.NaN()
	}
	var sum float64
	for i := range got {
		sum += absPct(got[i], want[i])
	}
	return sum / float64(len(got))
}

func absPct(a, b float64) float64 {
	if b == 0 {
		return 0
	}
	return math.Abs(a-b) / b * 100
}

// TestLiveWarmStart 跑 3 轮，验证历史平滑让排名收敛：记录每轮 Top3，
// 看下一轮还留在 Top3 的比例。用 4MB×4 请求把每轮流量压到 80MB。
func TestLiveWarmStart(t *testing.T) {
	if os.Getenv("CFDDNS_LIVE_BENCH") == "" {
		t.Skip("设置 CFDDNS_LIVE_BENCH=1 才跑真机基准")
	}
	cands := liveCandidates(t)
	cachePath := filepath.Join(t.TempDir(), "native-cache.json")
	var prev *Result
	var prevTop []string
	for round := 1; round <= 3; round++ {
		var warm []string
		if prev != nil {
			warm = prev.IPs
		}
		res, stats, dur := runNativeEngineWithOpts(t, cands, warm, 5, 5, cachePath, 8<<20)
		t.Logf("第 %d 轮: %s（TCP %.2fs + HTTPS %.2fs + 带宽 %.2fs）", round,
			dur.Round(time.Millisecond), stats.Stage1.Seconds(), stats.Stage2.Seconds(), stats.Stage3.Seconds())
		var top []string
		for i, n := range res.Nodes {
			t.Logf("  %d. %s  %.1f Mbps  %.1f ms  抖动 %.1f ms  机房 %s  成功 %d 次",
				i+1, n.IP, n.Speed, n.Delay, n.Jitter, n.Colo, n.Success)
			if i < 3 {
				top = append(top, n.IP)
			}
		}
		if len(prevTop) > 0 {
			keep := 0
			for _, ip := range top {
				for _, old := range prevTop {
					if ip == old {
						keep++
					}
				}
			}
			t.Logf("  Top3 与上一轮重合: %d/3", keep)
		}
		prev, prevTop = res, top
	}
}
