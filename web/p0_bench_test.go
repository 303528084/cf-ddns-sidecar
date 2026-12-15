package web

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/303528084/cf-ddns-sidecar/config"
	"github.com/303528084/cf-ddns-sidecar/engine"
)

func TestP0Bench(t *testing.T) {
	if os.Getenv("CFDDNS_LIVE_BENCH") == "" {
		t.Skip("设置 CFDDNS_LIVE_BENCH=1 才跑真机基准")
	}
	path := os.Getenv("CFDDNS_LIVE_CANDIDATES")
	if path == "" {
		path = "/tmp/bench/candidates.txt"
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	cfg := &config.Config{Domains: []string{"speed.cloudflare.com"}}
	s := &Server{configPath: filepath.Join(t.TempDir(), "config.json")}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	// 旧顺序：EIV 对全部候选做，然后引擎自己做 TCP。
	oldEIVStart := time.Now()
	oldOut := s.screenCandidates(ctx, cfg, text)
	oldEIV := time.Since(oldEIVStart)
	oldEngineStart := time.Now()
	oldRes, oldStats, err := engine.RunNative(ctx, engine.NativeOptions{
		Candidates:   splitCandidateLines(oldOut),
		TopN:         5,
		BandwidthTop: 5,
		Host:         "speed.cloudflare.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	oldEngine := time.Since(oldEngineStart)

	// 新顺序：TCP 预筛 -> 只对 alive 做 EIV -> 引擎复用 PreTCP。
	tcpStart := time.Now()
	tcp := engine.FilterTCP(ctx, splitCandidateLines(text), 0, 0)
	tcpDur := time.Since(tcpStart)
	aliveText := filterCandidatesByTCP(text, tcp.Alive)
	newEIVStart := time.Now()
	newOut := s.screenCandidates(ctx, cfg, aliveText)
	newEIV := time.Since(newEIVStart)
	newEngineStart := time.Now()
	newRes, newStats, err := engine.RunNative(ctx, engine.NativeOptions{
		Candidates:   splitCandidateLines(newOut),
		PreTCP:       tcp.Alive,
		TopN:         5,
		BandwidthTop: 5,
		Host:         "speed.cloudflare.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	newEngine := time.Since(newEngineStart)

	t.Logf("old: EIV %.3fs + engine %.3fs = %.3fs (TCP %d/%d, verified %d)",
		oldEIV.Seconds(), oldEngine.Seconds(), (oldEIV + oldEngine).Seconds(),
		oldStats.TCPAlive, oldStats.Candidates, oldStats.Verified)
	t.Logf("new: TCP %.3fs + EIV %.3fs + engine %.3fs = %.3fs (TCP %d/%d, verified %d)",
		tcpDur.Seconds(), newEIV.Seconds(), newEngine.Seconds(), (tcpDur + newEIV + newEngine).Seconds(),
		newStats.TCPAlive, newStats.Candidates, newStats.Verified)
	oldAlive := filterCandidatesByTCP(oldOut, tcp.Alive)
	if sortedCandidateLines(oldAlive) != sortedCandidateLines(newOut) {
		t.Fatalf("候选集不一致：old alive=%d, new=%d", len(splitCandidateLines(oldAlive)), len(splitCandidateLines(newOut)))
	}
	t.Logf("候选集一致：old EIV 后按 PreTCP 过滤 = new EIV 后 = %d 条", len(splitCandidateLines(newOut)))
	t.Logf("old top: %v", oldRes.IPs)
	t.Logf("new top: %v", newRes.IPs)
	if len(oldRes.IPs) > 0 && len(newRes.IPs) > 0 {
		t.Logf("best old=%s %.1fMbps, new=%s %.1fMbps",
			oldRes.IPs[0], oldRes.Nodes[0].Speed, newRes.IPs[0], newRes.Nodes[0].Speed)
	}
	if fmt.Sprint(oldRes.IPs) != fmt.Sprint(newRes.IPs) {
		t.Logf("注意：两次真机测量受网络抖动影响，TopN 不完全相同；候选集与 EIV 结果已对比")
	}
}

func sortedCandidateLines(text string) string {
	lines := splitCandidateLines(text)
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}
