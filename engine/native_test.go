package engine

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseNativeCandidate(t *testing.T) {
	cases := []struct {
		in   string
		ip   string
		port int
		ok   bool
	}{
		{"1.2.3.4", "1.2.3.4", 443, true},
		{"1.2.3.4:2053#US", "1.2.3.4", 2053, true},
		{"[2606:4700::1]:443#US", "2606:4700::1", 443, true},
		{"2606:4700::1", "2606:4700::1", 443, true},
		{" 1.2.3.4:443 #US ", "1.2.3.4", 443, true},
		{"", "", 0, false},
		{"not-an-ip", "", 0, false},
		{"1.2.3.4:99999", "", 0, false},
	}
	for _, c := range cases {
		got, ok := parseNativeCandidate(c.in)
		if ok != c.ok {
			t.Fatalf("%q: ok=%v, want %v", c.in, ok, c.ok)
		}
		if !ok {
			continue
		}
		if got.ip != c.ip || got.port != c.port {
			t.Fatalf("%q: got %s:%d, want %s:%d", c.in, got.ip, got.port, c.ip, c.port)
		}
	}
}

func TestNativeHistorySmoothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "native-cache.json")
	h := loadNativeHistory(path)
	h.Entries["1.2.3.4"] = nativeHistoryEntry{
		Speed: 100, Delay: 50, Jitter: 2, Runs: 2, At: time.Now().Unix(),
	}
	saveNativeHistory(path, h)

	loaded := loadNativeHistory(path)
	e, ok := loaded.Entries["1.2.3.4"]
	if !ok || e.Speed != 100 || e.Runs != 2 {
		t.Fatalf("历史没有正确落盘: %+v", e)
	}

	c := nativeCandidate{
		ip: "1.2.3.4", speed: 200,
		ttfb: 40 * time.Millisecond, jitter: 1 * time.Millisecond,
		histSpeed: 100, histDelay: 50, histJitter: 2, histRuns: 2,
	}
	nativeApplySmoothing(&c)
	wantSpeed := 100*0.65 + 200*0.35
	if diff := c.smoothSpeed - wantSpeed; diff > 0.001 || diff < -0.001 {
		t.Fatalf("平滑速度 = %.3f, want %.3f", c.smoothSpeed, wantSpeed)
	}
	if c.smoothDelay < 46 || c.smoothDelay > 47 {
		t.Fatalf("平滑延迟 = %.3f, want ~46.5", c.smoothDelay)
	}

	// 过期条目在保存时应被清掉。
	h.Entries["9.9.9.9"] = nativeHistoryEntry{Speed: 1, Runs: 1, At: time.Now().Add(-30 * 24 * time.Hour).Unix()}
	saveNativeHistory(path, h)
	if _, ok := loadNativeHistory(path).Entries["9.9.9.9"]; ok {
		t.Fatal("超过 7 天的历史条目没有被清理")
	}
}

func TestNativeScorePrefersFastAndWarm(t *testing.T) {
	fast := nativeCandidate{smoothSpeed: 1000, smoothDelay: 50, smoothJitter: 1, success: 2, samples: 2}
	slow := nativeCandidate{smoothSpeed: 100, smoothDelay: 50, smoothJitter: 1, success: 2, samples: 2}
	if nativeScore(fast) <= nativeScore(slow) {
		t.Fatal("速度高的节点分数应该更高")
	}
	warm := fast
	warm.warm = true
	if nativeScore(warm) <= nativeScore(fast) {
		t.Fatal("同条件下 warm 节点应该有续用优先")
	}
	unreliable := fast
	unreliable.success = 1
	if nativeScore(unreliable) >= nativeScore(fast) {
		t.Fatal("成功率低的节点分数应该更低")
	}
}

func TestSelectNativeFinalistsKeepsWarm(t *testing.T) {
	cands := make([]nativeCandidate, 10)
	verified := make([]int, 0, 10)
	for i := range cands {
		cands[i].ttfb = time.Duration(i+1) * time.Millisecond
		verified = append(verified, i)
	}
	cands[8].warm = true // 延迟排第 9，但上一轮选过，必须进决赛
	got := selectNativeFinalists(cands, verified, 3)
	found := false
	for _, i := range got {
		if i == 8 {
			found = true
		}
	}
	if !found {
		t.Fatalf("warm 节点没有被优先纳入决赛: %v", got)
	}
	if len(got) != 3 {
		t.Fatalf("决赛数量 = %d, want 3", len(got))
	}
}

func TestNativeHTTPSProbeReusesConnection(t *testing.T) {
	var conns int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "colo=NRT\n")
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			atomic.AddInt32(&conns, 1)
		}
	}
	srv.StartTLS()
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	probes := nativeHTTPSProbeN(context.Background(), host, port, "example.com", 2*time.Second, 2)
	if len(probes) != 2 {
		t.Fatalf("采样数 = %d, want 2", len(probes))
	}
	for i, p := range probes {
		if !p.ok || p.colo != "NRT" {
			t.Fatalf("第 %d 次探测失败: %+v", i, p)
		}
		if p.ttfb <= 0 {
			t.Fatalf("第 %d 次探测没有 TTFB: %+v", i, p)
		}
	}
	if got := atomic.LoadInt32(&conns); got != 1 {
		t.Fatalf("TCP 连接数 = %d, want 1（第二次必须复用连接）", got)
	}
}
