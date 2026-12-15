package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/303528084/cf-ddns-sidecar/config"
)

func TestFilterCandidatesByTCP(t *testing.T) {
	text := "1.2.3.4:443#US\n[2606:4700::1]:443#US\nbad-line\n"
	alive := map[string]time.Duration{
		"1.2.3.4":      time.Millisecond,
		"2606:4700::1": time.Millisecond,
	}
	if got, want := filterCandidatesByTCP(text, alive), text; got != want {
		t.Fatalf("all alive: got %q, want %q", got, want)
	}

	alive = map[string]time.Duration{"1.2.3.4": time.Millisecond}
	want := "1.2.3.4:443#US\nbad-line\n"
	if got := filterCandidatesByTCP(text, alive); got != want {
		t.Fatalf("filtered: got %q, want %q", got, want)
	}
}

func TestAppendFallbackCandidates(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("1.2.3.4:443#US\n5.6.7.8:443#US\n"))
	}))
	defer srv.Close()

	s := &Server{}
	got := s.appendFallbackCandidates(context.Background(), "9.9.9.9:443#US", []string{srv.URL})
	for _, want := range []string{"9.9.9.9:443#US", "1.2.3.4:443#US", "5.6.7.8:443#US"} {
		if !strings.Contains(got, want) {
			t.Fatalf("result missing %q: %q", want, got)
		}
	}
}

func TestPreTCPDoesNotChangeEIVResult(t *testing.T) {
	s := newToolsTestServer(t, func(c *config.Config) {
		c.Domains = []string{"openai.com"}
		c.DDNS.Enabled = false
	})
	oldProbe := eivProbeFunc
	defer func() { eivProbeFunc = oldProbe }()
	eivProbeFunc = func(ctx context.Context, host, ip string, port int) (int, string, error) {
		if strings.HasPrefix(ip, "104.16.7.") {
			return http.StatusForbidden, "blocked: error code: 1034", nil
		}
		return http.StatusOK, "colo=NRT", nil
	}

	in := strings.Join([]string{
		"104.16.7.10:443#US", // alive, but the /24 returns 1034
		"104.16.7.11:443#US", // dead, same /24
		"104.16.8.10:443#US", // alive, clean
		"104.16.9.10:443#US", // dead, clean
	}, "\n") + "\n"
	alive := map[string]time.Duration{
		"104.16.7.10": time.Millisecond,
		"104.16.8.10": time.Millisecond,
	}

	oldOut := s.screenCandidates(context.Background(), s.cfg, in)
	newOut := s.screenCandidates(context.Background(), s.cfg, filterCandidatesByTCP(in, alive))

	// 新路径只把死 IP 提前丢掉；对“活着的候选”来说，EIV 的剔除结果必须一致。
	got := filterCandidatesByTCP(oldOut, alive)
	if strings.TrimSpace(got) != strings.TrimSpace(newOut) {
		t.Fatalf("EIV 结果不一致：old alive=%q, new=%q", got, newOut)
	}
	if strings.Contains(newOut, "104.16.7.") {
		t.Fatalf("1034 网段应被剔除：%q", newOut)
	}
	if !strings.Contains(newOut, "104.16.8.10") {
		t.Fatalf("干净网段应保留：%q", newOut)
	}
}
