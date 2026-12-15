package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/303528084/cf-ddns-sidecar/config"
)

func TestHostsNextRun(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	cfg := config.Default()
	cfg.HostsEnabled = true
	cfg.HostsSource = "https://hosts.example.com/hosts.txt"

	if got := hostsNextRun(*cfg, now); !got.IsZero() {
		t.Fatalf("间隔 0 应跟随测速，不该有独立下次时间，实际 %v", got)
	}

	cfg.HostsSyncMinutes = 60
	cfg.HostsSyncedAt = now.Add(-10 * time.Minute).Format("2006-01-02 15:04:05")
	if got, want := hostsNextRun(*cfg, now), now.Add(50*time.Minute); !got.Equal(want) {
		t.Fatalf("下次同步应从上一次 + 间隔算，实际 %v，想要 %v", got, want)
	}

	cfg.HostsSyncedAt = now.Add(-2 * time.Hour).Format("2006-01-02 15:04:05")
	got := hostsNextRun(*cfg, now)
	if got.Before(now) || got.After(now.Add(2*time.Minute)) {
		t.Fatalf("已过期应尽快补一次，实际 %v", got)
	}

	cfg.HostsEnabled = false
	if got := hostsNextRun(*cfg, now); !got.IsZero() {
		t.Fatalf("开关关掉后不该排独立同步，实际 %v", got)
	}
}

func TestSaveConfigHostsSyncMinutes(t *testing.T) {
	s := newToolsTestServer(t, nil)
	body := `{"adguard_url":"","interval_minutes":0,"hosts_enabled":true,` +
		`"hosts_source":"https://hosts.example.com/hosts.txt","hosts_sync_minutes":360}`
	req := httptest.NewRequest(http.MethodPost, "/api/config", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+s.signToken())
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("保存应 200，实际 %d：%s", rec.Code, rec.Body.String())
	}
	s.mu.Lock()
	got := s.cfg.HostsSyncMinutes
	s.mu.Unlock()
	if got != 360 {
		t.Fatalf("hosts 同步间隔没保存，实际 %d", got)
	}

	s.mu.Lock()
	s.cfg.HostsSyncedAt = "2026-01-01 00:00:00"
	s.mu.Unlock()
	changed := `{"adguard_url":"","interval_minutes":0,"hosts_source":"https://other.example.com/hosts.txt"}`
	req = httptest.NewRequest(http.MethodPost, "/api/config", strings.NewReader(changed))
	req.Header.Set("Authorization", "Bearer "+s.signToken())
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("换源应 200，实际 %d：%s", rec.Code, rec.Body.String())
	}
	s.mu.Lock()
	syncedAt := s.cfg.HostsSyncedAt
	s.mu.Unlock()
	if syncedAt != "" {
		t.Fatalf("换源后应清掉旧同步时间，实际 %q", syncedAt)
	}

	bad := `{"adguard_url":"","interval_minutes":0,"hosts_sync_minutes":-1}`
	req = httptest.NewRequest(http.MethodPost, "/api/config", strings.NewReader(bad))
	req.Header.Set("Authorization", "Bearer "+s.signToken())
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("负数间隔应 400，实际 %d：%s", rec.Code, rec.Body.String())
	}
}

func TestSyncHostsNowWritesAndUpdatesLedger(t *testing.T) {
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("1.1.1.1 a.example.com\n2.2.2.2 b.example.com\n"))
	}))
	defer src.Close()

	var mu sync.Mutex
	current := map[string]string{"old.example.com": "9.9.9.9"}
	ag := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/control/rewrite/list":
			out := make([]map[string]any, 0, len(current))
			for d, a := range current {
				out = append(out, map[string]any{"domain": d, "answer": a, "enabled": true})
			}
			_ = json.NewEncoder(w).Encode(out)
		case "/control/rewrite/add":
			var e struct {
				Domain string `json:"domain"`
				Answer string `json:"answer"`
			}
			_ = json.NewDecoder(r.Body).Decode(&e)
			current[e.Domain] = e.Answer
			_, _ = w.Write([]byte("{}"))
		case "/control/rewrite/delete":
			var e struct {
				Domain string `json:"domain"`
			}
			_ = json.NewDecoder(r.Body).Decode(&e)
			delete(current, e.Domain)
			_, _ = w.Write([]byte("{}"))
		default:
			_, _ = w.Write([]byte("{}"))
		}
	}))
	defer ag.Close()

	s := newToolsTestServer(t, func(c *config.Config) {
		c.AdGuard.URL = ag.URL
		c.HostsEnabled = true
		c.HostsSource = src.URL
		c.HostsSyncMinutes = 60
		c.HostsEntries = map[string]string{"old.example.com": "9.9.9.9"}
		c.LastIP = "104.16.0.9"
		c.Domains = []string{"mine.example.com"}
	})

	if !s.syncHostsNow(s.cfg.Clone()) {
		t.Fatal("拉取成功时应返回 true")
	}

	mu.Lock()
	got := map[string]string{}
	for k, v := range current {
		got[k] = v
	}
	mu.Unlock()
	if got["a.example.com"] != "1.1.1.1" || got["b.example.com"] != "2.2.2.2" {
		t.Fatalf("新条目没写进 AdGuard: %v", got)
	}
	if got["mine.example.com"] != "104.16.0.9" {
		t.Fatalf("测速结果不该被 hosts 同步清掉: %v", got)
	}
	if _, still := got["old.example.com"]; still {
		t.Fatalf("源里已经没有的旧条目应被清掉: %v", got)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cfg.HostsEntries) != 2 || s.cfg.HostsSyncedAt == "" {
		t.Fatalf("账本和时间戳应更新: entries=%v at=%q", s.cfg.HostsEntries, s.cfg.HostsSyncedAt)
	}
	next := hostsNextRun(*s.cfg, time.Now())
	if d := time.Until(next); d < 59*time.Minute || d > 61*time.Minute {
		t.Fatalf("同步成功后下一次应在一个间隔之后，实际 %v", d)
	}
}
