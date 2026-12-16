package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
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

// TestRememberHostsGoesThroughConfigLock 账本落盘必须走 cfgMu。
//
// 只持 s.mu 就地改 cfg 再 Save 的写法，用户点「保存全部设置」的同一时刻
// 同步落盘，磁盘上会留下「hosts 新账本 + 用户旧设置」，重启后刚改的设置就没了。
// 这里先占住 cfgMu：走统一锁的实现会卡在落盘前等着，没走的会直接跑完。
func TestRememberHostsGoesThroughConfigLock(t *testing.T) {
	s := newToolsTestServer(t, nil)
	entries := map[string]string{"a.example.com": "1.1.1.1"}

	s.cfgMu.Lock()
	done := make(chan bool, 1)
	go func() { done <- s.rememberHosts(entries, "2026-01-01 00:00:00") }()
	select {
	case <-done:
		s.cfgMu.Unlock()
		t.Fatal("cfgMu 被占用时账本就落盘了：没走统一锁")
	case <-time.After(300 * time.Millisecond):
	}
	s.cfgMu.Unlock()

	select {
	case ok := <-done:
		if !ok {
			t.Fatal("放开锁后应落盘成功")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("放开锁后落盘没完成")
	}

	s.mu.Lock()
	memEntries := len(s.cfg.HostsEntries)
	syncedAt := s.cfg.HostsSyncedAt
	s.mu.Unlock()
	if memEntries != 1 || syncedAt == "" {
		t.Fatalf("账本应写回内存: entries=%d at=%q", memEntries, syncedAt)
	}

	raw, err := os.ReadFile(os.Getenv("CFDDNS_CONFIG"))
	if err != nil {
		t.Fatalf("读配置文件失败: %v", err)
	}
	var onDisk config.Config
	if err := json.Unmarshal(raw, &onDisk); err != nil {
		t.Fatalf("配置文件解析失败: %v", err)
	}
	if len(onDisk.HostsEntries) != 1 || onDisk.HostsSyncedAt != syncedAt {
		t.Fatalf("账本没落盘: entries=%v at=%q", onDisk.HostsEntries, onDisk.HostsSyncedAt)
	}
}

// TestRememberHostsKeepsUserSettings 账本落盘不能把用户刚保存的设置写丢。
//
// 两边同时落盘，最终磁盘上必须两个改动都在：账本有 hosts 条目，
// 用户的测速间隔是刚设的 37。串行化没做好时，后写的那个会把前面整段覆盖掉。
func TestRememberHostsKeepsUserSettings(t *testing.T) {
	s := newToolsTestServer(t, nil)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		s.rememberHosts(map[string]string{"a.example.com": "1.1.1.1"}, "2026-01-01 00:00:00")
	}()
	go func() {
		defer wg.Done()
		body := `{"adguard_url":"","interval_minutes":37}`
		req := httptest.NewRequest(http.MethodPost, "/api/config", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+s.signToken())
		s.Handler().ServeHTTP(httptest.NewRecorder(), req)
	}()
	wg.Wait()

	raw, err := os.ReadFile(os.Getenv("CFDDNS_CONFIG"))
	if err != nil {
		t.Fatalf("读配置文件失败: %v", err)
	}
	var onDisk config.Config
	if err := json.Unmarshal(raw, &onDisk); err != nil {
		t.Fatalf("配置文件解析失败: %v", err)
	}
	if len(onDisk.HostsEntries) != 1 {
		t.Fatalf("用户保存把 hosts 账本整段丢了: %v", onDisk.HostsEntries)
	}
	if onDisk.Speed.IntervalMinutes != 37 {
		t.Fatalf("账本落盘把用户刚设的间隔写丢了: %d", onDisk.Speed.IntervalMinutes)
	}
}

// newRewriteFake 起一个只认 list / add / delete 的 AdGuard 替身，表里初始有 initial。
func newRewriteFake(t *testing.T, initial map[string]string) (*httptest.Server, map[string]string) {
	t.Helper()
	table := make(map[string]string, len(initial))
	for d, a := range initial {
		table[d] = a
	}
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/control/rewrite/list":
			out := make([]map[string]any, 0, len(table))
			for d, a := range table {
				out = append(out, map[string]any{"domain": d, "answer": a, "enabled": true})
			}
			_ = json.NewEncoder(w).Encode(out)
		case "/control/rewrite/add":
			var e struct {
				Domain string `json:"domain"`
				Answer string `json:"answer"`
			}
			_ = json.NewDecoder(r.Body).Decode(&e)
			table[e.Domain] = e.Answer
			_, _ = w.Write([]byte("{}"))
		case "/control/rewrite/delete":
			var e struct {
				Domain string `json:"domain"`
			}
			_ = json.NewDecoder(r.Body).Decode(&e)
			delete(table, e.Domain)
			_, _ = w.Write([]byte("{}"))
		default:
			_, _ = w.Write([]byte("{}"))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, table
}

// TestHostsOffClearsLedger hosts 源关掉后清账本，内存和磁盘都要清干净。
//
// 这条以前是就地改 s.cfg 再 Save，不持 cfgMu；现在走 rememberHosts，
// 和用户保存设置串行化。
func TestHostsOffClearsLedger(t *testing.T) {
	ag, table := newRewriteFake(t, map[string]string{"old.example.com": "9.9.9.9"})

	s := newToolsTestServer(t, func(c *config.Config) {
		c.AdGuard.URL = ag.URL
		c.HostsEntries = map[string]string{"old.example.com": "9.9.9.9"}
		c.HostsSyncedAt = "2026-01-01 00:00:00"
		c.LastIP = "104.16.0.9"
		c.Domains = []string{"mine.example.com"}
	})

	s.mu.Lock()
	cfg := s.cfg.Clone()
	s.mu.Unlock()
	if _, ok := s.syncRewritesHosts(cfg, nil, true); !ok {
		t.Fatal("关闭 hosts 源时应能收回成功")
	}
	if _, still := table["old.example.com"]; still {
		t.Fatalf("AdGuard 里那条应被收回: %v", table)
	}

	s.mu.Lock()
	entries, syncedAt := s.cfg.HostsEntries, s.cfg.HostsSyncedAt
	s.mu.Unlock()
	if len(entries) != 0 || syncedAt != "" {
		t.Fatalf("内存里的账本应清空: entries=%v at=%q", entries, syncedAt)
	}

	raw, err := os.ReadFile(os.Getenv("CFDDNS_CONFIG"))
	if err != nil {
		t.Fatalf("读配置文件失败: %v", err)
	}
	var onDisk config.Config
	if err := json.Unmarshal(raw, &onDisk); err != nil {
		t.Fatalf("配置文件解析失败: %v", err)
	}
	if len(onDisk.HostsEntries) != 0 || onDisk.HostsSyncedAt != "" {
		t.Fatalf("磁盘上的账本没清: entries=%v at=%q", onDisk.HostsEntries, onDisk.HostsSyncedAt)
	}
}

// TestHostsLedgerClearKeepsUserSettings 清账本和用户保存设置并发，谁也别写丢谁。
func TestHostsLedgerClearKeepsUserSettings(t *testing.T) {
	ag, _ := newRewriteFake(t, map[string]string{"old.example.com": "9.9.9.9"})

	s := newToolsTestServer(t, func(c *config.Config) {
		c.AdGuard.URL = ag.URL
		c.HostsEntries = map[string]string{"old.example.com": "9.9.9.9"}
		c.HostsSyncedAt = "2026-01-01 00:00:00"
		c.LastIP = "104.16.0.9"
		c.Domains = []string{"mine.example.com"}
	})
	s.mu.Lock()
	cfg := s.cfg.Clone()
	s.mu.Unlock()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		s.syncRewritesHosts(cfg, nil, true)
	}()
	go func() {
		defer wg.Done()
		body := `{"adguard_url":"","interval_minutes":37}`
		req := httptest.NewRequest(http.MethodPost, "/api/config", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+s.signToken())
		s.Handler().ServeHTTP(httptest.NewRecorder(), req)
	}()
	wg.Wait()

	raw, err := os.ReadFile(os.Getenv("CFDDNS_CONFIG"))
	if err != nil {
		t.Fatalf("读配置文件失败: %v", err)
	}
	var onDisk config.Config
	if err := json.Unmarshal(raw, &onDisk); err != nil {
		t.Fatalf("配置文件解析失败: %v", err)
	}
	if len(onDisk.HostsEntries) != 0 {
		t.Fatalf("账本该清空，实际 %v", onDisk.HostsEntries)
	}
	if onDisk.Speed.IntervalMinutes != 37 {
		t.Fatalf("清账本把用户刚设的间隔写丢了: %d", onDisk.Speed.IntervalMinutes)
	}
}
