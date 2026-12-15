package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/303528084/cf-ddns-sidecar/config"
)

func TestSaveConfigFailureKeepsOldMemory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root 不受目录写权限限制，无法用 chmod 模拟保存失败")
	}
	s := newToolsTestServer(t, nil)
	old := s.cfg.Speed.IntervalMinutes
	dir := filepath.Dir(os.Getenv("CFDDNS_CONFIG"))
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o755)

	body := `{"adguard_url":"http://127.0.0.1:3000","interval_minutes":7}`
	req := httptest.NewRequest(http.MethodPost, "/api/config", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+s.signToken())
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("保存失败应返回 500，实际 %d: %s", rec.Code, rec.Body.String())
	}
	s.mu.Lock()
	got := s.cfg.Speed.IntervalMinutes
	gen := s.cfgGen
	s.mu.Unlock()
	t.Logf("HTTP=%d 内存 interval=%d（保存前 %d）", rec.Code, got, old)
	if got != old {
		t.Fatalf("保存失败后内存配置不应变化，旧=%d 新=%d", old, got)
	}
	if gen != 0 {
		t.Fatalf("保存失败不应增加配置版本，实际 %d", gen)
	}
}

func TestWritePlanForRespectsSourceOffAndMinSpeed(t *testing.T) {
	cfg := *config.Default()
	cfg.Speed.SourceMode = config.SourceOff
	cfg.LastIP = "1.2.3.4"
	cfg.LastIPs = []string{"1.2.3.4"}
	cfg.LastNodes = []config.NodeStat{{IP: "1.2.3.4", Speed: 50}}
	_, ips, _ := writePlanFor(&cfg, "A")
	t.Logf("来源关闭时计划写入=%v", ips)
	if len(ips) != 0 {
		t.Fatalf("v4 来源关闭后不该计划写 A，实际 %v", ips)
	}

	cfg.Speed.SourceMode = config.SourceBuiltin
	cfg.DDNS.MinSpeedMbps = 100
	cfg.LastIPs = nil
	cfg.LastNodes = nil
	_, ips, _ = writePlanFor(&cfg, "A")
	t.Logf("最低速度 100Mbps 且无速度数据时计划写入=%v", ips)
	if len(ips) != 0 {
		t.Fatalf("没有速度数据时不该绕过最低速度门槛，实际 %v", ips)
	}

	cfg.DDNS.MinSpeedMbps = 0
	_, ips, _ = writePlanFor(&cfg, "A")
	t.Logf("无门槛时计划写入=%v", ips)
	if len(ips) != 1 || ips[0] != "1.2.3.4" {
		t.Fatalf("没有门槛时应允许老配置回退 LastIP，实际 %v", ips)
	}
}

func TestAdguardAnswersPreservesV6WhenProbeSkipped(t *testing.T) {
	cfg := *config.Default()
	cfg.LastIPv6IPs = []string{"2606:4700::1111"}
	got := adguardAnswers(cfg, "1.2.3.4", nil, true)
	t.Logf("v6 被跳过时答案=%v", got)
	if !got["1.2.3.4"] || !got["2606:4700::1111"] {
		t.Fatalf("v6 被跳过时应保留上一次 AAAA，实际 %v", got)
	}
	got = adguardAnswers(cfg, "1.2.3.4", nil, false)
	t.Logf("v6 真失败时答案=%v", got)
	if !got["1.2.3.4"] || len(got) != 1 {
		t.Fatalf("v6 真失败时不应保留旧 AAAA，实际 %v", got)
	}
}

func TestRewritePlanClearingEvenWithoutAnswers(t *testing.T) {
	cfg := config.Config{RewrittenDomains: []string{"old.example.com"}}
	want := rewritePlanClearing(cfg, nil, map[string]bool{})
	t.Logf("明确收回时的计划=%v", want)
	if _, ok := want["old.example.com"]; !ok {
		t.Fatalf("明确收回时即使没有答案也应清理旧账本，实际 %v", want)
	}
	if len(want["old.example.com"]) != 0 {
		t.Fatalf("旧域名应给空答案集，实际 %v", want["old.example.com"])
	}
}

func TestParseBundleRejectsBlackholeHosts(t *testing.T) {
	raw := []byte(`{"app":"cf-ddns-sidecar","format":1,"config":{"hosts_entries":{"blackhole.example.com":"0.0.0.0","loop.example.com":"127.0.0.1"}}}`)
	b, warns, err := parseBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("导入后 hosts=%v warns=%v", b.Config.HostsEntries, warns)
	if len(b.Config.HostsEntries) != 0 {
		t.Fatalf("黑洞地址不应进入 hosts 账本，实际 %v", b.Config.HostsEntries)
	}
	if len(warns) == 0 {
		t.Fatal("应给出忽略警告")
	}
}

func TestResolveHostsCheckedFailureIsNotSuccess(t *testing.T) {
	s, _ := newPasswordTestServer(t, "")
	cfg := s.cfg.Clone()
	cfg.HostsEnabled = true
	cfg.HostsSource = "http://127.0.0.1:1/hosts.txt"
	cfg.HostsEntries = map[string]string{"github.com": "140.82.113.4"}
	entries, ok := s.resolveHostsChecked(context.Background(), cfg)
	if ok {
		t.Fatal("拉取失败不应返回成功")
	}
	if len(entries) != 1 || entries["github.com"] != "140.82.113.4" {
		t.Fatalf("失败时应沿用旧账本，实际 %v", entries)
	}
}

// 两个「添加域名」同时到达时，两次修改都必须留下。以前它们各自从同一份旧
// 快照出发，后保存的那次会把前一个域名整段覆盖掉。
func TestConcurrentDomainAddsKeepBoth(t *testing.T) {
	stubCFLookup(t)
	s := newToolsTestServer(t, nil)

	var wg sync.WaitGroup
	for _, d := range []string{"ok.test", "second.test"} {
		wg.Add(1)
		go func(domain string) {
			defer wg.Done()
			rec := sendJSON(t, s, http.MethodPost, "/api/domains", `{"domain":"`+domain+`"}`)
			if rec.Code != http.StatusOK {
				t.Errorf("添加 %s 失败: HTTP %d %s", domain, rec.Code, rec.Body.String())
			}
		}(d)
	}
	wg.Wait()

	got := domainsOf(s)
	sort.Strings(got)
	t.Logf("并发添加后的域名列表=%v", got)
	if len(got) != 2 || got[0] != "ok.test" || got[1] != "second.test" {
		t.Fatalf("并发添加丢了域名，实际 %v", got)
	}
}
