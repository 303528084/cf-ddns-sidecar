package ddns

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestReadBodyRejectsOversize 响应超限要明确报错，看不到半截 JSON。
//
// 以前是 io.ReadAll 无限读：对端（或链路上的中间人）返回一个无限长的响应
// 就能把这台 NAS 的内存吃光。四家共用这一个读取入口。
func TestReadBodyRejectsOversize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("x"), maxResponseBytes+1))
	}))
	defer srv.Close()

	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatalf("起请求失败: %v", err)
	}
	defer resp.Body.Close()

	data, err := readBody(resp.Body)
	if err == nil {
		t.Fatalf("超限响应应报错，实际读到 %d 字节", len(data))
	}
	if data != nil {
		t.Errorf("报错时不该返回半截内容，实际 %d 字节", len(data))
	}
	if !strings.Contains(err.Error(), "超过") {
		t.Errorf("错误信息应说明是内容太大，实际 %q", err)
	}
}

// TestReadBodyAcceptsNormal 正常大小的响应照常读全，别把常规响应也拦下来。
func TestReadBodyAcceptsNormal(t *testing.T) {
	body := []byte(`{"success":true}`)
	got, err := readBody(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("正常响应不该报错: %v", err)
	}
	if string(got) != string(body) {
		t.Fatalf("内容不一致: %q", got)
	}
}

// TestCloudflareOversizeResponse 走一趟真实的服务商请求路径，确认这道限制接上了。
func TestCloudflareOversizeResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("x"), maxResponseBytes+1))
	}))
	defer srv.Close()

	old := cloudflareAPIBase
	cloudflareAPIBase = srv.URL
	defer func() { cloudflareAPIBase = old }()

	p, err := newCloudflare("cf.example.com", map[string]string{"CF_API_TOKEN": "tok", "CF_ZONE_ID": "z1"})
	if err != nil {
		t.Fatalf("构造 provider 失败: %v", err)
	}
	if _, err := p.ClearRecords("cf.example.com", TypeA); err == nil || !strings.Contains(err.Error(), "超过") {
		t.Fatalf("超限响应应报「超过」，实际 %v", err)
	}
}
