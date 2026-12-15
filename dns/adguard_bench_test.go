package dns

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/303528084/cf-ddns-sidecar/config"
)

// BenchmarkReplaceRewrites 用一台固定延迟的假 AdGuard 量「写入 N 条」的耗时。
// 假服务只做三件事：返回空列表、把 add/delete 延迟固定时间、数 add 次数。
// 这样同一份基准可以在旧实现和新实现上跑，比较的是真实的 HTTP 往返串行/并行差异。
func BenchmarkReplaceRewrites(b *testing.B) {
	const entries = 200
	const delay = 2 * time.Millisecond

	want := make(map[string]map[string]bool, entries)
	for i := 0; i < entries; i++ {
		want[fmt.Sprintf("bench-%d.example.com", i)] = map[string]bool{
			fmt.Sprintf("10.0.%d.%d", i/250, i%250+1): true,
		}
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var adds int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/control/rewrite/list":
				_, _ = w.Write([]byte("[]"))
			case "/control/rewrite/add", "/control/rewrite/delete":
				time.Sleep(delay)
				if r.URL.Path == "/control/rewrite/add" {
					atomic.AddInt64(&adds, 1)
				}
				_, _ = w.Write([]byte("{}"))
			default:
				http.NotFound(w, r)
			}
		}))
		p := NewAdGuard(config.AdguardInstance{URL: srv.URL})
		stats, err := p.ReplaceRewrites(want)
		srv.Close()
		if err != nil {
			b.Fatalf("ReplaceRewrites 失败: %v", err)
		}
		if stats.Written != entries || adds != entries {
			b.Fatalf("写入条数不对: stats=%d server=%d，期望 %d", stats.Written, adds, entries)
		}
	}
}
