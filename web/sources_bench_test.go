package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// BenchmarkFetchHosts 用 4 条固定延迟的 hosts 链接量一次完整拉取。
// 同一份基准可以在串行旧实现和并发新实现上跑。
func BenchmarkFetchHosts(b *testing.B) {
	const links = 4
	const delay = 20 * time.Millisecond

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(delay)
		_, _ = fmt.Fprintf(w, "140.82.113.4 host%s.example.com\n", r.URL.Path[1:])
	}))
	defer srv.Close()

	urls := make([]string, links)
	for i := range urls {
		urls[i] = fmt.Sprintf("%s/%d", srv.URL, i)
	}

	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := fetchHosts(ctx, urls)
		if err != nil {
			b.Fatalf("fetchHosts 失败: %v", err)
		}
		if len(res.entries) != links {
			b.Fatalf("条目数不对: %d，期望 %d", len(res.entries), links)
		}
	}
}
