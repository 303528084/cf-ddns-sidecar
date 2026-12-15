package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestFilterTCP(t *testing.T) {
	live, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	livePort := live.Addr().(*net.TCPAddr).Port

	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := dead.Addr().(*net.TCPAddr).Port
	_ = dead.Close()

	cands := []string{
		fmt.Sprintf("127.0.0.1:%d#US", livePort),
		fmt.Sprintf("127.0.0.1:%d#US", livePort), // duplicate IP must be deduped
		fmt.Sprintf("127.0.0.2:%d#US", deadPort),
		"not-a-candidate",
	}
	res := FilterTCP(context.Background(), cands, 8, 300*time.Millisecond)
	if res.Total != 2 {
		t.Fatalf("Total = %d, want 2 unique parsed candidates", res.Total)
	}
	if len(res.Alive) != 1 {
		t.Fatalf("Alive = %v, want only 127.0.0.1", res.Alive)
	}
	if _, ok := res.Alive["127.0.0.1"]; !ok {
		t.Fatalf("Alive missing 127.0.0.1: %v", res.Alive)
	}
}

func TestRunNativeUsesPreTCP(t *testing.T) {
	const bodySize = 256 << 10
	var conns int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cdn-cgi/trace":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "colo=NRT\n")
		case "/__down":
			w.Header().Set("Content-Length", strconv.Itoa(bodySize))
			_, _ = w.Write(make([]byte, bodySize))
		default:
			http.NotFound(w, r)
		}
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

	res, stats, err := RunNative(context.Background(), NativeOptions{
		Candidates:        []string{fmt.Sprintf("%s:%d#US", host, port)},
		TopN:              1,
		BandwidthTop:      1,
		Host:              "example.com",
		PreTCP:            map[string]time.Duration{host: time.Millisecond},
		Concurrency:       1,
		ConnectTimeout:    500 * time.Millisecond,
		HandshakeTimeout:  2 * time.Second,
		Samples:           2,
		BandwidthWindow:   2 * time.Second,
		BandwidthMaxBytes: bodySize,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !stats.TCPPrefiltered {
		t.Fatal("TCPPrefiltered = false, want true")
	}
	if stats.TCPAlive != 1 {
		t.Fatalf("TCPAlive = %d, want 1", stats.TCPAlive)
	}
	if len(res.Nodes) != 1 {
		t.Fatalf("Nodes = %d, want 1", len(res.Nodes))
	}
	if res.Nodes[0].Speed <= 0 {
		t.Fatalf("Speed = %.1f, want > 0", res.Nodes[0].Speed)
	}
	// 预筛命中后只应有 HTTPS 和带宽两条连接；如果 RunNative 又拨了一次 TCP，
	// 这里会变成 3。
	if got := atomic.LoadInt32(&conns); got != 2 {
		t.Fatalf("TCP connections = %d, want 2 (HTTPS + bandwidth, no duplicate TCP)", got)
	}
}

func TestRunNativePreTCPMissingIsDead(t *testing.T) {
	_, stats, err := RunNative(context.Background(), NativeOptions{
		Candidates: []string{"127.0.0.1:1#US"},
		PreTCP:     map[string]time.Duration{},
		TopN:       1,
	})
	if err == nil {
		t.Fatal("want error when PreTCP has no alive candidate")
	}
	if !stats.TCPPrefiltered {
		t.Fatal("TCPPrefiltered = false, want true")
	}
	if stats.TCPAlive != 0 {
		t.Fatalf("TCPAlive = %d, want 0", stats.TCPAlive)
	}
}
