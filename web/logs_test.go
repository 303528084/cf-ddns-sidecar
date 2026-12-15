package web

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/303528084/cf-ddns-sidecar/applog"
	"github.com/303528084/cf-ddns-sidecar/config"
)

// 清除日志要同时清掉界面缓存和落盘文件；只清一半会让用户以为清干净了，
// 重启后旧日志又回来。
func TestClearLogsClearsMemoryAndFile(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "app.log")
	lf, err := applog.Open(logPath, 0)
	if err != nil {
		t.Fatalf("打开日志失败: %v", err)
	}
	defer lf.Close()

	s := New(config.Default(), filepath.Join(dir, "config.json"), "", dir,
		Auth{Fallback: "pw"}, "", lf)
	s.appendLog("界面里的旧日志")
	lf.Line("文件里的旧日志")

	rec := call(s, http.MethodPost, "/api/logs/clear")
	if rec.Code != http.StatusOK {
		t.Fatalf("清除日志失败: %d %s", rec.Code, rec.Body.String())
	}

	rec = call(s, http.MethodGet, "/api/status")
	var status struct {
		Logs []string `json:"logs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatalf("状态响应不是合法 JSON: %v", err)
	}
	if len(status.Logs) != 0 {
		t.Fatalf("清除后界面日志应为空，实际 %#v", status.Logs)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("读日志文件失败: %v", err)
	}
	if len(raw) != 0 {
		t.Fatalf("清除后 app.log 应为空，实际 %q", raw)
	}
	if _, err := os.Stat(logPath + ".1"); !os.IsNotExist(err) {
		t.Fatalf("清除后 .1 历史应删除，实际 err=%v", err)
	}
}

func TestClearLogsRejectsGet(t *testing.T) {
	s := newToolsTestServer(t, nil)
	rec := call(s, http.MethodGet, "/api/logs/clear")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET 应返回 405，实际 %d", rec.Code)
	}
}
