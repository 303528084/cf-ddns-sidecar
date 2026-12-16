package engine

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestPythonEnvHidesSecrets 锁住「Python 子进程只拿到白名单环境」这件事。
//
// 以前是 os.Environ() 全量继承：DSA_PASSWORD、CF_API_TOKEN、各家 AK/SK 都在
// 子进程里，而 cfnb 是第三方脚本，日志里打一行环境就把密钥带出去了。
func TestPythonEnvHidesSecrets(t *testing.T) {
	t.Setenv("DSA_PASSWORD", "dashboard-secret")
	t.Setenv("CF_API_TOKEN", "cf-secret")
	t.Setenv("ALIYUN_ACCESS_KEY_SECRET", "aliyun-secret")
	t.Setenv("TENCENT_SECRET_KEY", "tencent-secret")
	t.Setenv("HTTPS_PROXY", "http://proxy.local:3128")
	t.Setenv("LANG", "zh_CN.UTF-8")
	t.Setenv("CFDDNS_GITHUB_SYNC", "1")

	env := pythonEnv()
	joined := strings.Join(env, "\n")
	for _, leak := range []string{"DSA_PASSWORD", "CF_API_TOKEN", "ALIYUN_ACCESS_KEY_SECRET", "TENCENT_SECRET_KEY"} {
		if strings.Contains(joined, leak+"=") {
			t.Errorf("子进程环境里不该有 %s", leak)
		}
	}
	for _, want := range []string{
		"HTTPS_PROXY=http://proxy.local:3128",
		"LANG=zh_CN.UTF-8",
		"CFDDNS_GITHUB_SYNC=1",
		"PYTHONUNBUFFERED=1",
		"PYTHONIOENCODING=utf-8",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("子进程环境里缺 %q", want)
		}
	}
}

// TestRunDoesNotLeakSecretsToPython 起一个真的 Python 子进程，让它把 os.environ
// 写出来。既确认敏感变量没被带下去，也确认只给白名单变量时 Python 还能启动
// （PATH、HOME 这些 Python 自己依赖的项都在白名单里）。
func TestRunDoesNotLeakSecretsToPython(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("没有 python3，跳过子进程环境验证")
	}

	t.Setenv("DSA_PASSWORD", "dashboard-secret")
	t.Setenv("CF_API_TOKEN", "cf-secret")

	srcDir := t.TempDir()
	const stub = `import json, os
with open("env.json", "w", encoding="utf-8") as f:
    json.dump(dict(os.environ), f)
with open("ip.txt", "w", encoding="utf-8") as f:
    f.write("104.16.0.87:443#US 12.5 Mbps 40.2 ms\n")
`
	script := filepath.Join(srcDir, "main.py")
	if err := os.WriteFile(script, []byte(stub), 0o644); err != nil {
		t.Fatalf("写假引擎失败: %v", err)
	}

	workDir := t.TempDir()
	res, err := Run(context.Background(), script, workDir, Options{}, nil)
	if err != nil {
		t.Fatalf("最小环境下启动 Python 失败: %v", err)
	}
	if res.Best() != "104.16.0.87" {
		t.Fatalf("假引擎的输出没被解析出来: %v", res.IPs)
	}

	raw, err := os.ReadFile(filepath.Join(workDir, "env.json"))
	if err != nil {
		t.Fatalf("读子进程环境失败: %v", err)
	}
	var env map[string]string
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("子进程环境不是合法 JSON: %v", err)
	}
	for _, leak := range []string{"DSA_PASSWORD", "CF_API_TOKEN"} {
		if _, ok := env[leak]; ok {
			t.Errorf("子进程拿到了 %s", leak)
		}
	}
	if env["PATH"] == "" {
		t.Error("子进程没有 PATH，cfnb 调 curl/git 会失败")
	}
	if env["PYTHONUNBUFFERED"] != "1" || env["PYTHONIOENCODING"] != "utf-8" {
		t.Errorf("Python 输出相关的变量没传下去: %v", env)
	}
}
