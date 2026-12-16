package main

// 生命周期脚本的权限行为只能跑一遍才知道：静态 grep 看不出 .package-gid 走哪个
// 分支、chmod 落在哪个文件上。CI 和本地都是 Linux，缺 bash 时跳过。

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runLifecycleScript 执行一个 fpk 生命周期脚本。gid 非空时导出一个同名的 bash
// 函数顶替 `id`：脚本会自己把 `id -g` 写进 .package-gid，外部没法直接指定，
// 这样才能把「有 package 组」和「没有」两个分支都跑到。
func runLifecycleScript(t *testing.T, script, gid string, extraEnv map[string]string) string {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("没有 bash，跳过生命周期脚本验证")
	}

	var wrapper strings.Builder
	if gid != "" {
		fmt.Fprintf(&wrapper, "id() { printf '%%s\\n' %s; }\nexport -f id\n", gid)
	}
	wrapper.WriteString("exec bash \"$0\"\n")

	cmd := exec.Command(bash, "-c", wrapper.String(), script)
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if _, replaced := extraEnv[k]; replaced {
			continue
		}
		cmd.Env = append(cmd.Env, kv)
	}
	for k, v := range extraEnv {
		cmd.Env = append(cmd.Env, k+"="+v)
	}

	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("脚本执行失败: %v\n%s", err, out)
	}
	return string(out)
}

// TestConfigCallbackPasswordMode 覆盖「应用设置」保存后台密码时的权限。
//
// 以前写死 0644，同机任何用户都能读到后台密码。现在按容器的权限模型：
// 有 .package-gid 时 0640（容器里的 app 以这个组运行，组内可读），没有时 0600。
func TestConfigCallbackPasswordMode(t *testing.T) {
	const script = "fpk/template/cmd/config_callback"
	const password = "test-pass-123"

	cases := []struct {
		name string
		gid  string
		want string
	}{
		{"有 package 组", "4242", "0640"},
		{"没有 package 组", "0", "0600"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := t.TempDir()
			runLifecycleScript(t, script, tc.gid, map[string]string{
				"CFDDNS_DATA_DIR":           data,
				"wizard_dashboard_password": password,
			})

			pass := filepath.Join(data, "dashboard-password")
			st, err := os.Stat(pass)
			if err != nil {
				t.Fatalf("密码文件没写出来: %v", err)
			}
			if got := fmt.Sprintf("%04o", st.Mode().Perm()); got != tc.want {
				t.Errorf("密码文件权限应为 %s，实际 %s", tc.want, got)
			}
			raw, err := os.ReadFile(pass)
			if err != nil {
				t.Fatalf("读不到密码文件: %v", err)
			}
			if string(raw) != password {
				t.Errorf("密码内容不对: %q", raw)
			}
		})
	}
}

// TestUpgradeInitBackupMode 覆盖升级前备份副本的权限。
//
// 以前只对「属主不是 uid 1000」的文件 chmod o+r，等于把 config.json、ddns.env
// 和后台密码的副本交给同机所有用户。现在按同一套模型收紧到 0640 / 0600，
// 并且这些权限是在 chown 之前设好的，chown 失败也不会退回「所有人可读」。
func TestUpgradeInitBackupMode(t *testing.T) {
	orig, err := os.ReadFile("fpk/template/cmd/upgrade_init")
	if err != nil {
		t.Fatalf("读不到 upgrade_init: %v", err)
	}

	files := map[string]string{
		"config.json":        `{"domains":["cf.example.com"]}`,
		"ddns.env":           "CF_API_TOKEN=secret-token\n",
		"dashboard-password": "pass-123456",
	}

	cases := []struct {
		name string
		gid  string
		want string
	}{
		{"有 package 组", "4242", "0640"},
		{"没有 package 组", "0", "0600"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			data := filepath.Join(root, "data")
			if err := os.MkdirAll(data, 0o700); err != nil {
				t.Fatalf("建数据目录失败: %v", err)
			}
			// ddns.env 用 0644：这就是「应用设置」写出来的样子，也是备份副本以前
			// 会跟着变成所有人可读的来源。
			modes := map[string]os.FileMode{
				"config.json":        0o600,
				"ddns.env":           0o644,
				"dashboard-password": 0o600,
			}
			for name, body := range files {
				if err := os.WriteFile(filepath.Join(data, name), []byte(body), modes[name]); err != nil {
					t.Fatalf("写 %s 失败: %v", name, err)
				}
			}
			if err := os.WriteFile(filepath.Join(data, ".package-gid"), []byte(tc.gid+"\n"), 0o644); err != nil {
				t.Fatalf("写 .package-gid 失败: %v", err)
			}

			// 只拷脚本本身，不带上同目录的 main：本测试只关心备份那一段。
			cmdDir := filepath.Join(root, "cmd")
			if err := os.MkdirAll(cmdDir, 0o755); err != nil {
				t.Fatalf("建脚本目录失败: %v", err)
			}
			script := filepath.Join(cmdDir, "upgrade_init")
			if err := os.WriteFile(script, orig, 0o755); err != nil {
				t.Fatalf("拷脚本失败: %v", err)
			}

			runLifecycleScript(t, script, "", map[string]string{
				"TRIM_APPNAME": "cf-ddns-sidecar",
				"TRIM_PKGVAR":  data,
			})

			dirs, err := filepath.Glob(filepath.Join(data, "backup", "*-*"))
			if err != nil || len(dirs) != 1 {
				t.Fatalf("应在 %s/backup 下生成一份备份，实际 %v", data, dirs)
			}
			for name, body := range files {
				p := filepath.Join(dirs[0], name)
				st, err := os.Stat(p)
				if err != nil {
					t.Fatalf("备份里缺 %s: %v", name, err)
				}
				if got := fmt.Sprintf("%04o", st.Mode().Perm()); got != tc.want {
					t.Errorf("%s 权限应为 %s，实际 %s", name, tc.want, got)
				}
				if st.Mode().Perm()&0o007 != 0 {
					t.Errorf("%s 仍对「其他人」开放（%04o）", name, st.Mode().Perm())
				}
				// 恢复流程就是以 app 身份直接读这些副本，属主读不到就算失败。
				raw, err := os.ReadFile(p)
				if err != nil {
					t.Errorf("读不到备份副本 %s: %v", name, err)
				} else if string(raw) != body {
					t.Errorf("%s 内容与源文件不一致", name)
				}
			}
		})
	}
}
