package cmdtransfer

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

// TestSplitSFTPTargetSpec_InvalidPortsAndUnbracketedIPv6 验证 P1-11 与 P2-9a：
//  1. 凡主机后首段全 ASCII 数字但 netaddr.ParsePort 失败（:0/:022/:65536/:99999 等），
//     无论是否携带第二冒号均立即返回 clikit.ErrUsage，绝不回退为目录静默连 22 端口；
//  2. 无括号 IPv6 后跟 `:` 或 `/`（含 `2001:db8::/tmp`、`2001:db8::1/tmp`、`2001:db8::1%eth0/tmp`、`2001:db8::logs`、`fe80::1:/tmp`）
//     及畸形方括号/空主机一律返回 clikit.ErrUsage；
//  3. 合法裸 IPv6、括号 IPv6、纯数字相对目录 `web:./0`、`web:22:0` 与十六进制主机名 `cafe:2222:/tmp` 全部零误杀精准解析。
func TestSplitSFTPTargetSpec_InvalidPortsAndUnbracketedIPv6(t *testing.T) {
	defer goleak.VerifyNone(t)

	validCases := []struct {
		raw        string
		wantTarget string
		wantDir    string
	}{
		{"web:./0", "web", "./0"},
		{"web:22:0", "web:22", "0"},
		{"web:2222:/tmp", "web:2222", "/tmp"},
		{"web:2222:/tmp/backup:2026", "web:2222", "/tmp/backup:2026"},
		{"web:2222:", "web:2222", "."},
		{"web:/tmp", "web", "/tmp"},
		{"web:/tmp/file[1].txt", "web", "/tmp/file[1].txt"},
		{"web:", "web", "."},
		{"cafe:2222:/tmp", "cafe:2222", "/tmp"},
		{"a:/tmp", "a", "/tmp"},
		{"[::1]", "[::1]", ""},
		{"[::1]:", "[::1]", "."},
		{"[::1]:/tmp", "[::1]", "/tmp"},
		{"[::1]:./0", "[::1]", "./0"},
		{"[::1]:22:0", "[::1]:22", "0"},
		{"[::1]:2222:/tmp/backup:2026", "[::1]:2222", "/tmp/backup:2026"},
		{"2001:db8::1", "2001:db8::1", ""},
		{"fe80::1%eth0", "fe80::1%eth0", ""},
		{"user@2001:db8::1", "user@2001:db8::1", ""},
		{"managed:[2001:db8::1]:2222", "managed:[2001:db8::1]:2222", ""},
	}
	for _, tc := range validCases {
		gotTarget, gotDir, err := splitSFTPTargetSpec(tc.raw)
		if err != nil {
			t.Fatalf("合法 SFTP 目标 %q 不应失败: %v", tc.raw, err)
		}
		if gotTarget != tc.wantTarget || gotDir != tc.wantDir {
			t.Fatalf("splitSFTPTargetSpec(%q) = (%q, %q), want (%q, %q)", tc.raw, gotTarget, gotDir, tc.wantTarget, tc.wantDir)
		}
	}

	invalidCases := []string{
		// P1-11 非法纯数字端口（无第二冒号与有第二冒号，含方括号与前缀）
		"web:0",
		"web:022",
		"web:00",
		"web:65536",
		"web:99999",
		"root@web:0",
		"root@web:022",
		"managed:web:0",
		"managed:web:65536",
		"web:0:/tmp",
		"web:022:/tmp",
		"web:65536:/tmp",
		"web:99999:logs",
		"root@web:022:/var/log",
		"[::1]:0",
		"[::1]:022",
		"[::1]:65536",
		"[::1]:99999",
		"[::1]:0:/tmp",
		"[::1]:022:/tmp",
		"[::1]:65536:/tmp",
		"user@[2001:db8::1]:022:/tmp",
		// P2-9a 无括号 IPv6 + `:` / `/` 前缀全变体
		"2001:db8::/tmp",
		"2001:db8::1/tmp",
		"2001:db8::1%eth0/tmp",
		"2001:db8::logs",
		"2001:db8::1:/tmp",
		"fe80::1:/tmp",
		"fe80::1%eth0:/tmp",
		"::1:/tmp",
		"::1/tmp",
		"::/tmp",
		"::logs",
		"user@2001:db8::/tmp",
		"managed:2001:db8::1/tmp",
		// 方括号畸形与空主机
		"[10.0.0.1]:/tmp",
		"[web]:/tmp",
		"[10.0.0.1]",
		"[web]",
		"[::1",
		"[::1:22",
		"[::1]/tmp",
		"[::1]foo",
		"[]",
		"[]:/tmp",
		"[[::1]]",
		":/tmp",
		":2222",
		"user@:/tmp",
		"user@",
		"managed:",
		"managed:user@",
		"",
		"   ",
		"web]",
		"web]:/tmp",
	}
	for _, bad := range invalidCases {
		if target, dir, err := splitSFTPTargetSpec(bad); !errors.Is(err, clikit.ErrUsage) {
			t.Fatalf("非法 SFTP 目标 %q 必须返回 clikit.ErrUsage，实际 target=%q dir=%q err=%v", bad, target, dir, err)
		}
	}

	assertRunSFTPRejectsMalformedTargets(t, []string{
		"web:0",
		"web:022",
		"web:65536",
		"web:0:/tmp",
		"[::1]:022:/tmp",
		"2001:db8::/tmp",
		"2001:db8::1/tmp",
		"2001:db8::1%eth0/tmp",
		"2001:db8::logs",
		"[10.0.0.1]:/tmp",
		"[::1]/tmp",
		"[::1",
		"user@:/tmp",
	})
}

func assertRunSFTPRejectsMalformedTargets(t *testing.T, badTargets []string) {
	t.Helper()
	for _, bad := range badTargets {
		called := false
		var out, errBuf bytes.Buffer
		rt := &clikit.Runtime{
			Stdin:           strings.NewReader(""),
			Stdout:          &out,
			Stderr:          &errBuf,
			ShutdownTimeout: time.Second,
		}
		rt.Hooks.RunSFTPShell = func(context.Context, clikit.SFTPShellStartRequest) error {
			called = true
			return nil
		}
		if code := RunSFTP(context.Background(), rt, []string{bad}); code != clikit.ExitUsage || called {
			t.Fatalf("RunSFTP(%q) 必须以 ExitUsage 阻断且零连接: code=%d called=%v stderr=%q", bad, code, called, errBuf.String())
		}
	}
}

// TestSplitSCPEndpoint_GrammarAndRunSCPExitUsage 验证 SCP 目标+路径文法收敛：
//  1. 拦截无括号 IPv6+路径、裸无括号 IPv6、畸形方括号（[::1:/tmp、[10.0.0.1]:/tmp、[::1]/tmp）与空主机（user@:/tmp、:/tmp）；
//  2. 保留 Windows 盘符路径、单字母小写别名、含 `@`/方括号的普通本地文件与合法方括号 IPv6 远端规格；
//  3. 验证 RunSCP 在解析报错时立即返回 ExitUsage 与 JSON usage_error 信封。
func TestSplitSCPEndpoint_GrammarAndRunSCPExitUsage(t *testing.T) {
	defer goleak.VerifyNone(t)

	remoteCases := []struct {
		raw      string
		wantHost string
		wantPath string
	}{
		{"web:/tmp/a", "web", "/tmp/a"},
		{"user@web:", "user@web", "."},
		{"a:/tmp/file", "a", "/tmp/file"},
		{"[::1]:/tmp/a", "[::1]", "/tmp/a"},
		{"[::1]:", "[::1]", "."},
		{"user@[2001:db8::1]:/tmp/a", "user@[2001:db8::1]", "/tmp/a"},
		{"[fe80::1%eth0]:/tmp/backup:2026", "[fe80::1%eth0]", "/tmp/backup:2026"},
		{"managed:web:/tmp/a", "managed:web", "/tmp/a"},
		{"managed:[::1]:/tmp/a", "managed:[::1]", "/tmp/a"},
	}
	for _, tc := range remoteCases {
		host, path, isRemote, err := splitSCPEndpoint(tc.raw)
		if err != nil || !isRemote || host != tc.wantHost || path != tc.wantPath {
			t.Fatalf("splitSCPEndpoint(%q) = (%q, %q, %v, %v), want (%q, %q, true, nil)",
				tc.raw, host, path, isRemote, err, tc.wantHost, tc.wantPath)
		}
	}

	localCases := []string{
		"local.txt",
		"/tmp/a:b",
		"./[::1",
		"../2001:db8::/tmp",
		`C:\data\rel.txt`,
		"C:rel.txt",
		"A:/data/file.txt",
		"dir/sub:file.txt",
		`dir\sub:file.txt`,
		"pkg@1.2.3.tgz",
		"[draft].txt",
	}
	for _, local := range localCases {
		host, path, isRemote, err := splitSCPEndpoint(local)
		if err != nil || isRemote || host != "" || path != "" {
			t.Fatalf("本地路径 %q 必须识别为非远端且零错误: got=(%q, %q, %v, %v)", local, host, path, isRemote, err)
		}
	}

	invalidCases := []string{
		"2001:db8::1:/tmp/a",
		"2001:db8::/tmp/a",
		"2001:db8::1/tmp/a",
		"2001:db8::1%eth0:/tmp/a",
		"2001:db8::1%eth0/tmp/a",
		"2001:db8::1",
		"user@2001:db8::1:/tmp/a",
		"[::1:/tmp",
		"[::1",
		"[10.0.0.1]:/tmp",
		"[web]:/tmp",
		"[::1]/tmp",
		"[::1]",
		"user@:/tmp",
		":/tmp",
		"managed:user@:/tmp",
		"web]:/tmp",
	}
	for _, bad := range invalidCases {
		if host, path, isRemote, err := splitSCPEndpoint(bad); !errors.Is(err, clikit.ErrUsage) {
			t.Fatalf("非法 SCP 端点 %q 必须返回 clikit.ErrUsage，实际 host=%q path=%q remote=%v err=%v", bad, host, path, isRemote, err)
		}
	}

	assertRunSCPRejectsMalformedEndpoints(t, []string{
		"2001:db8::1:/tmp/a",
		"2001:db8::/tmp/a",
		"[::1:/tmp",
		"[10.0.0.1]:/tmp",
		"[::1]/tmp",
		"user@:/tmp",
	})
}

func assertRunSCPRejectsMalformedEndpoints(t *testing.T, badEndpoints []string) {
	t.Helper()
	for _, bad := range badEndpoints {
		for _, pair := range [][]string{
			{"--json", "/tmp/local.txt", bad},
			{"--json", bad, "/tmp/local.txt"},
		} {
			var out, errBuf bytes.Buffer
			rt := &clikit.Runtime{
				Stdin:           strings.NewReader(""),
				Stdout:          &out,
				Stderr:          &errBuf,
				ShutdownTimeout: time.Second,
			}
			if code := RunSCP(context.Background(), rt, pair); code != clikit.ExitUsage {
				t.Fatalf("RunSCP(%v) 应返回 ExitUsage，实际=%d stderr=%q", pair, code, errBuf.String())
			}
			var env clikit.ErrorEnvelope
			if err := jsonv2.Unmarshal(out.Bytes(), &env); err != nil || env.OK || env.ErrorCode != "usage_error" {
				t.Fatalf("RunSCP(%v) 应输出 JSON usage_error 信封: err=%v env=%+v raw=%q", pair, err, env, out.String())
			}
		}
	}
}
