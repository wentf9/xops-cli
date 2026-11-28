package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"io/fs"
	"maps"
	"runtime/debug"
	"strings"
	"testing"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type stubEnvPort struct {
	vars map[string]string
	id   ports.LocalIdentityInfo
}

func (s *stubEnvPort) LookupEnv(key string) (string, bool) {
	v, ok := s.vars[key]
	return v, ok
}

func (s *stubEnvPort) Environ() map[string]string {
	return maps.Clone(s.vars)
}

func (s *stubEnvPort) LookupLocalIdentity() (ports.LocalIdentityInfo, error) {
	return s.id, nil
}

type failOnTouchFS struct{ t *testing.T }

func (f failOnTouchFS) EnsureRoot(pathalg.LocalDir, fs.FileMode) error {
	f.t.Fatal("零触盘路径禁止调用 ScopedRootFS.EnsureRoot")
	return ports.ErrPermissionDenied
}

func (f failOnTouchFS) WithRoot(pathalg.LocalDir, func(ports.RootHandle) error) error {
	f.t.Fatal("零触盘路径禁止调用 ScopedRootFS.WithRoot")
	return ports.ErrPermissionDenied
}

func TestResolveBuildInfo_PrecedenceAndFallback(t *testing.T) {
	defer goleak.VerifyNone(t)

	bi := &debug.BuildInfo{
		GoVersion: "go1.27.0",
		Main:      debug.Module{Version: "v2.5.1"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "abcdef123456"},
			{Key: "vcs.time", Value: "2026-11-28T01:02:03Z"},
			{Key: "vcs.modified", Value: "true"},
		},
	}

	explicit := resolveBuildInfo("v2.5.0-dev", "deadbeef", "2026-11-28T00:00:00Z", bi, "go1.27.0", "linux/amd64")
	if explicit.Version != "v2.5.0-dev" || explicit.Commit != "deadbeef" || explicit.BuildTime != "2026-11-28T00:00:00Z" {
		t.Fatalf("显式构建变量未被优先采用: %+v", explicit)
	}

	fallback := resolveBuildInfo("", "", "", bi, "go1.27.0", "darwin/arm64")
	if fallback.Version != "v2.5.1" || fallback.Commit != "abcdef123456-dirty" || fallback.BuildTime != "2026-11-28T01:02:03Z" || fallback.Platform != "darwin/arm64" {
		t.Fatalf("debug.BuildInfo 回退值异常: %+v", fallback)
	}

	nilFallback := resolveBuildInfo("", "", "", nil, "go1.27.0", "windows/amd64")
	if nilFallback.Version != "dev" || nilFallback.Commit != "unknown" || nilFallback.BuildTime != "unknown" || nilFallback.GoVersion != "go1.27.0" {
		t.Fatalf("nil BuildInfo 回退值异常: %+v", nilFallback)
	}
}

func TestHelpAndVersion_ZeroDiskTouchAndBilingual(t *testing.T) {
	defer goleak.VerifyNone(t)

	bi := &buildInfo{
		Version:   "v2.6.0-test",
		Commit:    "1234abcd",
		BuildTime: "2026-11-28T16:00:00Z",
		GoVersion: "go1.27.0",
		Platform:  "linux/amd64",
	}

	cases := []struct {
		name      string
		args      []string
		envVars   map[string]string
		wantSubEn string
		wantSubZh string
	}{
		{"root_help", []string{"--help"}, nil, "xops-migrate [global flags]", "xops-migrate [全局选项]"},
		{"plan_help", []string{"plan", "--help"}, nil, "xops-migrate plan [flags]", "xops-migrate plan [选项]"},
		{"apply_help", []string{"apply", "--help"}, nil, "xops-migrate apply [flags]", "xops-migrate apply [选项]"},
		{"playbook_help", []string{"playbook", "--help"}, nil, "xops-migrate playbook [flags]", "xops-migrate playbook [选项]"},
		{"version_help", []string{"version", "--help"}, nil, "xops-migrate version [--json]", "输出 xops-migrate 版本"},
		{"help_subcmd", []string{"help", "apply"}, nil, "--overwrite", "--overwrite"},
		{"version_text", []string{"version"}, nil, "xops-migrate version v2.6.0-test", "xops-migrate 版本 v2.6.0-test"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enOut := runZeroDiskCLI(t, append(tc.args, "--lang", "en"), tc.envVars, bi)
			if !strings.Contains(enOut, tc.wantSubEn) {
				t.Fatalf("EN 输出缺少期望片段 %q:\n%s", tc.wantSubEn, enOut)
			}
			zhOut := runZeroDiskCLI(t, append(tc.args, "--lang", "zh"), tc.envVars, bi)
			if !strings.Contains(zhOut, tc.wantSubZh) {
				t.Fatalf("ZH 输出缺少期望片段 %q:\n%s", tc.wantSubZh, zhOut)
			}
		})
	}

	// 验证 version --json 规范字段且 100% 零触盘。
	jsonOut := runZeroDiskCLI(t, []string{"version", "--json", "--lang", "zh"}, nil, bi)
	var view versionView
	if err := jsonv2.Unmarshal([]byte(jsonOut), &view); err != nil {
		t.Fatalf("version --json 解码失败: %v\nraw=%s", err, jsonOut)
	}
	if view.Version != "v2.6.0-test" || view.Commit != "1234abcd" || view.BuildTime != "2026-11-28T16:00:00Z" || view.GoVersion != "go1.27.0" {
		t.Fatalf("version --json 字段异常: %+v", view)
	}
}

func TestLocaleDetectionPrecedence_MatchesCmdXops(t *testing.T) {
	defer goleak.VerifyNone(t)

	bi := &buildInfo{Version: "v2.6.0", Commit: "abc", BuildTime: "2026-11-28", GoVersion: "go1.27.0"}

	// 1. --lang 优先覆盖 XOPS_LANG 与 LC_ALL。
	out := runZeroDiskCLI(t, []string{"version", "--lang", "en"}, map[string]string{
		"XOPS_LANG": "zh",
		"LC_ALL":    "zh_CN.UTF-8",
	}, bi)
	if !strings.Contains(out, "xops-migrate version v2.6.0") {
		t.Fatalf("--lang=en 应覆盖 XOPS_LANG=zh: %s", out)
	}

	// 2. XOPS_LANG 优先覆盖 LC_ALL。
	out = runZeroDiskCLI(t, []string{"version"}, map[string]string{
		"XOPS_LANG": "zh",
		"LC_ALL":    "C",
	}, bi)
	if !strings.Contains(out, "xops-migrate 版本 v2.6.0") {
		t.Fatalf("XOPS_LANG=zh 应覆盖 LC_ALL=C: %s", out)
	}

	// 3. LC_ALL=C / POSIX 截断 LANG=zh_CN.UTF-8 回退为 en。
	out = runZeroDiskCLI(t, []string{"version"}, map[string]string{
		"LC_ALL":      "C",
		"LC_MESSAGES": "zh_CN.UTF-8",
		"LANG":        "zh_CN.UTF-8",
	}, bi)
	if !strings.Contains(out, "xops-migrate version v2.6.0") {
		t.Fatalf("LC_ALL=C 应截断后续中文环境变量并回退 en: %s", out)
	}

	// 4. LC_MESSAGES 优先于 LANG。
	out = runZeroDiskCLI(t, []string{"version"}, map[string]string{
		"LC_MESSAGES": "zh_CN.UTF-8",
		"LANG":        "en_US.UTF-8",
	}, bi)
	if !strings.Contains(out, "xops-migrate 版本 v2.6.0") {
		t.Fatalf("LC_MESSAGES=zh_CN.UTF-8 应覆盖 LANG=en_US.UTF-8: %s", out)
	}

	// 5. LANG 兜底。
	out = runZeroDiskCLI(t, []string{"version"}, map[string]string{
		"LANG": "zh_CN.UTF-8",
	}, bi)
	if !strings.Contains(out, "xops-migrate 版本 v2.6.0") {
		t.Fatalf("LANG=zh_CN.UTF-8 应生效: %s", out)
	}
}

func runZeroDiskCLI(t *testing.T, args []string, envVars map[string]string, bi *buildInfo) string {
	t.Helper()
	var stdout, stderr bytes.Buffer
	id, err := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: "test-host",
		LocalUser: "tester",
		LocalUID:  "1000",
		HomeDir:   t.TempDir(),
	})
	if err != nil {
		t.Fatalf("NewLocalIdentityInfo: %v", err)
	}
	code := runCLI(context.Background(), args, cliDeps{
		Stdout:    &stdout,
		Stderr:    &stderr,
		Env:       &stubEnvPort{vars: envVars, id: id},
		ScopedFS:  failOnTouchFS{t: t},
		BuildInfo: bi,
	})
	if code != exitOK {
		t.Fatalf("args=%v 期望退出码 0，实际 %d, stderr=%s", args, code, stderr.String())
	}
	return stdout.String()
}

func TestFormatVersionLocalized_EnglishMatchesCatalog(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	got := formatVersionLocalized(cat.For(domi18n.LocaleEn), buildInfo{
		Version: "v2.0.0", Commit: "cafe", BuildTime: "2026-11-28", GoVersion: "go1.27.0", Platform: "linux/amd64",
	})
	if !strings.Contains(got, "v2.0.0") || !strings.Contains(got, "go1.27.0 (linux/amd64)") {
		t.Fatalf("版本格式化输出异常: %s", got)
	}
}
