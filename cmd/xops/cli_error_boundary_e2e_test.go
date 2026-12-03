package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const cliErrorBoundarySeedYAML = `version: 2
revision: 1
policy:
  cli_default: direct_operator
inventory:
  hosts:
    h-web:
      address: 10.99.0.10
      port: 22
      tags: ["web"]
  identities:
    id-ops:
      user: ops
      auth:
        kind: agent
  nodes:
    web-1:
      host: h-web
      identity: id-ops
      tags: ["web"]
`

const cliErrorBoundaryExcludedPlaybookYAML = `version: 2
id: pb-empty-target
name: Empty Target Playbook
on_error: fail_fast
target:
  all: true
  exclude_nodes:
    - web-1
steps:
  - id: s1
    name: check
    action:
      kind: shell
      command: echo ok
`

func writeBoundaryLocalFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", p, err)
	}
	return p
}

func decodeBoundaryErrorEnvelope(t *testing.T, label, stdout string) clikit.ErrorEnvelope {
	t.Helper()
	var env clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal([]byte(stdout), &env); err != nil {
		t.Fatalf("%s JSON 解析失败: err=%v raw=%q", label, err, stdout)
	}
	if env.OK {
		t.Fatalf("%s 期望 ok=false: %+v", label, env)
	}
	return env
}

func assertBoundaryBilingualError(t *testing.T, label string, enEnv, zhEnv clikit.ErrorEnvelope, wantCode, wantEnSub, wantZhSub string) {
	t.Helper()
	if enEnv.ExitCode != clikit.ExitUsage || enEnv.ErrorCode != wantCode {
		t.Fatalf("%s (EN) 退出码或错误码失配: exit=%d code=%q want=(%d, %q) msg=%q",
			label, enEnv.ExitCode, enEnv.ErrorCode, clikit.ExitUsage, wantCode, enEnv.Error)
	}
	if zhEnv.ExitCode != clikit.ExitUsage || zhEnv.ErrorCode != wantCode {
		t.Fatalf("%s (ZH) 退出码或错误码失配: exit=%d code=%q want=(%d, %q) msg=%q",
			label, zhEnv.ExitCode, zhEnv.ErrorCode, clikit.ExitUsage, wantCode, zhEnv.Error)
	}
	if !strings.Contains(enEnv.Error, wantEnSub) {
		t.Fatalf("%s (EN) 诊断文案丢失具体根因 %q: got=%q", label, wantEnSub, enEnv.Error)
	}
	if !strings.Contains(zhEnv.Error, wantZhSub) || strings.Contains(zhEnv.Error, "engine:") || strings.Contains(zhEnv.Error, "usecase/") {
		t.Fatalf("%s (ZH) 中文诊断文案丢失根因 %q 或泄漏英文前缀: got=%q", label, wantZhSub, zhEnv.Error)
	}
}

// TestCLIErrorBoundary_RealEngine_NoTargetsAndMissingUsernameE2E 装配真实 *engine.Engine（零 Stub），
// 端到端覆盖 scp 单机/批量全排除、hosts probe 全排除/缺用户名、exec 全排除与 playbook 全排除，
// 强制验证 ExitUsage(2)、JSON error_code（"no_targets" / "invalid_request"）及中英双语根因保真。
func TestCLIErrorBoundary_RealEngine_NoTargetsAndMissingUsernameE2E(t *testing.T) {
	defer goleak.VerifyNone(t)

	homeDir, xopsHome := setupIsolatedRootEnv(t)
	writeConfigYAML(t, xopsHome, cliErrorBoundarySeedYAML)
	setProcessLocaleEnv(t, "en", "", "", "en_US.UTF-8")

	workDir := filepath.FromSlash(homeDir.String())
	localSrc := writeBoundaryLocalFile(t, workDir, "upload.txt", "payload")
	pbPath := writeBoundaryLocalFile(t, workDir, "excluded.yaml", cliErrorBoundaryExcludedPlaybookYAML)

	cases := []struct {
		name string
		args []string
	}{
		{
			name: "scp_single_excluded",
			args: []string{"scp", "--json", "--exclude-nodes", "web-1", localSrc, "web-1:/tmp/out.txt"},
		},
		{
			name: "scp_batch_excluded",
			args: []string{"scp", "--json", "--nodes", "web-1", "--exclude-tags", "web", localSrc, "/tmp/out.txt"},
		},
		{
			name: "hosts_probe_excluded",
			args: []string{"hosts", "probe", "--json", "--all", "--exclude-nodes", "web-1"},
		},
		{
			name: "exec_batch_excluded",
			args: []string{"exec", "--json", "--all", "--exclude-tags", "web", "--", "id"},
		},
		{
			name: "playbook_excluded",
			args: []string{"playbook", "run", "--json", pbPath},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enCode, enOut, enErr := runCLIInProc(append([]string{"--lang", "en"}, tc.args...)...)
			if enCode != clikit.ExitUsage {
				t.Fatalf("%s (EN) 期望 ExitUsage(2)，实际=%d stdout=%q stderr=%q", tc.name, enCode, enOut, enErr)
			}
			zhCode, zhOut, zhErr := runCLIInProc(append([]string{"--lang", "zh"}, tc.args...)...)
			if zhCode != clikit.ExitUsage {
				t.Fatalf("%s (ZH) 期望 ExitUsage(2)，实际=%d stdout=%q stderr=%q", tc.name, zhCode, zhOut, zhErr)
			}
			enEnv := decodeBoundaryErrorEnvelope(t, tc.name+"/en", enOut)
			zhEnv := decodeBoundaryErrorEnvelope(t, tc.name+"/zh", zhOut)
			assertBoundaryBilingualError(t, tc.name, enEnv, zhEnv, "no_targets", "no target nodes matched", "没有与选择器匹配的目标节点")
		})
	}

	t.Run("hosts_probe_missing_username", func(t *testing.T) {
		assertHostsProbeMissingUsernameRealEngine(t)
	})
}

func assertHostsProbeMissingUsernameRealEngine(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	baseDir := t.TempDir()
	homeDir, err := pathalg.ParseLocalDir(filepath.Join(baseDir, "home"))
	if err != nil {
		t.Fatalf("ParseLocalDir(home): %v", err)
	}
	xopsHome, err := pathalg.ParseLocalDir(filepath.Join(baseDir, "xops"))
	if err != nil {
		t.Fatalf("ParseLocalDir(xops): %v", err)
	}
	scopedFS := osfs.NewScopedRootFS()
	if err := scopedFS.EnsureRoot(homeDir, 0o700); err != nil {
		t.Fatalf("EnsureRoot(home): %v", err)
	}
	if err := scopedFS.EnsureRoot(xopsHome, 0o700); err != nil {
		t.Fatalf("EnsureRoot(xops): %v", err)
	}
	writeConfigYAML(t, xopsHome, cliErrorBoundarySeedYAML)

	enEnv := runRealEngineNoEnvHostsProbe(t, ctx, cat, domi18n.LocaleEn, homeDir, xopsHome)
	zhEnv := runRealEngineNoEnvHostsProbe(t, ctx, cat, domi18n.LocaleZh, homeDir, xopsHome)
	assertBoundaryBilingualError(t, "hosts_probe_missing_username", enEnv, zhEnv, "invalid_request", "username", "用户名")
}

func runRealEngineNoEnvHostsProbe(
	t *testing.T,
	ctx context.Context,
	cat *i18n.Catalog,
	locale domi18n.Locale,
	homeDir, xopsHome pathalg.LocalDir,
) clikit.ErrorEnvelope {
	t.Helper()
	var stdout, stderr bytes.Buffer
	app, err := cli.NewApp(cli.AppConfig{
		Stdin:           strings.NewReader(""),
		Stdout:          &stdout,
		Stderr:          &stderr,
		Catalog:         cat,
		DefaultLocale:   locale,
		ShutdownTimeout: algebraic.Some(algebraic.FromStdDuration(2 * time.Second)),
		EngineFactory: func(_ context.Context, _ cli.EngineInitOptions) (cli.EngineHandle, error) {
			return openRealEngineWithoutEnv(homeDir, xopsHome)
		},
	})
	if err != nil {
		t.Fatalf("cli.NewApp: %v", err)
	}
	code := app.Run(ctx, []string{"hosts", "probe", "--json", "--nodes", "198.51.100.1"})
	if code != clikit.ExitUsage {
		t.Fatalf("hosts probe 缺用户名 (%s) 期望 ExitUsage(2)，实际=%d stdout=%q stderr=%q", locale, code, stdout.String(), stderr.String())
	}
	return decodeBoundaryErrorEnvelope(t, "hosts_probe_missing_username/"+locale.String(), stdout.String())
}

func openRealEngineWithoutEnv(homeDir, xopsHome pathalg.LocalDir) (cli.EngineHandle, error) {
	scopedFS := osfs.NewScopedRootFS()
	readFS := osfs.NewOperatorReadFS()
	clk := sys.NewSystemClock()
	entropy := sys.NewCryptoEntropy()
	invStore, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{
		ScopedFS: scopedFS,
		RootDir:  xopsHome,
	})
	if err != nil {
		return cli.EngineHandle{}, err
	}
	auditSink, reconciler, err := buildAuditAdapters(scopedFS, xopsHome, algebraic.None[pathalg.LocalRootedDest](), entropy)
	if err != nil {
		return cli.EngineHandle{}, err
	}
	eng, err := engine.New(engine.Config{
		Profile:        engine.PolicyProfileDirectOperator,
		Guardrail:      engine.GuardrailConfig{ApprovalThreshold: security.RiskDangerous, NoElicitFallback: engine.NoElicitFallbackDeny},
		Clock:          clk,
		Entropy:        entropy,
		AuditSink:      auditSink,
		Reconciler:     reconciler,
		InventoryStore: invStore,
		ScopedFS:       scopedFS,
		OperatorReadFS: readFS,
		HomeDir:        algebraic.Some(homeDir),
	})
	if err != nil {
		_ = auditSink.Close()
		return cli.EngineHandle{}, err
	}
	return cli.EngineHandle{
		Runner: eng,
		Close: func(closeCtx context.Context) error {
			e1 := eng.Close(closeCtx)
			e2 := auditSink.Close()
			if e1 != nil {
				return e1
			}
			return e2
		},
	}, nil
}
