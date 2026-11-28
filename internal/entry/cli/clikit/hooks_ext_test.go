package clikit_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

type noopRunner struct{}

func (noopRunner) RunSSH(context.Context, engine.RunSSHRequest) (execution.ExecutionOutcome, error) {
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}

func (noopRunner) Close(context.Context) error { return nil }

func TestRuntime_WithEngine_ScopesLegacyConfigHintPathAndRestores(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 1. Runtime 原先为空、EngineHandle 注入动态提示路径时：回调内可见、退出后复原为空。
	var stdout, stderr bytes.Buffer
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader(""),
		Stdout:          &stdout,
		Stderr:          &stderr,
		ShutdownTimeout: time.Second,
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return clikit.EngineHandle{
				Runner:               noopRunner{},
				LegacyConfigHintPath: "/srv/dynamic/xops_config.yaml",
			}, nil
		},
	}
	var seenInCallback string
	code := rt.WithEngine(context.Background(), clikit.EngineInitOptions{}, clikit.ExitGeneral, false, func(clikit.SessionRunner) int {
		seenInCallback = rt.LegacyConfigHintPath
		return clikit.ExitOK
	})
	if code != clikit.ExitOK || seenInCallback != "/srv/dynamic/xops_config.yaml" {
		t.Fatalf("WithEngine 作用域内未透传 EngineHandle.LegacyConfigHintPath: code=%d seen=%q", code, seenInCallback)
	}
	if rt.LegacyConfigHintPath != "" {
		t.Fatalf("WithEngine 退出后必须复原 LegacyConfigHintPath，实际残留=%q", rt.LegacyConfigHintPath)
	}
	if !strings.Contains(stderr.String(), "/srv/dynamic/xops_config.yaml") {
		t.Fatalf("未抑制时 stderr 应打印旧版配置提示: %q", stderr.String())
	}

	// 2. Runtime 已有旧路径且 SuppressLegacyHint=true（模拟 doctor）：作用域内取 handle 路径、stderr 静默、退出后复原旧路径。
	stderr.Reset()
	rt.LegacyConfigHintPath = "/orig/xops_config.yaml"
	rt.SuppressLegacyHint = true
	seenInCallback = ""
	code = rt.WithEngine(context.Background(), clikit.EngineInitOptions{}, clikit.ExitGeneral, false, func(clikit.SessionRunner) int {
		seenInCallback = rt.LegacyConfigHintPath
		return clikit.ExitOK
	})
	if code != clikit.ExitOK || seenInCallback != "/srv/dynamic/xops_config.yaml" || stderr.Len() != 0 {
		t.Fatalf("SuppressLegacyHint 场景异常: code=%d seen=%q stderr=%q", code, seenInCallback, stderr.String())
	}
	if rt.LegacyConfigHintPath != "/orig/xops_config.yaml" {
		t.Fatalf("WithEngine 退出后未复原原有 LegacyConfigHintPath: got=%q", rt.LegacyConfigHintPath)
	}
}
