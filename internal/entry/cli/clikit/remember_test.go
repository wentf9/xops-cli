package clikit_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

type noopRememberRunner struct{}

func (noopRememberRunner) Close(context.Context) error { return nil }
func (noopRememberRunner) RunSSH(context.Context, engine.RunSSHRequest) (execution.ExecutionOutcome, error) {
	return nil, nil
}

func TestRememberFlags_NoRememberAndCallOptions(t *testing.T) {
	defer goleak.VerifyNone(t)

	var f clikit.RememberFlags
	if !clikit.ApplyRememberOccurrence(cliflag.Occurrence{ID: "no-remember", BoolVal: true}, &f) {
		t.Fatal("ApplyRememberOccurrence 应消费 no-remember")
	}
	fin, err := clikit.FinalizeRememberFlags(f)
	if err != nil || !fin.Disabled {
		t.Fatalf("FinalizeRememberFlags(--no-remember): fin=%+v err=%v", fin, err)
	}
	spec := clikit.RememberCallOptions(fin)
	if m, ok := spec.Mode.Get(); !ok || m != engine.RememberNever || spec.AllowNonInteractive || spec.Alias != "" {
		t.Fatalf("RememberCallOptions(--no-remember) = %+v, 期望 (RememberNever, false, \"\")", spec)
	}

	var f2 clikit.RememberFlags
	clikit.ApplyRememberOccurrence(cliflag.Occurrence{ID: "remember", BoolVal: true}, &f2)
	clikit.ApplyRememberOccurrence(cliflag.Occurrence{ID: "alias", Value: " prod-1 "}, &f2)
	fin2, err := clikit.FinalizeRememberFlags(f2)
	if err != nil {
		t.Fatalf("FinalizeRememberFlags(--remember --alias): %v", err)
	}
	spec2 := clikit.RememberCallOptions(fin2)
	if m, ok := spec2.Mode.Get(); !ok || m != engine.RememberAlways || !spec2.AllowNonInteractive || spec2.Alias != "prod-1" {
		t.Fatalf("RememberCallOptions(--remember --alias) = %+v", spec2)
	}

	spec0 := clikit.RememberCallOptions(clikit.RememberFlags{})
	if spec0.Mode.IsSome() || spec0.AllowNonInteractive || spec0.Alias != "" {
		t.Fatalf("零值 RememberCallOptions 期望 (None, false, \"\"), 实际 %+v", spec0)
	}

	assertRememberRuntimeOptions(t, fin2)

	for _, bad := range []clikit.RememberFlags{
		{Enabled: true, Disabled: true},
		{Disabled: true, AliasSet: true, AliasRaw: "web-1"},
		{AliasSet: true, AliasRaw: "web-1"},
	} {
		if _, err := clikit.FinalizeRememberFlags(bad); !errors.Is(err, clikit.ErrUsage) {
			t.Fatalf("非法组合 %+v 期望 ErrUsage，实际=%v", bad, err)
		}
	}

	assertRememberCliflagParseNoRemember(t)
}

func assertRememberRuntimeOptions(t *testing.T, explicitFlags clikit.RememberFlags) {
	t.Helper()
	nonIntRT := &clikit.Runtime{}
	if got := clikit.RememberCallOptionsForRuntime(nonIntRT, explicitFlags); got.Mode.OrElse(engine.RememberNever) != engine.RememberAlways || !got.AllowNonInteractive || got.Alias != "prod-1" {
		t.Fatalf("非交互运行时显式 --remember 必须透传 RememberAlways+AllowNonInteractive: %+v", got)
	}
	if got := clikit.RememberCallOptionsForRuntime(nonIntRT, clikit.RememberFlags{}); got.Mode.OrElse(engine.RememberAsk) != engine.RememberNever || got.AllowNonInteractive {
		t.Fatalf("非交互运行时未指定标志应返回 RememberNever: %+v", got)
	}
}

func assertRememberCliflagParseNoRemember(t *testing.T) {
	t.Helper()
	spec := cliflag.CommandSpec{
		Name:       "remember-test",
		StopPolicy: cliflag.StopAtDash,
		Flags:      cliflag.RememberFlagDefs(),
	}
	parsed, pErr := cliflag.Parse(spec, []string{"--no-remember"})
	if pErr != nil || len(parsed.Occurrences) != 1 {
		t.Fatalf("cliflag.Parse(--no-remember): err=%v occ=%+v", pErr, parsed.Occurrences)
	}
	var f3 clikit.RememberFlags
	if !clikit.ApplyRememberOccurrence(parsed.Occurrences[0], &f3) || !f3.Disabled {
		t.Fatalf("ApplyRememberOccurrence(--no-remember): disabled=%v", f3.Disabled)
	}
}

func TestRuntime_InteractiveRememberActiveScopedRestore(t *testing.T) {
	defer goleak.VerifyNone(t)
	var stdout, stderr bytes.Buffer
	rt := &clikit.Runtime{
		Stdout: &stdout,
		Stderr: &stderr,
		EngineFactory: func(_ context.Context, opts clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			if !opts.JSONOut {
				t.Fatal("WithEngine(jsonOut=true) 应同步置 opts.JSONOut=true")
			}
			return clikit.EngineHandle{
				Session:                   noopRememberRunner{},
				InteractiveRememberActive: true,
			}, nil
		},
	}
	if rt.InteractiveRememberActive() {
		t.Fatal("WithEngine 之前 InteractiveRememberActive 应为 false")
	}
	var inside bool
	code := rt.WithEngine(context.Background(), clikit.EngineInitOptions{}, clikit.ExitGeneral, true, func(clikit.EngineClients) int {
		inside = rt.InteractiveRememberActive()
		return clikit.ExitOK
	})
	if code != clikit.ExitOK || !inside {
		t.Fatalf("WithEngine 内期望 InteractiveRememberActive=true, code=%d inside=%v", code, inside)
	}
	if rt.InteractiveRememberActive() {
		t.Fatal("WithEngine 退出后必须恢复 InteractiveRememberActive=false")
	}
}
