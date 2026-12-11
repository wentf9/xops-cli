package clikit_test

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

func TestRuntime_WithEngine_ScopesPromptPauseBinderAndStreamTTYCols(t *testing.T) {
	defer goleak.VerifyNone(t)

	var stdout, stderr bytes.Buffer
	var hookBinderCalled, engineBinderCalled int
	var probedWriter io.Writer
	rt := buildPromptPauseTestRuntime(&stdout, &stderr, &hookBinderCalled, &engineBinderCalled, &probedWriter)

	assertRuntimeColsAndBinder(t, rt, &stderr, 96, &hookBinderCalled, 1, &engineBinderCalled, 0)

	var diag clikit.DiagnosticFlags
	diag.ApplyShortFlag('v')
	code := rt.WithDiagnosticSink(context.Background(), diag, clikit.ExitGeneral, false, func(scoped *clikit.Runtime, _ engine.DiagnosticSink) int {
		return verifyDiagnosticScopedEngine(t, scoped, &stderr, &probedWriter)
	})
	if code != clikit.ExitOK || engineBinderCalled != 1 {
		t.Fatalf("WithEngine 作用域执行失败: code=%d engineBinderCalled=%d", code, engineBinderCalled)
	}

	assertRuntimeColsAndBinder(t, rt, &stderr, 96, &hookBinderCalled, 2, &engineBinderCalled, 1)
}

func buildPromptPauseTestRuntime(
	stdout, stderr *bytes.Buffer,
	hookBinderCalled, engineBinderCalled *int,
	probedWriter *io.Writer,
) *clikit.Runtime {
	makeColsProbe := func(wantCols int) func(io.Writer) (int, bool) {
		return func(w io.Writer) (int, bool) {
			*probedWriter = w
			if w == stderr {
				return wantCols, true
			}
			return 0, false
		}
	}
	return &clikit.Runtime{
		Stdin:           strings.NewReader(""),
		Stdout:          stdout,
		Stderr:          stderr,
		ShutdownTimeout: time.Second,
		Hooks: clikit.SubEntryHooks{
			BindPromptPause: func(_, _ func()) func() {
				*hookBinderCalled++
				return func() {}
			},
			StreamTTYCols: makeColsProbe(96),
		},
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return clikit.EngineHandle{
				Session: noopRunner{},
				BindPromptPause: func(_, _ func()) func() {
					*engineBinderCalled++
					return func() {}
				},
				StreamTTYCols: makeColsProbe(132),
			}, nil
		},
	}
}

func assertRuntimeColsAndBinder(
	t *testing.T,
	rt *clikit.Runtime,
	w io.Writer,
	wantCols int,
	hookCalls *int,
	wantHookCalls int,
	engineCalls *int,
	wantEngineCalls int,
) {
	t.Helper()
	if cols, ok := rt.StreamTTYCols(w); !ok || cols != wantCols {
		t.Fatalf("StreamTTYCols = (%d,%v), want (%d,true)", cols, ok, wantCols)
	}
	rt.PromptPauseBinder()(nil, nil)()
	if *hookCalls != wantHookCalls || *engineCalls != wantEngineCalls {
		t.Fatalf("绑定器计数异常: hook=%d(want %d) engine=%d(want %d)", *hookCalls, wantHookCalls, *engineCalls, wantEngineCalls)
	}
}

func verifyDiagnosticScopedEngine(
	t *testing.T,
	scoped *clikit.Runtime,
	rawStderr io.Writer,
	probedWriter *io.Writer,
) int {
	t.Helper()
	if scoped.Stderr == rawStderr {
		t.Fatal("-v 模式下 scoped.Stderr 应已包装为 lockedWriter")
	}
	return scoped.WithEngine(context.Background(), clikit.EngineInitOptions{}, clikit.ExitGeneral, false, func(clikit.EngineClients) int {
		cols, ok := scoped.StreamTTYCols(scoped.Stderr)
		if !ok || cols != 132 || *probedWriter != rawStderr {
			t.Fatalf("作用域内穿透 lockedWriter 探测失败: cols=%d ok=%v sameWriter=%v", cols, ok, *probedWriter == rawStderr)
		}
		scoped.PromptPauseBinder()(nil, nil)()
		return clikit.ExitOK
	})
}

func TestRuntime_StreamTTYCols_DoubleDiagnosticLockedWriter(t *testing.T) {
	defer goleak.VerifyNone(t)

	var stdout, stderr bytes.Buffer
	var probed io.Writer
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader(""),
		Stdout:          &stdout,
		Stderr:          &stderr,
		ShutdownTimeout: time.Second,
		Hooks: clikit.SubEntryHooks{
			StreamTTYCols: func(w io.Writer) (int, bool) {
				probed = w
				if w == &stderr {
					return 108, true
				}
				return 0, false
			},
		},
	}

	var diag clikit.DiagnosticFlags
	diag.ApplyShortFlag('v')
	code := rt.WithDiagnosticSink(context.Background(), diag, clikit.ExitGeneral, false, func(outer *clikit.Runtime, _ engine.DiagnosticSink) int {
		return outer.WithDiagnosticSink(context.Background(), diag, clikit.ExitGeneral, false, func(inner *clikit.Runtime, _ engine.DiagnosticSink) int {
			cols, ok := inner.StreamTTYCols(inner.Stderr)
			if !ok || cols != 108 || probed != &stderr {
				t.Fatalf("嵌套双层 WithDiagnosticSink 穿透失败: cols=%d ok=%v same=%v", cols, ok, probed == &stderr)
			}
			return clikit.ExitOK
		})
	})
	if code != clikit.ExitOK {
		t.Fatalf("嵌套 WithDiagnosticSink 退出码 = %d, want %d", code, clikit.ExitOK)
	}
}
