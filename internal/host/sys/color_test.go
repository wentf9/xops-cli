package sys

import (
	"bytes"
	"context"
	"io"
	"os"
	"sync/atomic"
	"testing"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type colorTestStreamWrapper struct {
	inner io.Writer
}

func (w *colorTestStreamWrapper) Write(p []byte) (int, error) {
	if w.inner == nil {
		return len(p), nil
	}
	return w.inner.Write(p)
}

func (w *colorTestStreamWrapper) Unwrap() io.Writer {
	return w.inner
}

func wrapColorTestHops(base io.Writer, hops int) io.Writer {
	cur := base
	for range hops {
		cur = &colorTestStreamWrapper{inner: cur}
	}
	return cur
}

func TestDetectColorEnv(t *testing.T) {
	t.Run("nil_env_fail_closed", func(t *testing.T) {
		got := DetectColorEnv(nil)
		if got != (termstyle.EnvSnapshot{}) {
			t.Fatalf("DetectColorEnv(nil) = %+v, want zero EnvSnapshot", got)
		}
	})

	t.Run("empty_env_returns_zero", func(t *testing.T) {
		got := DetectColorEnv(stubEnvPort{vars: map[string]string{}})
		if got != (termstyle.EnvSnapshot{}) {
			t.Fatalf("DetectColorEnv(empty) = %+v, want zero EnvSnapshot", got)
		}
	})

	t.Run("populated_all_nine_keys", func(t *testing.T) {
		got := DetectColorEnv(stubEnvPort{vars: map[string]string{
			"XOPS_COLOR":     "always",
			"NO_COLOR":       "1",
			"FORCE_COLOR":    "3",
			"CLICOLOR":       "1",
			"CLICOLOR_FORCE": "1",
			"TERM":           "xterm-256color",
			"COLORTERM":      "truecolor",
			"WT_SESSION":     "wt-guid-001",
			"TERM_PROGRAM":   "WezTerm",
			"UNRELATED_KEY":  "ignored",
		}})
		want := termstyle.EnvSnapshot{
			XopsColor:     "always",
			NoColor:       "1",
			ForceColor:    "3",
			CLIColor:      "1",
			CLIColorForce: "1",
			Term:          "xterm-256color",
			ColorTerm:     "truecolor",
			WTSession:     "wt-guid-001",
			TermProgram:   "WezTerm",
		}
		if got != want {
			t.Fatalf("DetectColorEnv = %+v, want %+v", got, want)
		}
	})

	t.Run("preserves_verbatim_values_and_zero_system_env_safe", func(t *testing.T) {
		got := DetectColorEnv(stubEnvPort{vars: map[string]string{
			"NO_COLOR":   " ",
			"TERM":       "DUMB",
			"XOPS_COLOR": " never ",
		}})
		if got.NoColor != " " || got.Term != "DUMB" || got.XopsColor != " never " {
			t.Fatalf("DetectColorEnv 应保留原始环境变量文本供 termstyle 归一化: %+v", got)
		}
		var zeroEnv SystemEnv
		_ = DetectColorEnv(&zeroEnv)
	})

	t.Run("system_env_reads_via_env_port", func(t *testing.T) {
		env := NewSystemEnv()
		t.Setenv("XOPS_COLOR", "never")
		t.Setenv("NO_COLOR", "1")
		t.Setenv("FORCE_COLOR", "2")
		t.Setenv("CLICOLOR", "0")
		t.Setenv("CLICOLOR_FORCE", "1")
		t.Setenv("TERM", "xterm-256color")
		t.Setenv("COLORTERM", "24bit")
		t.Setenv("WT_SESSION", "session-xyz")
		t.Setenv("TERM_PROGRAM", "ghostty")

		got := DetectColorEnv(env)
		want := termstyle.EnvSnapshot{
			XopsColor:     "never",
			NoColor:       "1",
			ForceColor:    "2",
			CLIColor:      "0",
			CLIColorForce: "1",
			Term:          "xterm-256color",
			ColorTerm:     "24bit",
			WTSession:     "session-xyz",
			TermProgram:   "ghostty",
		}
		if got != want {
			t.Fatalf("DetectColorEnv(SystemEnv) = %+v, want %+v", got, want)
		}
	})
}

func TestProbeStreamColorCaps_FailClosed(t *testing.T) {
	var nilFile *os.File
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() {
		_ = rPipe.Close()
		_ = wPipe.Close()
	}()

	tmpFile, err := os.CreateTemp(t.TempDir(), "color-caps-*")
	if err != nil {
		t.Fatalf("os.CreateTemp 失败: %v", err)
	}
	defer func() { _ = tmpFile.Close() }()

	closedFile, err := os.CreateTemp(t.TempDir(), "color-closed-*")
	if err != nil {
		t.Fatalf("os.CreateTemp(closed) 失败: %v", err)
	}
	_ = closedFile.Close()

	cyc := &colorTestStreamWrapper{}
	cyc.inner = cyc

	cases := []struct {
		name string
		w    any
	}{
		{name: "nil", w: nil},
		{name: "typed_nil_file", w: nilFile},
		{name: "bytes_buffer", w: &bytes.Buffer{}},
		{name: "pipe_read", w: rPipe},
		{name: "pipe_write", w: wPipe},
		{name: "regular_file", w: tmpFile},
		{name: "closed_file", w: closedFile},
		{name: "wrapped_nil_inner", w: &colorTestStreamWrapper{inner: nil}},
		{name: "wrapped_cycle", w: cyc},
		{name: "wrapped_buffer_1_hop", w: wrapColorTestHops(&bytes.Buffer{}, 1)},
		{name: "wrapped_pipe_1_hop", w: wrapColorTestHops(wPipe, 1)},
		{name: "wrapped_pipe_8_hops", w: wrapColorTestHops(wPipe, 8)},
		{name: "wrapped_pipe_9_hops", w: wrapColorTestHops(wPipe, 9)},
		{name: "wrapped_regular_file_8_hops", w: wrapColorTestHops(tmpFile, 8)},
		{name: "wrapped_regular_file_9_hops", w: wrapColorTestHops(tmpFile, 9)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ProbeStreamColorCaps(tc.w); got != (termstyle.StreamCaps{}) {
				t.Fatalf("ProbeStreamColorCaps(%s) = %+v, want zero StreamCaps", tc.name, got)
			}
		})
	}
}

func TestPrepareConsoleColor_NilInputs(t *testing.T) {
	caps, restore := PrepareConsoleColor(nil, nil, nil)
	if caps != (termstyle.HostCaps{}) {
		t.Fatalf("PrepareConsoleColor(nil, nil, nil) caps = %+v, want zero HostCaps", caps)
	}
	if restore == nil {
		t.Fatal("restore 回调不得为 nil")
	}
	restore()
	restore()
}

func TestPrepareConsoleColor_NonTTYStreams(t *testing.T) {
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() {
		_ = rPipe.Close()
		_ = wPipe.Close()
	}()
	tmpFile, err := os.CreateTemp(t.TempDir(), "prepare-color-*")
	if err != nil {
		t.Fatalf("os.CreateTemp 失败: %v", err)
	}
	defer func() { _ = tmpFile.Close() }()

	env := stubEnvPort{vars: map[string]string{
		"XOPS_COLOR": "auto",
		"COLORTERM":  "truecolor",
		"TERM":       "xterm-256color",
	}}

	caps1, restore1 := PrepareConsoleColor(env, &bytes.Buffer{}, tmpFile)
	assertNonTTYHostCaps(t, caps1, restore1)
	if caps1.Env.ColorTerm != "truecolor" || caps1.Env.Term != "xterm-256color" || caps1.Env.XopsColor != "auto" {
		t.Fatalf("Env 未正确采集: %+v", caps1.Env)
	}

	caps2, restore2 := PrepareConsoleColor(env, wrapColorTestHops(wPipe, 2), wrapColorTestHops(tmpFile, 8))
	assertNonTTYHostCaps(t, caps2, restore2)
}

func assertNonTTYHostCaps(t *testing.T, caps termstyle.HostCaps, restore func()) {
	t.Helper()
	if restore == nil {
		t.Fatal("restore 不得为 nil")
	}
	if caps.Stdout != (termstyle.StreamCaps{}) || caps.Stderr != (termstyle.StreamCaps{}) {
		t.Fatalf("非 TTY 输出流必须返回零 StreamCaps: stdout=%+v stderr=%+v", caps.Stdout, caps.Stderr)
	}
	restore()
	restore()
}

func TestPrepareConsoleColor_WrapIdempotentRestoreConcurrency(t *testing.T) {
	noop := wrapIdempotentRestore(nil)
	if noop == nil {
		t.Fatal("wrapIdempotentRestore(nil) 不得返回 nil")
	}
	noop()
	noop()

	var calls atomic.Int32
	wrapped := wrapIdempotentRestore(func() {
		calls.Add(1)
	})
	if err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		for range 8 {
			if err := n.Go(func(context.Context) error {
				wrapped()
				return nil
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("conc.RunWait 失败: %v", err)
	}
	wrapped()
	if got := calls.Load(); got != 1 {
		t.Fatalf("并发与重复调用后 restore 执行次数 = %d, want 1", got)
	}
}
