package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestSFTPRawTerminal_LifecycleAndFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	if term := newSFTPRawTerminal(nil, nil, nil); term != nil {
		t.Fatalf("nil 依赖期望返回 nil RawTerminal")
	}
	var zero sftpRawTerminalAdapter
	if zero.IsTTY() {
		t.Fatalf("零值 sftpRawTerminalAdapter.IsTTY 必须返回 false")
	}
	if err := zero.WithRaw(ctx, func(sftpshell.RawTermHandle) error { return nil }); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 WithRaw = %v, want ErrInvalidArgument", err)
	}

	inBuf := bytes.NewBufferString("pwd\r")
	var outBuf bytes.Buffer
	streamTerm, err := sys.NewStreamTerminal(sys.StreamTerminalSpec{
		In:          inBuf,
		Out:         &outBuf,
		Interactive: true,
		SizeFn:      func() (ports.TerminalSize, error) { return ports.NewTerminalSize(100, 30) },
	})
	if err != nil {
		t.Fatalf("NewStreamTerminal: %v", err)
	}
	term := newSFTPRawTerminal(streamTerm, inBuf, &outBuf)
	assertRawTerminalSizeAndIO(t, ctx, term, &zero, &outBuf)
}

func assertRawTerminalSizeAndIO(t *testing.T, ctx context.Context, term sftpshell.RawTerminal, zero *sftpRawTerminalAdapter, outBuf *bytes.Buffer) {
	t.Helper()
	if !term.IsTTY() {
		t.Fatalf("交互 StreamTerminal RawTerminal.IsTTY 期望 true")
	}
	rawAdapter, ok := term.(*sftpRawTerminalAdapter)
	if !ok {
		t.Fatalf("期望返回 *sftpRawTerminalAdapter")
	}
	if cols, rows, sOK := rawAdapter.Size(); !sOK || cols != 100 || rows != 30 {
		t.Fatalf("rawAdapter.Size() = (%d,%d,%v), want (100,30,true)", cols, rows, sOK)
	}
	if cols, rows, sOK := zero.Size(); sOK || cols != 0 || rows != 0 {
		t.Fatalf("零值 Size() = (%d,%d,%v), want (0,0,false)", cols, rows, sOK)
	}
	if err := term.WithRaw(ctx, func(handle sftpshell.RawTermHandle) error {
		return assertRawTermHandleRoundTrip(t, ctx, handle)
	}); err != nil {
		t.Fatalf("term.WithRaw: %v", err)
	}
	if outBuf.String() != "sftp:/> " {
		t.Fatalf("stdout = %q, want %q", outBuf.String(), "sftp:/> ")
	}
}

func assertRawTermHandleRoundTrip(t *testing.T, ctx context.Context, term sftpshell.RawTermHandle) error {
	t.Helper()
	if cols, rows, ok := term.Size(); !ok || cols != 100 || rows != 30 {
		t.Fatalf("Size = (%d,%d,%v), want (100,30,true)", cols, rows, ok)
	}
	if _, wErr := term.Write([]byte("sftp:/> ")); wErr != nil {
		return wErr
	}
	buf := make([]byte, 4)
	n, rErr := term.ReadContext(ctx, buf)
	if rErr != nil || string(buf[:n]) != "pwd\r" {
		t.Fatalf("ReadContext = (%q, %v), want (%q, nil)", string(buf[:n]), rErr, "pwd\r")
	}
	return nil
}

func TestSFTPHistoryStoreWiring_RespectsNoHistoryAndPersists(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	homeDirRaw := t.TempDir()
	homeDir, err := pathalg.ParseLocalDir(homeDirRaw)
	if err != nil {
		t.Fatalf("ParseLocalDir(home): %v", err)
	}
	stateDirRaw := t.TempDir()
	stateDir, err := pathalg.ParseLocalDir(stateDirRaw)
	if err != nil {
		t.Fatalf("ParseLocalDir(state): %v", err)
	}
	scopedFS := osfs.NewScopedRootFS()

	if hs := newSFTPHistoryStore(scopedFS, homeDir, stateDir, true); hs != nil {
		t.Fatalf("NoHistory=true 期望返回 nil HistoryStore")
	}
	hs := newSFTPHistoryStore(scopedFS, homeDir, stateDir, false)
	if hs == nil {
		t.Fatalf("NoHistory=false 期望返回有效 HistoryStore")
	}
	merged, err := hs.AppendAndMerge(ctx, []string{"pwd", "ll", "glob *.log"})
	if err != nil {
		t.Fatalf("AppendAndMerge(home): %v", err)
	}
	if !slices.Equal(merged, []string{"pwd", "ll", "glob *.log"}) {
		t.Fatalf("AppendAndMerge = %v, want [pwd ll glob *.log]", merged)
	}
	if _, statErr := os.Stat(filepath.Join(homeDirRaw, ".xops_sftp_history")); statErr != nil {
		t.Fatalf("期望历史文件位于 ~/.xops_sftp_history: %v", statErr)
	}
	got, err := hs.Load(ctx)
	if err != nil {
		t.Fatalf("Load(home): %v", err)
	}
	if !slices.Equal(got, []string{"pwd", "ll", "glob *.log"}) {
		t.Fatalf("Load = %v, want [pwd ll glob *.log]", got)
	}

	var zeroDir pathalg.LocalDir
	fallback := newSFTPHistoryStore(scopedFS, zeroDir, stateDir, false)
	if fallback == nil {
		t.Fatalf("homeDir 无效时回退 stateDir 期望返回有效 HistoryStore")
	}
	if _, err := fallback.AppendAndMerge(ctx, []string{"lpwd"}); err != nil {
		t.Fatalf("AppendAndMerge(fallback): %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(stateDirRaw, "sftp_history")); statErr != nil {
		t.Fatalf("回退模式期望历史文件位于 stateDir/sftp_history: %v", statErr)
	}
}

func TestLookupSFTPLocalShellEnv(t *testing.T) {
	defer goleak.VerifyNone(t)
	if got := lookupSFTPLocalShellEnv(nil); got != "" {
		t.Fatalf("nil env 期望空串，实际=%q", got)
	}
	env := &stubEnvPort{vars: map[string]string{"SHELL": "  /bin/zsh  "}}
	if got := lookupSFTPLocalShellEnv(env); got != "/bin/zsh" {
		t.Fatalf("lookupSFTPLocalShellEnv = %q, want /bin/zsh", got)
	}
	emptyEnv := &stubEnvPort{vars: map[string]string{}}
	if got := lookupSFTPLocalShellEnv(emptyEnv); got != "" {
		t.Fatalf("missing SHELL 期望空串，实际=%q", got)
	}
}

func TestResolveSubEntryHostColorAndSFTPColor(t *testing.T) {
	defer goleak.VerifyNone(t)

	winHost := termstyle.HostCaps{
		Env:    termstyle.EnvSnapshot{Term: "xterm-256color"},
		Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: false},
	}
	if got := resolveSubEntryHostColor(winHost, &stubEnvPort{vars: map[string]string{"NO_COLOR": "1"}}, &bytes.Buffer{}, &bytes.Buffer{}); got != winHost {
		t.Fatalf("非零 hostColor 必须原样保留: got=%+v want=%+v", got, winHost)
	}

	dumbEnv := &stubEnvPort{vars: map[string]string{"NO_COLOR": "1", "TERM": "DUMB", "FORCE_COLOR": "1"}}
	fallbackHost := resolveSubEntryHostColor(termstyle.HostCaps{}, dumbEnv, &bytes.Buffer{}, &bytes.Buffer{})
	if fallbackHost.Env.NoColor != "1" || !fallbackHost.Env.IsTermDumb() || fallbackHost.Stdout.IsTTY || fallbackHost.Stderr.IsTTY {
		t.Fatalf("零值 hostColor 回退探测异常: %+v", fallbackHost)
	}

	outSt, errSt, termDumb := resolveSFTPShellColor(termstyle.ModeUnset, false, fallbackHost)
	if outSt.Enabled() || errSt.Enabled() || !termDumb {
		t.Fatalf("NO_COLOR+TERM=dumb 应禁用双流并置 termDumb=true: out=%v err=%v dumb=%v", outSt.Enabled(), errSt.Enabled(), termDumb)
	}
	outAlways, errAlways, dumbAlways := resolveSFTPShellColor(termstyle.ModeAlways, false, fallbackHost)
	if !outAlways.Enabled() || !errAlways.Enabled() || !dumbAlways {
		t.Fatalf("ModeAlways+TERM=dumb 应启用着色同时保留 termDumb=true: out=%v err=%v dumb=%v", outAlways.Enabled(), errAlways.Enabled(), dumbAlways)
	}
	outJSON, errJSON, _ := resolveSFTPShellColor(termstyle.ModeAlways, true, winHost)
	if outJSON.Enabled() || errJSON.Enabled() {
		t.Fatalf("JSONOut=true 必须物理禁用双流着色: out=%v err=%v", outJSON.Enabled(), errJSON.Enabled())
	}
}
