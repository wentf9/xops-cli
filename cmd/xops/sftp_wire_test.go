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
)

func TestSFTPRawTermBridge_LifecycleAndFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	if bridge := newSFTPRawTermBridge(nil, nil, nil); bridge != nil {
		t.Fatalf("nil 依赖期望返回 nil bridge")
	}
	var zero sftpRawTermBridge
	if zero.IsTTY() {
		t.Fatalf("零值 sftpRawTermBridge.IsTTY 必须返回 false")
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
	bridge := newSFTPRawTermBridge(streamTerm, inBuf, &outBuf)
	if !bridge.IsTTY() {
		t.Fatalf("交互 StreamTerminal bridge.IsTTY 期望 true")
	}
	if err := bridge.WithRaw(ctx, func(term sftpshell.RawTermHandle) error {
		cols, rows, ok := term.Size()
		if !ok || cols != 100 || rows != 30 {
			t.Fatalf("Size = (%d,%d,%v), want (100,30,true)", cols, rows, ok)
		}
		_, wErr := term.Write([]byte("sftp:/> "))
		return wErr
	}); err != nil {
		t.Fatalf("bridge.WithRaw: %v", err)
	}
	if outBuf.String() != "sftp:/> " {
		t.Fatalf("stdout = %q, want %q", outBuf.String(), "sftp:/> ")
	}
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

	// NoHistory=true 必须返回 nil，禁止磁盘加载或落盘。
	if hs := newSFTPHistoryStore(scopedFS, homeDir, stateDir, true); hs != nil {
		t.Fatalf("NoHistory=true 期望返回 nil HistoryStore")
	}
	// 默认优先落盘至 ~/.xops_sftp_history（ADR-020 v1.2），不得修改已有 $HOME 目录。
	hs := newSFTPHistoryStore(scopedFS, homeDir, stateDir, false)
	if hs == nil {
		t.Fatalf("NoHistory=false 期望返回有效 HistoryStore")
	}
	if err := hs.Save(ctx, []string{"pwd", "ll", "glob *.log"}); err != nil {
		t.Fatalf("Save(home): %v", err)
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

	// homeDir 无效时回退至 stateDir/sftp_history。
	var zeroDir pathalg.LocalDir
	fallback := newSFTPHistoryStore(scopedFS, zeroDir, stateDir, false)
	if fallback == nil {
		t.Fatalf("homeDir 无效时回退 stateDir 期望返回有效 HistoryStore")
	}
	if err := fallback.Save(ctx, []string{"lpwd"}); err != nil {
		t.Fatalf("Save(fallback): %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(stateDirRaw, "sftp_history")); statErr != nil {
		t.Fatalf("回退模式期望历史文件位于 stateDir/sftp_history: %v", statErr)
	}
}
