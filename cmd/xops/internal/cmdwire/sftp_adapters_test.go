package cmdwire_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/cmd/xops/internal/cmdwire"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
)

func TestSFTPRawTerminalAdapter_LifecycleAndResizeBridge(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// 零值适配器失败关闭。
	zero := cmdwire.NewSFTPRawTerminalAdapter(nil, nil, nil)
	if zero.IsTTY() {
		t.Fatal("nil Terminal 适配器 IsTTY 须返回 false")
	}
	if err := zero.WithRaw(ctx, func(cmdwire.SFTPRawTermHandle) error { return nil }); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 WithRaw = %v, 期望 ErrInvalidArgument", err)
	}

	resizeCh := make(chan ports.TerminalSize, 1)
	inBuf := bytes.NewBufferString("ls\n")
	var outBuf bytes.Buffer
	streamTerm, err := sys.NewStreamTerminal(sys.StreamTerminalSpec{
		In:          inBuf,
		Out:         &outBuf,
		Interactive: true,
		SizeFn: func() (ports.TerminalSize, error) {
			return ports.NewTerminalSize(120, 40)
		},
		ResizeCh: resizeCh,
	})
	if err != nil {
		t.Fatalf("NewStreamTerminal: %v", err)
	}

	adapter := cmdwire.NewSFTPRawTerminalAdapter(streamTerm, inBuf, &outBuf)
	if !adapter.IsTTY() {
		t.Fatal("交互 StreamTerminal 适配器 IsTTY 须返回 true")
	}
	sz, err := ports.NewTerminalSize(100, 30)
	if err != nil {
		t.Fatalf("NewTerminalSize: %v", err)
	}
	resizeCh <- sz

	err = adapter.WithRaw(ctx, func(term cmdwire.SFTPRawTermHandle) error {
		cols, rows, ok := term.Size()
		if !ok || cols != 120 || rows != 40 {
			t.Fatalf("Size = (%d,%d,%v), 期望 (120,40,true)", cols, rows, ok)
		}
		if _, wErr := term.Write([]byte("sftp> ")); wErr != nil {
			return wErr
		}
		buf := make([]byte, 3)
		n, rErr := term.Read(buf)
		if rErr != nil || string(buf[:n]) != "ls\n" {
			t.Fatalf("Read = (%q, %v)", string(buf[:n]), rErr)
		}
		<-term.ResizeEvents()
		return nil
	})
	if err != nil {
		t.Fatalf("WithRaw: %v", err)
	}
	if outBuf.String() != "sftp> " {
		t.Fatalf("stdout = %q, 期望 %q", outBuf.String(), "sftp> ")
	}
}

func TestSFTPHistoryStoreAdapter_LoadSaveRoundTripAndTruncation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rawDir := t.TempDir()
	rootDir, err := pathalg.ParseLocalDir(rawDir)
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	histDest, err := pathalg.ParseLocalRootedDest("sftp_history")
	if err != nil {
		t.Fatalf("ParseLocalRootedDest: %v", err)
	}

	hs, err := cmdwire.NewSFTPHistoryStoreAdapter(osfs.NewScopedRootFS(), rootDir, histDest, 3)
	if err != nil {
		t.Fatalf("NewSFTPHistoryStoreAdapter: %v", err)
	}

	// 缺失文件零副作用返回 nil。
	lines, err := hs.Load(ctx)
	if err != nil || len(lines) != 0 {
		t.Fatalf("缺失历史文件 Load = (%v, %v), 期望 (nil, nil)", lines, err)
	}
	if _, err := os.Stat(filepath.Join(rawDir, "sftp_history.lock")); !os.IsNotExist(err) {
		t.Fatalf("缺失文件 Load 不得创建锁文件: %v", err)
	}

	// Save 截断至 maxLines 并去除内嵌换行，Unix 权限为 0600。
	if err := hs.Save(ctx, []string{"pwd", "ls\n-la", "   ", "get a.txt", "put b.txt"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := hs.Load(ctx)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := []string{"ls-la", "get a.txt", "put b.txt"}
	if !slices.Equal(got, want) {
		t.Fatalf("Load = %v, 期望 %v", got, want)
	}
	if runtime.GOOS != "windows" {
		info, sErr := os.Stat(filepath.Join(rawDir, "sftp_history"))
		if sErr != nil {
			t.Fatalf("Stat history: %v", sErr)
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("历史文件权限过宽: %o", info.Mode().Perm())
		}
	}
}
