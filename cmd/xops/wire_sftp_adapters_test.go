package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
	"github.com/wentf9/xops-cli/internal/host/sys"
)

func TestSFTPRawTerminalAdapter_LifecycleAndResizeBridge(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	zero := newSFTPRawTerminalAdapter(nil, nil, nil)
	if zero.IsTTY() {
		t.Fatal("nil Terminal 适配器 IsTTY 须返回 false")
	}
	if err := zero.WithRaw(ctx, func(sftpshell.RawTermHandle) error { return nil }); !errors.Is(err, ports.ErrInvalidArgument) {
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

	adapter := newSFTPRawTerminalAdapter(streamTerm, inBuf, &outBuf)
	if !adapter.IsTTY() {
		t.Fatal("交互 StreamTerminal 适配器 IsTTY 须返回 true")
	}
	sz, err := ports.NewTerminalSize(100, 30)
	if err != nil {
		t.Fatalf("NewTerminalSize: %v", err)
	}
	resizeCh <- sz

	err = adapter.WithRaw(ctx, func(term sftpshell.RawTermHandle) error {
		cols, rows, ok := term.Size()
		if !ok || cols != 120 || rows != 40 {
			t.Fatalf("Size = (%d,%d,%v), 期望 (120,40,true)", cols, rows, ok)
		}
		if _, wErr := term.Write([]byte("sftp> ")); wErr != nil {
			return wErr
		}
		buf := make([]byte, 3)
		n, rErr := term.ReadContext(ctx, buf)
		if rErr != nil || string(buf[:n]) != "ls\n" {
			t.Fatalf("ReadContext = (%q, %v)", string(buf[:n]), rErr)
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

func TestSFTPHistoryStoreAdapter_LoadAppendMergeRoundTripAndTruncation(t *testing.T) {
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

	hs, err := newSFTPHistoryStoreAdapter(osfs.NewScopedRootFS(), rootDir, histDest, 3)
	if err != nil {
		t.Fatalf("newSFTPHistoryStoreAdapter: %v", err)
	}

	lines, err := hs.Load(ctx)
	if err != nil || len(lines) != 0 {
		t.Fatalf("缺失历史文件 Load = (%v, %v), 期望 (nil, nil)", lines, err)
	}
	if _, err := os.Stat(filepath.Join(rawDir, "sftp_history.lock")); !os.IsNotExist(err) {
		t.Fatalf("缺失文件 Load 不得创建锁文件: %v", err)
	}

	merged, err := hs.AppendAndMerge(ctx, []string{"pwd", "ls\n-la", "   ", "get a.txt", "put b.txt"})
	if err != nil {
		t.Fatalf("AppendAndMerge: %v", err)
	}
	want := []string{"ls -la", "get a.txt", "put b.txt"}
	if !slices.Equal(merged, want) {
		t.Fatalf("AppendAndMerge = %v, 期望 %v", merged, want)
	}
	got, err := hs.Load(ctx)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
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

type wakeableChunkReader struct {
	mu      sync.Mutex
	chunks  [][]byte
	readyCh chan struct{}
}

func newWakeableChunkReader() *wakeableChunkReader {
	return &wakeableChunkReader{readyCh: make(chan struct{}, 8)}
}

func (r *wakeableChunkReader) Push(data string) {
	r.mu.Lock()
	r.chunks = append(r.chunks, []byte(data))
	r.mu.Unlock()
	select {
	case r.readyCh <- struct{}{}:
	default:
	}
}

func (r *wakeableChunkReader) Unblock() {
	select {
	case r.readyCh <- struct{}{}:
	default:
	}
}

func (r *wakeableChunkReader) Read(p []byte) (int, error) {
	for {
		r.mu.Lock()
		if len(r.chunks) > 0 {
			chunk := r.chunks[0]
			n := copy(p, chunk)
			if n < len(chunk) {
				r.chunks[0] = chunk[n:]
			} else {
				r.chunks = r.chunks[1:]
			}
			r.mu.Unlock()
			return n, nil
		}
		r.mu.Unlock()
		<-r.readyCh
		r.mu.Lock()
		empty := len(r.chunks) == 0
		r.mu.Unlock()
		if empty {
			return 0, io.EOF
		}
	}
}

func TestSFTPRawTerminalAdapter_InputOnlyTTYAndReadContext(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	inReader := newWakeableChunkReader()
	var outBuf bytes.Buffer
	streamTerm, err := sys.NewStreamTerminal(sys.StreamTerminalSpec{
		In:           inReader,
		Out:          &outBuf,
		Interactive:  false,
		InputTTY:     true,
		SizeFn:       func() (ports.TerminalSize, error) { return ports.NewTerminalSize(132, 45) },
		UnblockInput: inReader.Unblock,
	})
	if err != nil {
		t.Fatalf("NewStreamTerminal(InputTTY): %v", err)
	}
	if streamTerm.IsInteractive() {
		t.Fatal("前置假设失败: streamTerm.IsInteractive 应为 false")
	}

	adapter := newSFTPRawTerminalAdapter(streamTerm, inReader, &outBuf)
	if !adapter.IsTTY() {
		t.Fatal("仅输入端 TTY 时 adapter.IsTTY 必须为 true")
	}
	if cols, rows, ok := adapter.Size(); !ok || cols != 132 || rows != 45 {
		t.Fatalf("adapter.Size() = (%d,%d,%v), 期望 (132,45,true)", cols, rows, ok)
	}

	err = adapter.WithRaw(ctx, func(term sftpshell.RawTermHandle) error {
		verifyRawHandleReadContextCancel(t, ctx, inReader, term)
		return nil
	})
	if err != nil {
		t.Fatalf("WithRaw(InputTTY): %v", err)
	}

	verifyPlainTerminalPortFallback(t)
}

func verifyRawHandleReadContextCancel(t *testing.T, ctx context.Context, inReader *wakeableChunkReader, term sftpshell.RawTermHandle) {
	t.Helper()
	cols, rows, ok := term.Size()
	if !ok || cols != 132 || rows != 45 {
		t.Fatalf("term.Size() = (%d,%d,%v), 期望 (132,45,true)", cols, rows, ok)
	}
	var nilCtx context.Context
	var buf [16]byte
	if _, rErr := term.ReadContext(nilCtx, buf[:]); !errors.Is(rErr, ports.ErrNilContext) {
		t.Fatalf("ReadContext(nil ctx) = %v, 期望 ErrNilContext", rErr)
	}
	start := time.Now()
	tCtx, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
	defer cancel()
	if _, rErr := term.ReadContext(tCtx, buf[:]); !errors.Is(rErr, context.DeadlineExceeded) {
		t.Fatalf("ReadContext(timeout) = %v, 期望 DeadlineExceeded", rErr)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("ReadContext 超时取消耗时过长: %v", time.Since(start))
	}
	inReader.Push("pwd\r")
	n, rErr := term.ReadContext(ctx, buf[:])
	if rErr != nil || string(buf[:n]) != "pwd\r" {
		t.Fatalf("ReadContext(after timeout) = (%q, %v), 期望 (%q, nil)", string(buf[:n]), rErr, "pwd\r")
	}
}

type plainOnlyTerminalPort struct {
	interactive bool
	size        ports.TerminalSize
}

func (p *plainOnlyTerminalPort) IsInteractive() bool               { return p.interactive }
func (p *plainOnlyTerminalPort) Size() (ports.TerminalSize, error) { return p.size, nil }
func (p *plainOnlyTerminalPort) CanSuspendProcessGroup() (security.Verdict, error) {
	return security.VerdictDeny, ports.ErrUnsupported
}
func (p *plainOnlyTerminalPort) WrapCancelableStdin(_ context.Context, src io.Reader, fn func(io.Reader) error) error {
	return fn(src)
}
func (p *plainOnlyTerminalPort) WithRawTerminal(_ context.Context, fn func(ports.TerminalHandle) error) error {
	return fn(plainOnlyTerminalHandle{size: p.size})
}

type plainOnlyTerminalHandle struct {
	size ports.TerminalSize
}

func (plainOnlyTerminalHandle) Read([]byte) (int, error)                { return 0, io.EOF }
func (plainOnlyTerminalHandle) Write(p []byte) (int, error)             { return len(p), nil }
func (h plainOnlyTerminalHandle) Size() (ports.TerminalSize, error)     { return h.size, nil }
func (plainOnlyTerminalHandle) ResizeEvents() <-chan ports.TerminalSize { return nil }
func (plainOnlyTerminalHandle) Relay(context.Context, io.Writer, io.Reader, func(context.Context, ports.TerminalSize) error) error {
	return nil
}

func verifyPlainTerminalPortFallback(t *testing.T) {
	t.Helper()
	sz, err := ports.NewTerminalSize(90, 28)
	if err != nil {
		t.Fatalf("NewTerminalSize: %v", err)
	}
	inBuf := bytes.NewBufferString("hi")
	var outBuf bytes.Buffer
	adapter := newSFTPRawTerminalAdapter(&plainOnlyTerminalPort{interactive: true, size: sz}, inBuf, &outBuf)
	if !adapter.IsTTY() {
		t.Fatal("纯 ports.TerminalPort 回退 IsTTY 须为 true")
	}
	if cols, rows, ok := adapter.Size(); !ok || cols != 90 || rows != 28 {
		t.Fatalf("纯 ports.TerminalPort 回退 Size = (%d,%d,%v)", cols, rows, ok)
	}
	var buf [8]byte
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	err = adapter.WithRaw(context.Background(), func(term sftpshell.RawTermHandle) error {
		if _, rErr := term.ReadContext(canceledCtx, buf[:]); !errors.Is(rErr, context.Canceled) {
			t.Fatalf("非 ContextReader 已取消 readCtx = %v, 期望 context.Canceled", rErr)
		}
		n, rErr := term.ReadContext(context.Background(), buf[:])
		if rErr != nil || string(buf[:n]) != "hi" {
			t.Fatalf("非 ContextReader ReadContext = (%q, %v)", string(buf[:n]), rErr)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("plain fallback WithRaw: %v", err)
	}
}

type failWriteRootFS struct {
	failErr error
}

func (f *failWriteRootFS) EnsureRoot(pathalg.LocalDir, fs.FileMode) error {
	return f.failErr
}

func (f *failWriteRootFS) WithRoot(pathalg.LocalDir, func(root ports.RootHandle) error) error {
	return f.failErr
}

func TestSFTPHistoryStoreAdapter_AppendAndMergeConcurrencyAndPermissions(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	var zero sftpHistoryStoreAdapter
	if _, err := zero.AppendAndMerge(ctx, []string{"pwd"}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 AppendAndMerge = %v, 期望 ErrInvalidArgument", err)
	}
	missingRootRaw := filepath.Join(t.TempDir(), "nested-home")
	rootDir, err := pathalg.ParseLocalDir(missingRootRaw)
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	histDest, err := pathalg.ParseLocalRootedDest(".xops_sftp_history")
	if err != nil {
		t.Fatalf("ParseLocalRootedDest: %v", err)
	}
	hs, err := newSFTPHistoryStoreAdapter(osfs.NewScopedRootFS(), rootDir, histDest, 4)
	if err != nil {
		t.Fatalf("newSFTPHistoryStoreAdapter: %v", err)
	}
	var nilCtx context.Context
	if _, err := hs.AppendAndMerge(nilCtx, []string{"pwd"}); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx AppendAndMerge = %v, 期望 ErrNilContext", err)
	}

	got, err := hs.AppendAndMerge(ctx, []string{"pwd", " secret", "\tpriv", "ls\r\n-la", "   ", "cd /tmp", "pwd"})
	if err != nil {
		t.Fatalf("首次 AppendAndMerge: %v", err)
	}
	want1 := []string{"ls -la", "cd /tmp", "pwd"}
	if !slices.Equal(got, want1) {
		t.Fatalf("首次合并结果 = %v, 期望 %v", got, want1)
	}
	got, err = hs.AppendAndMerge(ctx, []string{"get a", "put b", "cd /tmp"})
	if err != nil {
		t.Fatalf("二次 AppendAndMerge: %v", err)
	}
	want2 := []string{"pwd", "get a", "put b", "cd /tmp"}
	if !slices.Equal(got, want2) {
		t.Fatalf("二次合并去重截断结果 = %v, 期望 %v", got, want2)
	}
	assertHistoryFilePerm0600(t, filepath.Join(missingRootRaw, ".xops_sftp_history"))
	verifyHistoryAppendFailPreservesDisk(t, ctx, hs, rootDir, histDest, want2)
	verifyConcurrentHistoryAppendAndMerge(t, ctx)
}

func assertHistoryFilePerm0600(t *testing.T, histPath string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	info, sErr := os.Stat(histPath)
	if sErr != nil {
		t.Fatalf("Stat history: %v", sErr)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("历史文件权限 = %o, 期望 0600", info.Mode().Perm())
	}
}

func verifyHistoryAppendFailPreservesDisk(
	t *testing.T,
	ctx context.Context,
	hs *sftpHistoryStoreAdapter,
	rootDir pathalg.LocalDir,
	histDest pathalg.LocalRootedDest,
	want []string,
) {
	t.Helper()
	errDiskFull := errors.New("simulated-disk-full")
	failHS, err := newSFTPHistoryStoreAdapter(&failWriteRootFS{failErr: errDiskFull}, rootDir, histDest, 4)
	if err != nil {
		t.Fatalf("newSFTPHistoryStoreAdapter(fail): %v", err)
	}
	if _, err := failHS.AppendAndMerge(ctx, []string{"should-stay-pending"}); !errors.Is(err, errDiskFull) {
		t.Fatalf("落盘失败应透出原错误: got=%v", err)
	}
	stillOnDisk, err := hs.Load(ctx)
	if err != nil || !slices.Equal(stillOnDisk, want) {
		t.Fatalf("落盘失败后磁盘历史须保持完好: got=%v err=%v want=%v", stillOnDisk, err, want)
	}
}

func verifyConcurrentHistoryAppendAndMerge(t *testing.T, ctx context.Context) {
	t.Helper()
	concDir, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	dest, err := pathalg.ParseLocalRootedDest("concurrent_history")
	if err != nil {
		t.Fatalf("ParseLocalRootedDest: %v", err)
	}
	const sessions = 6
	const perSession = 10

	runErr := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		for s := range sessions {
			sessionID := s
			if gErr := n.Go(func(c context.Context) error {
				return appendSessionHistoryBatch(c, concDir, dest, sessionID, perSession)
			}); gErr != nil {
				return gErr
			}
		}
		return nil
	})
	if runErr != nil {
		t.Fatalf("多会话并发 AppendAndMerge 失败: %v", runErr)
	}
	assertAllSessionHistoryPresent(t, ctx, concDir, dest, sessions, perSession)
}

func appendSessionHistoryBatch(ctx context.Context, dir pathalg.LocalDir, dest pathalg.LocalRootedDest, sessionID, count int) error {
	store, err := newSFTPHistoryStoreAdapter(osfs.NewScopedRootFS(), dir, dest, 200)
	if err != nil {
		return err
	}
	for i := range count {
		cmd := fmt.Sprintf("sess-%d-cmd-%02d", sessionID, i)
		if _, aErr := store.AppendAndMerge(ctx, []string{cmd}); aErr != nil {
			return aErr
		}
	}
	return nil
}

func assertAllSessionHistoryPresent(t *testing.T, ctx context.Context, dir pathalg.LocalDir, dest pathalg.LocalRootedDest, sessions, perSession int) {
	t.Helper()
	reader, err := newSFTPHistoryStoreAdapter(osfs.NewScopedRootFS(), dir, dest, 200)
	if err != nil {
		t.Fatalf("newSFTPHistoryStoreAdapter(reader): %v", err)
	}
	all, err := reader.Load(ctx)
	if err != nil {
		t.Fatalf("Load(concurrent): %v", err)
	}
	if len(all) != sessions*perSession {
		t.Fatalf("并发合并后历史条数 = %d, 期望 %d (存在覆盖丢记录)", len(all), sessions*perSession)
	}
	for s := range sessions {
		for i := range perSession {
			want := fmt.Sprintf("sess-%d-cmd-%02d", s, i)
			if !slices.Contains(all, want) {
				t.Fatalf("并发合并丢失记录 %q", want)
			}
		}
	}
}

type innerNotFoundRootFS struct {
	ensureCalls int
	withCalls   int
}

func (f *innerNotFoundRootFS) EnsureRoot(pathalg.LocalDir, fs.FileMode) error {
	f.ensureCalls++
	return nil
}

func (f *innerNotFoundRootFS) WithRoot(_ pathalg.LocalDir, fn func(root ports.RootHandle) error) error {
	f.withCalls++
	_ = fn
	return fn(notFoundRootHandle{})
}

type notFoundRootHandle struct{ ports.RootHandle }

func (notFoundRootHandle) WithLockedFile(context.Context, pathalg.LocalRootedDest, ports.LockMode, bool, fs.FileMode, func(ports.LockedFile) error) error {
	return ports.ErrNotFound
}

func TestSFTPHistoryStoreAdapter_UnifiedSanitizeDedupOrderAndLockNotFound(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rawDir := t.TempDir()
	rootDir, err := pathalg.ParseLocalDir(rawDir)
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	dest, err := pathalg.ParseLocalRootedDest("sftp_history")
	if err != nil {
		t.Fatalf("ParseLocalRootedDest: %v", err)
	}

	diskPayload := "cmd1\n" +
		"ls \t\n" +
		"cmd2\x1b[31m\xc2\x9b2J\u202e\xff\n" +
		"   \n" +
		" secret_tail\n" +
		"\x1b]0;only-ansi\x07\n"
	if wErr := os.WriteFile(filepath.Join(rawDir, "sftp_history"), []byte(diskPayload), 0o600); wErr != nil {
		t.Fatalf("WriteFile: %v", wErr)
	}

	hs, err := newSFTPHistoryStoreAdapter(osfs.NewScopedRootFS(), rootDir, dest, 3)
	if err != nil {
		t.Fatalf("newSFTPHistoryStoreAdapter: %v", err)
	}

	loaded, err := hs.Load(ctx)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	wantLoaded := []string{"cmd1", "ls", "cmd2"}
	if !slices.Equal(loaded, wantLoaded) {
		t.Fatalf("Load 清洗/截断次序异常 = %#v, 期望 %#v", loaded, wantLoaded)
	}

	merged, err := hs.AppendAndMerge(ctx, []string{"ls", "ls\n-la"})
	if err != nil {
		t.Fatalf("AppendAndMerge: %v", err)
	}
	wantMerged := []string{"cmd2", "ls", "ls -la"}
	if !slices.Equal(merged, wantMerged) {
		t.Fatalf("AppendAndMerge 去重/换行折叠异常 = %#v, 期望 %#v", merged, wantMerged)
	}

	spyFS := &innerNotFoundRootFS{}
	spyStore, err := newSFTPHistoryStoreAdapter(spyFS, rootDir, dest, 10)
	if err != nil {
		t.Fatalf("newSFTPHistoryStoreAdapter(spy): %v", err)
	}
	if _, aErr := spyStore.AppendAndMerge(ctx, []string{"pwd"}); !errors.Is(aErr, ports.ErrNotFound) {
		t.Fatalf("期望透出内部 ErrNotFound，实际=%v", aErr)
	}
	if spyFS.ensureCalls != 0 || spyFS.withCalls != 1 {
		t.Fatalf("回调内部 ErrNotFound 误触 EnsureRoot: ensureCalls=%d withCalls=%d", spyFS.ensureCalls, spyFS.withCalls)
	}
}
