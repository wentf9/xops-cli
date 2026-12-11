package sftpshell_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type asyncShellRawTerminal struct {
	mu    sync.Mutex
	inCh  chan []byte
	outCh chan struct{}
	out   bytes.Buffer
}

func newAsyncShellRawTerminal() *asyncShellRawTerminal {
	return &asyncShellRawTerminal{
		inCh:  make(chan []byte, 32),
		outCh: make(chan struct{}, 1),
	}
}

func (t *asyncShellRawTerminal) IsTTY() bool { return true }
func (t *asyncShellRawTerminal) feed(s string) {
	t.inCh <- []byte(s)
}

func (t *asyncShellRawTerminal) outputString() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.out.String()
}

func (t *asyncShellRawTerminal) waitOutputContains(tb *testing.T, sub string) {
	tb.Helper()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	for {
		if strings.Contains(t.outputString(), sub) {
			return
		}
		select {
		case <-t.outCh:
		case <-timer.C:
			tb.Fatalf("等待终端输出包含 %q 超时，实际=%q", sub, t.outputString())
		}
	}
}

//xops:syncclosure
//xops:borrowed
func (t *asyncShellRawTerminal) WithRaw(_ context.Context, fn func(term sftpshell.RawTermHandle) error) error {
	return fn(&asyncShellRawHandle{parent: t})
}

type asyncShellRawHandle struct {
	parent *asyncShellRawTerminal
}

func (h *asyncShellRawHandle) ReadContext(ctx context.Context, p []byte) (int, error) {
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case chunk, ok := <-h.parent.inCh:
		if !ok {
			return 0, io.EOF
		}
		return copy(p, chunk), nil
	}
}

func (h *asyncShellRawHandle) Write(p []byte) (int, error) {
	h.parent.mu.Lock()
	n, err := h.parent.out.Write(p)
	h.parent.mu.Unlock()
	select {
	case h.parent.outCh <- struct{}{}:
	default:
	}
	return n, err
}

func (h *asyncShellRawHandle) Size() (int, int, bool)        { return 80, 24, true }
func (h *asyncShellRawHandle) ResizeEvents() <-chan struct{} { return nil }

type slowRaceLocalFS struct {
	mu          sync.Mutex
	dirs        map[string][]sftpshell.LocalDirEntry
	slowDir     string
	slowEntered chan struct{}
	releaseSlow chan struct{}
	slowOnce    sync.Once
}

func (f *slowRaceLocalFS) ReadDir(_ context.Context, dir pathalg.LocalDir) ([]sftpshell.LocalDirEntry, error) {
	if dir.String() == f.slowDir {
		f.slowOnce.Do(func() { close(f.slowEntered) })
		<-f.releaseSlow
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dirs[dir.String()], nil
}

func (f *slowRaceLocalFS) IsDir(_ context.Context, dir pathalg.LocalDir) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.dirs[dir.String()]
	return ok, nil
}

func (f *slowRaceLocalFS) ReadDirInRoot(_ context.Context, root pathalg.LocalDir, rel algebraic.Option[pathalg.LocalRootedDest]) ([]sftpshell.LocalDirEntry, error) {
	p := joinFakeRoot(root, rel)
	if p == f.slowDir {
		f.slowOnce.Do(func() { close(f.slowEntered) })
		<-f.releaseSlow
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dirs[p], nil
}

func (f *slowRaceLocalFS) StatInRoot(_ context.Context, root pathalg.LocalDir, rel algebraic.Option[pathalg.LocalRootedDest]) (sftpshell.LocalDirEntry, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := joinFakeRoot(root, rel)
	if _, ok := f.dirs[p]; ok {
		return sftpshell.LocalDirEntry{Name: path.Base(p), IsDir: true, Mode: fs.ModeDir | 0o755}, true, nil
	}
	parent := path.Dir(p)
	base := path.Base(p)
	for _, e := range f.dirs[parent] {
		if e.Name == base {
			return e, true, nil
		}
	}
	return sftpshell.LocalDirEntry{}, false, nil
}

func (f *slowRaceLocalFS) Stat(_ context.Context, target pathalg.LocalDir) (sftpshell.LocalDirEntry, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := target.String()
	if _, ok := f.dirs[p]; ok {
		return sftpshell.LocalDirEntry{Name: path.Base(p), IsDir: true, Mode: fs.ModeDir | 0o755}, true, nil
	}
	parent := path.Dir(p)
	base := path.Base(p)
	for _, e := range f.dirs[parent] {
		if e.Name == base {
			return e, true, nil
		}
	}
	return sftpshell.LocalDirEntry{}, false, nil
}

func (f *slowRaceLocalFS) Lstat(ctx context.Context, target pathalg.LocalDir) (sftpshell.LocalDirEntry, bool, error) {
	return f.Stat(ctx, target)
}

func TestSFTPShell_ConcurrentTabCompleteAndCDLCDNoRaceNoCachePoison(t *testing.T) {
	defer goleak.VerifyNone(t)

	sess := newFakeSessionBackend()
	oldEntered := make(chan struct{})
	releaseOld := make(chan struct{})
	var oldOnce sync.Once
	sess.onList = func(_ context.Context, p pathalg.RemotePath) error {
		if p.String() == "/old" {
			oldOnce.Do(func() { close(oldEntered) })
			<-releaseOld
		}
		return nil
	}
	seedRemoteDir(sess, "/old")
	seedRemoteRegular(sess, "/old/old_only.txt", "old", 101)
	seedRemoteDir(sess, "/new")
	seedRemoteRegular(sess, "/new/new_only.txt", "new", 102)

	rootLocal, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	subLocal, err := pathalg.ParseLocalDir(rootLocal.String() + "/sub")
	if err != nil {
		t.Fatalf("ParseLocalDir(sub): %v", err)
	}
	localFS := &slowRaceLocalFS{
		slowDir:     rootLocal.String(),
		slowEntered: make(chan struct{}),
		releaseSlow: make(chan struct{}),
		dirs: map[string][]sftpshell.LocalDirEntry{
			rootLocal.String(): {{Name: "sub", IsDir: true}, {Name: "local_old.bin"}},
			subLocal.String():  {{Name: "local_new.bin"}},
		},
	}

	initRemote, _ := pathalg.ParseRemotePath("/old")
	rawTerm := newAsyncShellRawTerminal()
	var stdout, stderr bytes.Buffer
	shellDone := make(chan error, 1)

	runErr := conc.RunScoped(context.Background(), func(ctx context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(gCtx context.Context) error {
			shellDone <- sftpshell.Run(gCtx, sftpshell.Config{
				Session:          sess,
				Stdin:            strings.NewReader(""),
				Stdout:           &stdout,
				Stderr:           &stderr,
				RawTerminal:      rawTerm,
				InitialRemoteDir: algebraic.Some(initRemote),
				InitialLocalDir:  algebraic.Some(rootLocal),
				LocalFS:          localFS,
				ScopedLocalOnly:  true,
			})
			return nil
		}); gErr != nil {
			return gErr
		}

		rawTerm.waitOutputContains(t, "sftp:/old> ")
		rawTerm.feed("cat \t")
		<-oldEntered
		rawTerm.feed("\x15cd /new\r")
		rawTerm.waitOutputContains(t, "sftp:/new> ")
		close(releaseOld)
		rawTerm.feed("cat \t\r")
		rawTerm.waitOutputContains(t, "cat new_only.txt \r\n")

		rawTerm.feed("lls \t")
		<-localFS.slowEntered
		rawTerm.feed("\x15lcd sub\r")
		close(localFS.releaseSlow)
		rawTerm.feed("lls \t\rquit\r")
		return <-shellDone
	})
	if runErr != nil {
		t.Fatalf("并发 Tab+cd/lcd 测试失败: %v stderr=%q", runErr, stderr.String())
	}
	if strings.Contains(stdout.String(), "old") || !strings.Contains(stdout.String(), "new") {
		t.Fatalf("新目录补全疑遭旧目录缓存投毒: stdout=%q out=%q", stdout.String(), rawTerm.outputString())
	}
	if !strings.Contains(rawTerm.outputString(), "lls local_new.bin \r\n") {
		t.Fatalf("lcd sub 后本机补全未命中 local_new.bin: out=%q", rawTerm.outputString())
	}
}

type blockingHistoryStore struct {
	entered chan struct{}
	once    sync.Once
}

func (b *blockingHistoryStore) Load(ctx context.Context) ([]string, error) {
	b.once.Do(func() { close(b.entered) })
	<-ctx.Done()
	return nil, ctx.Err()
}

func (b *blockingHistoryStore) AppendAndMerge(context.Context, []string) ([]string, error) {
	return nil, nil
}

func TestSFTPShell_InterruptChCancelsInitSessionAndLoadHistory(t *testing.T) {
	defer goleak.VerifyNone(t)

	t.Run("open_session", func(t *testing.T) { assertInitCanceledByInterrupt(t, false, false) })
	t.Run("realpath_remote", func(t *testing.T) { assertInitCanceledByInterrupt(t, true, false) })
	t.Run("load_history", func(t *testing.T) { assertInitCanceledByInterrupt(t, false, true) })
}

func assertInitCanceledByInterrupt(t *testing.T, blockRealPath, blockHistory bool) {
	t.Helper()
	defer goleak.VerifyNone(t)

	intCh := make(chan struct{}, 1)
	entered := make(chan struct{})
	var enterOnce sync.Once
	var histStore sftpshell.HistoryStore
	var opener sftpshell.SessionOpener

	switch {
	case blockHistory:
		base := newFakeSessionBackend()
		seedRemoteDir(base, "/work")
		opener = staticOpener(base)
		histStore = &blockingHistoryStore{entered: entered}
	case blockRealPath:
		base := newFakeSessionBackend()
		base.onRealPath = func(ctx context.Context, _ pathalg.RemotePath) (pathalg.RemotePath, error) {
			enterOnce.Do(func() { close(entered) })
			<-ctx.Done()
			return algebraic.Zero[pathalg.RemotePath](), ctx.Err()
		}
		opener = staticOpener(base)
	default:
		opener = func(ctx context.Context, _ engine.OpenSFTPSessionRequest) (sftpshell.SessionBackend, error) {
			enterOnce.Do(func() { close(entered) })
			<-ctx.Done()
			return nil, ctx.Err()
		}
	}

	rawTerm := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("quit\r")}
	var stdout, stderr bytes.Buffer
	var sentAt atomic.Int64
	var runErr error

	scopeErr := conc.RunScoped(context.Background(), func(ctx context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			<-entered
			sentAt.Store(time.Now().UnixNano())
			intCh <- struct{}{}
			return nil
		}); gErr != nil {
			return gErr
		}
		runErr = sftpshell.Run(ctx, sftpshell.Config{
			OpenSession:  opener,
			TargetSpec:   "unreachable-host",
			Stdin:        strings.NewReader(""),
			Stdout:       &stdout,
			Stderr:       &stderr,
			RawTerminal:  rawTerm,
			HistoryStore: histStore,
			InterruptCh:  intCh,
		})
		return nil
	})
	if scopeErr != nil {
		t.Fatalf("RunScoped 失败: %v", scopeErr)
	}
	if !errors.Is(runErr, sftpshell.ErrCommandCanceled) {
		t.Fatalf("期望 ErrCommandCanceled，实际=%v", runErr)
	}
	if elapsed := time.Since(time.Unix(0, sentAt.Load())); elapsed > 500*time.Millisecond {
		t.Fatalf("Ctrl+C 取消初始化耗时过长: %v", elapsed)
	}
}

func TestSFTPShell_StyleAndStdoutStderrTTYWiring(t *testing.T) {
	defer goleak.VerifyNone(t)

	colorSt := termstyle.NewStyler(termstyle.ProfileANSI16)
	cases := []struct {
		name        string
		stdoutIsTTY bool
		stderrIsTTY bool
		stdoutStyle termstyle.Styler
		stderrStyle termstyle.Styler
		wantReverse bool
	}{
		{name: "zero_value_fail_closed", stdoutIsTTY: true, wantReverse: false},
		{name: "stdout_tty_enables_reverse", stdoutIsTTY: true, stdoutStyle: colorSt, wantReverse: true},
		{name: "piped_stdout_stderr_tty_uses_stderr_style", stdoutIsTTY: false, stderrIsTTY: true, stdoutStyle: termstyle.Disabled(), stderrStyle: colorSt, wantReverse: true},
		{name: "piped_stdout_stderr_tty_disabled_stderr", stdoutIsTTY: false, stderrIsTTY: true, stdoutStyle: colorSt, stderrStyle: termstyle.Disabled(), wantReverse: false},
	}

	initRemote, _ := pathalg.ParseRemotePath("/work")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sess := newFakeSessionBackend()
			seedRemoteDir(sess, "/work")
			seedRemoteRegular(sess, "/work/alpha.txt", "a", 201)
			seedRemoteRegular(sess, "/work/apple.txt", "b", 202)

			rawTerm := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("ls a\t\r\rquit\r")}
			var stdout, stderr bytes.Buffer
			err := sftpshell.Run(context.Background(), sftpshell.Config{
				Session:          sess,
				Stdin:            strings.NewReader(""),
				Stdout:           &stdout,
				Stderr:           &stderr,
				RawTerminal:      rawTerm,
				StdoutIsTTY:      tc.stdoutIsTTY,
				StderrIsTTY:      tc.stderrIsTTY,
				StdoutStyle:      tc.stdoutStyle,
				StderrStyle:      tc.stderrStyle,
				InitialRemoteDir: algebraic.Some(initRemote),
			})
			if err != nil {
				t.Fatalf("Shell.Run 失败: %v", err)
			}
			hasRev := strings.Contains(rawTerm.out.String(), "\x1b[7m")
			if hasRev != tc.wantReverse {
				t.Fatalf("反色序列 \\x1b[7m 存在性=%v, want=%v (out=%q)", hasRev, tc.wantReverse, rawTerm.out.String())
			}
		})
	}
}

func seedRemoteDir(sess *fakeSessionBackend, dir string) {
	sess.objs[dir] = &fakeRemoteObj{
		fileType: engine.RemoteFileDir,
		mode:     fs.ModeDir | 0o755,
		mtime:    time.Now().UTC(),
		ino:      9000,
	}
}

func seedRemoteRegular(sess *fakeSessionBackend, fullPath, content string, ino uint64) {
	sess.objs[fullPath] = &fakeRemoteObj{
		fileType: engine.RemoteFileRegular,
		data:     []byte(content),
		mode:     0o644,
		mtime:    time.Now().UTC(),
		ino:      ino,
	}
}

func TestSFTPShell_TabCompletionReusesPersistentSessionAndRecoversOnError(t *testing.T) {
	defer goleak.VerifyNone(t)

	initRemote, _ := pathalg.ParseRemotePath("/work")
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})

	assertSFTPShellPersistentSessionTabCompletion(t, initRemote, sudoPol)
	assertSFTPShellTabCompletionFailureRecovers(t, initRemote, engine.ErrAuthFailed)
	assertSFTPShellTabCompletionFailureRecovers(t, initRemote, engine.ErrVaultLocked)
}

func assertSFTPShellPersistentSessionTabCompletion(t *testing.T, initRemote pathalg.RemotePath, sudoPol inventory.PrivilegePolicy) {
	t.Helper()
	sess := newFakeSessionBackend()
	seedRemoteDir(sess, "/work")
	seedRemoteRegular(sess, "/work/alpha.txt", "hello-alpha", 9001)

	var openCalls, listCalls atomic.Int32
	var openedReq engine.OpenSFTPSessionRequest
	rawTerm := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("cat al\t\rshell\rexec id\rquit\r")}
	sess.inRawCheck = func(op string) {
		if op == "ls" {
			listCalls.Add(1)
			return
		}
		if rawTerm.inRaw.Load() {
			t.Errorf("引擎命令调用 %q 绝不可在 RawTerminal.WithRaw 内部执行", op)
		}
	}

	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		OpenSession: func(_ context.Context, req engine.OpenSFTPSessionRequest) (sftpshell.SessionBackend, error) {
			openCalls.Add(1)
			openedReq = req
			return sess, nil
		},
		TargetSpec:       "web-1",
		CLIOptions:       option.UnsetOptionLayer().WithPort(2222),
		Privilege:        engine.TransferPrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptMode: engine.PrivilegePromptForce},
		Stdin:            strings.NewReader(""),
		Stdout:           &stdout,
		Stderr:           &stderr,
		RawTerminal:      rawTerm,
		InitialRemoteDir: algebraic.Some(initRemote),
	})
	if err != nil {
		t.Fatalf("常驻会话 Tab 补全交互运行失败: %v (stderr=%q)", err, stderr.String())
	}
	if openCalls.Load() != 1 || sess.closeCalls.Load() != 1 || listCalls.Load() != 1 {
		t.Fatalf("期望 open=1 close=1 ls=1，实际 open=%d close=%d ls=%d", openCalls.Load(), sess.closeCalls.Load(), listCalls.Load())
	}
	if !openedReq.ExplicitCLI || openedReq.TargetSpec != "web-1" || openedReq.CLIOptions.Port().OrElse(0) != 2222 || openedReq.CLIOptions.BatchMode().IsSome() {
		t.Fatalf("OpenSFTPSessionRequest 透传异常: %+v", openedReq)
	}
	if openedReq.Privilege.PromptMode != engine.PrivilegePromptForce {
		t.Fatalf("OpenSFTPSessionRequest 未保留 PromptMode=Force: %+v", openedReq.Privilege)
	}
	if !strings.Contains(stdout.String(), "hello-alpha") || len(sess.shellReqs) != 1 || len(sess.execReqs) != 1 {
		t.Fatalf("Tab 补全与后续 shell/exec 异常: stdout=%q shells=%d execs=%d", stdout.String(), len(sess.shellReqs), len(sess.execReqs))
	}
	if rawTerm.enterCount.Load() != rawTerm.exitCount.Load() || rawTerm.inRaw.Load() {
		t.Fatalf("WithRaw 进出计数不平衡: enter=%d exit=%d inRaw=%v", rawTerm.enterCount.Load(), rawTerm.exitCount.Load(), rawTerm.inRaw.Load())
	}
}

func assertSFTPShellTabCompletionFailureRecovers(t *testing.T, initRemote pathalg.RemotePath, injectedErr error) {
	t.Helper()
	sess := newFakeSessionBackend()
	seedRemoteDir(sess, "/work")
	sess.onList = func(context.Context, pathalg.RemotePath) error { return injectedErr }
	rawTerm := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("cat au\t\x15pwd\rquit\r")}
	var stdout, stderr bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:          sess,
		Stdin:            strings.NewReader(""),
		Stdout:           &stdout,
		Stderr:           &stderr,
		RawTerminal:      rawTerm,
		InitialRemoteDir: algebraic.Some(initRemote),
	}); err != nil {
		t.Fatalf("Tab 补全遇 %v 应优雅降级继续会话，实际 err=%v", injectedErr, err)
	}
	if !strings.Contains(stdout.String(), "/work") {
		t.Fatalf("Tab 补全降级后后续 pwd 应正常输出 /work，实际 stdout=%q", stdout.String())
	}
	if rawTerm.enterCount.Load() != rawTerm.exitCount.Load() || rawTerm.inRaw.Load() {
		t.Fatalf("Tab 补全降级后 WithRaw 计数不平衡: enter=%d exit=%d inRaw=%v", rawTerm.enterCount.Load(), rawTerm.exitCount.Load(), rawTerm.inRaw.Load())
	}
}

func TestSFTPShell_ProgressBarStrictStderrIsTTYAndLMkdirPAndConfirmNoSteal(t *testing.T) {
	defer goleak.VerifyNone(t)

	sess := newFakeSessionBackend()
	seedRemoteDir(sess, "/work")
	seedRemoteRegular(sess, "/work/exist.txt", "old-data", 9003)
	seedRemoteRegular(sess, "/work/src.txt", "new-data", 9004)
	localRoot, _ := pathalg.ParseLocalDir(t.TempDir())
	initRemote, _ := pathalg.ParseRemotePath("/work")

	rawTerm := &fakeRawTerminal{
		tty: true,
		in:  bytes.NewBufferString("lmkdir -p sub/dir\rcp src.txt exist.txt\ry\rget src.txt out.txt\rquit\r"),
	}
	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:          sess,
		Stdin:            strings.NewReader(""),
		Stdout:           &stdout,
		Stderr:           &stderr,
		RawTerminal:      rawTerm,
		StderrIsTTY:      false,
		ShowProgress:     true,
		InitialRemoteDir: algebraic.Some(initRemote),
		InitialLocalDir:  algebraic.Some(localRoot),
	})
	if err != nil {
		t.Fatalf("Shell.Run 失败: %v (stderr=%q)", err, stderr.String())
	}
	if strings.Contains(stderr.String(), "\x1b[") || strings.Contains(stderr.String(), "\r") {
		t.Fatalf("StderrIsTTY=false 时 stderr 绝不可包含 ANSI/CR 进度控制序列: %q", stderr.String())
	}
	if len(sess.localFsOps) != 1 || sess.localFsOps[0].Kind != engine.LocalFsOpMkdir {
		t.Fatalf("lmkdir -p 应成功派发 LocalFsOpMkdir，实际 ops=%+v", sess.localFsOps)
	}
	if len(sess.copyReqs) != 1 {
		t.Fatalf("确认 y 后应执行 cp 覆盖，实际 copyReqs=%d", len(sess.copyReqs))
	}
	if !strings.Contains(stdout.String(), "downloaded") {
		t.Fatalf("ReadConfirm 后紧随的 get 命令不应丢字，实际 stdout=%q", stdout.String())
	}
}

func TestSFTPShell_CumulativeGlobLimitAcrossMultiArgs(t *testing.T) {
	defer goleak.VerifyNone(t)

	sess := newFakeSessionBackend()
	seedRemoteDir(sess, "/work")
	for i := range 600 {
		seedRemoteRegular(sess, fmt.Sprintf("/work/a-%03d.log", i), "a", uint64(10000+i))
		seedRemoteRegular(sess, fmt.Sprintf("/work/b-%03d.log", i), "b", uint64(20000+i))
	}
	initRemote, _ := pathalg.ParseRemotePath("/work")

	for _, cmdLine := range []string{
		"glob a-*.log b-*.log\n",
		"rm -f a-*.log b-*.log\n",
		"cp a-*.log b-*.log /work/dst\n",
	} {
		var stdout, stderr bytes.Buffer
		err := sftpshell.Run(context.Background(), sftpshell.Config{
			Session:          sess,
			Stdin:            strings.NewReader(cmdLine),
			Stdout:           &stdout,
			Stderr:           &stderr,
			BatchStopOnError: true,
			InitialRemoteDir: algebraic.Some(initRemote),
		})
		if !errors.Is(err, sftpshell.ErrSyntax) {
			t.Fatalf("命令 %q 超出累计 1000 上限期望 ErrSyntax，实际 err=%v", strings.TrimSpace(cmdLine), err)
		}
		if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeySFTPGlobLimitExceeded {
			t.Fatalf("命令 %q 错误键期望 KeySFTPGlobLimitExceeded，实际 ok=%v id=%q err=%v", strings.TrimSpace(cmdLine), ok, id, err)
		}
	}
}
