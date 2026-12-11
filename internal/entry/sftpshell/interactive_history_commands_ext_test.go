package sftpshell_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type fakeRawTerminal struct {
	tty        bool
	cols       int
	rows       int
	in         *bytes.Buffer
	out        bytes.Buffer
	inRaw      atomic.Bool
	enterCount atomic.Int32
	exitCount  atomic.Int32
}

func (t *fakeRawTerminal) IsTTY() bool { return t.tty }

func (t *fakeRawTerminal) Size() (int, int, bool) {
	if t.cols > 0 {
		rows := t.rows
		if rows <= 0 {
			rows = 24
		}
		return t.cols, rows, true
	}
	return 80, 24, true
}

//xops:syncclosure
//xops:borrowed
func (t *fakeRawTerminal) WithRaw(_ context.Context, fn func(term sftpshell.RawTermHandle) error) error {
	t.inRaw.Store(true)
	t.enterCount.Add(1)
	defer func() {
		t.inRaw.Store(false)
		t.exitCount.Add(1)
	}()
	return fn(&fakeRawHandle{parent: t, in: t.in, out: &t.out})
}

type fakeRawHandle struct {
	parent *fakeRawTerminal
	in     *bytes.Buffer
	out    *bytes.Buffer
}

func (h *fakeRawHandle) ReadContext(ctx context.Context, p []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return h.in.Read(p)
}
func (h *fakeRawHandle) Write(p []byte) (int, error)   { return h.out.Write(p) }
func (h *fakeRawHandle) Size() (int, int, bool)        { return h.parent.Size() }
func (h *fakeRawHandle) ResizeEvents() <-chan struct{} { return nil }

type memHistoryStore struct {
	mu          sync.Mutex
	disk        []string
	loadCalls   int
	appendCalls int
}

func (m *memHistoryStore) Load(_ context.Context) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loadCalls++
	return slices.Clone(m.disk), nil
}

func (m *memHistoryStore) AppendAndMerge(_ context.Context, pending []string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.appendCalls++
	for _, line := range pending {
		if idx := slices.Index(m.disk, line); idx >= 0 {
			m.disk = slices.Delete(m.disk, idx, idx+1)
		}
		m.disk = append(m.disk, line)
	}
	return slices.Clone(m.disk), nil
}

func TestShell_InteractivePerLineWithRawExitSanitizedPromptAndHistory(t *testing.T) {
	defer goleak.VerifyNone(t)

	sess := newFakeSessionBackend()
	sess.objs["/home/alice/evil_link"] = &fakeRemoteObj{
		fileType: engine.RemoteFileSymlink,
		linkTo:   "/tmp/\x1b[31m\u202eevil.sh",
		mode:     fs.ModeSymlink | 0o777,
		mtime:    time.Now().UTC(),
		ino:      501,
	}
	initLocal, _ := pathalg.ParseLocalDir("/work")
	localFS := &fakeLocalFS{
		dirs: map[string][]sftpshell.LocalDirEntry{
			"/work": {{Name: "bad\x1b[2J\u202ename.txt", Size: 5, Mode: 0o644}},
		},
	}

	rawTerm := &fakeRawTerminal{
		tty: true,
		in: bytes.NewBufferString(
			"cd sub\r" +
				"readlink ../evil_link\r" +
				"lls\r" +
				" secret_ignored\r" +
				"\x12pwd\r\r" +
				"shell\r" +
				"quit\r",
		),
	}
	sess.inRawCheck = func(op string) {
		if rawTerm.inRaw.Load() {
			t.Errorf("命令 %q 派发期间仍处于 WithRaw 原始终端态，违反单行退场不变量", op)
		}
	}

	histStore := &memHistoryStore{disk: []string{"pwd", "ll"}}
	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:         sess,
		Stdin:           strings.NewReader(""),
		Stdout:          &stdout,
		Stderr:          &stderr,
		RawTerminal:     rawTerm,
		HistoryStore:    histStore,
		InitialLocalDir: algebraic.Some(initLocal),
		LocalFS:         localFS,
	})
	if err != nil {
		t.Fatalf("交互模式 Run 失败: %v\nstderr=%s", err, stderr.String())
	}
	assertInteractiveSessionOutput(t, rawTerm, stdout.String(), histStore)
	assertSanitizedCustomPrompt(t, sess)
	assertNoHistorySkipsStore(t, sess)
}

func assertInteractiveSessionOutput(t *testing.T, rawTerm *fakeRawTerminal, stdout string, histStore *memHistoryStore) {
	t.Helper()
	if rawTerm.enterCount.Load() != rawTerm.exitCount.Load() || rawTerm.enterCount.Load() < 6 {
		t.Fatalf("WithRaw 进出不平衡或未按单行切换: enter=%d exit=%d", rawTerm.enterCount.Load(), rawTerm.exitCount.Load())
	}
	if !strings.Contains(rawTerm.out.String(), "sftp:/home/alice> ") || !strings.Contains(rawTerm.out.String(), "sftp:/home/alice/sub> ") {
		t.Fatalf("动态提示符未随 cd sub 更新: %q", rawTerm.out.String())
	}
	if strings.Contains(stdout, "\x1b[") || strings.Contains(stdout, "\u202e") {
		t.Fatalf("stdout 泄漏未清洗 ANSI/Bidi 序列: %q", stdout)
	}
	if !strings.Contains(stdout, "/tmp/evil.sh") || !strings.Contains(stdout, "badname.txt") {
		t.Fatalf("stdout 缺少清洗后的目标路径与本地文件名: %q", stdout)
	}
	if histStore.loadCalls != 1 || histStore.appendCalls != 6 {
		t.Fatalf("历史加载/合并次数异常: load=%d append=%d", histStore.loadCalls, histStore.appendCalls)
	}
	if slices.Contains(histStore.disk, " secret_ignored") || !slices.Contains(histStore.disk, "cd sub") || !slices.Contains(histStore.disk, "quit") {
		t.Fatalf("持久化历史内容异常: %v", histStore.disk)
	}
}

func assertSanitizedCustomPrompt(t *testing.T, sess *fakeSessionBackend) {
	t.Helper()
	rawTermP := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("quit\r")}
	var stdout, stderr bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:     sess,
		Prompt:      "sftp:\x1b[31m\u202epwn> ",
		Stdin:       strings.NewReader(""),
		Stdout:      &stdout,
		Stderr:      &stderr,
		RawTerminal: rawTermP,
	}); err != nil {
		t.Fatalf("Prompt 清洗 Run 失败: %v", err)
	}
	if strings.Contains(rawTermP.out.String(), "\x1b[31m") || strings.Contains(rawTermP.out.String(), "\u202e") || !strings.Contains(rawTermP.out.String(), "sftp:pwn> ") {
		t.Fatalf("自定义 Prompt 未清洗干净: %q", rawTermP.out.String())
	}
}

func assertNoHistorySkipsStore(t *testing.T, sess *fakeSessionBackend) {
	t.Helper()
	histStore2 := &memHistoryStore{disk: []string{"pwd"}}
	rawTerm2 := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("pwd\rquit\r")}
	var stdout, stderr bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:      sess,
		Stdin:        strings.NewReader(""),
		Stdout:       &stdout,
		Stderr:       &stderr,
		RawTerminal:  rawTerm2,
		HistoryStore: histStore2,
		NoHistory:    true,
	}); err != nil {
		t.Fatalf("NoHistory Run 失败: %v", err)
	}
	if histStore2.loadCalls != 0 || histStore2.appendCalls != 0 {
		t.Fatalf("NoHistory=true 不得触碰 HistoryStore: load=%d append=%d", histStore2.loadCalls, histStore2.appendCalls)
	}
}

func TestShell_ExtendedCommandsGlobCPLLMutateAndSessionOpenPrivilege(t *testing.T) {
	defer goleak.VerifyNone(t)

	sess := newFakeSessionBackend()
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	sess.objs["/home/alice/a.log"] = &fakeRemoteObj{fileType: engine.RemoteFileRegular, data: []byte("log-a"), mode: 0o644, mtime: now, ino: 201}
	sess.objs["/home/alice/b.log"] = &fakeRemoteObj{fileType: engine.RemoteFileRegular, data: []byte("log-b"), mode: 0o644, mtime: now, ino: 202}
	sess.objs["/home/alice/dst"] = &fakeRemoteObj{fileType: engine.RemoteFileDir, mode: fs.ModeDir | 0o755, mtime: now, ino: 203}

	initLocal, _ := pathalg.ParseLocalDir("/work")
	localFS := &fakeLocalFS{
		dirs: map[string][]sftpshell.LocalDirEntry{
			"/work": {
				{Name: "u1.bin", Size: 4, Mode: 0o644},
				{Name: "u2.bin", Size: 4, Mode: 0o644},
				{Name: "sublocal", IsDir: true, Mode: fs.ModeDir | 0o750},
			},
			"/work/sublocal": {},
		},
	}

	sudoPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo, NonInteractive: true})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy: %v", err)
	}
	sftpSrv, _ := pathalg.ParseAbsRemotePath("/usr/libexec/sftp-server")

	var openedReq engine.OpenSFTPSessionRequest
	var openCount atomic.Int32
	opener := func(_ context.Context, req engine.OpenSFTPSessionRequest) (sftpshell.SessionBackend, error) {
		openCount.Add(1)
		openedReq = req
		return sess, nil
	}

	script := strings.Join([]string{
		"glob *.log",
		"ll",
		"ls -1 *.log",
		"cp -p a.log a_copy.log",
		"cp -f *.log dst",
		"get *.log",
		"put *.bin dst",
		"rm -f *.log",
		"lmkdir -m 0750 sublocal",
		"lcp -r -f u1.bin u1_copy.bin",
		"lmv -f u1_copy.bin u1_moved.bin",
		"lrm -r -f sublocal",
		"!echo hi-local",
		"lexec ls -la",
		"shell",
		"exec id -u",
		"quit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	err = sftpshell.Run(context.Background(), sftpshell.Config{
		OpenSession:     opener,
		TargetSpec:      "alice@example.com",
		Privilege:       engine.TransferPrivilegeOptions{Policy: algebraic.Some(sudoPol)},
		SFTPServerPath:  algebraic.Some(sftpSrv),
		Stdin:           strings.NewReader(script),
		Stdout:          &stdout,
		Stderr:          &stderr,
		InitialLocalDir: algebraic.Some(initLocal),
		LocalFS:         localFS,
	})
	if err != nil {
		t.Fatalf("扩展命令集 Run 失败: %v\nstderr=%s", err, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("预期扩展命令零 stderr 错误，实际=%q", stderr.String())
	}
	if openCount.Load() != 1 || sess.closeCalls.Load() != 1 {
		t.Fatalf("常驻会话期望 Open 1 次且 Close 1 次，实际 open=%d close=%d", openCount.Load(), sess.closeCalls.Load())
	}
	if !openedReq.ExplicitCLI || !openedReq.Privilege.IsActive() || openedReq.Privilege.SFTPServerPath.OrElse(algebraic.Zero[pathalg.RemotePath]()).String() != "/usr/libexec/sftp-server" {
		t.Fatalf("OpenSFTPSessionRequest 未正确透传 ExplicitCLI / Privilege / SFTPServerPath: %+v", openedReq)
	}
	assertExtendedLocalAndExecCalls(t, sess, stdout.String())
}

func assertExtendedLocalAndExecCalls(t *testing.T, sess *fakeSessionBackend, stdout string) {
	t.Helper()
	if len(sess.copyReqs) < 3 || len(sess.localFsOps) != 4 {
		t.Fatalf("cp=%d localFsOps=%d 次数异常", len(sess.copyReqs), len(sess.localFsOps))
	}
	for _, op := range sess.localFsOps {
		if !op.ExplicitCLI {
			t.Fatalf("LocalFsOp 必须显式置 ExplicitCLI=true: %+v", op)
		}
	}
	if sess.localFsOps[3].Kind != engine.LocalFsOpRemove || !sess.localFsOps[3].Recursive {
		t.Fatalf("lrm -r 未传递 Recursive=true: %+v", sess.localFsOps[3])
	}
	assertExtendedExecAndOutput(t, sess, stdout)
}

func assertExtendedExecAndOutput(t *testing.T, sess *fakeSessionBackend, stdout string) {
	t.Helper()
	if len(sess.localExecReqs) != 2 || !sess.localExecReqs[0].ExplicitCLI || sess.localExecReqs[0].Command != "echo hi-local" ||
		sess.localExecReqs[0].WorkDir.OrElse(algebraic.Zero[pathalg.LocalDir]()).String() != "/work" {
		t.Fatalf("!/lexec 请求参数异常: %+v", sess.localExecReqs)
	}
	if sess.localExecReqs[0].Stdin != nil || sess.localExecReqs[0].Interactive {
		t.Fatalf("批处理 !/lexec 必须隔离 Stdin 且 Interactive=false: %+v", sess.localExecReqs[0])
	}
	if len(sess.shellReqs) != 1 || len(sess.execReqs) != 1 {
		t.Fatalf("shell/exec 路由异常: shell=%d exec=%d", len(sess.shellReqs), len(sess.execReqs))
	}
	if sess.execReqs[0].WorkDir.OrElse(algebraic.Zero[pathalg.RemotePath]()).String() != "/home/alice" || sess.execReqs[0].RequestTTY != engine.RequestTTYNo || sess.execReqs[0].Stdin != nil {
		t.Fatalf("批处理 exec 必须继承 WorkDir 且 RequestTTYNo/Stdin=nil: %+v", sess.execReqs[0])
	}
	if !strings.Contains(stdout, ".hidden") || !strings.Contains(stdout, "/home/alice/a.log") || !strings.Contains(stdout, "local-ok") {
		t.Fatalf("stdout 缺少预期输出:\n%s", stdout)
	}
}

func TestShell_OverwriteConfirmProgressUIGlobCapAndBatchStopOnError(t *testing.T) {
	defer goleak.VerifyNone(t)

	sess := newFakeSessionBackend()
	initLocal, _ := pathalg.ParseLocalDir("/work")
	localFS := &fakeLocalFS{
		dirs: map[string][]sftpshell.LocalDirEntry{
			"/work": {{Name: "note.txt", Size: 10, Mode: 0o644}},
		},
	}
	sess.localFS = localFS

	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:          sess,
		Stdin:            strings.NewReader("put note.txt note.txt\npwd\n"),
		Stdout:           &stdout,
		Stderr:           &stderr,
		InitialLocalDir:  algebraic.Some(initLocal),
		LocalFS:          localFS,
		BatchStopOnError: true,
	})
	if !errors.Is(err, engine.ErrAlreadyExists) {
		t.Fatalf("非交互隐式覆写期望 ErrAlreadyExists，实际=%v", err)
	}
	if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeySFTPOverwriteNonInteractive {
		t.Fatalf("ErrorID = (%q, %v), want %q", id, ok, i18n.KeySFTPOverwriteNonInteractive)
	}
	if strings.Contains(stdout.String(), "/home/alice") {
		t.Fatalf("BatchStopOnError 遇错后不得继续执行后续 pwd")
	}

	stdout.Reset()
	stderr.Reset()
	err = sftpshell.Run(context.Background(), sftpshell.Config{
		Session:          sess,
		Stdin:            strings.NewReader("get note.txt note.txt\n"),
		Stdout:           &stdout,
		Stderr:           &stderr,
		InitialLocalDir:  algebraic.Some(initLocal),
		LocalFS:          localFS,
		BatchStopOnError: true,
		ConfirmOverwrite: func(context.Context, string) (bool, error) { return false, nil },
	})
	if !errors.Is(err, sftpshell.ErrCommandCanceled) {
		t.Fatalf("覆写拒绝期望 ErrCommandCanceled，实际=%v", err)
	}
	if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeySFTPOverwriteAborted {
		t.Fatalf("ErrorID = (%q, %v), want %q", id, ok, i18n.KeySFTPOverwriteAborted)
	}

	stdout.Reset()
	stderr.Reset()
	err = sftpshell.Run(context.Background(), sftpshell.Config{
		Session:          sess,
		Stdin:            strings.NewReader("put -f note.txt note.txt\nquit\n"),
		Stdout:           &stdout,
		Stderr:           &stderr,
		InitialLocalDir:  algebraic.Some(initLocal),
		LocalFS:          localFS,
		ShowProgress:     true,
		StderrIsTTY:      true,
		BatchStopOnError: true,
	})
	if err != nil {
		t.Fatalf("put -f + progressui 失败: %v\nstderr=%s", err, stderr.String())
	}
	if !strings.Contains(stderr.String(), "\r\x1b[K") {
		t.Fatalf("TTY progressui 期望向 stderr 输出清行进度条，实际 stderr=%q", stderr.String())
	}
	if strings.Contains(stdout.String(), "\r\x1b[K") {
		t.Fatalf("progressui 不得污染 stdout: %q", stdout.String())
	}

	assertGlobCapExceeded(t)
	assertNonTTYBatchStopOnError(t, sess)
}

func assertGlobCapExceeded(t *testing.T) {
	t.Helper()
	bigSess := newFakeSessionBackend()
	for i := range 1005 {
		p := path.Join("/home/alice", fmt.Sprintf("f_%04d.dat", i))
		bigSess.objs[p] = &fakeRemoteObj{fileType: engine.RemoteFileRegular, mode: 0o644, ino: uint64(2000 + i)}
	}
	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:          bigSess,
		Stdin:            strings.NewReader("glob *.dat\n"),
		Stdout:           &stdout,
		Stderr:           &stderr,
		BatchStopOnError: true,
	})
	if !errors.Is(err, sftpshell.ErrSyntax) {
		t.Fatalf("超限 glob 期望 ErrSyntax，实际=%v", err)
	}
	if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeySFTPGlobLimitExceeded {
		t.Fatalf("ErrorID = (%q, %v), want %q", id, ok, i18n.KeySFTPGlobLimitExceeded)
	}
}

func assertNonTTYBatchStopOnError(t *testing.T, sess *fakeSessionBackend) {
	t.Helper()
	nonTTY := &fakeRawTerminal{tty: false, in: bytes.NewBufferString("")}
	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:     sess,
		Stdin:       strings.NewReader("unknown_batch_cmd\npwd\n"),
		Stdout:      &stdout,
		Stderr:      &stderr,
		RawTerminal: nonTTY,
	})
	if !errors.Is(err, sftpshell.ErrSyntax) {
		t.Fatalf("非 TTY RawTerminal 批处理遇错期望立即返回 ErrSyntax，实际=%v", err)
	}
	if strings.Contains(stdout.String(), "/home/alice") {
		t.Fatalf("非 TTY 批处理遇错后不得继续执行后续命令")
	}
}

type appendMergeHistoryStub struct {
	mu           sync.Mutex
	disk         []string
	failFirst    bool
	appendCalls  int
	injectPeerAt int
	peerCmd      string
}

func (a *appendMergeHistoryStub) Load(_ context.Context) ([]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.disk), nil
}

func (a *appendMergeHistoryStub) AppendAndMerge(_ context.Context, pending []string) ([]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.appendCalls++
	if a.failFirst && a.appendCalls == 1 {
		return nil, errors.New("disk temporarily busy")
	}
	if a.injectPeerAt == a.appendCalls && a.peerCmd != "" {
		a.disk = append(a.disk, a.peerCmd)
	}
	for _, p := range pending {
		if idx := slices.Index(a.disk, p); idx >= 0 {
			a.disk = slices.Delete(a.disk, idx, idx+1)
		}
		a.disk = append(a.disk, p)
	}
	return slices.Clone(a.disk), nil
}

type blockingContextRawTerminal struct {
	inCh  chan []byte
	outCh chan struct{}
	out   bytes.Buffer
	mu    sync.Mutex
}

func (b *blockingContextRawTerminal) IsTTY() bool { return true }

//xops:syncclosure
//xops:borrowed
func (b *blockingContextRawTerminal) WithRaw(_ context.Context, fn func(term sftpshell.RawTermHandle) error) error {
	return fn(&blockingContextRawHandle{parent: b})
}

type blockingContextRawHandle struct {
	parent *blockingContextRawTerminal
}

func (h *blockingContextRawHandle) ReadContext(ctx context.Context, p []byte) (int, error) {
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case data := <-h.parent.inCh:
		return copy(p, data), nil
	}
}

func (h *blockingContextRawHandle) Write(p []byte) (int, error) {
	h.parent.mu.Lock()
	n, err := h.parent.out.Write(p)
	h.parent.mu.Unlock()
	select {
	case h.parent.outCh <- struct{}{}:
	default:
	}
	return n, err
}

func (h *blockingContextRawHandle) Size() (int, int, bool)        { return 80, 24, true }
func (h *blockingContextRawHandle) ResizeEvents() <-chan struct{} { return nil }

func TestShell_AppendMergeHistoryRetryConfirmCtrlCAndDisconnectWake(t *testing.T) {
	defer goleak.VerifyNone(t)

	sess := newFakeSessionBackend()
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	sess.objs["/home/alice/exist.txt"] = &fakeRemoteObj{fileType: engine.RemoteFileRegular, data: []byte("old"), mode: 0o644, mtime: now, ino: 701}
	sess.objs["/home/alice/src.txt"] = &fakeRemoteObj{fileType: engine.RemoteFileRegular, data: []byte("new"), mode: 0o644, mtime: now, ino: 702}

	amStore := &appendMergeHistoryStub{
		disk:         []string{"init"},
		failFirst:    true,
		injectPeerAt: 2,
		peerCmd:      "peer_cmd",
	}
	rawTerm := &fakeRawTerminal{
		tty: true,
		in: bytes.NewBufferString(
			"pwd\r" +
				" secret_skip\r" +
				"cp src.txt exist.txt\r\x03" +
				"quit\r",
		),
	}
	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:      sess,
		Stdin:        strings.NewReader(""),
		Stdout:       &stdout,
		Stderr:       &stderr,
		RawTerminal:  rawTerm,
		HistoryStore: amStore,
	})
	if err != nil {
		t.Fatalf("AppendAndMerge + Confirm Ctrl+C Run 失败: %v\nstderr=%s", err, stderr.String())
	}
	if amStore.appendCalls != 3 {
		t.Fatalf("期望 3 次 AppendAndMerge，实际 append=%d", amStore.appendCalls)
	}
	wantDisk := []string{"init", "peer_cmd", "pwd", "cp src.txt exist.txt", "quit"}
	if !slices.Equal(amStore.disk, wantDisk) {
		t.Fatalf("合并后磁盘历史 = %v, want %v", amStore.disk, wantDisk)
	}
	if len(sess.copyReqs) != 0 {
		t.Fatalf("确认提示按 Ctrl+C 后绝不可执行 cp 覆写，实际 copyReqs=%d", len(sess.copyReqs))
	}

	bTerm := &blockingContextRawTerminal{inCh: make(chan []byte), outCh: make(chan struct{}, 1)}
	discCh := make(chan struct{})
	stdout.Reset()
	stderr.Reset()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if runErr := runShellWithDisconnect(ctx, sess, bTerm, discCh, &stdout, &stderr); !errors.Is(runErr, sftpshell.ErrDisconnected) {
		t.Fatalf("DisconnectCh 唤醒期望返回 ErrDisconnected，实际=%v", runErr)
	}
}

func runShellWithDisconnect(
	ctx context.Context,
	sess sftpshell.SessionBackend,
	term *blockingContextRawTerminal,
	discCh chan struct{},
	stdout, stderr *bytes.Buffer,
) error {
	triggerCtx, triggerCancel := context.WithTimeout(ctx, 25*time.Millisecond)
	defer triggerCancel()
	stop := context.AfterFunc(triggerCtx, func() { close(discCh) })
	defer stop()
	return sftpshell.Run(ctx, sftpshell.Config{
		Session:      sess,
		Stdin:        strings.NewReader(""),
		Stdout:       stdout,
		Stderr:       stderr,
		RawTerminal:  term,
		DisconnectCh: discCh,
	})
}

func TestShell_InteractiveInterruptCancelDrainAndShellHandoff(t *testing.T) {
	defer goleak.VerifyNone(t)

	intCh := make(chan struct{}, 2)
	listStarted := make(chan struct{})
	shellStarted := make(chan struct{})
	shellRelease := make(chan struct{})
	var listCalls atomic.Int32
	var shellCtxCanceled atomic.Bool
	sess := newFakeSessionBackend()
	sess.onList = func(ctx context.Context, _ pathalg.RemotePath) error {
		if listCalls.Add(1) != 1 {
			return nil
		}
		close(listStarted)
		<-ctx.Done()
		select {
		case intCh <- struct{}{}:
		default:
		}
		return ctx.Err()
	}
	sess.onShell = func(ctx context.Context, _ engine.SFTPOpenShellRequest) (execution.ExecutionOutcome, error) {
		close(shellStarted)
		<-shellRelease
		if ctx.Err() != nil {
			shellCtxCanceled.Store(true)
			return nil, ctx.Err()
		}
		okExit, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		return okExit, nil
	}

	rawTerm := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("ls\rshell\rls\rquit\r")}
	var stdout, stderr bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	runErr := conc.RunScoped(ctx, func(scopeCtx context.Context, n *conc.Nursery) error {
		if err := n.Go(func(gCtx context.Context) error {
			driveInterruptEvents(gCtx, intCh, listStarted, shellStarted, shellRelease)
			return nil
		}); err != nil {
			return err
		}
		return sftpshell.Run(scopeCtx, sftpshell.Config{
			Session:     sess,
			Stdin:       strings.NewReader(""),
			Stdout:      &stdout,
			Stderr:      &stderr,
			RawTerminal: rawTerm,
			InterruptCh: intCh,
		})
	})
	if runErr != nil {
		t.Fatalf("交互中断验证 Run 失败: %v\nstderr=%s", runErr, stderr.String())
	}
	if shellCtxCanceled.Load() {
		t.Fatal("交互 TTY 态执行 shell 交接子会话时不得拦截 InterruptCh 取消其 ctx")
	}
	if listCalls.Load() != 2 || !strings.Contains(stderr.String(), "command canceled") || len(intCh) != 0 {
		t.Fatalf("交互中断/排空状态异常: listCalls=%d residual=%d stderr=%q", listCalls.Load(), len(intCh), stderr.String())
	}
}

func driveInterruptEvents(ctx context.Context, intCh chan struct{}, listStarted, shellStarted, shellRelease chan struct{}) {
	select {
	case <-listStarted:
		intCh <- struct{}{}
	case <-ctx.Done():
		return
	}
	select {
	case <-shellStarted:
		intCh <- struct{}{}
		close(shellRelease)
	case <-ctx.Done():
	}
}
