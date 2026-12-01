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

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// fakeExtendedClient 扩展基础 fakeTransferClient，实现具名可选接口 sftpshell.ExtendedShellClient 并记录提权与调用轨迹。
type fakeExtendedClient struct {
	*fakeTransferClient
	extMu         sync.Mutex
	inRawCheck    func(op string)
	lastPrivOps   map[string]engine.TransferPrivilegeOptions
	localFsOps    []engine.LocalFsOpRequest
	localExecReqs []engine.LocalShellCommandRequest
	shellReqs     []engine.InteractiveSSHRequest
	execReqs      []engine.ExecRequest
	privExecReqs  []engine.PrivilegeExecRequest
	copyReqs      []engine.CopyRemoteFileRequest
	localExecRes  engine.ProcessResult
	localExecErr  error
	remoteOutcome execution.ExecutionOutcome
	remoteExecErr error
	localFsOpErr  error
}

var _ sftpshell.ExtendedShellClient = (*fakeExtendedClient)(nil)

func newFakeExtendedClient() *fakeExtendedClient {
	okExit, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	procRes, _ := engine.NewProcessResult(engine.ProcessResultSpec{
		ExitStatus: execution.NewExitCode(0),
		Stdout:     []byte("local-ok\n"),
	})
	return &fakeExtendedClient{
		fakeTransferClient: newFakeTransferClient(),
		lastPrivOps:        make(map[string]engine.TransferPrivilegeOptions),
		localExecRes:       procRes,
		remoteOutcome:      okExit,
	}
}

func (f *fakeExtendedClient) recordPriv(op string, priv engine.TransferPrivilegeOptions) {
	f.extMu.Lock()
	f.lastPrivOps[op] = priv
	cb := f.inRawCheck
	f.extMu.Unlock()
	if cb != nil {
		cb(op)
	}
}

func (f *fakeExtendedClient) RealPathRemote(ctx context.Context, req engine.RemotePathOpRequest) (pathalg.RemotePath, error) {
	f.recordPriv("realpath", req.Privilege)
	return f.fakeTransferClient.RealPathRemote(ctx, req)
}

func (f *fakeExtendedClient) ListRemoteDir(ctx context.Context, req engine.RemotePathOpRequest) (engine.ListDirResult, error) {
	f.recordPriv("ls", req.Privilege)
	return f.fakeTransferClient.ListRemoteDir(ctx, req)
}

func (f *fakeExtendedClient) StatRemoteFile(ctx context.Context, req engine.RemoteStatRequest) (engine.RemoteFileStat, error) {
	f.recordPriv("stat", req.Privilege)
	return f.fakeTransferClient.StatRemoteFile(ctx, req)
}

func (f *fakeExtendedClient) SCPUpload(ctx context.Context, req engine.SCPUploadRequest) (engine.SCPUploadResult, error) {
	f.recordPriv("put", req.Privilege)
	return f.fakeTransferClient.SCPUpload(ctx, req)
}

func (f *fakeExtendedClient) SCPDownload(ctx context.Context, req engine.SCPDownloadRequest) (engine.SCPDownloadResult, error) {
	f.recordPriv("get", req.Privilege)
	return f.fakeTransferClient.SCPDownload(ctx, req)
}

func (f *fakeExtendedClient) CopyRemoteFile(_ context.Context, req engine.CopyRemoteFileRequest) (engine.CopyRemoteFileResult, error) {
	f.recordPriv("cp", req.Privilege)
	f.extMu.Lock()
	f.copyReqs = append(f.copyReqs, req)
	f.extMu.Unlock()
	f.mu.Lock()
	defer f.mu.Unlock()
	srcObj, ok := f.objs[req.SrcPath.String()]
	if !ok {
		return engine.CopyRemoteFileResult{}, engine.ErrNotFound
	}
	if req.NoClobber {
		if _, exists := f.objs[req.DstPath.String()]; exists {
			return engine.CopyRemoteFileResult{}, engine.ErrAlreadyExists
		}
	}
	f.nextIno++
	copied := *srcObj
	copied.data = bytes.Clone(srcObj.data)
	copied.ino = f.nextIno
	f.objs[req.DstPath.String()] = &copied
	return engine.CopyRemoteFileResult{
		SrcPath:     req.SrcPath,
		DstPath:     req.DstPath,
		BytesCopied: int64(len(copied.data)),
	}, nil
}

func (f *fakeExtendedClient) LocalFsOp(_ context.Context, req engine.LocalFsOpRequest) (engine.LocalFsOpResult, error) {
	f.recordPriv("localfs", engine.TransferPrivilegeOptions{})
	f.extMu.Lock()
	f.localFsOps = append(f.localFsOps, req)
	err := f.localFsOpErr
	f.extMu.Unlock()
	if err != nil {
		return engine.LocalFsOpResult{}, err
	}
	return engine.LocalFsOpResult{
		Kind:         req.Kind,
		Target:       req.Target,
		Dest:         req.Dest,
		ItemsRemoved: 2,
		ItemsCopied:  1,
	}, nil
}

func (f *fakeExtendedClient) ExecLocalCommandInShell(_ context.Context, req engine.LocalShellCommandRequest) (engine.ProcessResult, error) {
	f.recordPriv("lexec", engine.TransferPrivilegeOptions{})
	f.extMu.Lock()
	f.localExecReqs = append(f.localExecReqs, req)
	res, err := f.localExecRes, f.localExecErr
	f.extMu.Unlock()
	return res, err
}

func (f *fakeExtendedClient) InteractiveSSH(_ context.Context, req engine.InteractiveSSHRequest) (execution.ExecutionOutcome, error) {
	f.recordPriv("shell", engine.TransferPrivilegeOptions{})
	f.extMu.Lock()
	f.shellReqs = append(f.shellReqs, req)
	out, err := f.remoteOutcome, f.remoteExecErr
	f.extMu.Unlock()
	return out, err
}

func (f *fakeExtendedClient) Exec(_ context.Context, req engine.ExecRequest) (execution.ExecutionOutcome, error) {
	f.recordPriv("exec", engine.TransferPrivilegeOptions{})
	f.extMu.Lock()
	f.execReqs = append(f.execReqs, req)
	out, err := f.remoteOutcome, f.remoteExecErr
	f.extMu.Unlock()
	return out, err
}

func (f *fakeExtendedClient) ExecPrivileged(_ context.Context, req engine.PrivilegeExecRequest) (execution.ExecutionOutcome, error) {
	f.recordPriv("exec_priv", engine.TransferPrivilegeOptions{})
	f.extMu.Lock()
	f.privExecReqs = append(f.privExecReqs, req)
	out, err := f.remoteOutcome, f.remoteExecErr
	f.extMu.Unlock()
	return out, err
}

// fakeRawTerminal 跟踪 WithRaw 进出状态，用于严格断言所有命令派发均发生在 WithRaw 退场之后。
type fakeRawTerminal struct {
	tty        bool
	in         *bytes.Buffer
	out        bytes.Buffer
	inRaw      atomic.Bool
	enterCount atomic.Int32
	exitCount  atomic.Int32
}

func (t *fakeRawTerminal) IsTTY() bool { return t.tty }

//xops:syncclosure
//xops:borrowed
func (t *fakeRawTerminal) WithRaw(_ context.Context, fn func(term sftpshell.RawTermHandle) error) error {
	t.inRaw.Store(true)
	t.enterCount.Add(1)
	defer func() {
		t.inRaw.Store(false)
		t.exitCount.Add(1)
	}()
	return fn(&fakeRawHandle{in: t.in, out: &t.out})
}

type fakeRawHandle struct {
	in  *bytes.Buffer
	out *bytes.Buffer
}

func (h *fakeRawHandle) Read(p []byte) (int, error)    { return h.in.Read(p) }
func (h *fakeRawHandle) Write(p []byte) (int, error)   { return h.out.Write(p) }
func (h *fakeRawHandle) Size() (int, int, bool)        { return 80, 24, true }
func (h *fakeRawHandle) ResizeEvents() <-chan struct{} { return nil }

type memHistoryStore struct {
	mu        sync.Mutex
	initial   []string
	saved     []string
	loadCalls int
	saveCalls int
}

func (m *memHistoryStore) Load(_ context.Context) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loadCalls++
	return slices.Clone(m.initial), nil
}

func (m *memHistoryStore) Save(_ context.Context, lines []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.saveCalls++
	m.saved = slices.Clone(lines)
	return nil
}

func TestShell_InteractivePerLineWithRawExitSanitizedPromptAndHistory(t *testing.T) {
	defer goleak.VerifyNone(t)

	eng := newFakeExtendedClient()
	// 注入含 7-bit ANSI 与 Unicode Bidi RLO (\u202e) 的远端符号链接目标及本地文件名，验证展示清洗边界。
	eng.objs["/home/alice/evil_link"] = &fakeRemoteObj{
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
				"\x12pwd\r" + // Ctrl+R 匹配初始历史中的 "pwd"
				"shell\r" +
				"quit\r",
		),
	}
	eng.inRawCheck = func(op string) {
		if rawTerm.inRaw.Load() {
			t.Errorf("命令 %q 派发期间仍处于 WithRaw 原始终端态，违反单行退场不变量", op)
		}
	}

	histStore := &memHistoryStore{initial: []string{"pwd", "ll"}}
	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Engine:          eng,
		TargetSpec:      "alice@example.com",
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
	assertSanitizedCustomPrompt(t, eng)
	assertNoHistorySkipsStore(t, eng)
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
	if histStore.loadCalls != 1 || histStore.saveCalls != 1 {
		t.Fatalf("历史加载/保存次数异常: load=%d save=%d", histStore.loadCalls, histStore.saveCalls)
	}
	if slices.Contains(histStore.saved, " secret_ignored") || !slices.Contains(histStore.saved, "cd sub") {
		t.Fatalf("持久化历史内容异常: %v", histStore.saved)
	}
}

func assertSanitizedCustomPrompt(t *testing.T, eng *fakeExtendedClient) {
	t.Helper()
	rawTermP := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("quit\r")}
	var stdout, stderr bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Engine:      eng,
		TargetSpec:  "alice@example.com",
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

func assertNoHistorySkipsStore(t *testing.T, eng *fakeExtendedClient) {
	t.Helper()
	histStore2 := &memHistoryStore{initial: []string{"pwd"}}
	rawTerm2 := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("pwd\rquit\r")}
	var stdout, stderr bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Engine:       eng,
		TargetSpec:   "alice@example.com",
		Stdin:        strings.NewReader(""),
		Stdout:       &stdout,
		Stderr:       &stderr,
		RawTerminal:  rawTerm2,
		HistoryStore: histStore2,
		NoHistory:    true,
	}); err != nil {
		t.Fatalf("NoHistory Run 失败: %v", err)
	}
	if histStore2.loadCalls != 0 || histStore2.saveCalls != 0 {
		t.Fatalf("NoHistory=true 不得触碰 HistoryStore: load=%d save=%d", histStore2.loadCalls, histStore2.saveCalls)
	}
}

func TestShell_ExtendedCommandsGlobCPLLMutatePrivilegeAndFallback(t *testing.T) {
	defer goleak.VerifyNone(t)

	eng := newFakeExtendedClient()
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	eng.objs["/home/alice/a.log"] = &fakeRemoteObj{fileType: engine.RemoteFileRegular, data: []byte("log-a"), mode: 0o644, mtime: now, ino: 201}
	eng.objs["/home/alice/b.log"] = &fakeRemoteObj{fileType: engine.RemoteFileRegular, data: []byte("log-b"), mode: 0o644, mtime: now, ino: 202}
	eng.objs["/home/alice/dst"] = &fakeRemoteObj{fileType: engine.RemoteFileDir, mode: fs.ModeDir | 0o755, mtime: now, ino: 203}

	initLocal, _ := pathalg.ParseLocalDir("/work")
	localFS := &fakeLocalFS{
		dirs: map[string][]sftpshell.LocalDirEntry{
			"/work": {
				{Name: "u1.bin", Size: 4, Mode: 0o644},
				{Name: "u2.bin", Size: 4, Mode: 0o644},
			},
		},
	}

	sudoPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo, NonInteractive: true})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy: %v", err)
	}
	sftpSrv, _ := pathalg.ParseAbsRemotePath("/usr/libexec/sftp-server")

	script := strings.Join([]string{
		"glob *.log",
		"ll",
		"ls -1 *.log",
		"cp -p a.log a_copy.log",
		"cp -f *.log dst",
		"get *.log",
		"put *.bin dst",
		"rm *.log",
		"lmkdir -m 0750 sublocal",
		"lcp -r -f u1.bin u1_copy.bin",
		"lmv -f u1_copy.bin u1_moved.bin",
		"lrm -r sublocal",
		"!echo hi-local",
		"lexec ls -la",
		"shell",
		"exec id -u",
		"quit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	err = sftpshell.Run(context.Background(), sftpshell.Config{
		Engine:          eng,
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

	assertExtendedCallsAndPrivilege(t, eng, stdout.String())
	assertBasicClientExtendedFallback(t)
}

func assertExtendedCallsAndPrivilege(t *testing.T, eng *fakeExtendedClient, stdout string) {
	t.Helper()
	for _, op := range []string{"realpath", "ls", "stat", "cp", "put", "get"} {
		p := eng.lastPrivOps[op]
		if !p.IsActive() || p.SFTPServerPath.OrElse(zeroVal[pathalg.RemotePath]()).String() != "/usr/libexec/sftp-server" {
			t.Fatalf("操作 %q 未透传 Privilege/SFTPServerPath: %+v", op, p)
		}
	}
	assertExtendedLocalAndExecCalls(t, eng, stdout)
}

func assertExtendedLocalAndExecCalls(t *testing.T, eng *fakeExtendedClient, stdout string) {
	t.Helper()
	if len(eng.copyReqs) < 3 || len(eng.localFsOps) != 4 {
		t.Fatalf("cp=%d localFsOps=%d 次数异常", len(eng.copyReqs), len(eng.localFsOps))
	}
	for _, op := range eng.localFsOps {
		if !op.ExplicitCLI {
			t.Fatalf("LocalFsOp 必须显式置 ExplicitCLI=true: %+v", op)
		}
	}
	if eng.localFsOps[3].Kind != engine.LocalFsOpRemove || !eng.localFsOps[3].Recursive {
		t.Fatalf("lrm -r 未传递 Recursive=true: %+v", eng.localFsOps[3])
	}
	if len(eng.localExecReqs) != 2 || !eng.localExecReqs[0].ExplicitCLI || eng.localExecReqs[0].Command != "echo hi-local" || eng.localExecReqs[0].WorkDir.OrElse(zeroVal[pathalg.LocalDir]()).String() != "/work" {
		t.Fatalf("!/lexec 请求参数异常: %+v", eng.localExecReqs)
	}
	if len(eng.shellReqs) != 1 || eng.shellReqs[0].PrivilegePolicy.IsNone() || len(eng.privExecReqs) != 1 {
		t.Fatalf("shell/exec 提权路由异常: shell=%d privExec=%d plainExec=%d", len(eng.shellReqs), len(eng.privExecReqs), len(eng.execReqs))
	}
	if !strings.Contains(stdout, ".hidden") || !strings.Contains(stdout, "/home/alice/a.log") || !strings.Contains(stdout, "local-ok") {
		t.Fatalf("stdout 缺少预期输出:\n%s", stdout)
	}
}

func assertBasicClientExtendedFallback(t *testing.T) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Engine:           newFakeTransferClient(),
		TargetSpec:       "alice@example.com",
		Stdin:            strings.NewReader("cp note.txt c.txt\n"),
		Stdout:           &stdout,
		Stderr:           &stderr,
		BatchStopOnError: true,
	})
	if !errors.Is(err, engine.ErrUnsupported) {
		t.Fatalf("基础 TransferClient 执行 cp 期望 ErrUnsupported，实际=%v", err)
	}
	if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeySFTPExtendedUnsupported {
		t.Fatalf("ErrorID = (%q, %v), want %q", id, ok, i18n.KeySFTPExtendedUnsupported)
	}
}

func TestShell_OverwriteConfirmProgressUIGlobCapAndBatchStopOnError(t *testing.T) {
	defer goleak.VerifyNone(t)

	eng := newFakeExtendedClient()
	initLocal, _ := pathalg.ParseLocalDir("/work")
	localFS := &fakeLocalFS{
		dirs: map[string][]sftpshell.LocalDirEntry{
			"/work": {{Name: "note.txt", Size: 10, Mode: 0o644}},
		},
	}

	// 1. 非交互模式下覆写已存在远端/本机目标未带 -f 时必须失败关闭（KeySFTPOverwriteNonInteractive）。
	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Engine:           eng,
		TargetSpec:       "alice@example.com",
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

	// 2. 交互确认拒绝返回 KeySFTPOverwriteAborted；交互确认同意则放行，且 StderrIsTTY 开启 progressui 仅写 stderr。
	stdout.Reset()
	stderr.Reset()
	err = sftpshell.Run(context.Background(), sftpshell.Config{
		Engine:           eng,
		TargetSpec:       "alice@example.com",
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
		Engine:           eng,
		TargetSpec:       "alice@example.com",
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
	assertNonTTYBatchStopOnError(t, eng)
}

func assertGlobCapExceeded(t *testing.T) {
	t.Helper()
	bigEng := newFakeExtendedClient()
	for i := range 1005 {
		p := path.Join("/home/alice", fmt.Sprintf("f_%04d.dat", i))
		bigEng.objs[p] = &fakeRemoteObj{fileType: engine.RemoteFileRegular, mode: 0o644, ino: uint64(2000 + i)}
	}
	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Engine:           bigEng,
		TargetSpec:       "alice@example.com",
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

func assertNonTTYBatchStopOnError(t *testing.T, eng *fakeExtendedClient) {
	t.Helper()
	nonTTY := &fakeRawTerminal{tty: false, in: bytes.NewBufferString("")}
	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Engine:      eng,
		TargetSpec:  "alice@example.com",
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
