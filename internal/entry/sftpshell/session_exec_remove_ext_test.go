package sftpshell_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestSFTPShell_SessionDisconnectedIdleWakeAndBatchError(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat := mustLoadCatalog(t)
	zhLoc := cat.For(domi18n.LocaleZh)
	sess := newFakeSessionBackend()
	sess.discCh = make(chan struct{})
	sess.disconnectErr = io.EOF

	bTerm := &blockingContextRawTerminal{inCh: make(chan []byte), outCh: make(chan struct{}, 1)}
	var stdout, stderr bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	triggerCtx, triggerCancel := context.WithTimeout(ctx, 25*time.Millisecond)
	defer triggerCancel()
	stop := context.AfterFunc(triggerCtx, func() { close(sess.discCh) })
	defer stop()

	err := sftpshell.Run(ctx, sftpshell.Config{
		OpenSession: staticOpener(sess),
		TargetSpec:  "alice@example.com",
		Stdin:       strings.NewReader(""),
		Stdout:      &stdout,
		Stderr:      &stderr,
		RawTerminal: bTerm,
		Localizer:   zhLoc,
	})
	if !errors.Is(err, sftpshell.ErrDisconnected) || !errors.Is(err, io.EOF) {
		t.Fatalf("断连唤醒必须返回包装 ErrDisconnected 与 io.EOF 的错误，实际=%v", err)
	}
	if rendered := zhLoc.RenderError(err); !strings.Contains(rendered, "远端 SFTP 会话已断开") || !strings.Contains(rendered, "EOF") {
		t.Fatalf("断连错误中文本地化渲染失配: %q", rendered)
	}
	if stderr.Len() != 0 {
		t.Fatalf("断连退出由上层 rt.Fail 统一输出一次，sftpshell 不应提前重复打印 stderr=%q", stderr.String())
	}
	if sess.closeCalls.Load() != 1 {
		t.Fatalf("断连退出必须确定性 Close 会话 1 次，实际=%d", sess.closeCalls.Load())
	}

	batchSess := newFakeSessionBackend()
	batchSess.discCh = make(chan struct{})
	batchSess.disconnectErr = io.ErrUnexpectedEOF
	var uploadCalls int
	batchSess.onUpload = func(_ context.Context, _ engine.SFTPUploadRequest) (engine.SCPUploadResult, error) {
		uploadCalls++
		close(batchSess.discCh)
		return algebraic.Zero[engine.SCPUploadResult](), io.ErrUnexpectedEOF
	}
	var bOut, bErr bytes.Buffer
	err = sftpshell.Run(context.Background(), sftpshell.Config{
		Session:          batchSess,
		Stdin:            strings.NewReader("put a.txt\nput b.txt\n"),
		Stdout:           &bOut,
		Stderr:           &bErr,
		BatchStopOnError: true,
	})
	if !errors.Is(err, sftpshell.ErrDisconnected) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("批处理中途断连必须返回 ErrDisconnected+cause，实际=%v", err)
	}
	if uploadCalls != 1 {
		t.Fatalf("第 1 条命令断连后绝不可继续执行后续脚本，实际 uploadCalls=%d", uploadCalls)
	}
}

func TestSFTPShell_ExecWorkDirTTY_LShell_StreamingLocalExec(t *testing.T) {
	defer goleak.VerifyNone(t)

	sess := newFakeSessionBackend()
	initLocal, _ := pathalg.ParseLocalDir("/work")
	localFS := &fakeLocalFS{dirs: map[string][]sftpshell.LocalDirEntry{"/work": {{Name: "sub", IsDir: true}}, "/work/sub": {}}}

	intCh := make(chan struct{}, 4)
	var execCtxErr, lshellCtxErr, lexecCtxErr atomic.Bool
	sess.onExec = func(ctx context.Context, _ engine.SFTPExecRequest) (execution.ExecutionOutcome, error) {
		intCh <- struct{}{}
		if ctx.Err() != nil {
			execCtxErr.Store(true)
		}
		okExit, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		return okExit, nil
	}
	sess.onLocalShell = func(ctx context.Context, _ engine.InteractiveLocalShellRequest) (execution.ExitStatus, error) {
		intCh <- struct{}{}
		if ctx.Err() != nil {
			lshellCtxErr.Store(true)
		}
		return execution.NewExitCode(0), nil
	}
	sess.onLocalExec = func(ctx context.Context, req engine.InteractiveLocalShellCommandRequest) (execution.ExitStatus, error) {
		intCh <- struct{}{}
		if ctx.Err() != nil {
			lexecCtxErr.Store(true)
		}
		_, _ = io.WriteString(req.Stdout, "stream-live\n")
		return execution.NewExitCode(0), nil
	}

	rawTerm := &fakeRawTerminal{
		tty: true,
		in:  bytes.NewBufferString("cd sub\rexec vim app.go\rlcd sub\rlshell\r! tail -f app.log\rquit\r"),
	}
	stdinReader := strings.NewReader("interactive-stdin")
	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:         sess,
		Stdin:           stdinReader,
		Stdout:          &stdout,
		Stderr:          &stderr,
		RawTerminal:     rawTerm,
		InitialLocalDir: algebraic.Some(initLocal),
		LocalFS:         localFS,
		LocalShell:      "/bin/zsh",
		InterruptCh:     intCh,
	})
	if err != nil {
		t.Fatalf("交互 exec/lshell/! 运行失败: %v\nstderr=%s", err, stderr.String())
	}
	if execCtxErr.Load() || lshellCtxErr.Load() || lexecCtxErr.Load() {
		t.Fatalf("交互交接命令期间不得被 InterruptCh 取消: exec=%v lshell=%v lexec=%v", execCtxErr.Load(), lshellCtxErr.Load(), lexecCtxErr.Load())
	}
	assertInteractiveExecAndLocalShellCalls(t, sess, stdinReader, stdout.String())
	assertLShellRejectionModes(t)
}

func assertInteractiveExecAndLocalShellCalls(t *testing.T, sess *fakeSessionBackend, stdinReader io.Reader, stdout string) {
	t.Helper()
	if len(sess.execReqs) != 1 || sess.execReqs[0].WorkDir.OrElse(algebraic.Zero[pathalg.RemotePath]()).String() != "/home/alice/sub" ||
		sess.execReqs[0].RequestTTY != engine.RequestTTYYes || sess.execReqs[0].Stdin != stdinReader {
		t.Fatalf("交互 exec 未正确继承 cd WorkDir / RequestTTYYes / Stdin: %+v", sess.execReqs)
	}
	if len(sess.localShellReqs) != 1 || sess.localShellReqs[0].ShellOverride != "/bin/zsh" ||
		sess.localShellReqs[0].WorkDir.OrElse(algebraic.Zero[pathalg.LocalDir]()).String() != "/work/sub" || !sess.localShellReqs[0].ExplicitCLI {
		t.Fatalf("lshell 参数失配: %+v", sess.localShellReqs)
	}
	if len(sess.localExecReqs) != 1 || !sess.localExecReqs[0].Interactive || sess.localExecReqs[0].Stdin != stdinReader ||
		sess.localExecReqs[0].WorkDir.OrElse(algebraic.Zero[pathalg.LocalDir]()).String() != "/work/sub" {
		t.Fatalf("交互 ! 参数失配: %+v", sess.localExecReqs)
	}
	if !strings.Contains(stdout, "stream-live") {
		t.Fatalf("实时流式 ! 输出缺失: %q", stdout)
	}
}

func assertLShellRejectionModes(t *testing.T) {
	t.Helper()
	var out2, err2 bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:          newFakeSessionBackend(),
		Stdin:            strings.NewReader("lshell\n"),
		Stdout:           &out2,
		Stderr:           &err2,
		BatchStopOnError: true,
	})
	if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeySFTPLocalShellRequiresTTY {
		t.Fatalf("非 TTY lshell 期望 KeySFTPLocalShellRequiresTTY，实际=(%q,%v) err=%v", id, ok, err)
	}

	out2.Reset()
	err2.Reset()
	err = sftpshell.Run(context.Background(), sftpshell.Config{
		Session:         newFakeSessionBackend(),
		Stdin:           strings.NewReader(""),
		Stdout:          &out2,
		Stderr:          &err2,
		RawTerminal:     &fakeRawTerminal{tty: true, in: bytes.NewBufferString("lshell\rquit\r")},
		ScopedLocalOnly: true,
	})
	if err != nil {
		t.Fatalf("沙箱 lshell 不应中断交互会话: %v", err)
	}
	if !strings.Contains(err2.String(), "lshell is forbidden in ScopedLocalOnly mode") {
		t.Fatalf("沙箱 lshell 期望明确错误提示，实际 stderr=%q", err2.String())
	}
}

func TestSFTPShell_RemoveTreePerItemConfirmBatchRefusalAndLRMPrecheck(t *testing.T) {
	defer goleak.VerifyNone(t)

	sess := newFakeSessionBackend()
	seedRemoteRegular(sess, "/home/alice/a.log", "a", 301)
	seedRemoteRegular(sess, "/home/alice/b.log", "b", 302)
	seedRemoteRegular(sess, "/home/alice/c.log", "c", 303)
	seedRemoteDir(sess, "/home/alice/tree")
	seedRemoteRegular(sess, "/home/alice/tree/leaf.txt", "leaf", 304)

	initLocal, _ := pathalg.ParseLocalDir("/work")
	localFS := &fakeLocalFS{
		dirs: map[string][]sftpshell.LocalDirEntry{
			"/work": {
				{Name: "l1.tmp", Size: 1, Mode: 0o644},
				{Name: "l2.tmp", Size: 1, Mode: 0o644},
				{Name: "emptydir", IsDir: true, Mode: fs.ModeDir | 0o755},
			},
			"/work/emptydir": {},
		},
	}

	rawTerm := &fakeRawTerminal{
		tty: true,
		in: bytes.NewBufferString(
			"rm *.log\ry\rn\r\x03" +
				"rm -r -f tree\r" +
				"lrm emptydir\r" +
				"lrm missing.txt\r" +
				"lrm *.tmp\ry\rn\r" +
				"quit\r",
		),
	}
	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:         sess,
		Stdin:           strings.NewReader(""),
		Stdout:          &stdout,
		Stderr:          &stderr,
		RawTerminal:     rawTerm,
		InitialLocalDir: algebraic.Some(initLocal),
		LocalFS:         localFS,
	})
	if err != nil {
		t.Fatalf("交互删除 Run 失败: %v\nstderr=%s", err, stderr.String())
	}
	if _, exists := sess.objs["/home/alice/a.log"]; exists {
		t.Fatal("回答 y 的 a.log 应被删除")
	}
	if _, exists := sess.objs["/home/alice/b.log"]; !exists {
		t.Fatal("回答 n 的 b.log 应保留")
	}
	if _, exists := sess.objs["/home/alice/c.log"]; !exists {
		t.Fatal("按 Ctrl+C 中止后的 c.log 应保留")
	}
	if len(sess.removeTreeReqs) != 1 || sess.removeTreeReqs[0].Path.String() != "/home/alice/tree" {
		t.Fatalf("rm -r -f tree 应调用 RemoveTree，实际=%+v", sess.removeTreeReqs)
	}
	if len(sess.localFsOps) != 1 || sess.localFsOps[0].Target.String() != "l1.tmp" {
		t.Fatalf("lrm emptydir/missing 预检拦截后，lrm *.tmp 答 y/n 应仅删 l1.tmp，实际=%+v", sess.localFsOps)
	}
	assertContainsAll(t, stderr.String(), []string{
		"local path emptydir is a directory (use 'lrm -r')",
		"local path missing.txt does not exist",
	})
	if !strings.Contains(stdout.String(), "skipped /home/alice/b.log") || !strings.Contains(stdout.String(), "skipped l2.tmp") {
		t.Fatalf("跳过项未输出跳过提示，stdout=%q", stdout.String())
	}

	for _, cmd := range []string{"rm note.txt\n", "lrm l1.tmp\n"} {
		var o, e bytes.Buffer
		bErr := sftpshell.Run(context.Background(), sftpshell.Config{
			Session:          newFakeSessionBackend(),
			Stdin:            strings.NewReader(cmd),
			Stdout:           &o,
			Stderr:           &e,
			InitialLocalDir:  algebraic.Some(initLocal),
			LocalFS:          localFS,
			BatchStopOnError: true,
		})
		if id, ok := domi18n.ErrorID(bErr); !ok || id != i18n.KeySFTPRemoveNonInteractive {
			t.Fatalf("批处理 %q 期望 KeySFTPRemoveNonInteractive，实际=(%q,%v) err=%v", strings.TrimSpace(cmd), id, ok, bErr)
		}
	}
}

func TestSFTPShell_InteractiveMultiConfirmSkipDefaultForceOverrideAndBatchLocalCancel(t *testing.T) {
	defer goleak.VerifyNone(t)

	sess := newFakeSessionBackend()
	seedRemoteDir(sess, "/home/alice/dstdir")
	seedRemoteRegular(sess, "/home/alice/dstdir/a.log", "old", 701)
	seedRemoteRegular(sess, "/home/alice/a.log", "new-a", 702)
	seedRemoteRegular(sess, "/home/alice/b.log", "new-b", 703)

	rawTerm := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("cp *.log dstdir\rn\rquit\r")}
	var stdout, stderr bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:     sess,
		Stdin:       strings.NewReader(""),
		Stdout:      &stdout,
		Stderr:      &stderr,
		RawTerminal: rawTerm,
	}); err != nil {
		t.Fatalf("交互多文件答 n 跳过失败: %v\nstderr=%s", err, stderr.String())
	}
	if string(sess.objs["/home/alice/dstdir/a.log"].data) != "old" {
		t.Fatal("答 n 的 a.log 不得被覆写")
	}
	if _, ok := sess.objs["/home/alice/dstdir/b.log"]; !ok {
		t.Fatal("跳过 a.log 后必须继续复制 b.log")
	}

	stdout.Reset()
	stderr.Reset()
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:          sess,
		Stdin:            strings.NewReader("cp -n a.log dstdir/a.log\nrm b.log\nquit\n"),
		Stdout:           &stdout,
		Stderr:           &stderr,
		DefaultOverwrite: sftpshell.DefaultOverwriteForce,
		BatchStopOnError: false,
	}); err != nil {
		t.Fatalf("DefaultForce 覆盖测试失败: %v", err)
	}
	if _, ok := sess.objs["/home/alice/b.log"]; ok {
		t.Fatal("DefaultForce=true 时批处理 rm b.log 应放行删除")
	}
	if !strings.Contains(stderr.String(), engine.ErrAlreadyExists.Error()) {
		t.Fatalf("cp -n 覆盖 DefaultForce 期望触发 ErrAlreadyExists，stderr=%q", stderr.String())
	}

	sessCancel := newFakeSessionBackend()
	started := make(chan struct{})
	sessCancel.onLocalExec = func(ctx context.Context, _ engine.InteractiveLocalShellCommandRequest) (execution.ExitStatus, error) {
		close(started)
		<-ctx.Done()
		return algebraic.Zero[execution.ExitStatus](), ctx.Err()
	}
	intCh := make(chan struct{}, 1)
	stdout.Reset()
	stderr.Reset()
	var runErr error
	scopeErr := conc.RunWait(context.Background(), func(ctx context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error {
			<-started
			intCh <- struct{}{}
			return nil
		}); err != nil {
			return err
		}
		runErr = sftpshell.Run(ctx, sftpshell.Config{
			Session:          sessCancel,
			Stdin:            strings.NewReader("! sleep 30\n"),
			Stdout:           &stdout,
			Stderr:           &stderr,
			InterruptCh:      intCh,
			BatchStopOnError: true,
		})
		return nil
	})
	if scopeErr != nil || !errors.Is(runErr, sftpshell.ErrCommandCanceled) {
		t.Fatalf("批处理 ! 取消期望 ErrCommandCanceled，实际 scope=%v run=%v", scopeErr, runErr)
	}
}

type fakeLstatLocalFS struct {
	*fakeLocalFS
	lstatEntries map[string]sftpshell.LocalDirEntry
}

func (f *fakeLstatLocalFS) Lstat(_ context.Context, target pathalg.LocalDir) (sftpshell.LocalDirEntry, bool, error) {
	if e, ok := f.lstatEntries[target.String()]; ok {
		return e, true, nil
	}
	return f.statPath(target.String())
}

func TestSFTPShell_NonSandboxLRM_UsesLstatForSiblingDirSymlink(t *testing.T) {
	defer goleak.VerifyNone(t)

	initLocal, _ := pathalg.ParseLocalDir("/work")
	localFS := &fakeLstatLocalFS{
		fakeLocalFS: &fakeLocalFS{
			dirs: map[string][]sftpshell.LocalDirEntry{
				"/work": {
					{Name: "realdir", IsDir: true, Mode: fs.ModeDir | 0o755},
					{Name: "link_to_sibling_dir", IsDir: true, Mode: fs.ModeDir | 0o755},
				},
				"/work/realdir":             {},
				"/work/link_to_sibling_dir": {},
			},
		},
		lstatEntries: map[string]sftpshell.LocalDirEntry{
			"/work/link_to_sibling_dir": {Name: "link_to_sibling_dir", IsDir: false, Mode: fs.ModeSymlink | 0o777},
		},
	}

	sess := newFakeSessionBackend()
	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:         sess,
		Stdin:           strings.NewReader("lrm -f link_to_sibling_dir\nlrm -f realdir\nquit\n"),
		Stdout:          &stdout,
		Stderr:          &stderr,
		InitialLocalDir: algebraic.Some(initLocal),
		LocalFS:         localFS,
	})
	if err != nil {
		t.Fatalf("非沙箱 lrm Lstat 回归测试失败: %v\nstderr=%s", err, stderr.String())
	}
	if len(sess.localFsOps) != 1 || sess.localFsOps[0].Kind != engine.LocalFsOpRemove ||
		sess.localFsOps[0].Target.String() != "link_to_sibling_dir" || sess.localFsOps[0].Recursive {
		t.Fatalf("lrm -f link_to_sibling_dir 应无需 -r 直接删除软链且拦截 realdir，实际=%+v", sess.localFsOps)
	}
	if !strings.Contains(stderr.String(), "local path realdir is a directory (use 'lrm -r')") {
		t.Fatalf("lrm -f realdir 应报错提示使用 'lrm -r'，实际 stderr=%q", stderr.String())
	}
}
