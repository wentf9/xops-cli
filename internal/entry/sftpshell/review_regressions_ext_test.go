package sftpshell_test

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
)

type lstatOverrideLocalFS struct {
	fakeLocalFS
	lstatMap map[string]sftpshell.LocalDirEntry
}

func (f *lstatOverrideLocalFS) Lstat(_ context.Context, target pathalg.LocalDir) (sftpshell.LocalDirEntry, bool, error) {
	if e, ok := f.lstatMap[target.String()]; ok {
		return e, true, nil
	}
	return f.Stat(context.Background(), target)
}

func TestSFTPShell_LocalCopyMoveBatchStateAndNilLocalFSFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	initLocal, _ := pathalg.ParseLocalDir("/work")
	localFS := &fakeLocalFS{dirs: map[string][]sftpshell.LocalDirEntry{
		"/work": {
			{Name: "a.txt", Size: 2, Mode: 0o644},
			{Name: "b.txt", Size: 2, Mode: 0o644},
			{Name: "dst", IsDir: true, Mode: fs.ModeDir | 0o755},
		},
		"/work/dst": {
			{Name: "a.txt", Size: 1, Mode: 0o644},
			{Name: "b.txt", Size: 1, Mode: 0o644},
		},
	}}

	sessA := newFakeSessionBackend()
	sessA.localFS = localFS
	rawA := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("lcp a.txt b.txt dst\ra\rquit\r")}
	var outA, errA bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session: sessA, Stdin: strings.NewReader(""), Stdout: &outA, Stderr: &errA,
		RawTerminal: rawA, InitialLocalDir: algebraic.Some(initLocal), LocalFS: localFS,
	}); err != nil {
		t.Fatalf("lcp a 失败: %v\nstderr=%s", err, errA.String())
	}
	if len(sessA.localFsOps) != 2 || !strings.Contains(rawA.out.String(), "/work/dst/a.txt") || strings.Contains(rawA.out.String(), "/work/dst/b.txt") {
		t.Fatalf("lcp [a] 共享批次状态异常: ops=%d raw=%q", len(sessA.localFsOps), rawA.out.String())
	}

	sessS := newFakeSessionBackend()
	sessS.localFS = localFS
	rawS := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("lmv a.txt b.txt dst\rs\rquit\r")}
	var outS, errS bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session: sessS, Stdin: strings.NewReader(""), Stdout: &outS, Stderr: &errS,
		RawTerminal: rawS, InitialLocalDir: algebraic.Some(initLocal), LocalFS: localFS,
	}); err != nil {
		t.Fatalf("lmv s 失败: %v\nstderr=%s", err, errS.String())
	}
	if len(sessS.localFsOps) != 0 || !strings.Contains(rawS.out.String(), "/work/dst/a.txt") || strings.Contains(rawS.out.String(), "/work/dst/b.txt") {
		t.Fatalf("lmv [s] 共享批次状态异常: ops=%d raw=%q", len(sessS.localFsOps), rawS.out.String())
	}

	sessNil := newFakeSessionBackend()
	var outN, errN bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session: sessNil, Stdin: strings.NewReader("lmv a.txt b.txt\nquit\n"),
		Stdout: &outN, Stderr: &errN, InitialLocalDir: algebraic.Some(initLocal), BatchStopOnError: true,
	})
	if err != nil || len(sessNil.localFsOps) != 1 || sessNil.localFsOps[0].OverwritePolicy != engine.OverwriteAsk || sessNil.localFsOps[0].OverwritePrompt == nil {
		t.Fatalf("LocalFS==nil 无 -f/-n 应将 OverwriteAsk+Prompt 下放核心 LocalFsOp: err=%v ops=%+v", err, sessNil.localFsOps)
	}
	if _, pErr := sessNil.localFsOps[0].OverwritePrompt(context.Background(), "/work/b.txt", false); !errors.Is(pErr, engine.ErrAlreadyExists) {
		t.Fatalf("非交互 OverwritePrompt 必须 Fail-Closed 返回 ErrAlreadyExists，实际=%v", pErr)
	}
	var outNF, errNF bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session: sessNil, Stdin: strings.NewReader("lmv -f a.txt b.txt\nlcp -n a.txt c.txt\nquit\n"),
		Stdout: &outNF, Stderr: &errNF, InitialLocalDir: algebraic.Some(initLocal), BatchStopOnError: true,
	}); err != nil || len(sessNil.localFsOps) != 3 ||
		sessNil.localFsOps[1].OverwritePolicy != engine.OverwriteForce ||
		sessNil.localFsOps[2].OverwritePolicy != engine.OverwriteNoClobber || !sessNil.localFsOps[2].NoClobber {
		t.Fatalf("LocalFS==nil 带 -f/-n 策略透传异常: err=%v ops=%+v", err, sessNil.localFsOps)
	}
}

func TestSFTPShell_PutLstatSymlinkToDirAndRecursiveCoreOwnedConfirm(t *testing.T) {
	defer goleak.VerifyNone(t)
	initLocal, _ := pathalg.ParseLocalDir("/work")
	localFS := &lstatOverrideLocalFS{
		fakeLocalFS: fakeLocalFS{dirs: map[string][]sftpshell.LocalDirEntry{
			"/work": {
				{Name: "dirlink", IsDir: true, Mode: fs.ModeDir | 0o755},
				{Name: "realdir", IsDir: true, Mode: fs.ModeDir | 0o755},
			},
			"/work/realdir": {{Name: "f.txt", Size: 3, Mode: 0o644}},
		}},
		lstatMap: map[string]sftpshell.LocalDirEntry{
			"/work/dirlink": {Name: "dirlink", IsDir: false, Mode: fs.ModeSymlink | 0o777},
		},
	}

	sess := newFakeSessionBackend()
	seedRemoteRegular(sess, "/home/alice/existing_file", "old", 991)
	confirmCalls := 0
	var out, errBuf bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session: sess,
		Stdin:   strings.NewReader("put dirlink /home/alice/out_link\nput -r realdir /home/alice/existing_file\nquit\n"),
		Stdout:  &out, Stderr: &errBuf,
		InitialLocalDir: algebraic.Some(initLocal), LocalFS: localFS,
		ConfirmOverwrite: func(context.Context, string) (bool, error) {
			confirmCalls++
			return true, nil
		},
	})
	if err != nil {
		t.Fatalf("putSingle 回归脚本失败: %v\nstderr=%s", err, errBuf.String())
	}
	if len(sess.uploads) != 2 {
		t.Fatalf("期望 2 次 Upload 调用，实际=%d", len(sess.uploads))
	}
	if sess.uploads[0].Recursive {
		t.Fatalf("指向目录的本地符号链接 put 不得自动提升为 Recursive=true")
	}
	if confirmCalls != 0 || sess.uploads[1].OverwritePolicy != engine.OverwriteAsk {
		t.Fatalf("递归 put 不得在 sftpshell 顶层提前弹窗，应全权交由核心 Phase-2: confirmCalls=%d pol=%v", confirmCalls, sess.uploads[1].OverwritePolicy)
	}
}

func TestSFTPShell_RenameBackendDirectPolicyAndRecursiveNoClobberSingleFileSkip(t *testing.T) {
	defer goleak.VerifyNone(t)
	initLocal, _ := pathalg.ParseLocalDir("/work")
	localFS := &fakeLocalFS{dirs: map[string][]sftpshell.LocalDirEntry{
		"/work": {
			{Name: "single_file", Size: 5, Mode: 0o644},
			{Name: "existing_file", Size: 3, Mode: 0o644},
		},
	}}

	sessMv := newFakeSessionBackend()
	seedRemoteRegular(sessMv, "/home/alice/src.txt", "new", 1001)
	seedRemoteRegular(sessMv, "/home/alice/dst.txt", "old", 1002)
	var outMv, errMv bytes.Buffer
	mvErr := sftpshell.Run(context.Background(), sftpshell.Config{
		Session: sessMv, Stdin: strings.NewReader("mv src.txt dst.txt\n"),
		Stdout: &outMv, Stderr: &errMv, BatchStopOnError: true,
	})
	if !errors.Is(mvErr, engine.ErrAlreadyExists) || len(sessMv.renameReqs) != 0 {
		t.Fatalf("非交互 mv 已有目标必须经 RenameWithOptions(OverwriteAsk) 失败关闭: err=%v renames=%+v", mvErr, sessMv.renameReqs)
	}

	sessLcp := newFakeSessionBackend()
	sessLcp.localFS = localFS
	var outLcp, errLcp bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session: sessLcp, Stdin: strings.NewReader("lcp -r -n single_file existing_file\nquit\n"),
		Stdout: &outLcp, Stderr: &errLcp, InitialLocalDir: algebraic.Some(initLocal), LocalFS: localFS,
	}); err != nil {
		t.Fatalf("lcp -r -n single_file existing_file 失败: %v\nstderr=%s", err, errLcp.String())
	}
	if !strings.Contains(outLcp.String(), "skipped existing_file (already exists)") || strings.Contains(outLcp.String(), "copied local") {
		t.Fatalf("lcp -r -n 单文件跳过输出异常: stdout=%q", outLcp.String())
	}
}
