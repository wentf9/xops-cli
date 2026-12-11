package sftpshell_test

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type failingStatLocalFS struct {
	statErr error
}

func (f failingStatLocalFS) ReadDir(context.Context, pathalg.LocalDir) ([]sftpshell.LocalDirEntry, error) {
	return nil, f.statErr
}
func (f failingStatLocalFS) IsDir(context.Context, pathalg.LocalDir) (bool, error) { return false, nil }
func (f failingStatLocalFS) Stat(context.Context, pathalg.LocalDir) (sftpshell.LocalDirEntry, bool, error) {
	return sftpshell.LocalDirEntry{}, false, f.statErr
}
func (f failingStatLocalFS) Lstat(context.Context, pathalg.LocalDir) (sftpshell.LocalDirEntry, bool, error) {
	return sftpshell.LocalDirEntry{}, false, f.statErr
}

func TestSFTPShell_SymlinkPolicySetFlagsAndHint(t *testing.T) {
	defer goleak.VerifyNone(t)

	sess := newFakeSessionBackend()
	seedRemoteDir(sess, "/home/alice/realdir")
	seedRemoteRegular(sess, "/home/alice/file.txt", "body", 501)
	sess.objs["/home/alice/dirlink"] = &fakeRemoteObj{
		fileType: engine.RemoteFileSymlink, linkTo: "/home/alice/realdir",
		mode: fs.ModeSymlink | 0o777, mtime: time.Now().UTC(), ino: 502,
	}
	initLocal, _ := pathalg.ParseLocalDir("/work")
	localFS := &fakeLocalFS{dirs: map[string][]sftpshell.LocalDirEntry{
		"/work": {{Name: "a.txt", Size: 4, Mode: 0o644}},
	}}

	script := strings.Join([]string{
		"set",
		"get dirlink d1",
		"get -L dirlink d2",
		"get --symlink-policy skip file.txt f_skip",
		"get --symlink-policy=contained_relative file.txt f_rel",
		"set symlink-policy follow",
		"set",
		"get file.txt f_inherited",
		"put -L a.txt /home/alice/a_up.txt",
		"put --symlink-policy skip a.txt /home/alice/a_skip.txt",
		"quit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session: sess, Stdin: strings.NewReader(script), Stdout: &stdout, Stderr: &stderr,
		InitialLocalDir: algebraic.Some(initLocal), LocalFS: localFS,
	})
	if err != nil {
		t.Fatalf("symlink-policy 会话流程失败: %v\nstderr=%s", err, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "symlink-policy = reject") || !strings.Contains(out, "symlink-policy = follow") {
		t.Fatalf("set 输出未反映 reject -> follow 切换: %q", out)
	}
	if len(sess.downloads) != 5 ||
		sess.downloads[0].SymlinkPolicy != pathalg.SymlinkReject || sess.downloads[0].Recursive ||
		sess.downloads[1].SymlinkPolicy != pathalg.SymlinkFollow || !sess.downloads[1].Recursive ||
		sess.downloads[2].SymlinkPolicy != pathalg.SymlinkSkip ||
		sess.downloads[3].SymlinkPolicy != pathalg.SymlinkContainedRelative ||
		sess.downloads[4].SymlinkPolicy != pathalg.SymlinkFollow {
		t.Fatalf("get 软链策略与目录软链递归判定失配: %+v", sess.downloads)
	}
	if len(sess.uploads) != 2 ||
		sess.uploads[0].SymlinkPolicy != pathalg.SymlinkFollowOperatorSource ||
		sess.uploads[1].SymlinkPolicy != pathalg.SymlinkSkip {
		t.Fatalf("put 软链策略透传失配: %+v", sess.uploads)
	}

	assertSFTPShellSymlinkSyntaxAndHint(t, initLocal, localFS)
}

func assertSFTPShellSymlinkSyntaxAndHint(t *testing.T, initLocal pathalg.LocalDir, localFS *fakeLocalFS) {
	t.Helper()
	for _, tc := range []struct {
		cmd    string
		wantID domi18n.MessageID
	}{
		{"set symlink-policy bogus\n", i18n.KeySFTPInvalidSymlinkPolicy},
		{"set unknown-opt val\n", i18n.KeySFTPUnknownSetOption},
		{"put --symlink-policy follow a.txt /home/alice/x\n", i18n.KeySFTPInvalidSymlinkPolicy},
	} {
		var o, e bytes.Buffer
		cErr := sftpshell.Run(context.Background(), sftpshell.Config{
			Session: newFakeSessionBackend(), Stdin: strings.NewReader(tc.cmd), Stdout: &o, Stderr: &e,
			InitialLocalDir: algebraic.Some(initLocal), LocalFS: localFS, BatchStopOnError: true,
		})
		if id, ok := domi18n.ErrorID(cErr); !ok || id != tc.wantID {
			t.Fatalf("%q 期望 %q，实际=(%q,%v) err=%v", strings.TrimSpace(tc.cmd), tc.wantID, id, ok, cErr)
		}
	}

	hintSess := newFakeSessionBackend()
	hintSess.onDownload = func(context.Context, engine.SFTPDownloadRequest) (engine.SCPDownloadResult, error) {
		return algebraic.Zero[engine.SCPDownloadResult](), engine.ErrSymlinkRejected
	}
	var ho, he bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session: hintSess, Stdin: strings.NewReader("get /home/alice/sym out.txt\nquit\n"),
		Stdout: &ho, Stderr: &he, InitialLocalDir: algebraic.Some(initLocal), LocalFS: localFS,
	}); err != nil {
		t.Fatalf("ErrSymlinkRejected 提示测试失败: %v", err)
	}
	if !strings.Contains(he.String(), "set symlink-policy") || !strings.Contains(he.String(), "--symlink-policy") {
		t.Fatalf("stderr 缺少软链策略可操作引导提示: %q", he.String())
	}
}

func TestSFTPShell_CmdWriteOverwriteConfirmAndFlags(t *testing.T) {
	defer goleak.VerifyNone(t)

	sess := newFakeSessionBackend()
	seedRemoteRegular(sess, "/home/alice/exist.txt", "original", 601)

	var o1, e1 bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session: sess, Stdin: strings.NewReader("write -f -n exist.txt hacked\n"),
		Stdout: &o1, Stderr: &e1, BatchStopOnError: true,
	})
	if !errors.Is(err, sftpshell.ErrSyntax) || !domi18n.HasErrorID(err, i18n.KeySFTPConflictingFlags) {
		t.Fatalf("write -f -n 期望冲突错误，实际=%v", err)
	}

	var o2, e2 bytes.Buffer
	err = sftpshell.Run(context.Background(), sftpshell.Config{
		Session: sess, Stdin: strings.NewReader("write exist.txt blocked\n"),
		Stdout: &o2, Stderr: &e2, BatchStopOnError: true,
	})
	if !errors.Is(err, engine.ErrAlreadyExists) || !domi18n.HasErrorID(err, i18n.KeySFTPOverwriteNonInteractive) ||
		string(sess.objs["/home/alice/exist.txt"].data) != "original" {
		t.Fatalf("非交互 write 覆写应失败关闭: err=%v data=%q", err, string(sess.objs["/home/alice/exist.txt"].data))
	}

	raw := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("write exist.txt denied\rn\rwrite exist.txt confirmed\ry\rwrite -f exist.txt forced\rquit\r")}
	var o3, e3 bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session: sess, Stdin: strings.NewReader(""), Stdout: &o3, Stderr: &e3, RawTerminal: raw,
	}); err != nil {
		t.Fatalf("交互 write 测试失败: %v\nstderr=%s", err, e3.String())
	}
	if string(sess.objs["/home/alice/exist.txt"].data) != "forced" || !strings.Contains(o3.String(), "wrote") {
		t.Fatalf("交互 write 结果失配: data=%q stdout=%q", string(sess.objs["/home/alice/exist.txt"].data), o3.String())
	}
}

func TestSFTPShell_MultiFileOverwriteBatchAndRecursiveBridge(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertSFTPShellMultiPutAndSkipAll(t)
	assertSFTPShellMultiMVQuitAndCPAll(t)
	assertSFTPShellRecursiveOverwritePromptBridge(t)
	assertSFTPShellLocalStatFailClosedNonScoped(t)
}

func assertSFTPShellMultiPutAndSkipAll(t *testing.T) {
	t.Helper()
	initLocal, _ := pathalg.ParseLocalDir("/work")
	localFS := &fakeLocalFS{dirs: map[string][]sftpshell.LocalDirEntry{
		"/work": {
			{Name: "f1.txt", Size: 2, Mode: 0o644},
			{Name: "f2.txt", Size: 2, Mode: 0o644},
			{Name: "f3.txt", Size: 2, Mode: 0o644},
			{Name: "f4.txt", Size: 2, Mode: 0o644},
		},
	}}
	seedDest := func() *fakeSessionBackend {
		s := newFakeSessionBackend()
		seedRemoteDir(s, "/home/alice/dst")
		for i, name := range []string{"f1.txt", "f2.txt", "f3.txt", "f4.txt"} {
			seedRemoteRegular(s, "/home/alice/dst/"+name, "old", uint64(700+i))
		}
		return s
	}

	sessA := seedDest()
	rawA := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("put f1.txt f2.txt f3.txt f4.txt dst\rn\ry\ra\rquit\r")}
	var oA, eA bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session: sessA, Stdin: strings.NewReader(""), Stdout: &oA, Stderr: &eA,
		RawTerminal: rawA, InitialLocalDir: algebraic.Some(initLocal), LocalFS: localFS,
	}); err != nil {
		t.Fatalf("多源 put n/y/a 失败: %v\nstderr=%s", err, eA.String())
	}
	if len(sessA.uploads) != 3 || !strings.Contains(oA.String(), "skipped /home/alice/dst/f1.txt") ||
		!strings.Contains(rawA.out.String(), "[a]all") {
		t.Fatalf("多源 put n/y/a 失配: uploads=%d stdout=%q term=%q", len(sessA.uploads), oA.String(), rawA.out.String())
	}

	sessS := seedDest()
	rawS := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("put f1.txt f2.txt f3.txt dst\rs\rquit\r")}
	var oS, eS bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session: sessS, Stdin: strings.NewReader(""), Stdout: &oS, Stderr: &eS,
		RawTerminal: rawS, InitialLocalDir: algebraic.Some(initLocal), LocalFS: localFS,
	}); err != nil {
		t.Fatalf("多源 put s 失败: %v\nstderr=%s", err, eS.String())
	}
	if len(sessS.uploads) != 0 || !strings.Contains(oS.String(), "skipped /home/alice/dst/f3.txt") {
		t.Fatalf("多源 put s 应跳过全部冲突: uploads=%d stdout=%q", len(sessS.uploads), oS.String())
	}
}

func assertSFTPShellMultiMVQuitAndCPAll(t *testing.T) {
	t.Helper()
	sess := newFakeSessionBackend()
	seedRemoteDir(sess, "/home/alice/dst")
	for i, name := range []string{"f1.txt", "f2.txt", "f3.txt"} {
		seedRemoteRegular(sess, "/home/alice/"+name, "src", uint64(800+i))
		seedRemoteRegular(sess, "/home/alice/dst/"+name, "old", uint64(850+i))
	}
	raw := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("mv f1.txt f2.txt dst\rq\rcp f1.txt f2.txt f3.txt dst\ra\rquit\r")}
	var out, errBuf bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session: sess, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf, RawTerminal: raw,
	}); err != nil {
		t.Fatalf("多源 mv q / cp a 失败: %v\nstderr=%s", err, errBuf.String())
	}
	if len(sess.renameReqs) != 0 || len(sess.copyReqs) != 3 {
		t.Fatalf("mv q / cp a 失配: renames=%d copies=%d", len(sess.renameReqs), len(sess.copyReqs))
	}
}

func assertSFTPShellRecursiveOverwritePromptBridge(t *testing.T) {
	t.Helper()
	initLocal, _ := pathalg.ParseLocalDir("/work")
	localFS := &fakeLocalFS{dirs: map[string][]sftpshell.LocalDirEntry{
		"/work":      {{Name: "ldir", IsDir: true, Mode: fs.ModeDir | 0o755}},
		"/work/ldir": {{Name: "a.txt", Size: 2, Mode: 0o644}},
	}}
	sess := newFakeSessionBackend()
	seedRemoteDir(sess, "/home/alice/ldir")
	seedRemoteDir(sess, "/home/alice/rdir")
	seedRemoteRegular(sess, "/home/alice/rdir/b.txt", "b", 901)
	localFS.dirs["/work/rdir"] = []sftpshell.LocalDirEntry{{Name: "b.txt", Size: 1, Mode: 0o644}}
	localFS.dirs["/work"] = append(localFS.dirs["/work"], sftpshell.LocalDirEntry{Name: "rdir", IsDir: true, Mode: fs.ModeDir | 0o755})

	var upDec1, upDec2 engine.OverwriteDecision
	sess.onUpload = func(ctx context.Context, req engine.SFTPUploadRequest) (engine.SCPUploadResult, error) {
		if req.OverwritePolicy != engine.OverwriteAsk || req.OverwritePrompt == nil {
			t.Errorf("递归 put 应透传 OverwriteAsk 与 OverwritePrompt: pol=%v nil=%v", req.OverwritePolicy, req.OverwritePrompt == nil)
		} else {
			var err error
			upDec1, err = req.OverwritePrompt(ctx, "/home/alice/ldir/a.txt", true)
			if err == nil {
				upDec2, err = req.OverwritePrompt(ctx, "/home/alice/ldir/b.txt", true)
			}
			if err != nil {
				return algebraic.Zero[engine.SCPUploadResult](), err
			}
		}
		return engine.SCPUploadResult{RemotePath: req.RemoteDest, FilesUploaded: 1}, nil
	}
	raw := &fakeRawTerminal{tty: true, in: bytes.NewBufferString("put -r ldir\ra\rget -r rdir\rquit\r")}
	var out, errBuf bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session: sess, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf,
		RawTerminal: raw, InitialLocalDir: algebraic.Some(initLocal), LocalFS: localFS,
	}); err != nil {
		t.Fatalf("递归覆盖桥接测试失败: %v\nstderr=%s", err, errBuf.String())
	}
	if upDec1 != engine.OverwriteDecisionOverwriteAll || upDec2 != engine.OverwriteDecisionOverwriteAll {
		t.Fatalf("递归桥接批次状态未生效: dec1=%v dec2=%v", upDec1, upDec2)
	}
	if len(sess.downloads) != 1 || sess.downloads[0].OverwritePolicy != engine.OverwriteAsk || sess.downloads[0].OverwritePrompt == nil {
		t.Fatalf("递归 get 遇已有本地目录应跳过顶层确认并透传 OverwriteAsk + OverwritePrompt: %+v", sess.downloads)
	}
}

func assertSFTPShellLocalStatFailClosedNonScoped(t *testing.T) {
	t.Helper()
	initLocal, _ := pathalg.ParseLocalDir("/work")
	sess := newFakeSessionBackend()
	seedRemoteRegular(sess, "/home/alice/doc.txt", "data", 950)

	var out, errBuf bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:          sess,
		Stdin:            strings.NewReader("get doc.txt out.txt\n"),
		Stdout:           &out,
		Stderr:           &errBuf,
		InitialLocalDir:  algebraic.Some(initLocal),
		LocalFS:          failingStatLocalFS{statErr: fs.ErrPermission},
		ScopedLocalOnly:  false,
		BatchStopOnError: true,
	})
	if !errors.Is(err, fs.ErrPermission) || len(sess.downloads) != 0 {
		t.Fatalf("非沙箱模式 localStat 出错必须 Fail-Closed 阻断下载: err=%v downloads=%d", err, len(sess.downloads))
	}
}

func TestSFTPShell_RememberModeAndAliasForwarding(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name                string
		mode                algebraic.Option[engine.RememberPromptedMode]
		allowNonInteractive bool
		rawAlias            string
		wantAlias           string
	}{
		{
			name:                "always_with_trimmed_alias_and_non_interactive",
			mode:                algebraic.Some(engine.RememberAlways),
			allowNonInteractive: true,
			rawAlias:            "  prod-web  ",
			wantAlias:           "prod-web",
		},
		{
			name:      "never_empty_alias",
			mode:      algebraic.Some(engine.RememberNever),
			rawAlias:  "",
			wantAlias: "",
		},
		{
			name:      "none_whitespace_alias",
			mode:      algebraic.None[engine.RememberPromptedMode](),
			rawAlias:  "   ",
			wantAlias: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertSFTPShellRememberForwardCase(t, tc.mode, tc.allowNonInteractive, tc.rawAlias, tc.wantAlias)
		})
	}
}

func assertSFTPShellRememberForwardCase(
	t *testing.T,
	mode algebraic.Option[engine.RememberPromptedMode],
	allowNonInteractive bool,
	rawAlias, wantAlias string,
) {
	t.Helper()
	var captured engine.OpenSFTPSessionRequest
	opened := 0
	var out, errBuf bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		OpenSession: func(_ context.Context, req engine.OpenSFTPSessionRequest) (sftpshell.SessionBackend, error) {
			opened++
			captured = req
			return newFakeSessionBackend(), nil
		},
		TargetSpec:                  "alice@10.0.0.1",
		RememberMode:                mode,
		RememberAllowNonInteractive: allowNonInteractive,
		RememberAlias:               rawAlias,
		Stdin:                       strings.NewReader("quit\n"),
		Stdout:                      &out,
		Stderr:                      &errBuf,
	})
	if err != nil {
		t.Fatalf("sftpshell.Run 失败: %v\nstderr=%s", err, errBuf.String())
	}
	if opened != 1 || !captured.ExplicitCLI || captured.RememberAllowNonInteractive != allowNonInteractive || captured.RememberAlias != wantAlias {
		t.Fatalf("OpenSession 透传失配: opened=%d explicit=%v allowNonInt=%v alias=%q(want %q)", opened, captured.ExplicitCLI, captured.RememberAllowNonInteractive, captured.RememberAlias, wantAlias)
	}
	gotMode, gotHas := captured.RememberMode.Get()
	wantMode, wantHas := mode.Get()
	if gotHas != wantHas || gotMode != wantMode {
		t.Fatalf("RememberMode 透传失配: got=(%v,%v), want=(%v,%v)", gotMode, gotHas, wantMode, wantHas)
	}
}

func TestSFTPShell_ZeroPrematurePromptsAndRecursiveNoClobberSkip(t *testing.T) {
	defer goleak.VerifyNone(t)
	initLocal, _ := pathalg.ParseLocalDir("/work")
	localFS := &lstatOverrideLocalFS{
		fakeLocalFS: fakeLocalFS{dirs: map[string][]sftpshell.LocalDirEntry{
			"/work": {
				{Name: "dirlink", IsDir: true, Mode: fs.ModeDir | 0o755},
				{Name: "realdir", IsDir: true, Mode: fs.ModeDir | 0o755},
				{Name: "local_sym", Size: 5, Mode: fs.ModeSymlink | 0o777},
			},
			"/work/realdir": {{Name: "f.txt", Size: 3, Mode: 0o644}},
		}},
		lstatMap: map[string]sftpshell.LocalDirEntry{
			"/work/dirlink": {Name: "dirlink", IsDir: false, Mode: fs.ModeSymlink | 0o777},
		},
	}

	sess := newFakeSessionBackend()
	sess.localFS = localFS
	seedRemoteRegular(sess, "/home/alice/existing.txt", "old", 701)
	seedRemoteDir(sess, "/home/alice/rdir")
	seedRemoteRegular(sess, "/home/alice/rdir/a.txt", "new-a", 702)
	seedRemoteRegular(sess, "/home/alice/rdir/b.txt", "new-b", 703)
	seedRemoteDir(sess, "/home/alice/rdst")
	seedRemoteDir(sess, "/home/alice/rdst/rdir")
	seedRemoteRegular(sess, "/home/alice/rdst/rdir/a.txt", "keep-a", 704)

	sess.onUpload = func(_ context.Context, req engine.SFTPUploadRequest) (engine.SCPUploadResult, error) {
		if req.SymlinkPolicy == pathalg.SymlinkSkip && req.Source.BaseName() == "local_sym" {
			return engine.SCPUploadResult{RemotePath: req.RemoteDest, SymlinksSkipped: 1}, nil
		}
		if req.Source.BaseName() == "missing.txt" {
			return engine.SCPUploadResult{}, engine.ErrNotFound
		}
		return engine.SCPUploadResult{RemotePath: req.RemoteDest, FilesUploaded: 1}, nil
	}

	confirmCalls := 0
	script := strings.Join([]string{
		"put --symlink-policy skip local_sym /home/alice/existing.txt",
		"put missing.txt /home/alice/existing.txt",
		"mv existing.txt existing.txt",
		"write sub hello",
		"cp -r -n rdir rdst",
		"lcp -r -n realdir outdir",
		"lcp -f dirlink out_link",
		"quit",
	}, "\n") + "\n"

	var out, errBuf bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session: sess, Stdin: strings.NewReader(script), Stdout: &out, Stderr: &errBuf,
		InitialLocalDir: algebraic.Some(initLocal), LocalFS: localFS,
		ConfirmOverwrite: func(context.Context, string) (bool, error) {
			confirmCalls++
			return true, nil
		},
	}); err != nil {
		t.Fatalf("sftpshell 无预弹窗与递归跳过回归脚本失败: %v\nstderr=%s", err, errBuf.String())
	}
	if confirmCalls != 0 {
		t.Fatalf("源跳过/缺失/自重命名/目录目标与 -r -n 必须 0 覆盖弹窗，实际=%d", confirmCalls)
	}
	assertZeroPrematurePromptsOutcome(t, sess, out.String())
}

func assertZeroPrematurePromptsOutcome(t *testing.T, sess *fakeSessionBackend, stdout string) {
	t.Helper()
	if len(sess.copyTreeReqs) != 1 || sess.copyTreeReqs[0].OverwritePolicy != engine.OverwriteSkip || sess.copyTreeReqs[0].NoClobber {
		t.Fatalf("cp -r -n 必须透传 OverwriteSkip + NoClobber=false: %+v", sess.copyTreeReqs)
	}
	if sess.objs["/home/alice/rdst/rdir/a.txt"] == nil || string(sess.objs["/home/alice/rdst/rdir/a.txt"].data) != "keep-a" ||
		sess.objs["/home/alice/rdst/rdir/b.txt"] == nil || string(sess.objs["/home/alice/rdst/rdir/b.txt"].data) != "new-b" {
		t.Fatalf("cp -r -n 应跳过已有 rdst/rdir/a.txt 并复制新文件 rdst/rdir/b.txt")
	}
	if !strings.Contains(stdout, "skipped 1 existing file(s)") {
		t.Fatalf("cp -r -n 期望输出跳过文件汇总，实际 stdout=%q", stdout)
	}
	if len(sess.localFsOps) != 2 {
		t.Fatalf("期望 2 次 LocalFsOp（lcp -r -n 与 lcp -f dirlink），实际=%d", len(sess.localFsOps))
	}
	if sess.localFsOps[0].OverwritePolicy != engine.OverwriteSkip || sess.localFsOps[0].NoClobber || !sess.localFsOps[0].Recursive {
		t.Fatalf("lcp -r -n 必须透传 OverwriteSkip + NoClobber=false + Recursive=true: %+v", sess.localFsOps[0])
	}
	if sess.localFsOps[1].Recursive {
		t.Fatalf("lcp 指向目录的本机软链必须经 Lstat 保持 Recursive=false: %+v", sess.localFsOps[1])
	}
}

func TestSFTPShell_SymlinkPolicyAllowedHintAndOverwriteAbortedRender(t *testing.T) {
	defer goleak.VerifyNone(t)
	initLocal, _ := pathalg.ParseLocalDir("/work")
	localFS := &fakeLocalFS{dirs: map[string][]sftpshell.LocalDirEntry{
		"/work": {{Name: "a.txt", Size: 2, Mode: 0o644}, {Name: "dir", IsDir: true, Mode: fs.ModeDir | 0o755}},
	}}

	assertSymlinkPolicyAllowedCases(t, initLocal, localFS)
	assertSymlinkHintAndAbortRender(t)
}

func assertSymlinkPolicyAllowedCases(t *testing.T, initLocal pathalg.LocalDir, localFS *fakeLocalFS) {
	t.Helper()
	cases := []struct {
		name       string
		cmd        string
		scoped     bool
		defaultRec bool
		wantAllow  string
		forbid     string
	}{
		{"put_single_follow", "put --symlink-policy follow a.txt /home/alice/x\n", false, false, "reject|skip|follow_operator_source", "contained_relative"},
		{"put_single_bogus", "put --symlink-policy bogus a.txt /home/alice/x\n", false, false, "(expected: reject|skip|follow_operator_source)", "contained_relative"},
		{"put_recursive_follow_op", "put -r --symlink-policy follow_operator_source dir /home/alice/d\n", false, false, "(expected: reject|skip)", "follow_operator_source)"},
		{"put_recursive_bogus", "put -r --symlink-policy bogus dir /home/alice/d\n", false, false, "(expected: reject|skip)", "follow_operator_source"},
		{"put_bogus_then_recursive", "put --symlink-policy bogus -r dir /home/alice/d\n", false, false, "(expected: reject|skip)", "follow_operator_source"},
		{"put_default_rec_bogus", "put --symlink-policy bogus a.txt /home/alice/x\n", false, true, "(expected: reject|skip)", "follow_operator_source"},
		{"put_scoped_bogus", "put --symlink-policy bogus a.txt /home/alice/x\n", true, false, "(expected: reject|skip)", "follow_operator_source"},
		{"get_follow_op", "get --symlink-policy follow_operator_source note.txt a.txt\n", false, false, "reject|skip|follow|contained_relative", "follow_operator_source)"},
		{"set_scoped_bogus", "set symlink-policy bogus\n", true, false, "(expected: reject|skip|follow|contained_relative)", "follow_operator_source"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			err := sftpshell.Run(context.Background(), sftpshell.Config{
				Session: newFakeSessionBackend(), Stdin: strings.NewReader(tc.cmd),
				Stdout: &out, Stderr: &errBuf, BatchStopOnError: true,
				InitialLocalDir: algebraic.Some(initLocal), LocalFS: localFS,
				ScopedLocalOnly: tc.scoped, DefaultRecursive: tc.defaultRec,
			})
			if !errors.Is(err, sftpshell.ErrSyntax) || !domi18n.HasErrorID(err, i18n.KeySFTPInvalidSymlinkPolicy) {
				t.Fatalf("%s 期望 ErrSyntax+KeySFTPInvalidSymlinkPolicy，实际=%v", tc.name, err)
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.wantAllow) || strings.Contains(msg, tc.forbid) {
				t.Fatalf("%s 允许列表文案失配: got=%q wantContain=%q forbid=%q", tc.name, msg, tc.wantAllow, tc.forbid)
			}
		})
	}
}

func assertSymlinkHintAndAbortRender(t *testing.T) {
	t.Helper()
	baseLoc, err := i18n.DefaultLocalizer()
	if err != nil {
		t.Fatalf("DefaultLocalizer: %v", err)
	}
	for _, lang := range []domi18n.Locale{domi18n.LocaleEn, domi18n.LocaleZh} {
		loc := baseLoc.WithLocale(lang)
		hint := loc.T(i18n.KeySFTPMsgSymlinkRejectedHint, i18n.BoundStr("err", "rejected"))
		if !strings.Contains(hint, "get --symlink-policy <skip|follow|contained_relative>") ||
			!strings.Contains(hint, "put --symlink-policy <skip|follow_operator_source>") ||
			!strings.Contains(hint, "set symlink-policy <mode>") {
			t.Fatalf("locale=%s symlink hint 失配: %q", lang, hint)
		}
		abortErr := i18n.EF(sftpshell.ErrCommandCanceled, i18n.KeySFTPOverwriteAborted, i18n.BoundStr("path", "/home/alice/a.txt"))
		rendered := sftpparse.FormatCommandError(loc, abortErr, sftpshell.ErrCommandCanceled)
		if !strings.Contains(rendered, "/home/alice/a.txt") || rendered == loc.T(i18n.KeySFTPMsgCanceled) {
			t.Fatalf("locale=%s FormatCommandError(KeySFTPOverwriteAborted) 应渲染具体覆写取消路径，实际=%q", lang, rendered)
		}
	}
}
