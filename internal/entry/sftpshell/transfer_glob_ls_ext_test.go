package sftpshell_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"fmt"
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
	"github.com/wentf9/xops-cli/internal/i18n"
)

func mustRemoteStatVFS(t *testing.T, availBytes uint64) engine.RemoteStatVFS {
	t.Helper()
	blocks := availBytes / 1024
	raw := fmt.Sprintf(`{"block_size":1024,"total_blocks":10000,"free_blocks":%d,"available_blocks":%d}`, blocks, blocks)
	var v engine.RemoteStatVFS
	if err := jsonv2.Unmarshal([]byte(raw), &v); err != nil {
		t.Fatalf("Unmarshal RemoteStatVFS: %v", err)
	}
	return v
}

func TestSFTPShell_AutoDirDetectTargetAutoJoinMultiSkipStatVFSAndDefaults(t *testing.T) {
	defer goleak.VerifyNone(t)

	wantScriptMod := time.Date(2024, time.July, 4, 9, 15, 0, 0, time.UTC)
	wantKeyMod := time.Date(2023, time.December, 1, 6, 0, 0, 0, time.UTC)

	sess := newFakeSessionBackend()
	seedRemoteDir(sess, "/home/alice/rdir")
	seedRemoteRegular(sess, "/home/alice/rdir/x.txt", "x", 401)
	seedRemoteDir(sess, "/home/alice/dstdir")
	seedRemoteRegular(sess, "/home/alice/dstdir/f1.txt", "existing", 402)
	seedRemoteRegular(sess, "/home/alice/f1.txt", "src1", 403)
	seedRemoteRegular(sess, "/home/alice/f2.txt", "src2", 404)
	seedRemoteRegular(sess, "/home/alice/report_2026.csv", "csv-body", 405)
	sess.onStatVFS = func(_ context.Context, p pathalg.RemotePath) (engine.RemoteStatVFS, error) {
		if p.String() == "/home/alice" {
			return mustRemoteStatVFS(t, 1024), nil
		}
		return algebraic.Zero[engine.RemoteStatVFS](), engine.ErrNotFound
	}

	initLocal, _ := pathalg.ParseLocalDir("/work")
	localFS := &fakeLocalFS{
		dirs: map[string][]sftpshell.LocalDirEntry{
			"/work": {
				{Name: "ldir", IsDir: true, Mode: fs.ModeDir | 0o755},
				{Name: "out", IsDir: true, Mode: fs.ModeDir | 0o755},
				{Name: "big.bin", Size: 8192, Mode: 0o755, ModTime: wantScriptMod},
				{Name: "secret.key", Size: 32, Mode: 0o600, ModTime: wantKeyMod},
			},
			"/work/ldir": {{Name: "inner.txt", Size: 4096, Mode: 0o644}},
			"/work/out":  {{Name: "f1.txt", Size: 10, Mode: 0o644}},
		},
	}

	script := strings.Join([]string{
		"put ldir",
		"put big.bin new/b.bin",
		"put -p secret.key new/secret.key",
		"get rdir",
		"get f2.txt out",
		"get report_*.csv latest.csv",
		"cp rdir rdir_copy",
		"cp -n f1.txt f2.txt dstdir",
		"mv f2.txt dstdir",
		"mv -f f2.txt dstdir",
		"lcp ldir out",
		"lmv -f big.bin out",
		"quit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:            sess,
		Stdin:              strings.NewReader(script),
		Stdout:             &stdout,
		Stderr:             &stderr,
		InitialLocalDir:    algebraic.Some(initLocal),
		LocalFS:            localFS,
		DefaultOverwrite:   sftpshell.DefaultOverwriteNoClobber,
		DefaultConcurrency: 4,
		DefaultChunkSize:   1 << 20,
		DefaultPreserve:    true,
	})
	if err != nil {
		t.Fatalf("M3 传输与默认值综合测试失败: %v\nstderr=%s", err, stderr.String())
	}
	assertM3TransferAndDefaultsOutcome(t, sess, stdout.String(), stderr.String(), wantScriptMod, wantKeyMod)
	assertM3MultiSourceFlagConflictsAndTOCTOUSkip(t, sess, initLocal, localFS)
}

func assertM3TransferAndDefaultsOutcome(t *testing.T, sess *fakeSessionBackend, stdout, stderr string, wantScriptMod, wantKeyMod time.Time) {
	t.Helper()
	assertM3UploadAndDownloadOutcome(t, sess, stderr, wantScriptMod, wantKeyMod)
	assertM3CopyMoveAndLocalOpsOutcome(t, sess, stdout)
}

func assertM3UploadAndDownloadOutcome(t *testing.T, sess *fakeSessionBackend, stderr string, wantScriptMod, wantKeyMod time.Time) {
	t.Helper()
	if len(sess.uploads) != 3 || !sess.uploads[0].Recursive || sess.uploads[0].Concurrency != 4 || sess.uploads[0].ChunkSize != 1<<20 || !sess.uploads[0].PreserveMode {
		t.Fatalf("put 自动目录识别与会话默认值透传失配: %+v", sess.uploads)
	}
	if gotPerm := sess.uploads[1].Perm.OrElse(0); gotPerm != 0o755 || !sess.uploads[1].ModTime.OrElse(time.Time{}).Equal(wantScriptMod) {
		t.Fatalf("单文件 put DefaultPreserve 未透传 0755/ModTime: perm=%o mtime=%v", gotPerm, sess.uploads[1].ModTime)
	}
	if gotPerm := sess.uploads[2].Perm.OrElse(0); gotPerm != 0o600 || !sess.uploads[2].ModTime.OrElse(time.Time{}).Equal(wantKeyMod) {
		t.Fatalf("单文件 put -p 未保留 0600/ModTime: perm=%o mtime=%v", gotPerm, sess.uploads[2].ModTime)
	}
	if !strings.Contains(stderr, "warning: remote filesystem at /home/alice") {
		t.Fatalf("StatVFS 空间不足应输出告警，stderr=%q", stderr)
	}
	if len(sess.downloads) != 3 || !sess.downloads[0].Recursive ||
		sess.downloads[1].LocalRoot.String() != "/work/out" || sess.downloads[1].LocalDest.String() != "f2.txt" ||
		sess.downloads[2].LocalRoot.String() != "/work" || sess.downloads[2].LocalDest.String() != "latest.csv" {
		t.Fatalf("get 自动目录识别、目录自动拼接或单匹配通配重命名失配: %+v", sess.downloads)
	}
}

func assertM3CopyMoveAndLocalOpsOutcome(t *testing.T, sess *fakeSessionBackend, stdout string) {
	t.Helper()
	if len(sess.copyTreeReqs) != 1 || sess.copyTreeReqs[0].DstPath.String() != "/home/alice/rdir_copy" {
		t.Fatalf("cp 源目录未自动调用 CopyTree: %+v", sess.copyTreeReqs)
	}
	if !strings.Contains(stdout, "skipped /home/alice/dstdir/f1.txt (already exists)") {
		t.Fatalf("多源 cp -n 未跳过已存在的 f1.txt: stdout=%q", stdout)
	}
	if _, ok := sess.objs["/home/alice/dstdir/f2.txt"]; !ok {
		t.Fatalf("多源 cp -n 跳过 f1.txt 后应继续复制 f2.txt")
	}
	if len(sess.renameReqs) < 2 || sess.renameReqs[len(sess.renameReqs)-1].noClobber || sess.renameReqs[len(sess.renameReqs)-1].newPath.String() != "/home/alice/dstdir/f2.txt" {
		t.Fatalf("mv -f 未覆盖 DefaultNoClobber 或未自动拼接目标目录: %+v", sess.renameReqs)
	}
	if len(sess.localFsOps) != 2 || !sess.localFsOps[0].Recursive ||
		sess.localFsOps[0].Dest.OrElse(algebraic.Zero[pathalg.LocalRootedDest]()).String() != "out/ldir" ||
		sess.localFsOps[1].Dest.OrElse(algebraic.Zero[pathalg.LocalRootedDest]()).String() != "out/big.bin" {
		t.Fatalf("lcp/lmv 自动目录识别或目标目录自动拼接失配: %+v", sess.localFsOps)
	}
}

func assertM3MultiSourceFlagConflictsAndTOCTOUSkip(t *testing.T, sess *fakeSessionBackend, initLocal pathalg.LocalDir, localFS *fakeLocalFS) {
	t.Helper()
	for _, tc := range []struct {
		cmd    string
		wantID domi18n.MessageID
	}{
		{"cp f1.txt note.txt /home/alice/note.txt\n", i18n.KeySFTPMultiSourceDestNotDir},
		{"mv f1.txt note.txt /home/alice/note.txt\n", i18n.KeySFTPMultiSourceDestNotDir},
		{"put -f -n big.bin /home/alice/x.bin\n", i18n.KeySFTPConflictingFlags},
	} {
		var o, e bytes.Buffer
		cErr := sftpshell.Run(context.Background(), sftpshell.Config{
			Session:          sess,
			Stdin:            strings.NewReader(tc.cmd),
			Stdout:           &o,
			Stderr:           &e,
			InitialLocalDir:  algebraic.Some(initLocal),
			LocalFS:          localFS,
			BatchStopOnError: true,
		})
		if id, ok := domi18n.ErrorID(cErr); !ok || id != tc.wantID {
			t.Fatalf("%q 期望 %q，实际=(%q,%v) err=%v", strings.TrimSpace(tc.cmd), tc.wantID, id, ok, cErr)
		}
	}

	raceSess := newFakeSessionBackend()
	seedRemoteDir(raceSess, "/home/alice/dstdir")
	raceSess.onUpload = func(_ context.Context, _ engine.SFTPUploadRequest) (engine.SCPUploadResult, error) {
		return algebraic.Zero[engine.SCPUploadResult](), engine.ErrAlreadyExists
	}
	var ro, re bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:         raceSess,
		Stdin:           strings.NewReader("put -n big.bin secret.key dstdir\nquit\n"),
		Stdout:          &ro,
		Stderr:          &re,
		InitialLocalDir: algebraic.Some(initLocal),
		LocalFS:         localFS,
	}); err != nil {
		t.Fatalf("put -n TOCTOU 跳过测试失败: %v\nstderr=%s", err, re.String())
	}
	assertContainsAll(t, ro.String(), []string{
		"skipped /home/alice/dstdir/big.bin (already exists)",
		"skipped /home/alice/dstdir/secret.key (already exists)",
	})
}

func TestSFTPShell_MultiLevelGlobQuotedLiteralsEscapeCDAndEnhancedLS(t *testing.T) {
	defer goleak.VerifyNone(t)

	sess := newFakeSessionBackend()
	ts := time.Date(2025, 3, 10, 8, 30, 0, 0, time.UTC)
	seedRemoteDir(sess, "/home/alice/proj")
	seedRemoteDir(sess, "/home/alice/proj/api")
	seedRemoteDir(sess, "/home/alice/proj/web")
	seedRemoteRegular(sess, "/home/alice/proj/api/app.go", "package api", 501)
	seedRemoteRegular(sess, "/home/alice/proj/web/app.go", "package web", 502)
	seedRemoteRegular(sess, "/home/alice/foo*bar", "literal-star", 503)
	seedRemoteRegular(sess, "/home/alice/fooXbar", "other", 504)
	seedRemoteRegular(sess, "/home/alice/*.log", "literal-glob-log", 505)
	seedRemoteRegular(sess, "/home/alice/keep.log", "do-not-delete", 506)
	seedRemoteRegular(sess, `/home/alice/a\match_b`, "even-bs-match", 507)
	seedRemoteRegular(sess, `/home/alice/a\*b`, "odd-bs-lit", 508)
	sess.objs["/home/alice/big.dat"] = &fakeRemoteObj{fileType: engine.RemoteFileRegular, data: make([]byte, 2048), mode: 0o644, mtime: ts, ino: 509}

	initLocal, _ := pathalg.ParseLocalDir("/work")
	localFS := &fakeLocalFS{
		dirs: map[string][]sftpshell.LocalDirEntry{
			"/work": {
				{Name: "alpha.txt", Size: 1536, Mode: 0o644, ModTime: ts},
				{Name: "sym", Size: 8, Mode: fs.ModeSymlink | 0o777, ModTime: ts},
				{Name: "dirA", IsDir: true, Mode: fs.ModeDir | 0o755, ModTime: ts},
				{Name: "dirB", IsDir: true, Mode: fs.ModeDir | 0o755, ModTime: ts},
			},
			"/work/dirA": {{Name: "a1.txt", Size: 10, Mode: 0o644, ModTime: ts}},
			"/work/dirB": {{Name: "b1.txt", Size: 20, Mode: 0o644, ModTime: ts}},
		},
	}

	script := strings.Join([]string{
		"glob proj/*/app.go",
		`rm -f '*.log'`,
		`rm -f foo\*bar`,
		`rm -f a\\\*b`,
		`rm -f a\\*b`,
		"ls -lh big.dat",
		"ls proj/api proj/web",
		"lls",
		"lls -l alpha.txt",
		"lll dirA dirB",
		"cd proj/ap*",
		"pwd",
		"cd ..",
		"cd *",
		"lcd dirA*",
		"lpwd",
		"lcd ..",
		"lcd dir*",
		"quit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:         sess,
		Stdin:           strings.NewReader(script),
		Stdout:          &stdout,
		Stderr:          &stderr,
		InitialLocalDir: algebraic.Some(initLocal),
		LocalFS:         localFS,
	})
	if err != nil {
		t.Fatalf("M3 Glob/LS 测试失败: %v\nstderr=%s", err, stderr.String())
	}
	assertGlobQuotedAndLSResults(t, sess, stdout.String(), stderr.String())
	assertTTYMultiColumnLS(t)
}

func assertGlobQuotedAndLSResults(t *testing.T, sess *fakeSessionBackend, stdout, stderr string) {
	t.Helper()
	if _, exists := sess.objs["/home/alice/*.log"]; exists {
		t.Fatal(`引号 rm -f '*.log' 应精确删除字面文件 *.log`)
	}
	if _, exists := sess.objs["/home/alice/keep.log"]; !exists {
		t.Fatal(`引号 rm -f '*.log' 绝不可展开通配误删 keep.log`)
	}
	if _, exists := sess.objs["/home/alice/foo*bar"]; exists {
		t.Fatal(`转义 rm -f foo\*bar 应仅删字面文件 foo*bar`)
	}
	if _, exists := sess.objs["/home/alice/fooXbar"]; !exists {
		t.Fatal(`转义 rm -f foo\*bar 绝不可展开通配符误删 fooXbar`)
	}
	if _, exists := sess.objs[`/home/alice/a\*b`]; exists {
		t.Fatal(`奇数反斜杠 rm -f a\\\*b 应仅删字面文件 a\*b`)
	}
	if _, exists := sess.objs[`/home/alice/a\match_b`]; exists {
		t.Fatal(`偶数反斜杠 rm -f a\\*b 应展开删除 a\match_b`)
	}
	assertContainsAll(t, stdout, []string{
		"/home/alice/proj/api/app.go",
		"/home/alice/proj/web/app.go",
		"2.0 KiB",
		"proj/api:\n",
		"proj/web:\n",
		"sym@",
		"1.5 KiB",
		"Mar 10  2025",
		"dirA:\n",
		"dirB:\n",
		"/home/alice/proj/api",
		"/work/dirA",
	})
	if strings.Count(stderr, "cd/lcd requires a single match") != 2 {
		t.Fatalf("cd/lcd 多命中 glob 应报错 2 次，实际 stderr:\n%s", stderr)
	}
}

func assertTTYMultiColumnLS(t *testing.T) {
	t.Helper()
	ttySess := newFakeSessionBackend()
	seedRemoteDir(ttySess, "/grid")
	for _, name := range []string{"a.txt", "b.txt", "c.txt", "d.txt"} {
		seedRemoteRegular(ttySess, "/grid/"+name, "x", 600)
	}
	initGrid, _ := pathalg.ParseAbsRemotePath("/grid")
	rawTerm := &fakeRawTerminal{tty: true, cols: 80, rows: 24, in: bytes.NewBufferString("ls\rquit\r")}
	var stdout, stderr bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:          ttySess,
		Stdin:            strings.NewReader(""),
		Stdout:           &stdout,
		Stderr:           &stderr,
		RawTerminal:      rawTerm,
		InitialRemoteDir: algebraic.Some(initGrid),
	}); err != nil {
		t.Fatalf("TTY 多列 ls 失败: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "a.txt") || !strings.Contains(lines[0], "d.txt") {
		t.Fatalf("80 列 TTY 下 4 个短文件应排成单行多列，实际=%q", stdout.String())
	}
}
