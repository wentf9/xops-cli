package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
)

type sandboxProbeSession struct {
	mu          sync.Mutex
	uploadCalls int
	localFsOps  []engine.LocalFsOpRequest
	homeDir     pathalg.RemotePath
}

func newSandboxProbeSession(t *testing.T) *sandboxProbeSession {
	t.Helper()
	home, err := pathalg.ParseAbsRemotePath("/remote")
	if err != nil {
		t.Fatalf("ParseAbsRemotePath: %v", err)
	}
	return &sandboxProbeSession{homeDir: home}
}

func (s *sandboxProbeSession) Close(context.Context) error   { return nil }
func (s *sandboxProbeSession) Disconnected() <-chan struct{} { return nil }
func (s *sandboxProbeSession) DisconnectErr() error          { return nil }
func (s *sandboxProbeSession) NodeID() string                { return "sandbox-node" }
func (s *sandboxProbeSession) Target() engine.ResolvedTarget {
	var zero engine.ResolvedTarget
	return zero
}
func (s *sandboxProbeSession) TargetSummary() engine.SFTPSessionSummary {
	return engine.SFTPSessionSummary{}
}
func (s *sandboxProbeSession) IsPrivileged() bool { return false }
func (s *sandboxProbeSession) RealPath(context.Context, pathalg.RemotePath) (pathalg.RemotePath, error) {
	return s.homeDir, nil
}
func (s *sandboxProbeSession) Stat(context.Context, pathalg.RemotePath, bool) (engine.RemoteFileStat, error) {
	var st engine.RemoteFileStat
	_ = jsonv2.Unmarshal([]byte(`{"path":"/remote","size":0,"mode":16877,"anchor":{"file_type":"dir"}}`), &st)
	return st, nil
}
func (s *sandboxProbeSession) StatVFS(context.Context, pathalg.RemotePath) (engine.RemoteStatVFS, error) {
	var zero engine.RemoteStatVFS
	return zero, engine.ErrUnsupported
}
func (s *sandboxProbeSession) ListDir(context.Context, pathalg.RemotePath) (engine.ListDirResult, error) {
	return engine.ListDirResult{Path: s.homeDir}, nil
}
func (s *sandboxProbeSession) ReadLink(context.Context, pathalg.RemotePath) (string, error) {
	return "", engine.ErrNotFound
}
func (s *sandboxProbeSession) ReadFile(context.Context, pathalg.RemotePath, int64) (engine.ReadFileResult, error) {
	return engine.ReadFileResult{}, engine.ErrNotFound
}
func (s *sandboxProbeSession) WriteFile(context.Context, engine.SFTPWriteFileRequest) (engine.WriteFileResult, error) {
	return engine.WriteFileResult{}, engine.ErrUnsupported
}
func (s *sandboxProbeSession) MkdirAll(context.Context, pathalg.RemotePath, algebraic.Option[os.FileMode]) error {
	return engine.ErrUnsupported
}
func (s *sandboxProbeSession) Remove(context.Context, pathalg.RemotePath) error {
	return engine.ErrUnsupported
}
func (s *sandboxProbeSession) RemoveDir(context.Context, pathalg.RemotePath) error {
	return engine.ErrUnsupported
}
func (s *sandboxProbeSession) RemoveTree(context.Context, engine.SFTPRemoveTreeRequest) (engine.RemoveTreeResult, error) {
	return engine.RemoveTreeResult{}, engine.ErrUnsupported
}
func (s *sandboxProbeSession) RenameWithOptions(context.Context, pathalg.RemotePath, pathalg.RemotePath, bool, engine.OverwritePolicy, engine.OverwritePromptFunc) (engine.RenameFileResult, error) {
	return engine.RenameFileResult{}, engine.ErrUnsupported
}
func (s *sandboxProbeSession) CopyFile(context.Context, engine.SFTPCopyFileRequest) (engine.CopyRemoteFileResult, error) {
	return engine.CopyRemoteFileResult{}, engine.ErrUnsupported
}
func (s *sandboxProbeSession) CopyTree(context.Context, engine.SFTPCopyTreeRequest) (engine.CopyTreeResult, error) {
	return engine.CopyTreeResult{}, engine.ErrUnsupported
}
func (s *sandboxProbeSession) Chmod(context.Context, pathalg.RemotePath, os.FileMode) error {
	return engine.ErrUnsupported
}
func (s *sandboxProbeSession) Chtimes(context.Context, pathalg.RemotePath, time.Time, time.Time) error {
	return engine.ErrUnsupported
}
func (s *sandboxProbeSession) Upload(context.Context, engine.SFTPUploadRequest) (engine.SCPUploadResult, error) {
	s.mu.Lock()
	s.uploadCalls++
	s.mu.Unlock()
	return engine.SCPUploadResult{}, engine.ErrUnsupported
}
func (s *sandboxProbeSession) Download(context.Context, engine.SFTPDownloadRequest) (engine.SCPDownloadResult, error) {
	return engine.SCPDownloadResult{}, engine.ErrUnsupported
}
func (s *sandboxProbeSession) Exec(context.Context, engine.SFTPExecRequest) (execution.ExecutionOutcome, error) {
	return nil, engine.ErrUnsupported
}
func (s *sandboxProbeSession) OpenShell(context.Context, engine.SFTPOpenShellRequest) (execution.ExecutionOutcome, error) {
	return nil, engine.ErrUnsupported
}
func (s *sandboxProbeSession) LocalFsOp(_ context.Context, req engine.LocalFsOpRequest) (engine.LocalFsOpResult, error) {
	s.mu.Lock()
	s.localFsOps = append(s.localFsOps, req)
	s.mu.Unlock()
	return engine.LocalFsOpResult{ItemsRemoved: 1}, nil
}
func (s *sandboxProbeSession) RunLocalShellCommand(context.Context, engine.InteractiveLocalShellCommandRequest) (execution.ExitStatus, error) {
	return nil, engine.ErrUnsupported
}
func (s *sandboxProbeSession) RunInteractiveLocalShell(context.Context, engine.InteractiveLocalShellRequest) (execution.ExitStatus, error) {
	return nil, engine.ErrUnsupported
}
func (s *sandboxProbeSession) NewOperationStream(context.Context, int) (*events.OperationStream, error) {
	tid, _ := security.ParseTraceID("0123456789abcdef0123456789abcdef")
	oid, _ := security.ParseOperationID("fedcba9876543210fedcba9876543210")
	return events.NewOperationStream(events.OperationStreamConfig{TraceID: tid, OperationID: oid, OperationBuffer: 16})
}

type scriptedSandboxRawTerm struct {
	in  *bytes.Buffer
	out bytes.Buffer
}

func (r *scriptedSandboxRawTerm) IsTTY() bool { return true }

//xops:syncclosure
//xops:borrowed
func (r *scriptedSandboxRawTerm) WithRaw(_ context.Context, fn func(term sftpshell.RawTermHandle) error) error {
	return fn(&scriptedSandboxRawHandle{parent: r})
}

type scriptedSandboxRawHandle struct{ parent *scriptedSandboxRawTerm }

func (h *scriptedSandboxRawHandle) ReadContext(_ context.Context, p []byte) (int, error) {
	if h.parent.in.Len() == 0 {
		return 0, io.EOF
	}
	return h.parent.in.Read(p)
}
func (h *scriptedSandboxRawHandle) Write(p []byte) (int, error)   { return h.parent.out.Write(p) }
func (h *scriptedSandboxRawHandle) Size() (int, int, bool)        { return 100, 30, true }
func (h *scriptedSandboxRawHandle) ResizeEvents() <-chan struct{} { return nil }

func TestScopedLocalOnly_RealOSFSSymlinkEscapeBlocked(t *testing.T) {
	defer goleak.VerifyNone(t)
	sandboxRaw, sandboxDir := setupSymlinkEscapeSandbox(t)
	adapter := newScopedLocalFSAdapter(osfs.NewScopedRootFS())

	runSandboxBatchEscapeSuite(t, sandboxRaw, sandboxDir, adapter)
	runSandboxTabCompleteEscapeSuite(t, sandboxDir, adapter)
}

func setupSymlinkEscapeSandbox(t *testing.T) (string, pathalg.LocalDir) {
	t.Helper()
	sandboxRaw := t.TempDir()
	outsideRaw := t.TempDir()
	mustWriteSandboxFile(t, filepath.Join(sandboxRaw, "safe", "ok.txt"), "inside-ok")
	mustWriteSandboxFile(t, filepath.Join(sandboxRaw, "reg.txt"), "regular-file")
	mustWriteSandboxFile(t, filepath.Join(outsideRaw, "outside_secret.txt"), "secret")
	mustWriteSandboxFile(t, filepath.Join(outsideRaw, "sub", "deep_secret.txt"), "deep")
	if err := os.Symlink(outsideRaw, filepath.Join(sandboxRaw, "escape")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("Windows 环境无符号链接创建权限，跳过真实软链逃逸测试: %v", err)
		}
		t.Fatalf("Symlink(escape): %v", err)
	}
	sandboxDir, err := pathalg.ParseLocalDir(sandboxRaw)
	if err != nil {
		t.Fatalf("ParseLocalDir(sandbox): %v", err)
	}
	return sandboxRaw, sandboxDir
}

func mustWriteSandboxFile(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatalf("MkdirAll(%s): %v", p, err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", p, err)
	}
}

func runSandboxBatchEscapeSuite(t *testing.T, sandboxRaw string, sandboxDir pathalg.LocalDir, adapter *scopedLocalFSAdapter) {
	t.Helper()
	sess := newSandboxProbeSession(t)
	script := strings.Join([]string{
		"lls escape/*", "lcd escape", "lpwd", "lcd escape/sub", "lpwd",
		"put escape/sub", "put escape/outside_secret.txt",
		"lls reg.txt/child", "lcd reg.txt/child", "lls escape", "lls safe/*", "quit",
	}, "\n") + "\n"
	var stdout, stderr bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session: sess, Stdin: strings.NewReader(script), Stdout: &stdout, Stderr: &stderr,
		InitialLocalDir: algebraic.Some(sandboxDir), LocalFS: adapter, ScopedLocalOnly: true,
	}); err != nil {
		t.Fatalf("ScopedLocalOnly 批处理对抗运行失败: %v\nstderr=%s", err, stderr.String())
	}
	assertNoOutsideLeak(t, stdout.String()+stderr.String(), "outside_secret.txt", "deep_secret.txt")
	if sess.uploadCalls != 0 {
		t.Fatalf("put escape/sub 与 put escape/outside_secret.txt 必须被阻断，实际 uploadCalls=%d", sess.uploadCalls)
	}
	if !strings.Contains(stdout.String(), "escape@") || !strings.Contains(stdout.String(), "safe/ok.txt") {
		t.Fatalf("lls escape 应安全展示 escape@ 且 lls safe/* 应正常展开: stdout=%q", stdout.String())
	}
	if strings.Contains(stdout.String(), filepath.ToSlash(filepath.Join(sandboxRaw, "escape"))) {
		t.Fatalf("lcd 不应切换进入 escape 目录: stdout=%q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "local path reg.txt/child does not exist") ||
		!strings.Contains(stderr.String(), "is not a directory or does not exist") {
		t.Fatalf("ENOTDIR 归一化或 lcd 拒切提示缺失: stderr=%q", stderr.String())
	}
}

func runSandboxTabCompleteEscapeSuite(t *testing.T, sandboxDir pathalg.LocalDir, adapter *scopedLocalFSAdapter) {
	t.Helper()
	rawTerm := &scriptedSandboxRawTerm{in: bytes.NewBufferString("lls escape/\t\x03quit\r")}
	var tabOut, tabErr bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session: newSandboxProbeSession(t), Stdin: strings.NewReader(""), Stdout: &tabOut, Stderr: &tabErr,
		RawTerminal: rawTerm, InitialLocalDir: algebraic.Some(sandboxDir), LocalFS: adapter, ScopedLocalOnly: true,
	}); err != nil {
		t.Fatalf("ScopedLocalOnly Tab 补全对抗运行失败: %v\nstderr=%s", err, tabErr.String())
	}
	assertNoOutsideLeak(t, rawTerm.out.String()+tabOut.String()+tabErr.String(), "outside_secret.txt", "deep_secret.txt")
}

func assertNoOutsideLeak(t *testing.T, combined string, forbidden ...string) {
	t.Helper()
	for _, secret := range forbidden {
		if strings.Contains(combined, secret) {
			t.Fatalf("检测到沙箱软链逃逸泄露 %q: output=%q", secret, combined)
		}
	}
}

func TestNonSandboxLRM_RealOSFSSiblingDirSymlinkAllowedAndRealDirRejected(t *testing.T) {
	defer goleak.VerifyNone(t)

	workRaw := t.TempDir()
	if err := os.Mkdir(filepath.Join(workRaw, "realdir"), 0o700); err != nil {
		t.Fatalf("Mkdir(realdir): %v", err)
	}
	if err := os.Symlink("realdir", filepath.Join(workRaw, "link_to_sibling_dir")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("Windows 环境无符号链接创建权限，跳过非沙箱 lrm 软链端到端测试: %v", err)
		}
		t.Fatalf("Symlink(link_to_sibling_dir): %v", err)
	}
	workDir, err := pathalg.ParseLocalDir(workRaw)
	if err != nil {
		t.Fatalf("ParseLocalDir(workRaw): %v", err)
	}

	sess := newSandboxProbeSession(t)
	adapter := newScopedLocalFSAdapter(osfs.NewScopedRootFS())
	script := "lrm -f link_to_sibling_dir\nlrm -f realdir\nquit\n"
	var stdout, stderr bytes.Buffer
	if err := sftpshell.Run(context.Background(), sftpshell.Config{
		Session:         sess,
		Stdin:           strings.NewReader(script),
		Stdout:          &stdout,
		Stderr:          &stderr,
		InitialLocalDir: algebraic.Some(workDir),
		LocalFS:         adapter,
		ScopedLocalOnly: false,
	}); err != nil {
		t.Fatalf("非沙箱 lrm 运行失败: %v\nstderr=%s", err, stderr.String())
	}
	if len(sess.localFsOps) != 1 || sess.localFsOps[0].Kind != engine.LocalFsOpRemove ||
		sess.localFsOps[0].Target.String() != "link_to_sibling_dir" || sess.localFsOps[0].Recursive {
		t.Fatalf("lrm -f link_to_sibling_dir 应无需 -r 直接放行且拒绝 realdir，实际 localFsOps=%+v stderr=%q", sess.localFsOps, stderr.String())
	}
	if !strings.Contains(stderr.String(), "local path realdir is a directory (use 'lrm -r')") {
		t.Fatalf("lrm -f realdir 应提示使用 'lrm -r'，实际 stderr=%q", stderr.String())
	}
}
