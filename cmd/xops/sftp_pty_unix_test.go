//go:build unix

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
	"github.com/wentf9/xops-cli/internal/host/sys"
)

const ptyTestPrompt = "sftp:/home/alice> "

func openRealUnixPTYPair(t *testing.T, cols, rows int) (master, slave *os.File) {
	t.Helper()
	pyBin, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("当前环境缺少 python3，跳过真实 PTY 集成测试: %v", err)
	}
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("Socketpair 失败: %v", err)
	}
	syscall.CloseOnExec(fds[0])
	parentSock := os.NewFile(uintptr(fds[0]), "pty-scm-parent")
	childSock := os.NewFile(uintptr(fds[1]), "pty-scm-child")
	defer func() { _ = parentSock.Close(); _ = childSock.Close() }()

	script := fmt.Sprintf(
		"import fcntl, os, pty, socket, struct, termios\n"+
			"m, s = pty.openpty()\n"+
			"fcntl.ioctl(s, termios.TIOCSWINSZ, struct.pack('HHHH', %d, %d, 0, 0))\n"+
			"sock = socket.fromfd(3, socket.AF_UNIX, socket.SOCK_STREAM)\n"+
			"sock.sendmsg([b'1'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack('ii', m, s))])\n"+
			"sock.close(); os.close(m); os.close(s)\n",
		rows, cols,
	)
	cmd := exec.Command(pyBin, "-c", script)
	cmd.ExtraFiles = []*os.File{childSock}
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	if err := cmd.Start(); err != nil {
		t.Fatalf("启动 python3 分配 PTY 失败: %v", err)
	}
	_ = childSock.Close()

	masterFD, slaveFD, recvErr := recvTwoUnixRightsFDs(parentSock)
	waitErr := cmd.Wait()
	if waitErr != nil || recvErr != nil {
		if strings.Contains(errOut.String(), "PermissionError") || strings.Contains(errOut.String(), "ENOENT") {
			t.Skipf("当前容器环境无法分配 /dev/ptmx，跳过真实 PTY 测试: %s", errOut.String())
		}
		t.Fatalf("接收真实 PTY FD 失败: recv=%v wait=%v stderr=%s", recvErr, waitErr, errOut.String())
	}
	syscall.CloseOnExec(masterFD)
	syscall.CloseOnExec(slaveFD)
	master = os.NewFile(uintptr(masterFD), "real-pty-master")
	slave = os.NewFile(uintptr(slaveFD), "real-pty-slave")
	t.Cleanup(func() { _ = slave.Close(); _ = master.Close() })
	return master, slave
}

func recvTwoUnixRightsFDs(sock *os.File) (int, int, error) {
	buf, oob := make([]byte, 16), make([]byte, syscall.CmsgSpace(8))
	_, oobn, _, _, err := syscall.Recvmsg(int(sock.Fd()), buf, oob, 0)
	if err != nil {
		return -1, -1, err
	}
	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return -1, -1, err
	}
	for _, msg := range msgs {
		if fds, rErr := syscall.ParseUnixRights(&msg); rErr == nil && len(fds) == 2 {
			return fds[0], fds[1], nil
		}
	}
	return -1, -1, errors.New("missing two PTY file descriptors in SCM_RIGHTS")
}

type pipeCollector struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	notify chan struct{}
}

func newPipeCollector() *pipeCollector { return &pipeCollector{notify: make(chan struct{}, 1)} }

func (c *pipeCollector) drain(r io.Reader) {
	tmp := make([]byte, 4096)
	for {
		n, err := r.Read(tmp)
		if n > 0 {
			c.mu.Lock()
			_, _ = c.buf.Write(tmp[:n])
			c.mu.Unlock()
			select {
			case c.notify <- struct{}{}:
			default:
			}
		}
		if err != nil {
			return
		}
	}
}

func (c *pipeCollector) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func hasPromptRound(s, prompt string, round int) bool {
	const bpEnable = "\x1b[?2004h"
	idx := 0
	for range round {
		pos := strings.Index(s[idx:], bpEnable)
		if pos < 0 {
			return false
		}
		idx += pos + len(bpEnable)
	}
	plain := security.StripTerminalEscapes(s[idx:], security.TerminalStripOptions{})
	return strings.Contains(plain, prompt)
}

func (c *pipeCollector) waitPromptRound(t *testing.T, prompt string, round int, timeout time.Duration) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		if hasPromptRound(c.String(), prompt, round) {
			return
		}
		select {
		case <-c.notify:
		case <-timer.C:
			t.Fatalf("等待第 %d 轮提示符 %q 超时，实际输出=%q", round, prompt, c.String())
		}
	}
}

type ptyStubSession struct {
	sftpshell.SessionBackend
	onList        func(ctx context.Context) error
	discCh        chan struct{}
	disconnectErr error
}

func (c *ptyStubSession) Close(context.Context) error   { return nil }
func (c *ptyStubSession) Disconnected() <-chan struct{} { return c.discCh }
func (c *ptyStubSession) DisconnectErr() error          { return c.disconnectErr }

func (c *ptyStubSession) RealPath(_ context.Context, _ pathalg.RemotePath) (pathalg.RemotePath, error) {
	return pathalg.ParseAbsRemotePath("/home/alice")
}

func (c *ptyStubSession) ListDir(ctx context.Context, path pathalg.RemotePath) (engine.ListDirResult, error) {
	if c.onList != nil {
		if err := c.onList(ctx); err != nil {
			return engine.ListDirResult{}, err
		}
	}
	return engine.ListDirResult{Path: path}, nil
}

type ptySessionHandle struct {
	master, slave, pipeR, pipeW *os.File
	out                         *pipeCollector
	stderr                      bytes.Buffer
	term                        *sys.Terminal
}

func newPTYSessionHandle(t *testing.T, cols, rows int) *ptySessionHandle {
	t.Helper()
	master, slave := openRealUnixPTYPair(t, cols, rows)
	pipeR, pipeW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	t.Cleanup(func() { _ = pipeR.Close(); _ = pipeW.Close() })
	term, err := sys.NewFileTerminal(slave, pipeW)
	if err != nil {
		t.Fatalf("NewFileTerminal: %v", err)
	}
	return &ptySessionHandle{
		master: master, slave: slave, pipeR: pipeR, pipeW: pipeW,
		out: newPipeCollector(), term: term,
	}
}

func (p *ptySessionHandle) sendAfterPrompt(t *testing.T, round int, cmd string) error {
	t.Helper()
	p.out.waitPromptRound(t, ptyTestPrompt, round, 3*time.Second)
	_, err := io.WriteString(p.master, cmd)
	return err
}

func (p *ptySessionHandle) buildShellConfig(sess sftpshell.SessionBackend, histStore sftpshell.HistoryStore, interruptCh, disconnectCh <-chan struct{}) sftpshell.Config {
	return sftpshell.Config{
		Session: sess,
		Stdin:   p.slave, Stdout: p.pipeW, Stderr: &p.stderr,
		RawTerminal:  newSFTPRawTerminal(p.term, p.slave, p.pipeW),
		HistoryStore: histStore, InterruptCh: interruptCh, DisconnectCh: disconnectCh,
	}
}

func (p *ptySessionHandle) runWithDriver(ctx context.Context, cfg sftpshell.Config, driver func(context.Context) error) error {
	var shellErr error
	nErr := conc.RunScoped(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error { p.out.drain(p.pipeR); return nil }); err != nil {
			return err
		}
		if err := n.Go(driver); err != nil {
			return err
		}
		defer func() { _ = p.pipeW.Close() }()
		shellErr = sftpshell.Run(ctx, cfg)
		return nil
	})
	if shellErr != nil {
		return shellErr
	}
	return nErr
}

func TestSFTPPTY_InputOnlyRawModeSizeAndPipeIntegrity(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	sess := newPTYSessionHandle(t, 118, 36)

	if sess.term.IsInteractive() {
		t.Fatal("stdout 为管道时 Terminal.IsInteractive 须为 false")
	}
	adapter := newSFTPRawTerminalAdapter(sess.term, sess.slave, sess.pipeW)
	if !adapter.IsTTY() {
		t.Fatal("stdin 为真实 PTY 时 SFTPRawTerminalAdapter.IsTTY 须为 true")
	}
	if cols, rows, ok := adapter.Size(); !ok || cols != 118 || rows != 36 {
		t.Fatalf("adapter.Size() = (%d,%d,%v), 期望 (118,36,true)", cols, rows, ok)
	}

	verifyAdapterRawPipeIO(t, ctx, adapter, sess.master, sess.pipeR)
	runErr := sess.runWithDriver(ctx, sess.buildShellConfig(&ptyStubSession{}, nil, nil, nil), func(context.Context) error {
		if wErr := sess.sendAfterPrompt(t, 1, "pwd\r"); wErr != nil {
			return wErr
		}
		return sess.sendAfterPrompt(t, 2, "quit\r")
	})
	if runErr != nil {
		t.Fatalf("真实 PTY+Pipe sftpshell.Run 失败: %v\nstderr=%s", runErr, sess.stderr.String())
	}
	if !strings.Contains(sess.out.String(), "/home/alice\n") || strings.Contains(sess.out.String(), "/home/alice\r\n") {
		t.Fatalf("管道 stdout 期望精确 LF '/home/alice\\n'，实际=%q", sess.out.String())
	}
}

func verifyAdapterRawPipeIO(t *testing.T, ctx context.Context, adapter *sftpRawTerminalAdapter, master, pipeR *os.File) {
	t.Helper()
	err := adapter.WithRaw(ctx, func(h sftpshell.RawTermHandle) error {
		if cols, rows, ok := h.Size(); !ok || cols != 118 || rows != 36 {
			t.Fatalf("WithRaw handle.Size() = (%d,%d,%v), 期望 (118,36,true)", cols, rows, ok)
		}
		if _, wErr := h.Write([]byte("raw-pipe-line\n")); wErr != nil {
			return wErr
		}
		gotOut := make([]byte, len("raw-pipe-line\n"))
		if _, rErr := io.ReadFull(pipeR, gotOut); rErr != nil {
			return rErr
		}
		if string(gotOut) != "raw-pipe-line\n" {
			t.Fatalf("管道输出被破坏: got=%q, 期望精确 LF %q", string(gotOut), "raw-pipe-line\n")
		}
		if _, wErr := io.WriteString(master, "xy"); wErr != nil {
			return wErr
		}
		buf := make([]byte, 8)
		rCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		n, rErr := h.ReadContext(rCtx, buf)
		if rErr != nil || string(buf[:n]) != "xy" {
			t.Fatalf("真实 PTY WithRaw ReadContext = (%q, %v), 期望 (%q, nil)", string(buf[:n]), rErr, "xy")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("adapter.WithRaw 失败: %v", err)
	}
}

func TestSFTPPTY_ReadLineWakeAndSigIntRouter(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("DisconnectChWake", func(t *testing.T) { assertPTYImmediateWake(t, false, false) })
	t.Run("SessionDisconnectedWake", func(t *testing.T) { assertPTYImmediateWake(t, false, true) })
	t.Run("ContextCancelWake", func(t *testing.T) { assertPTYImmediateWake(t, true, false) })
	t.Run("SigIntRouterCommandCancelAndRestore", testSFTPPTYSigIntRouter)
}

func assertPTYImmediateWake(t *testing.T, useCancel, useSessionDisc bool) {
	defer goleak.VerifyNone(t)
	sess := newPTYSessionHandle(t, 80, 24)
	discCh := make(chan struct{})
	stub := &ptyStubSession{}
	var cfgDisc <-chan struct{}
	if useSessionDisc {
		stub.discCh = discCh
		stub.disconnectErr = io.EOF
	} else {
		cfgDisc = discCh
	}
	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()

	var triggerAt atomic.Int64
	shellErr := sess.runWithDriver(runCtx, sess.buildShellConfig(stub, nil, nil, cfgDisc), func(context.Context) error {
		sess.out.waitPromptRound(t, ptyTestPrompt, 1, 3*time.Second)
		triggerAt.Store(time.Now().UnixNano())
		if useCancel {
			cancelRun()
		} else {
			close(discCh)
		}
		return nil
	})
	elapsed := time.Since(time.Unix(0, triggerAt.Load()))
	if useCancel && !errors.Is(shellErr, context.Canceled) {
		t.Fatalf("ctx 取消唤醒期望 context.Canceled，实际=%v", shellErr)
	}
	if !useCancel && !errors.Is(shellErr, sftpshell.ErrDisconnected) {
		t.Fatalf("Disconnect 唤醒期望返回 ErrDisconnected，实际错误=%v", shellErr)
	}
	if useSessionDisc && !errors.Is(shellErr, io.EOF) {
		t.Fatalf("Session.Disconnected 唤醒应包装底层 io.EOF，实际错误=%v", shellErr)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("唤醒耗时过长（疑似卡在阻塞 os.File.Read）: %v", elapsed)
	}
}

func testSFTPPTYSigIntRouter(t *testing.T) {
	defer goleak.VerifyNone(t)
	sess := newPTYSessionHandle(t, 80, 24)
	intSigCh := make(chan os.Signal, 2)
	listStarted := make(chan struct{})
	stub := &ptyStubSession{
		onList: func(ctx context.Context) error {
			close(listStarted)
			<-ctx.Done()
			return ctx.Err()
		},
	}

	code := runWithInterruptChannel(context.Background(), intSigCh, func(rootCtx context.Context, router *sigIntRouter) int {
		interruptCh, release := router.AcquireInterruptChannel()
		runErr := sess.runWithDriver(rootCtx, sess.buildShellConfig(stub, nil, interruptCh, nil), func(context.Context) error {
			if wErr := sess.sendAfterPrompt(t, 1, "ls\r"); wErr != nil {
				return wErr
			}
			<-listStarted
			intSigCh <- os.Interrupt
			if wErr := sess.sendAfterPrompt(t, 2, "pwd\r"); wErr != nil {
				return wErr
			}
			return sess.sendAfterPrompt(t, 3, "quit\r")
		})
		release()
		return assertPTYSigIntOutcome(t, rootCtx, intSigCh, runErr, sess)
	})
	if code != 0 {
		t.Fatalf("真实 PTY sigIntRouter 集成验证失败: exit=%d", code)
	}
}

func assertPTYSigIntOutcome(t *testing.T, rootCtx context.Context, intSigCh chan<- os.Signal, runErr error, sess *ptySessionHandle) int {
	t.Helper()
	if runErr != nil || rootCtx.Err() != nil {
		t.Errorf("SIGINT 接管态下 SFTP 会话应存活并正常退出: runErr=%v rootCtx=%v stderr=%q", runErr, rootCtx.Err(), sess.stderr.String())
		return 1
	}
	if !strings.Contains(sess.stderr.String(), "command canceled") || !strings.Contains(sess.out.String(), "/home/alice\n") {
		t.Errorf("中断取消单命令并继续执行 pwd 校验失败: stdout=%q stderr=%q", sess.out.String(), sess.stderr.String())
		return 1
	}
	intSigCh <- os.Interrupt
	if err := waitSignalWithTimeout(rootCtx.Done(), 2*time.Second); err != nil {
		t.Errorf("释放 SIGINT 租约后未能恢复默认 rootCtx 取消: %v", err)
		return 1
	}
	return 0
}

func mustParseLocalDir(t *testing.T, raw string) pathalg.LocalDir {
	t.Helper()
	d, err := pathalg.ParseLocalDir(raw)
	if err != nil {
		t.Fatalf("ParseLocalDir(%s): %v", raw, err)
	}
	return d
}

func TestSFTPPTY_ConcurrentSessionsHistoryAppendAndMerge(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	homeDirRaw := t.TempDir()
	homeDir, stateDir := mustParseLocalDir(t, homeDirRaw), mustParseLocalDir(t, t.TempDir())
	scopedFS := osfs.NewScopedRootFS()
	sessA, sessB := newPTYSessionHandle(t, 100, 30), newPTYSessionHandle(t, 100, 30)
	runErr := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		for _, sess := range []*ptySessionHandle{sessA, sessB} {
			if err := startPTYHistorySession(n, sess, newSFTPHistoryStore(scopedFS, homeDir, stateDir, false)); err != nil {
				return err
			}
		}
		return driveInterleavedPTYSessions(t, sessA, sessB)
	})
	if runErr != nil {
		t.Fatalf("双并发 PTY 会话执行失败: %v\nstderrA=%s\nstderrB=%s", runErr, sessA.stderr.String(), sessB.stderr.String())
	}
	verifyMergedHistoryOnDisk(t, ctx, scopedFS, homeDir, stateDir, homeDirRaw)
}

func startPTYHistorySession(n *conc.Nursery, sess *ptySessionHandle, histStore sftpshell.HistoryStore) error {
	if err := n.Go(func(context.Context) error { sess.out.drain(sess.pipeR); return nil }); err != nil {
		return err
	}
	return n.Go(func(gCtx context.Context) error {
		defer func() { _ = sess.pipeW.Close() }()
		return sftpshell.Run(gCtx, sess.buildShellConfig(&ptyStubSession{}, histStore, nil, nil))
	})
}

func driveInterleavedPTYSessions(t *testing.T, sessA, sessB *ptySessionHandle) error {
	t.Helper()
	steps := []struct {
		sess  *ptySessionHandle
		round int
		cmd   string
	}{
		{sessA, 1, "pwd\r"}, {sessB, 1, "lpwd\r"},
		{sessA, 2, "ls\r"}, {sessB, 2, "help pwd\r"},
		{sessA, 3, "quit\r"}, {sessB, 3, "quit\r"},
	}
	for _, st := range steps {
		if err := st.sess.sendAfterPrompt(t, st.round, st.cmd); err != nil {
			return err
		}
	}
	return nil
}

func verifyMergedHistoryOnDisk(t *testing.T, ctx context.Context, scopedFS ports.ScopedRootFS, homeDir, stateDir pathalg.LocalDir, homeDirRaw string) {
	t.Helper()
	reader := newSFTPHistoryStore(scopedFS, homeDir, stateDir, false)
	lines, err := reader.Load(ctx)
	if err != nil {
		t.Fatalf("Load merged history: %v", err)
	}
	for _, want := range []string{"pwd", "lpwd", "ls", "help pwd", "quit"} {
		if !slices.Contains(lines, want) {
			t.Fatalf("双并发会话合并后磁盘历史丢失 %q，实际=%v", want, lines)
		}
	}
	histPath := filepath.Join(homeDirRaw, ".xops_sftp_history")
	info, err := os.Stat(histPath)
	if err != nil {
		t.Fatalf("Stat(%s): %v", histPath, err)
	}
	if info.Mode().Perm() != fs.FileMode(0o600) {
		t.Fatalf("历史文件权限 = %o, 期望 0600", info.Mode().Perm())
	}
}
