//go:build unix

package mux_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/nativemux"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

// 编译期断言：nativemux.RemoteSession 严格满足 ports.RemoteSession、ports.SubsystemRemoteSession 与 ports.DirectTTYRemoteSession。
var (
	_ ports.RemoteSession          = (*nativemux.RemoteSession)(nil)
	_ ports.SubsystemRemoteSession = (*nativemux.RemoteSession)(nil)
	_ ports.DirectTTYRemoteSession = (*nativemux.RemoteSession)(nil)
)

// mockNativeTTYTerminal 实现 ports.TerminalPort + ports.NativeTTYFDProvider 供出站原生 PTY 测试借用真实文件句柄。
type mockNativeTTYTerminal struct {
	inFile  *os.File
	outFile *os.File
	errFile *os.File // 可为 nil，专门覆盖 stderr==nil 回退路径
}

func (m *mockNativeTTYTerminal) IsInteractive() bool { return true }
func (m *mockNativeTTYTerminal) Size() (ports.TerminalSize, error) {
	return ports.NewTerminalSize(80, 24)
}
func (m *mockNativeTTYTerminal) CanSuspendProcessGroup() (security.Verdict, error) {
	return security.VerdictDeny, ports.ErrUnsupported
}
func (m *mockNativeTTYTerminal) WithRawTerminal(_ context.Context, _ func(ports.TerminalHandle) error) error {
	return ports.ErrUnsupported
}
func (m *mockNativeTTYTerminal) WrapCancelableStdin(ctx context.Context, src io.Reader, fn func(io.Reader) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	return fn(src)
}
func (m *mockNativeTTYTerminal) WithNativeTTYFiles(ctx context.Context, fn func(stdin, stdout, stderr *ports.NativeTTYFile) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	return fn(m.inFile, m.outFile, m.errFile)
}

type mockNativeMaster struct {
	pid          uint32
	sendTTYFail  bool
	mu           sync.Mutex
	lastSession  nativemux.NewSessionWire
	lastStdioFwd nativemux.StdioFwdWire
}

func (s *mockNativeMaster) serve(ctx context.Context, ln net.Listener) error {
	return chanconn.RunWithAbortWatchdog(ctx, func() { _ = ln.Close() }, func() error {
		return conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
			for {
				c, err := ln.Accept()
				if err != nil {
					return nil
				}
				_ = n.Go(func(cCtx context.Context) error {
					defer func() { _ = c.Close() }()
					s.handleConn(cCtx, c)
					return nil
				})
			}
		})
	})
}

func (s *mockNativeMaster) handleConn(_ context.Context, c net.Conn) {
	// 原生 OpenSSH HELLO（零 XOps 扩展）。
	if err := muxstream.WriteHello(c, false); err != nil {
		return
	}
	if _, err := muxstream.ReadHello(c); err != nil {
		return
	}
	for {
		mType, body, err := muxstream.ReadPacket(c)
		if err != nil {
			return
		}
		switch mType {
		case muxstream.CAliveCheck:
			rd := muxstream.NewReader(body)
			reqID, _ := rd.ReadUint32()
			_ = muxstream.WritePacket(c, muxstream.SAlive, muxstream.AppendU32(muxstream.AppendU32(nil, reqID), s.pid))
		case nativemux.CNewSession:
			s.handleMockNewSession(c, body)
			return
		case nativemux.CNewStdioFwd:
			s.handleMockNewStdioFwd(c, body)
			return
		default:
			return
		}
	}
}

func (s *mockNativeMaster) handleMockNewSession(c net.Conn, body []byte) {
	w, err := nativemux.DecodeNewSession(body)
	if err != nil {
		_ = muxstream.WriteStatusReply(c, muxstream.SFailure, w.ReqID, err.Error())
		return
	}
	s.mu.Lock()
	s.lastSession = w
	s.mu.Unlock()
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return
	}
	fds, err := nativemux.RecvFDs(uc, 3)
	if err != nil {
		_ = muxstream.WriteStatusReply(c, muxstream.SFailure, w.ReqID, err.Error())
		return
	}
	defer closeTestFiles(fds)
	const sessID uint32 = 17
	_ = muxstream.WritePacket(c, nativemux.SSessionOpened, muxstream.AppendU32(muxstream.AppendU32(nil, w.ReqID), sessID))
	if w.WantTTY {
		s.finishMockTTYSession(c, sessID, fds)
		return
	}
	if w.Subsystem && w.Cmd == "sftp" {
		serveMiniSFTPOnPipes(fds[0], fds[1])
		return
	}
	s.finishMockPipeSession(c, sessID, w, fds)
}

func closeTestFiles(fds []*os.File) {
	for i, f := range fds {
		if f != nil {
			_ = f.Close()
			fds[i] = nil
		}
	}
}

func (s *mockNativeMaster) finishMockTTYSession(c net.Conn, sessID uint32, fds []*os.File) {
	if s.sendTTYFail {
		_ = muxstream.WritePacket(c, nativemux.STTYAllocFail, muxstream.AppendU32(nil, sessID))
	}
	_, _ = fds[1].Write([]byte("tty-ok"))
	closeTestFiles(fds)
	_ = muxstream.WritePacket(c, nativemux.SExitMessage, muxstream.AppendU32(muxstream.AppendU32(nil, sessID), 0))
	muxstream.GracefulHalfClose(c, muxstream.DefaultHalfCloseDrainTimeout)
}

func (s *mockNativeMaster) finishMockPipeSession(c net.Conn, sessID uint32, w nativemux.NewSessionWire, fds []*os.File) {
	inData, _ := io.ReadAll(fds[0])
	_, _ = fds[1].Write([]byte("OUT:" + w.Cmd + ":" + string(inData)))
	_, _ = fds[2].Write([]byte("ERR:" + w.Env["K"]))
	closeTestFiles(fds)
	exitCode := uint32(0)
	if strings.Contains(w.Cmd, "exit42") {
		exitCode = 42
	}
	_ = muxstream.WritePacket(c, nativemux.SExitMessage, muxstream.AppendU32(muxstream.AppendU32(nil, sessID), exitCode))
	muxstream.GracefulHalfClose(c, muxstream.DefaultHalfCloseDrainTimeout)
}

func (s *mockNativeMaster) handleMockNewStdioFwd(c net.Conn, body []byte) {
	w, err := nativemux.DecodeStdioFwd(body)
	if err != nil {
		_ = muxstream.WriteStatusReply(c, muxstream.SFailure, w.ReqID, err.Error())
		return
	}
	s.mu.Lock()
	s.lastStdioFwd = w
	s.mu.Unlock()
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return
	}
	fds, err := nativemux.RecvFDs(uc, 2)
	if err != nil {
		_ = muxstream.WriteStatusReply(c, muxstream.SFailure, w.ReqID, err.Error())
		return
	}
	defer func() {
		_ = fds[0].Close()
		_ = fds[1].Close()
	}()
	_ = muxstream.WritePacket(c, nativemux.SSessionOpened, muxstream.AppendU32(muxstream.AppendU32(nil, w.ReqID), 23))
	data, _ := io.ReadAll(fds[0])
	_, _ = fds[1].Write(bytes.ToUpper(data))
}

func serveMiniSFTPOnPipes(r io.Reader, w io.Writer) {
	if _, _, err := readMiniSFTPPkt(r); err != nil {
		return
	}
	if _, err := w.Write([]byte{0, 0, 0, 5, 2, 0, 0, 0, 3}); err != nil {
		return
	}
	for {
		pType, body, err := readMiniSFTPPkt(r)
		if err != nil || len(body) < 8 {
			return
		}
		if pType == 16 {
			reqID := binary.BigEndian.Uint32(body[:4])
			n := binary.BigEndian.Uint32(body[4:8])
			if int(8+n) > len(body) {
				return
			}
			pStr := string(body[8 : 8+n])
			var out []byte
			out = binary.BigEndian.AppendUint32(out, reqID)
			out = binary.BigEndian.AppendUint32(out, 1)
			out = binary.BigEndian.AppendUint32(out, uint32(len(pStr)))
			out = append(out, pStr...)
			out = binary.BigEndian.AppendUint32(out, uint32(len(pStr)))
			out = append(out, pStr...)
			out = binary.BigEndian.AppendUint32(out, 0)
			frame := make([]byte, 5+len(out))
			binary.BigEndian.PutUint32(frame[:4], uint32(1+len(out)))
			frame[4] = 104
			copy(frame[5:], out)
			if _, wErr := w.Write(frame); wErr != nil {
				return
			}
		}
	}
}

// TestMuxNativeOutbound_ExecSubsystemPTYStdioAndSFTP 验证 D3 出站（xops 客户端 -> 原生 OpenSSH Master）：
// 覆盖 3-FD Exec/Subsystem、NativeTTYFDProvider（含 errFile==nil 回退与无提供器拒载）、MUX_S_TTY_ALLOC_FAIL、
// SIGWINCH 窗口缩放、2-FD OpenStdioForward 与 3-FD SFTP OpenRemoteFS。
func TestMuxNativeOutbound_ExecSubsystemPTYStdioAndSFTP(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "native-out.sock"))

	ttyInR, ttyInW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	ttyOutR, ttyOutW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = ttyInR.Close()
		_ = ttyInW.Close()
		_ = ttyOutR.Close()
		_ = ttyOutW.Close()
	}()

	master := &mockNativeMaster{pid: uint32(os.Getpid()), sendTTYFail: true}
	term := &mockNativeTTYTerminal{inFile: ttyInR, outFile: ttyOutW, errFile: nil}
	m := mux.NewMuxSocket(mux.Config{Terminal: term})
	mNoTTY := mux.NewMuxSocket(mux.Config{})

	ready := make(chan struct{})
	srvCtx, cancelSrv := context.WithCancel(ctx)
	defer cancelSrv()
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			return m.WithListener(srvCtx, sockPath, func(ln net.Listener) error {
				close(ready)
				return master.serve(srvCtx, ln)
			})
		})
		return n.Go(func(c context.Context) error {
			if wErr := waitSignalOrCancel(c, ready); wErr != nil {
				return wErr
			}
			defer cancelSrv()
			return runNativeOutboundMatrix(t, c, m, mNoTTY, sockPath, master, ttyOutR)
		})
	})
	if err != nil {
		t.Fatalf("原生 OpenSSH 出站回环验证失败: %v", err)
	}
}

func runNativeOutboundMatrix(
	t *testing.T,
	ctx context.Context,
	m, mNoTTY *mux.MuxSocket,
	sockPath pathalg.LocalSourcePath,
	master *mockNativeMaster,
	ttyOutR *os.File,
) error {
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)

	mc, err := m.DialMux(ctx, sockPath, dig0, hop0.Endpoint())
	if err != nil {
		return err
	}
	defer func() { _ = mc.Close() }()

	// 1. Exec（非 PTY，3 枚管道 FD + Env + ExitCode 42）。
	if err := checkNativeOutboundExec(t, ctx, mc, master); err != nil {
		return err
	}
	// 2. Subsystem（3 枚管道 FD + subsystem=true）。
	if err := checkNativeOutboundSubsystem(ctx, mc, master); err != nil {
		return err
	}
	// 3. PTY（无 NativeTTYFDProvider 必须返 ErrUnsupported；有提供器且 errFile==nil 时成功，并覆盖 TTY_ALLOC_FAIL + SIGWINCH）。
	if err := checkNativeOutboundPTY(ctx, mNoTTY, mc, sockPath, hop0.Endpoint(), ttyOutR); err != nil {
		return err
	}
	// 4. OpenStdioForward（-W，2 枚独立 FD + CloseWrite 半关闭）。
	if err := checkNativeOutboundStdioFwd(ctx, mc, master); err != nil {
		return err
	}
	// 5. OpenRemoteFS（SFTP 子系统 + 3 枚管道 FD）。
	return checkNativeOutboundSFTP(ctx, mc)
}

func checkNativeOutboundExec(t *testing.T, ctx context.Context, mc ports.TransportConn, master *mockNativeMaster) error {
	sess, err := mc.OpenSession(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = sess.Close() }()
	cmd := tck.MustCommandPlan(t, "run-exit42")
	ag, _ := inventory.ParseAgentSpec("$SSH_AUTH_SOCK")
	var outBuf, errBuf bytes.Buffer
	if err := sess.Start(ctx, cmd, ports.ExecStreams{
		Stdin:        strings.NewReader("payload"),
		Stdout:       &outBuf,
		Stderr:       &errBuf,
		Env:          map[string]string{"K": "V"},
		ForwardAgent: algebraic.Some(ag),
	}); err != nil {
		return err
	}
	out, err := sess.Wait(ctx)
	if err != nil {
		return err
	}
	comp, ok := out.(*execution.OutcomeCompleted)
	if !ok {
		return errors.New("期望 OutcomeCompleted")
	}
	ec, ok := comp.Status().(*execution.ExitCode)
	if !ok {
		return errors.New("期望 ExitCode")
	}
	if code, valid := ec.Code(); !valid || code != 42 {
		return errors.New("期望退出码 42")
	}
	if !strings.Contains(outBuf.String(), "payload") || errBuf.String() != "ERR:V" {
		return errors.New("原生 Exec stdout/stderr 不匹配")
	}
	master.mu.Lock()
	gotAgent := master.lastSession.WantAgent
	master.mu.Unlock()
	if !gotAgent {
		return errors.New("MUX_C_NEW_SESSION 未透传 want_agent")
	}
	return nil
}

func checkNativeOutboundSubsystem(ctx context.Context, mc ports.TransportConn, master *mockNativeMaster) error {
	sess, err := mc.OpenSession(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = sess.Close() }()
	sub, ok := sess.(ports.SubsystemRemoteSession)
	if !ok {
		return errors.New("原生会话必须实现 SubsystemRemoteSession")
	}
	var outBuf bytes.Buffer
	if err := sub.StartSubsystem(ctx, "netconf", ports.ExecStreams{Stdin: strings.NewReader("rpc"), Stdout: &outBuf}); err != nil {
		return err
	}
	if _, err := sess.Wait(ctx); err != nil {
		return err
	}
	master.mu.Lock()
	isSub, cmd := master.lastSession.Subsystem, master.lastSession.Cmd
	master.mu.Unlock()
	if !isSub || cmd != "netconf" || outBuf.String() != "OUT:netconf:rpc" {
		return errors.New("原生 Subsystem 请求或输出不匹配")
	}
	return nil
}

func checkNativeOutboundPTY(
	ctx context.Context,
	mNoTTY *mux.MuxSocket,
	mc ports.TransportConn,
	sockPath pathalg.LocalSourcePath,
	ep netaddr.Endpoint,
	ttyOutR *os.File,
) error {
	sz, _ := ports.NewTerminalSize(80, 24)
	ptyReq, _ := ports.NewPTYRequest("xterm-256color", sz)

	// 无 NativeTTYFDProvider 必须直接返回 ErrUnsupported（绝不回退 os.Pipe）。
	if noTTYConn, err := mNoTTY.DialMux(ctx, sockPath, mc.HopDigest(), ep); err == nil {
		defer func() { _ = noTTYConn.Close() }()
		if s, oErr := noTTYConn.OpenSession(ctx); oErr == nil {
			defer func() { _ = s.Close() }()
			if sErr := s.StartShell(ctx, ports.ExecStreams{PTY: algebraic.Some(ptyReq)}); !errors.Is(sErr, ports.ErrUnsupported) {
				return errors.New("无 NativeTTYFDProvider 启动原生 PTY 必须返回 ErrUnsupported")
			}
		}
	}

	// 有 NativeTTYFDProvider（且 errFile==nil 回退至 stdout）+ SIGWINCH 校验 + TTY_ALLOC_FAIL 容错。
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGWINCH)
	defer signal.Stop(sigCh)

	sess, err := mc.OpenSession(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = sess.Close() }()
	if err := sess.StartShell(ctx, ports.ExecStreams{PTY: algebraic.Some(ptyReq)}); err != nil {
		return err
	}
	sz2, _ := ports.NewTerminalSize(120, 40)
	if err := sess.ResizePTY(ctx, sz2); err != nil {
		return err
	}
	select {
	case <-sigCh:
	case <-ctx.Done():
		return errors.New("ResizePTY 未向 Master PID 投递 SIGWINCH")
	}
	var got [6]byte
	if _, err := io.ReadFull(ttyOutR, got[:]); err != nil || string(got[:]) != "tty-ok" {
		return errors.Join(errors.New("原生 PTY 输出未到达借用 TTY FD"), err)
	}
	_, err = sess.Wait(ctx)
	return err
}

func checkNativeOutboundStdioFwd(ctx context.Context, mc ports.TransportConn, master *mockNativeMaster) error {
	mx, ok := mc.(*mux.MuxTransportConn)
	if !ok {
		return errors.New("期望 *mux.MuxTransportConn")
	}
	hp, _ := netaddr.ParseHostPort("10.0.0.7:2222")
	conn, err := mx.OpenStdioForward(ctx, hp)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("stdio-fwd")); err != nil {
		return err
	}
	if hc, ok := conn.(muxstream.HalfWriteCloser); ok {
		_ = hc.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "STDIO-FWD" {
		return errors.Join(errors.New("OpenStdioForward 回显不匹配"), err)
	}
	master.mu.Lock()
	host, port := master.lastStdioFwd.Host, master.lastStdioFwd.Port
	master.mu.Unlock()
	if host != "10.0.0.7" || port != 2222 {
		return errors.New("MUX_C_NEW_STDIO_FWD 目标主机/端口不匹配")
	}
	return nil
}

func checkNativeOutboundSFTP(ctx context.Context, mc ports.TransportConn) error {
	rfs, err := mc.OpenRemoteFS(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = rfs.Close() }()
	rp, _ := pathalg.ParseRemotePath("/native-sftp-ok")
	got, err := rfs.RealPath(ctx, rp)
	if err != nil || got.String() != "/native-sftp-ok" {
		return errors.Join(errors.New("原生 OpenRemoteFS RealPath 失败"), err)
	}
	return nil
}
