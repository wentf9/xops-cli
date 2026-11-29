//go:build unix

package mux_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/nativemux"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

// TestMuxNativeOutbound_MatrixDirectTTYEscapeAndPipeGuards 验证：
//  1. 出站原生 OpenSSH Master 第 5 行 ForwardAgent 矩阵（-a/-A 允许，自定义路径在 Compat 与 nativemux 双层拒载 ErrUnsupported，"none" 返 ErrInvalidArgument）；
//  2. Q1 DirectTTYRemoteSession 与 UsesDirectNativeTTY 生命周期；
//  3. Q1 ExecStreams.EscapeChar 校验与 MUX_C_NEW_SESSION.EscapeChar 编码（非 PTY 恒 EscapeCharNone，PTY 按规格编码）；
//  4. Carbon P0-2 原生 PTY 与 StdinPipe/StdoutPipe/StderrPipe/streams.* 互斥失败关闭（不死锁、不置 starting）。
func TestMuxNativeOutbound_MatrixDirectTTYEscapeAndPipeGuards(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "native-q1q2.sock"))

	ttyInR, ttyInW, _ := os.Pipe()
	ttyOutR, ttyOutW, _ := os.Pipe()
	defer func() {
		_ = ttyInR.Close()
		_ = ttyInW.Close()
		_ = ttyOutR.Close()
		_ = ttyOutW.Close()
	}()

	master := &mockNativeMaster{pid: uint32(os.Getpid())}
	term := &mockNativeTTYTerminal{inFile: ttyInR, outFile: ttyOutW}
	m := mux.NewMuxSocket(mux.Config{Terminal: term})

	ready := make(chan struct{})
	srvCtx, cancelSrv := context.WithCancel(ctx)
	defer cancelSrv()
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(context.Context) error {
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
			return runNativeQ1Q2Checks(t, c, m, sockPath, master, ttyOutR)
		})
	})
	if err != nil {
		t.Fatalf("原生出站 Q1/Q2 矩阵与守卫验证失败: %v", err)
	}
}

func runNativeQ1Q2Checks(t *testing.T, ctx context.Context, m *mux.MuxSocket, sockPath pathalg.LocalSourcePath, master *mockNativeMaster, ttyOutR *os.File) error {
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	mc, err := m.DialMux(ctx, sockPath, dig0, hop0.Endpoint())
	if err != nil {
		return err
	}
	defer func() { _ = mc.Close() }()

	if err := checkNativeOutboundAgentMatrix(t, ctx, mc, master); err != nil {
		return err
	}
	if err := checkNativePTYGuardsAndDirectTTY(t, ctx, mc); err != nil {
		return err
	}
	return checkNativeEscapeCharWireEncoding(t, ctx, mc, master, ttyOutR)
}

func checkNativeOutboundAgentMatrix(t *testing.T, ctx context.Context, mc ports.TransportConn, master *mockNativeMaster) error {
	agDef := algebraic.Some(mustAgentSpec(t, "default"))
	agCustom := algebraic.Some(mustAgentSpec(t, "/tmp/custom-native.sock"))
	agNone := algebraic.Some(mustAgentSpec(t, "none"))
	if err := assertConnAgentCompat(mc, algebraic.None[inventory.AgentSpec](), nil); err != nil {
		return err
	}
	if err := assertConnAgentCompat(mc, agDef, nil); err != nil {
		return err
	}
	if err := assertConnAgentCompat(mc, agCustom, ports.ErrUnsupported); err != nil {
		return err
	}
	if err := assertConnAgentCompat(mc, agNone, ports.ErrInvalidArgument); err != nil {
		return err
	}

	// nativemux.RemoteSession 自身亦须纵深拒绝自定义路径与 "none" 及非法 EscapeChar。
	sess, err := mc.OpenSession(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = sess.Close() }()
	cmd := tck.MustCommandPlan(t, "echo ok")
	if sErr := sess.Start(ctx, cmd, ports.ExecStreams{ForwardAgent: agCustom}); !errors.Is(sErr, ports.ErrUnsupported) {
		return errors.New("nativemux.Start 对自定义 ForwardAgent 须返回 ErrUnsupported")
	}
	if sErr := sess.StartShell(ctx, ports.ExecStreams{ForwardAgent: agNone}); !errors.Is(sErr, ports.ErrInvalidArgument) {
		return errors.New("nativemux.StartShell 对 ForwardAgent=none 须返回 ErrInvalidArgument")
	}
	if sErr := sess.StartShell(ctx, ports.ExecStreams{EscapeChar: algebraic.Some(muxstream.ZeroVal[option.EscapeCharSpec]())}); !errors.Is(sErr, ports.ErrInvalidArgument) {
		return errors.New("nativemux.StartShell 对无效 EscapeChar 须返回 ErrInvalidArgument")
	}
	// 非 PTY + EscapeChar=Some('~') + ForwardAgent=None -> WantAgent=false 且 EscapeChar 强制编码为 EscapeCharNone。
	var outBuf bytes.Buffer
	if sErr := sess.Start(ctx, cmd, ports.ExecStreams{
		Stdout:     &outBuf,
		EscapeChar: algebraic.Some(option.DefaultEscapeCharSpec()),
	}); sErr != nil {
		return sErr
	}
	if _, wErr := sess.Wait(ctx); wErr != nil {
		return wErr
	}
	master.mu.Lock()
	gotAgent, gotEsc := master.lastSession.WantAgent, master.lastSession.EscapeChar
	master.mu.Unlock()
	if gotAgent || gotEsc != nativemux.EscapeCharNone {
		return errors.New("非 PTY 原生会话须保持 WantAgent=false 且 EscapeChar=EscapeCharNone")
	}
	return nil
}

func checkNativePTYGuardsAndDirectTTY(t *testing.T, ctx context.Context, mc ports.TransportConn) error {
	sz, _ := ports.NewTerminalSize(80, 24)
	ptyOpt := algebraic.Some(mustPTYReq(t, "xterm-256color", sz))

	// 验证 UsesDirectNativeTTY 在活跃期为 true，Close 后为 false。
	s0, err := mc.OpenSession(ctx)
	if err != nil {
		return err
	}
	if !ports.UsesDirectNativeTTY(s0) {
		_ = s0.Close()
		return errors.New("活跃原生会话 UsesDirectNativeTTY 须为 true")
	}
	_ = s0.Close()
	if ports.UsesDirectNativeTTY(s0) {
		return errors.New("已关闭原生会话 UsesDirectNativeTTY 须为 false")
	}

	// 验证 PTY 模式下任意已获取管道或非空 streams.{Stdin,Stdout,Stderr} 均失败关闭且不阻塞。
	cases := []func(ports.RemoteSession) error{
		func(s ports.RemoteSession) error {
			_, _ = s.StdinPipe()
			return s.StartShell(ctx, ports.ExecStreams{PTY: ptyOpt})
		},
		func(s ports.RemoteSession) error {
			_, _ = s.StdoutPipe()
			return s.StartShell(ctx, ports.ExecStreams{PTY: ptyOpt})
		},
		func(s ports.RemoteSession) error {
			_, _ = s.StderrPipe()
			return s.StartShell(ctx, ports.ExecStreams{PTY: ptyOpt})
		},
		func(s ports.RemoteSession) error {
			return s.StartShell(ctx, ports.ExecStreams{PTY: ptyOpt, Stdin: strings.NewReader("x")})
		},
		func(s ports.RemoteSession) error {
			return s.StartShell(ctx, ports.ExecStreams{PTY: ptyOpt, Stdout: io.Discard})
		},
		func(s ports.RemoteSession) error {
			return s.StartShell(ctx, ports.ExecStreams{PTY: ptyOpt, Stderr: io.Discard})
		},
	}
	for _, fn := range cases {
		s, oErr := mc.OpenSession(ctx)
		if oErr != nil {
			return oErr
		}
		err := fn(s)
		_ = s.Close()
		if !errors.Is(err, ports.ErrInvalidArgument) {
			return errors.Join(errors.New("原生 PTY 混用管道/流须返回 ErrInvalidArgument"), err)
		}
	}
	return nil
}

func checkNativeEscapeCharWireEncoding(t *testing.T, ctx context.Context, mc ports.TransportConn, master *mockNativeMaster, ttyOutR *os.File) error {
	sz, _ := ports.NewTerminalSize(80, 24)
	ptyOpt := algebraic.Some(mustPTYReq(t, "xterm-256color", sz))
	ctrlA, _ := option.ParseEscapeChar("^A")
	cases := []struct {
		esc  algebraic.Option[option.EscapeCharSpec]
		want uint32
	}{
		{algebraic.None[option.EscapeCharSpec](), nativemux.EscapeCharNone},
		{algebraic.Some(option.DisabledEscapeCharSpec()), nativemux.EscapeCharNone},
		{algebraic.Some(option.DefaultEscapeCharSpec()), uint32('~')},
		{algebraic.Some(ctrlA), 0x01},
	}
	for _, tc := range cases {
		s, err := mc.OpenSession(ctx)
		if err != nil {
			return err
		}
		if sErr := s.StartShell(ctx, ports.ExecStreams{PTY: ptyOpt, EscapeChar: tc.esc}); sErr != nil {
			_ = s.Close()
			return sErr
		}
		var got [6]byte
		if _, rErr := io.ReadFull(ttyOutR, got[:]); rErr != nil {
			_ = s.Close()
			return rErr
		}
		_, wErr := s.Wait(ctx)
		_ = s.Close()
		if wErr != nil {
			return wErr
		}
		master.mu.Lock()
		wireEsc := master.lastSession.EscapeChar
		master.mu.Unlock()
		if wireEsc != tc.want {
			return errors.New("原生 PTY EscapeChar 线缆编码与规格不符")
		}
	}
	return nil
}

func mustPTYReq(t *testing.T, term string, sz ports.TerminalSize) ports.PTYRequest {
	t.Helper()
	req, err := ports.NewPTYRequest(term, sz)
	if err != nil {
		t.Fatalf("NewPTYRequest: %v", err)
	}
	return req
}

type edgeNativeMasterMode int

const (
	edgeModeSignalKillNoExit edgeNativeMasterMode = iota
	edgeModeExitUnknownFFFFFFFF
	edgeModeTTYAllocFailHangDiag
)

// TestMuxNativeOutbound_SignalKillDrainExitUnknownAndDiagCancel 验证 Carbon P2-3(1)、Neon P2-8 与 Neon P2-10：
//  1. 远端被信号杀死无 EXIT_MESSAGE 仅关闭控制套接字时，readCtrlLoop 先等 outDone 排空输出并关闭管道 EOF（无数据竞争/悬挂）；
//  2. MUX_S_EXIT_MESSAGE 携带 0xffffffff 时映射为 ExecutionOutcomeCompleted(ExitUnknown) 而非 ExitCode(-1)；
//  3. 阻塞且尊重 ctx.Done() 的 DiagnosticSink 在 MUX_S_TTY_ALLOC_FAIL 上可被 Close 取消解阻。
func TestMuxNativeOutbound_SignalKillDrainExitUnknownAndDiagCancel(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	t.Run("SignalKillDrainsPipesAndClosesEOF", func(t *testing.T) {
		runEdgeNativeMasterTest(t, ctx, edgeModeSignalKillNoExit)
	})
	t.Run("ExitCodeFFFFFFFFMapsToExitUnknown", func(t *testing.T) {
		runEdgeNativeMasterTest(t, ctx, edgeModeExitUnknownFFFFFFFF)
	})
	t.Run("TTYAllocFailDiagRespectsCancel", func(t *testing.T) {
		runEdgeNativeMasterTest(t, ctx, edgeModeTTYAllocFailHangDiag)
	})
}

type blockingDiagSink struct {
	entered chan struct{}
	once    sync.Once
}

func (b *blockingDiagSink) Emit(ctx context.Context, rec ports.DiagnosticRecord) {
	if !strings.Contains(rec.Message(), "MUX_S_TTY_ALLOC_FAIL") {
		return
	}
	b.once.Do(func() { close(b.entered) })
	<-ctx.Done()
}

func runEdgeNativeMasterTest(t *testing.T, ctx context.Context, mode edgeNativeMasterMode) {
	t.Helper()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "edge.sock"))

	ttyInR, ttyInW, _ := os.Pipe()
	ttyOutR, ttyOutW, _ := os.Pipe()
	defer func() {
		_ = ttyInR.Close()
		_ = ttyInW.Close()
		_ = ttyOutR.Close()
		_ = ttyOutW.Close()
	}()

	var diagSink ports.DiagnosticSink
	var blockingDiag *blockingDiagSink
	if mode == edgeModeTTYAllocFailHangDiag {
		blockingDiag = &blockingDiagSink{entered: make(chan struct{})}
		diagSink = blockingDiag
	}
	m := mux.NewMuxSocket(mux.Config{
		Terminal:       &mockNativeTTYTerminal{inFile: ttyInR, outFile: ttyOutW},
		DiagnosticSink: diagSink,
	})

	ready := make(chan struct{})
	srvCtx, cancelSrv := context.WithCancel(ctx)
	defer cancelSrv()
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(context.Context) error {
			return m.WithListener(srvCtx, sockPath, func(ln net.Listener) error {
				close(ready)
				return serveEdgeNativeMaster(srvCtx, ln, mode)
			})
		})
		return n.Go(func(c context.Context) error {
			if wErr := waitSignalOrCancel(c, ready); wErr != nil {
				return wErr
			}
			defer cancelSrv()
			return verifyEdgeNativeClient(t, c, m, sockPath, mode, blockingDiag)
		})
	})
	if err != nil {
		t.Fatalf("原生边界测试 (mode=%d) 失败: %v", mode, err)
	}
}

func serveEdgeNativeMaster(ctx context.Context, ln net.Listener, mode edgeNativeMasterMode) error {
	return chanconn.RunWithAbortWatchdog(ctx, func() { _ = ln.Close() }, func() error {
		return conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
			for {
				c, err := ln.Accept()
				if err != nil {
					return nil
				}
				_ = n.Go(func(context.Context) error {
					defer func() { _ = c.Close() }()
					handleEdgeNativeConn(c, mode)
					return nil
				})
			}
		})
	})
}

func handleEdgeNativeConn(c net.Conn, mode edgeNativeMasterMode) {
	if muxstream.WriteHello(c, false) != nil {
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
		if mType == muxstream.CAliveCheck {
			rd := muxstream.NewReader(body)
			reqID, _ := rd.ReadUint32()
			_ = muxstream.WritePacket(c, muxstream.SAlive, muxstream.AppendU32(muxstream.AppendU32(nil, reqID), uint32(os.Getpid())))
			continue
		}
		if mType != nativemux.CNewSession {
			return
		}
		handleEdgeNewSession(c, body, mode)
		return
	}
}

func handleEdgeNewSession(c net.Conn, body []byte, mode edgeNativeMasterMode) {
	w, err := nativemux.DecodeNewSession(body)
	if err != nil {
		return
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return
	}
	fds, err := nativemux.RecvFDs(uc, 3)
	if err != nil {
		return
	}
	defer closeTestFiles(fds)
	_ = muxstream.WritePacket(c, nativemux.SSessionOpened, muxstream.AppendU32(muxstream.AppendU32(nil, w.ReqID), 31))
	switch mode {
	case edgeModeSignalKillNoExit:
		_, _ = fds[1].Write([]byte("sigkill-tail-output"))
		_, _ = fds[2].Write([]byte("sigkill-err"))
		closeTestFiles(fds)
		// 不发送 MUX_S_EXIT_MESSAGE，直接关闭控制连接模拟信号杀死。
	case edgeModeExitUnknownFFFFFFFF:
		closeTestFiles(fds)
		_ = muxstream.WritePacket(c, nativemux.SExitMessage, muxstream.AppendU32(muxstream.AppendU32(nil, 31), 0xffffffff))
		muxstream.GracefulHalfClose(c, muxstream.DefaultHalfCloseDrainTimeout)
	case edgeModeTTYAllocFailHangDiag:
		_ = muxstream.WritePacket(c, nativemux.STTYAllocFail, muxstream.AppendU32(nil, 31))
		var b [1]byte
		_, _ = c.Read(b[:])
	}
}

func verifyEdgeNativeClient(t *testing.T, ctx context.Context, m *mux.MuxSocket, sockPath pathalg.LocalSourcePath, mode edgeNativeMasterMode, diag *blockingDiagSink) error {
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	mc, err := m.DialMux(ctx, sockPath, dig0, hop0.Endpoint())
	if err != nil {
		return err
	}
	defer func() { _ = mc.Close() }()
	sess, err := mc.OpenSession(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = sess.Close() }()

	switch mode {
	case edgeModeSignalKillNoExit:
		return verifySignalKillDrainClient(t, ctx, sess)
	case edgeModeExitUnknownFFFFFFFF:
		return verifyExitUnknownClient(t, ctx, sess)
	default:
		return verifyTTYAllocFailDiagCancelClient(t, ctx, sess, diag)
	}
}

func verifySignalKillDrainClient(t *testing.T, ctx context.Context, sess ports.RemoteSession) error {
	outR, _ := sess.StdoutPipe()
	errR, _ := sess.StderrPipe()
	if err := sess.Start(ctx, tck.MustCommandPlan(t, "killme"), ports.ExecStreams{}); err != nil {
		return err
	}
	_, _ = sess.Wait(ctx)
	// 不必先调用 Close()，StdoutPipe/StderrPipe 须已排空完整输出并收到 EOF。
	outData, oErr := io.ReadAll(outR)
	errData, eErr := io.ReadAll(errR)
	if oErr != nil || eErr != nil || string(outData) != "sigkill-tail-output" || string(errData) != "sigkill-err" {
		return errors.New("信号杀死场景下管道输出未完整排空或未关闭 EOF")
	}
	return nil
}

func verifyExitUnknownClient(t *testing.T, ctx context.Context, sess ports.RemoteSession) error {
	if err := sess.Start(ctx, tck.MustCommandPlan(t, "unk"), ports.ExecStreams{}); err != nil {
		return err
	}
	out, wErr := sess.Wait(ctx)
	if wErr != nil {
		return wErr
	}
	comp, ok := out.(*execution.OutcomeCompleted)
	if !ok {
		return errors.New("期望 OutcomeCompleted")
	}
	if _, isUnk := comp.Status().(*execution.ExitUnknown); !isUnk {
		return errors.New("退出码 0xffffffff 须映射为 ExitUnknown 而非 ExitCode(-1)")
	}
	return nil
}

func verifyTTYAllocFailDiagCancelClient(t *testing.T, ctx context.Context, sess ports.RemoteSession, diag *blockingDiagSink) error {
	sz, _ := ports.NewTerminalSize(80, 24)
	if err := sess.StartShell(ctx, ports.ExecStreams{PTY: algebraic.Some(mustPTYReq(t, "xterm", sz))}); err != nil {
		return err
	}
	select {
	case <-diag.entered:
	case <-ctx.Done():
		return ctx.Err()
	}
	// 直接调用 sess.Close()（无需关闭 MuxTransportConn）须立即取消会话级 ctrlCtx 解阻阻塞中的 EmitDiag。
	return sess.Close()
}

// TestMuxNativeInbound_DefaultAgentEagerFDDenyAndStdioIdleCount 验证入站原生服务全部修复：
//  1. Neon P0-2：无绑定 -A Master 收到 WantAgent=true 时向上游传递规范 "default"（非 "$SSH_AUTH_SOCK"）；
//  2. Carbon P2-3(2)：模拟真实 /usr/bin/ssh 提前发送 3/2 枚 SCM_RIGHTS FD 后遭拒绝，客户端清晰收到 PERMISSION_DENIED 且零 FD 泄漏；
//  3. Carbon P2-3(4)：活跃原生 -W stdio 转发计入 Master 活跃会话数（-O conninfo idle==0，关闭后恢复空闲计时）。
func TestMuxNativeInbound_DefaultAgentEagerFDDenyAndStdioIdleCount(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	t.Run("InboundWantAgentPassesCanonicalDefault", func(t *testing.T) {
		verifyInboundNativeDefaultAgent(t, ctx)
	})
	t.Run("EagerFDClientDenyNoHangNoLeak", func(t *testing.T) {
		verifyInboundEagerFDDeny(t, ctx)
	})
	t.Run("ActiveNativeStdioFwdTracksIdleZero", func(t *testing.T) {
		verifyInboundStdioIdleCount(t, ctx)
	})
}

func verifyInboundNativeDefaultAgent(t *testing.T, ctx context.Context) {
	t.Helper()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "in-def-ag.sock"))
	m := mux.NewMuxSocket(mux.Config{
		AllowNativeUncheckedSessions: true,
		ForwardAgentPolicy:           mux.ForwardAgentPolicy{Enabled: true},
	})
	simDialer := sim.NewSimDialer(nil, nil)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	rawUp, err := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = rawUp.Close() }()
	up := &agentCapturingUpstream{TransportConn: rawUp}

	ready := make(chan struct{})
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			return m.WithListener(c, sockPath, func(ln net.Listener) error {
				close(ready)
				return m.Serve(c, ln, up, nil)
			})
		})
		return n.Go(func(c context.Context) error {
			if wErr := waitSignalOrCancel(c, ready); wErr != nil {
				return wErr
			}
			defer func() {
				exitReq, _ := ports.NewMuxControlRequest(ports.MuxActionExit, sockPath, algebraic.None[ports.ForwardSpec]())
				_, _ = m.Control(c, exitReq)
			}()
			return runInboundNativeSessionOK(c, sockPath)
		})
	})
	if err != nil {
		t.Fatalf("入站原生 WantAgent 失败: %v", err)
	}
	up.mu.Lock()
	seen := append([]algebraic.Option[inventory.AgentSpec](nil), up.seenAgent...)
	up.mu.Unlock()
	if len(seen) != 1 {
		t.Fatalf("上游会话记录数 = %d, 期望 1", len(seen))
	}
	if spec, ok := seen[0].Get(); !ok || spec.String() != "default" {
		t.Fatalf("入站原生 WantAgent 上游收到 (%v, %v), 期望规范 \"default\"", spec, ok)
	}
}

func verifyInboundEagerFDDeny(t *testing.T, ctx context.Context) {
	t.Helper()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "in-eager-deny.sock"))
	// 默认零值 AllowNativeUncheckedSessions=false 拒绝所有原生会话与 stdio 转发。
	m := mux.NewMuxSocket(mux.Config{})
	simDialer := sim.NewSimDialer(nil, nil)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	up, err := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = up.Close() }()

	ready := make(chan struct{})
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			return m.WithListener(c, sockPath, func(ln net.Listener) error {
				close(ready)
				return m.Serve(c, ln, up, nil)
			})
		})
		return n.Go(func(c context.Context) error {
			if wErr := waitSignalOrCancel(c, ready); wErr != nil {
				return wErr
			}
			defer func() {
				exitReq, _ := ports.NewMuxControlRequest(ports.MuxActionExit, sockPath, algebraic.None[ports.ForwardSpec]())
				_, _ = m.Control(c, exitReq)
			}()
			return runEagerFDDenyBurst(c, sockPath)
		})
	})
	if err != nil {
		t.Fatalf("入站拒绝提前发送 FD 验证失败: %v", err)
	}
}

func runEagerFDDenyBurst(ctx context.Context, sockPath pathalg.LocalSourcePath) error {
	fdBefore := countOpenFDs()
	for range 3 {
		if err := sendEagerFDsExpectDenied(ctx, sockPath, true); err != nil {
			return err
		}
		if err := sendEagerFDsExpectDenied(ctx, sockPath, false); err != nil {
			return err
		}
	}
	if fdBefore > 0 && countOpenFDs()-fdBefore >= 4 {
		return errors.New("入站拒绝路径存在 SCM_RIGHTS 文件描述符泄漏")
	}
	return nil
}

func sendEagerFDsExpectDenied(ctx context.Context, sockPath pathalg.LocalSourcePath, isSession bool) error {
	conn, err := dialNativeClientUnix(ctx, sockPath)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	fdCount := 2
	msgType := nativemux.CNewStdioFwd
	hp, _ := netaddr.ParseHostPort("10.0.0.5:80")
	body := nativemux.EncodeStdioFwd(7, hp)
	if isSession {
		fdCount = 3
		msgType = nativemux.CNewSession
		body = nativemux.EncodeNewSession(nativemux.NewSessionWire{ReqID: 7, Cmd: "id"})
	}
	if err := muxstream.WritePacket(conn, msgType, body); err != nil {
		return err
	}
	var pipes []*os.File
	for range fdCount {
		r, w, pErr := os.Pipe()
		if pErr != nil {
			closeTestFiles(pipes)
			return pErr
		}
		pipes = append(pipes, r, w)
		_ = nativemux.SendFDs(conn, r)
	}
	closeTestFiles(pipes)
	rType, _, err := muxstream.ReadPacket(conn)
	if err != nil {
		return err
	}
	if rType != muxstream.SPermissionDenied {
		return errors.New("期望收到 MUX_S_PERMISSION_DENIED")
	}
	return nil
}

func verifyInboundStdioIdleCount(t *testing.T, ctx context.Context) {
	t.Helper()
	dir := shortMuxTempDir(t)
	sockPath := mustLocalSource(t, filepath.Join(dir, "in-stdio-idle.sock"))
	clk := sim.NewSimClock(time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC))
	m := mux.NewMuxSocket(mux.Config{
		Clock:                        clk,
		AllowNativeUncheckedSessions: true,
	})
	simDialer := sim.NewSimDialer(nil, nil)
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	up, err := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = up.Close() }()

	ready := make(chan struct{})
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			return m.WithListener(c, sockPath, func(ln net.Listener) error {
				close(ready)
				return m.Serve(c, ln, up, nil)
			})
		})
		return n.Go(func(c context.Context) error {
			if wErr := waitSignalOrCancel(c, ready); wErr != nil {
				return wErr
			}
			defer func() {
				exitReq, _ := ports.NewMuxControlRequest(ports.MuxActionExit, sockPath, algebraic.None[ports.ForwardSpec]())
				_, _ = m.Control(c, exitReq)
			}()
			return assertNativeStdioTracksIdle(c, m, clk, sockPath)
		})
	})
	if err != nil {
		t.Fatalf("原生 -W stdio 活跃会话计数验证失败: %v", err)
	}
}

func assertNativeStdioTracksIdle(ctx context.Context, m *mux.MuxSocket, clk *sim.SimClock, sockPath pathalg.LocalSourcePath) error {
	inR, inW, err := os.Pipe()
	if err != nil {
		return err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		return err
	}
	conn, err := dialNativeClientUnix(ctx, sockPath)
	if err != nil {
		closeTestFiles([]*os.File{inR, inW, outR, outW})
		return err
	}
	hp, _ := netaddr.ParseHostPort("10.0.0.5:8080")
	_ = muxstream.WritePacket(conn, nativemux.CNewStdioFwd, nativemux.EncodeStdioFwd(15, hp))
	_ = nativemux.SendFDs(conn, inR, outW)
	_ = inR.Close()
	_ = outW.Close()
	rType, _, err := muxstream.ReadPacket(conn)
	if err != nil || rType != nativemux.SSessionOpened {
		_ = conn.Close()
		closeTestFiles([]*os.File{inW, outR})
		return errors.Join(errors.New("期望 MUX_S_SESSION_OPENED"), err)
	}
	// 隧道保持活跃并推进时钟 10s：-O conninfo 必须报告 idle == 0，-O channels 报告 sessions >= 1。
	clk.Advance(10 * time.Second)
	info, err := m.QueryConnInfo(ctx, sockPath)
	if err != nil {
		_ = conn.Close()
		closeTestFiles([]*os.File{inW, outR})
		return err
	}
	chSnap, err := m.QueryChannels(ctx, sockPath)
	if err != nil {
		_ = conn.Close()
		closeTestFiles([]*os.File{inW, outR})
		return err
	}
	_ = inW.Close()
	_ = outR.Close()
	_ = conn.Close()
	if info.Idle().Std() != 0 || chSnap.ActiveSessions() < 1 {
		return errors.New("活跃原生 -W 隧道期间 conninfo idle 必须为 0 且 ActiveSessions >= 1")
	}
	return nil
}
