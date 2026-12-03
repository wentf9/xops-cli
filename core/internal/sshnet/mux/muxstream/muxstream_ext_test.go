package muxstream_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/ports"
)

// 编译期契约断言：确保 RemoteSession 与 RemoteListener 满足核心接口。
var (
	_ ports.RemoteSession = (*muxstream.RemoteSession)(nil)
	_ net.Listener        = (*muxstream.RemoteListener)(nil)
)

func TestMuxStream_ZeroValuesAndListenerBridgeRoundTrip(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var zeroSess muxstream.RemoteSession
	if _, err := zeroSess.StdinPipe(); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("零值 RemoteSession.StdinPipe = %v, 期望 ErrClosed", err)
	}
	if _, err := zeroSess.Wait(ctx); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("零值 RemoteSession.Wait = %v, 期望 ErrClosed", err)
	}
	if err := zeroSess.Close(); err != nil {
		t.Fatalf("零值 RemoteSession.Close: %v", err)
	}

	var zeroLn muxstream.RemoteListener
	if _, err := zeroLn.Accept(); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("零值 RemoteListener.Accept = %v, 期望 ErrClosed", err)
	}
	if err := zeroLn.Close(); err != nil {
		t.Fatalf("零值 RemoteListener.Close: %v", err)
	}

	// 验证 RemoteListener <-> ServeListenerBridge 端到端数据帧与半关闭透传。
	var lc net.ListenConfig
	rawLn, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	cliPipe, srvPipe := net.Pipe()
	bridgeCtx, cancelBridge := context.WithCancel(ctx)
	defer cancelBridge()

	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			muxstream.ServeListenerBridge(bridgeCtx, srvPipe, rawLn)
			return nil
		}); gErr != nil {
			return gErr
		}
		defer cancelBridge()
		rl, rErr := muxstream.NewRemoteListener(n, cliPipe, "tcp", rawLn.Addr().String())
		if rErr != nil {
			return rErr
		}
		defer func() { _ = rl.Close() }()
		return verifyMuxListenerEcho(ctx, n, rawLn.Addr().String(), rl)
	})
	if err != nil {
		t.Fatalf("ListenerBridge 往返失败: %v", err)
	}
}

func verifyMuxListenerEcho(ctx context.Context, n *conc.Nursery, dialAddr string, rl *muxstream.RemoteListener) error {
	dialErrCh := make(chan error, 1)
	if err := n.Go(func(context.Context) error {
		dialErrCh <- dialAndVerifyMuxEcho(ctx, dialAddr)
		return nil
	}); err != nil {
		return err
	}
	ac, err := rl.Accept()
	if err != nil {
		return err
	}
	buf := make([]byte, 18)
	if _, err := io.ReadFull(ac, buf); err != nil {
		_ = ac.Close()
		return err
	}
	if _, err := ac.Write(bytes.ToUpper(buf)); err != nil {
		_ = ac.Close()
		return err
	}
	if hc, ok := ac.(muxstream.HalfWriteCloser); ok {
		_ = hc.CloseWrite()
	}
	_ = ac.Close()
	if _, rErr := ac.Read(make([]byte, 1)); !errors.Is(rErr, net.ErrClosed) {
		return errors.New("本地 Close 后 Read 必须返回 net.ErrClosed")
	}
	select {
	case err := <-dialErrCh:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func dialAndVerifyMuxEcho(ctx context.Context, dialAddr string) error {
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", dialAddr)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte("hello-mux-listener")); err != nil {
		return err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	got, err := io.ReadAll(c)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, []byte("HELLO-MUX-LISTENER")) {
		return errors.New("ListenerBridge 回显内容不一致")
	}
	return nil
}

// TestReadPacket_TruncatedHeaderAndBodyMapsToUnexpectedEOF 验证 ReadPacket 的帧边界与截断语义：
// 仅 0 字节流边界返回 io.EOF；2 字节半头、4 字节完整长度前缀 + 0 字节帧体及部分帧体均必须返回 io.ErrUnexpectedEOF。
func TestReadPacket_TruncatedHeaderAndBodyMapsToUnexpectedEOF(t *testing.T) {
	for _, tc := range []struct {
		name    string
		raw     []byte
		wantErr error
	}{
		{name: "clean_zero_byte_eof", raw: nil, wantErr: io.EOF},
		{name: "truncated_2byte_header", raw: []byte{0x00, 0x00}, wantErr: io.ErrUnexpectedEOF},
		{name: "truncated_4byte_header_zero_body", raw: []byte{0x00, 0x00, 0x00, 0x08}, wantErr: io.ErrUnexpectedEOF},
		{name: "truncated_partial_body", raw: []byte{0x00, 0x00, 0x00, 0x08, 0x80, 0x00}, wantErr: io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := muxstream.ReadPacket(bytes.NewReader(tc.raw))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ReadPacket(%x) err = %v, want %v", tc.raw, err, tc.wantErr)
			}
		})
	}
}

func mustMuxScriptPlan(t *testing.T, body string) execution.CommandPlan {
	t.Helper()
	prof, err := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeDisabled)
	if err != nil {
		t.Fatalf("POSIXLaunchProfile: %v", err)
	}
	cmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindScript,
		Profile: prof,
		Command: body,
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(script): %v", err)
	}
	return cmd
}

// TestMuxStream_PlanKindScriptExclusiveStdinAndRogueDataFrame 验证 ADR-022 R-B8 muxstream 双向契约：
//  1. 客户端 RemoteSession.Start 对 PlanKindScript 拒非空 Stdin 与预借 StdinPipe，并保留 Stdin==nil 正常启动；
//  2. 服务端 ServeSessionBridge 对 PlanKindScript 不建 io.Pipe（向上游传无类型 nil Stdin），且幂等忽略 SessMsgStdinEOF；
//  3. 客户端越权发送非空 SessMsgStdinData 帧时，服务端立即 fail-closed 关闭上游会话并确定性退出（0 死锁、0 goleak）。
func TestMuxStream_PlanKindScriptExclusiveStdinAndRogueDataFrame(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	scriptCmd := mustMuxScriptPlan(t, "echo mux-script\n")
	wantPayload, _ := scriptCmd.StdinPayload()

	// 1. 客户端拒非空 Stdin，Stdin==nil 正常启动并确认服务端传上游无类型 nil Stdin。
	verifyMuxStreamScriptHappyPath(t, ctx, scriptCmd, wantPayload)

	// 2. 客户端预借 StdinPipe 后再启动 PlanKindScript 必须 fail-closed 返回 ErrInvalidArgument。
	verifyMuxStreamClientRejectsScriptStdinPipe(t, ctx, scriptCmd)

	// 3. 服务端面对越权客户端发送非空 SessMsgStdinData 帧时立即 fail-closed 终止会话。
	verifyMuxStreamServerRejectsRogueScriptStdinData(t, ctx, scriptCmd)
}

func verifyMuxStreamScriptHappyPath(t *testing.T, ctx context.Context, scriptCmd execution.CommandPlan, wantPayload string) {
	t.Helper()
	var seenStdinNil atomic.Bool
	var seenPayload atomic.Value
	startedCh := make(chan struct{})
	upSess := newScriptedSession(func(_ context.Context, cmd execution.CommandPlan, streams ports.ExecStreams, _, _ *io.PipeWriter) (execution.ExecutionOutcome, error) {
		seenStdinNil.Store(streams.Stdin == nil)
		payload, _ := cmd.StdinPayload()
		seenPayload.Store(payload)
		close(startedCh)
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}, nil)
	upSess.blockWait = true

	cliPipe, srvPipe := net.Pipe()
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			muxstream.ServeSessionBridge(c, srvPipe, upSess)
			return nil
		}); gErr != nil {
			return gErr
		}
		if gErr := n.Go(func(c context.Context) error {
			select {
			case <-startedCh:
				_, _ = io.WriteString(upSess.outW, "script-ok\n")
				_ = upSess.outW.Close()
				_ = upSess.errW.Close()
				close(upSess.doneCh)
			case <-c.Done():
			}
			return nil
		}); gErr != nil {
			return gErr
		}
		return runMuxStreamScriptClientChecks(ctx, n, cliPipe, scriptCmd)
	})
	if err != nil {
		t.Fatalf("muxstream PlanKindScript 正常路径失败: %v", err)
	}
	if !seenStdinNil.Load() {
		t.Fatal("服务端向 PlanKindScript 上游传入的 streams.Stdin 必须为无类型 nil")
	}
	if got, _ := seenPayload.Load().(string); got != wantPayload {
		t.Fatalf("服务端上游收到的脚本载荷失配: got=%q want=%q", got, wantPayload)
	}
}

func runMuxStreamScriptClientChecks(ctx context.Context, n *conc.Nursery, cliPipe net.Conn, scriptCmd execution.CommandPlan) error {
	rs, err := muxstream.NewRemoteSession(n, func() bool { return true }, cliPipe)
	if err != nil {
		return err
	}
	defer func() { _ = rs.Close() }()

	// 非空 streams.Stdin 必须在客户端启动前直接拒绝且不损坏会话状态。
	if sErr := rs.Start(ctx, scriptCmd, ports.ExecStreams{Stdin: strings.NewReader("extra")}); !errors.Is(sErr, ports.ErrInvalidArgument) {
		return errors.New("客户端 PlanKindScript + 非空 Stdin 期望 ErrInvalidArgument")
	}
	var outBuf bytes.Buffer
	if sErr := rs.Start(ctx, scriptCmd, ports.ExecStreams{Stdout: &outBuf}); sErr != nil {
		return sErr
	}
	out, err := rs.Wait(ctx)
	if err != nil {
		return err
	}
	if comp, ok := out.(*execution.OutcomeCompleted); !ok || !comp.Succeeded() {
		return errors.New("PlanKindScript 期望成功完成")
	}
	if outBuf.String() != "script-ok\n" {
		return errors.New("PlanKindScript 输出失配: " + outBuf.String())
	}
	return nil
}

func verifyMuxStreamClientRejectsScriptStdinPipe(t *testing.T, ctx context.Context, scriptCmd execution.CommandPlan) {
	t.Helper()
	c2, s2 := net.Pipe()
	defer func() { _ = s2.Close() }()
	n2, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	defer func() { _ = n2.Close() }()
	rs2, err := muxstream.NewRemoteSession(n2, func() bool { return true }, c2)
	if err != nil {
		t.Fatalf("NewRemoteSession(2): %v", err)
	}
	defer func() { _ = rs2.Close() }()
	if _, err := rs2.StdinPipe(); err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	if err := rs2.Start(ctx, scriptCmd, ports.ExecStreams{}); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("客户端 StdinPipe + PlanKindScript 期望 ErrInvalidArgument，实际 %v", err)
	}
}

func verifyMuxStreamServerRejectsRogueScriptStdinData(t *testing.T, ctx context.Context, scriptCmd execution.CommandPlan) {
	t.Helper()
	var seenStdinNil atomic.Bool
	upSess := newScriptedSession(func(_ context.Context, _ execution.CommandPlan, streams ports.ExecStreams, _, _ *io.PipeWriter) (execution.ExecutionOutcome, error) {
		seenStdinNil.Store(streams.Stdin == nil)
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}, nil)
	upSess.blockWait = true

	cliPipe, srvPipe := net.Pipe()
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			muxstream.ServeSessionBridge(c, srvPipe, upSess)
			return nil
		}); gErr != nil {
			return gErr
		}
		return driveRogueScriptStdinSession(ctx, cliPipe, scriptCmd, upSess.closed)
	})
	if err != nil {
		t.Fatalf("越权 SessMsgStdinData 服务端拦截验证失败: %v", err)
	}
	if !seenStdinNil.Load() {
		t.Fatal("服务端向 PlanKindScript 上游传入的 streams.Stdin 必须为 nil")
	}
}

func driveRogueScriptStdinSession(ctx context.Context, cliPipe net.Conn, scriptCmd execution.CommandPlan, upClosed <-chan struct{}) error {
	defer func() { _ = cliPipe.Close() }()
	fw := muxstream.NewSyncFrameWriter(cliPipe)
	if err := writeStartExecFrame(fw, scriptCmd); err != nil {
		return err
	}
	respType, _, err := muxstream.ReadPacket(cliPipe)
	if err != nil || respType != muxstream.SessMsgStarted {
		return errors.New("期望服务端返回 SessMsgStarted")
	}
	// 合法兼容的 SessMsgStdinEOF 与空数据帧必须被平滑忽略。
	if err := fw.Write(muxstream.SessMsgStdinEOF, nil); err != nil {
		return err
	}
	if err := fw.Write(muxstream.SessMsgStdinData, muxstream.AppendBytes(nil, nil)); err != nil {
		return err
	}
	// 越权发送非空 SessMsgStdinData 必须触发服务端立即关闭上游会话。
	if err := fw.Write(muxstream.SessMsgStdinData, muxstream.AppendBytes(nil, []byte("injected-code"))); err != nil {
		return err
	}
	select {
	case <-upClosed:
		return nil
	case <-ctx.Done():
		return errors.New("服务端未在收到越权 SessMsgStdinData 后关闭上游会话")
	}
}

func writeStartExecFrame(fw *muxstream.SyncFrameWriter, cmd execution.CommandPlan) error {
	cmdJSON, err := muxstream.EncodeCommandPlan(cmd)
	if err != nil {
		return err
	}
	body := muxstream.AppendBytes(nil, cmdJSON)
	body = muxstream.EncodePTYAndEnv(body, algebraic.None[ports.PTYRequest](), nil)
	body = muxstream.EncodeForwardAgentOpt(body, algebraic.None[inventory.AgentSpec]())
	return fw.Write(muxstream.SessMsgStartExec, body)
}
