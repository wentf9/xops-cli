//go:build unix

package mux_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/nativemux"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

type nativeScopeRecorder struct {
	mu              sync.Mutex
	gotSessReq      mux.NativeSessionRequest
	gotSessOutcome  execution.ExecutionOutcome
	gotStdioReq     mux.NativeStdioFwdRequest
	sessScopeCalls  atomic.Int32
	stdioScopeCalls atomic.Int32
}

func (r *nativeScopeRecorder) muxConfig() mux.Config {
	return mux.Config{
		WithAuthorizedNativeSession: func(c context.Context, req mux.NativeSessionRequest, run func(authCtx context.Context) (execution.ExecutionOutcome, error)) error {
			r.sessScopeCalls.Add(1)
			if req.Command == "blocked-cmd" {
				return ports.ErrPermissionDenied
			}
			out, rErr := run(c)
			r.mu.Lock()
			r.gotSessReq = req
			r.gotSessOutcome = out
			r.mu.Unlock()
			return rErr
		},
		WithAuthorizedNativeStdioFwd: func(c context.Context, req mux.NativeStdioFwdRequest, run func(authCtx context.Context) error) error {
			r.stdioScopeCalls.Add(1)
			if req.Port == 9999 {
				return ports.ErrPermissionDenied
			}
			r.mu.Lock()
			r.gotStdioReq = req
			r.mu.Unlock()
			return run(c)
		},
	}
}

func mustMuxServeOpts(t *testing.T, sp ports.MuxServeOptionsSpec) ports.MuxServeOptions {
	t.Helper()
	o, err := ports.NewMuxServeOptions(sp)
	if err != nil {
		t.Fatalf("NewMuxServeOptions: %v", err)
	}
	return o
}

// TestMuxNativeInbound_ScopeCallbackIdentityLifecycleAndDisallow 验证 ADR-019 v2.2 S3-Q3：
//   - 入站原生会话与 -W stdio 转发经 WithAuthorizedNativeSession / WithAuthorizedNativeStdioFwd 同步作用域回调包裹完整执行期，
//     并携带来自 ServeWithOptions 的单实例 (NodeID, Endpoint, PlanDigest)；
//   - 作用域进入前拒绝时回复 MUX_S_PERMISSION_DENIED 且不打开上游会话；
//   - 作用域内部执行完成后回调收到真实 ExecutionOutcome，且作用域退出晚于会话退出；
//   - DisallowNativeMux=true 即使配置了放行回调仍严格回复 MUX_S_PERMISSION_DENIED。
func TestMuxNativeInbound_ScopeCallbackIdentityLifecycleAndDisallow(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	dir := shortMuxTempDir(t)
	sockAllow := mustLocalSource(t, filepath.Join(dir, "scope-allow.sock"))
	sockDisallow := mustLocalSource(t, filepath.Join(dir, "scope-disallow.sock"))

	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	simDialer := sim.NewSimDialer(nil, nil)
	upA, errA := simDialer.DialHop(ctx, hop0, dig0, nil)
	upB, errB := simDialer.DialHop(ctx, hop0, dig0, nil)
	if err := errors.Join(errA, errB); err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = upA.Close(); _ = upB.Close() }()

	rec := &nativeScopeRecorder{}
	m := mux.NewMuxSocket(rec.muxConfig())
	optsAllow := mustMuxServeOpts(t, ports.MuxServeOptionsSpec{
		NodeID:     "prod-db-01",
		Endpoint:   hop0.Endpoint(),
		PlanDigest: algebraic.Some(singlePlan.PlanDigest()),
	})
	optsDisallow := mustMuxServeOpts(t, ports.MuxServeOptionsSpec{
		NodeID:            "mcp-master",
		Endpoint:          hop0.Endpoint(),
		DisallowNativeMux: true,
	})

	readyA, readyB := make(chan struct{}), make(chan struct{})
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			return m.WithListener(c, sockAllow, func(ln net.Listener) error {
				close(readyA)
				return m.ServeWithOptions(c, ln, upA, nil, optsAllow)
			})
		})
		_ = n.Go(func(c context.Context) error {
			return m.WithListener(c, sockDisallow, func(ln net.Listener) error {
				close(readyB)
				return m.ServeWithOptions(c, ln, upB, nil, optsDisallow)
			})
		})
		return n.Go(func(c context.Context) error {
			return runNativeScopeClientChecks(c, m, sockAllow, sockDisallow, readyA, readyB, rec)
		})
	})
	if err != nil {
		t.Fatalf("入站原生作用域闭环验证失败: %v", err)
	}
	assertNativeScopeRecorded(t, rec, hop0.Endpoint(), singlePlan.PlanDigest())
}

func runNativeScopeClientChecks(
	ctx context.Context,
	m *mux.MuxSocket,
	sockAllow, sockDisallow pathalg.LocalSourcePath,
	readyA, readyB <-chan struct{},
	rec *nativeScopeRecorder,
) error {
	if err := errors.Join(waitSignalOrCancel(ctx, readyA), waitSignalOrCancel(ctx, readyB)); err != nil {
		return err
	}
	defer func() {
		_, _ = m.Control(ctx, mustControlReq(ports.MuxActionExit, sockAllow))
		_, _ = m.Control(ctx, mustControlReq(ports.MuxActionExit, sockDisallow))
	}()
	hpOK, _ := netaddr.ParseHostPort("10.0.0.5:80")
	hpDeny, _ := netaddr.ParseHostPort("10.0.0.5:9999")

	// 1. DisallowNativeMux=true 阻断会话与 stdio（甚至不进入作用域回调）。
	if err := expectNativePacketDenied(ctx, sockDisallow, nativemux.CNewSession, nativemux.EncodeNewSession(nativemux.NewSessionWire{ReqID: 1, Cmd: "echo hi"})); err != nil {
		return err
	}
	if err := expectNativePacketDenied(ctx, sockDisallow, nativemux.CNewStdioFwd, nativemux.EncodeStdioFwd(2, hpOK)); err != nil {
		return err
	}
	if rec.sessScopeCalls.Load() != 0 || rec.stdioScopeCalls.Load() != 0 {
		return errors.New("DisallowNativeMux=true 应在进入作用域回调前直接拒绝")
	}

	// 2. 作用域进入前拒绝 -> MUX_S_PERMISSION_DENIED。
	if err := expectNativePacketDenied(ctx, sockAllow, nativemux.CNewSession, nativemux.EncodeNewSession(nativemux.NewSessionWire{ReqID: 3, Cmd: "blocked-cmd"})); err != nil {
		return err
	}
	if err := expectNativePacketDenied(ctx, sockAllow, nativemux.CNewStdioFwd, nativemux.EncodeStdioFwd(4, hpDeny)); err != nil {
		return err
	}

	// 3 & 4. 允许的原生会话与 -W stdio 转发完整执行于作用域内。
	if err := runNativeScopedSessionOnce(ctx, sockAllow, "echo scope-ok"); err != nil {
		return err
	}
	return runNativeScopedStdioOnce(ctx, sockAllow, hpOK)
}

func assertNativeScopeRecorded(t *testing.T, rec *nativeScopeRecorder, wantEP netaddr.Endpoint, wantPD plan.PlanDigest) {
	t.Helper()
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.gotSessReq.NodeID != "prod-db-01" || rec.gotStdioReq.NodeID != "prod-db-01" {
		t.Fatalf("NodeID 不匹配: sess=%q stdio=%q", rec.gotSessReq.NodeID, rec.gotStdioReq.NodeID)
	}
	if ep, ok := rec.gotSessReq.Endpoint.Get(); !ok || !ep.Equal(wantEP) {
		t.Fatalf("NativeSessionRequest.Endpoint 不匹配: got=%v", rec.gotSessReq.Endpoint)
	}
	if pd, ok := rec.gotSessReq.PlanDigest.Get(); !ok || !pd.Equal(wantPD) {
		t.Fatalf("NativeSessionRequest.PlanDigest 不匹配: got=%v", rec.gotSessReq.PlanDigest)
	}
	if comp, ok := rec.gotSessOutcome.(*execution.OutcomeCompleted); !ok || !comp.IsValid() {
		t.Fatalf("作用域回调必须收到真实 *OutcomeCompleted，实际=%#v", rec.gotSessOutcome)
	}
	if pd, ok := rec.gotStdioReq.PlanDigest.Get(); !ok || !pd.Equal(wantPD) {
		t.Fatalf("NativeStdioFwdRequest.PlanDigest 不匹配: got=%v", rec.gotStdioReq.PlanDigest)
	}
}

func runNativeScopedSessionOnce(ctx context.Context, sockPath pathalg.LocalSourcePath, cmd string) error {
	inR, inW, outR, outW, errR, errW, err := openThreeNativePipes()
	if err != nil {
		return err
	}
	defer func() {
		_ = inW.Close()
		_ = outR.Close()
		_ = errR.Close()
	}()
	conn, err := dialNativeClientUnix(ctx, sockPath)
	if err != nil {
		_ = inR.Close()
		_ = outW.Close()
		_ = errW.Close()
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = muxstream.WritePacket(conn, nativemux.CNewSession, nativemux.EncodeNewSession(nativemux.NewSessionWire{ReqID: 10, Cmd: cmd}))
	_ = nativemux.SendFDs(conn, inR, outW, errW)
	_ = inR.Close()
	_ = outW.Close()
	_ = errW.Close()
	_ = inW.Close()
	rType, _, err := muxstream.ReadPacket(conn)
	if err != nil || rType != nativemux.SSessionOpened {
		return errors.Join(errors.New("期望 MUX_S_SESSION_OPENED"), err)
	}
	_, _ = io.ReadAll(outR)
	_, _ = io.ReadAll(errR)
	exitType, _, err := muxstream.ReadPacket(conn)
	if err != nil || exitType != nativemux.SExitMessage {
		return errors.Join(errors.New("期望 MUX_S_EXIT_MESSAGE"), err)
	}
	return nil
}

func runNativeScopedStdioOnce(ctx context.Context, sockPath pathalg.LocalSourcePath, hp netaddr.HostPort) error {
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
	defer func() {
		_ = inW.Close()
		_ = outR.Close()
	}()
	conn, err := dialNativeClientUnix(ctx, sockPath)
	if err != nil {
		_ = inR.Close()
		_ = outW.Close()
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = muxstream.WritePacket(conn, nativemux.CNewStdioFwd, nativemux.EncodeStdioFwd(11, hp))
	_ = nativemux.SendFDs(conn, inR, outW)
	_ = inR.Close()
	_ = outW.Close()
	rType, _, err := muxstream.ReadPacket(conn)
	if err != nil || rType != nativemux.SSessionOpened {
		return errors.Join(errors.New("期望 MUX_S_SESSION_OPENED(stdio)"), err)
	}
	_, _ = inW.Write([]byte("ping"))
	_ = inW.Close()
	_, _ = io.ReadAll(outR)
	return nil
}

type failingUpstream struct {
	ports.TransportConn
	failOpen atomic.Bool
	failDial atomic.Bool
}

func (u *failingUpstream) OpenSession(ctx context.Context) (ports.RemoteSession, error) {
	if u.failOpen.Load() {
		return nil, ports.ErrUnsupported
	}
	return u.TransportConn.OpenSession(ctx)
}

func (u *failingUpstream) DialTCP(ctx context.Context, hp netaddr.HostPort) (net.Conn, error) {
	if u.failDial.Load() {
		return nil, ports.ErrUnsupported
	}
	return u.TransportConn.DialTCP(ctx, hp)
}

// TestMuxNativeInbound_PostScopeReplyCausalityOnExitAndPreOpenFailure 验证 Carbon P1-NEW-1 因果序：
//   - 会话正常结束时，scopeFn（WithAuthorizedNativeSession）必须在服务端写出 MUX_S_EXIT_MESSAGE 之前已彻底退出
//     （即使客户端收到退出帧后刻意保持控制连接打开，也不得延迟或卡滞作用域清理）；
//   - 会话与 stdio 转发在建链前失败（OpenSession / DialTCP 返回错误）时，scopeFn 亦必须在客户端收到 MUX_S_FAILURE
//     之前已彻底退出。
func TestMuxNativeInbound_PostScopeReplyCausalityOnExitAndPreOpenFailure(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	dir := shortMuxTempDir(t)
	sock := mustLocalSource(t, filepath.Join(dir, "scope-causality.sock"))
	singlePlan, _ := tck.MustHopAndPlan(t)
	hop0, _ := singlePlan.HopAt(0)
	dig0, _ := singlePlan.HopDigestAt(0)
	rawUp, err := sim.NewSimDialer(nil, nil).DialHop(ctx, hop0, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = rawUp.Close() }()
	up := &failingUpstream{TransportConn: rawUp}

	var sessExited, stdioExited atomic.Int32
	m := mux.NewMuxSocket(mux.Config{
		WithAuthorizedNativeSession: func(c context.Context, _ mux.NativeSessionRequest, run func(authCtx context.Context) (execution.ExecutionOutcome, error)) error {
			_, rErr := run(c)
			sessExited.Add(1)
			return rErr
		},
		WithAuthorizedNativeStdioFwd: func(c context.Context, _ mux.NativeStdioFwdRequest, run func(authCtx context.Context) error) error {
			rErr := run(c)
			stdioExited.Add(1)
			return rErr
		},
	})
	opts := mustMuxServeOpts(t, ports.MuxServeOptionsSpec{NodeID: "causal-node", Endpoint: hop0.Endpoint()})
	ready := make(chan struct{})
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			return m.WithListener(c, sock, func(ln net.Listener) error {
				close(ready)
				return m.ServeWithOptions(c, ln, up, nil, opts)
			})
		})
		return n.Go(func(c context.Context) error {
			if wErr := waitSignalOrCancel(c, ready); wErr != nil {
				return wErr
			}
			defer func() { _, _ = m.Control(c, mustControlReq(ports.MuxActionExit, sock)) }()
			return runPostScopeCausalityChecks(c, sock, up, &sessExited, &stdioExited)
		})
	})
	if err != nil {
		t.Fatalf("作用域退出先于终态线缆应答验证失败: %v", err)
	}
}

func runPostScopeCausalityChecks(
	ctx context.Context,
	sock pathalg.LocalSourcePath,
	up *failingUpstream,
	sessExited, stdioExited *atomic.Int32,
) error {
	// 1. 正常会话：收到 MUX_S_EXIT_MESSAGE 瞬间（尚未关闭 conn）scopeFn 必须已退出。
	if err := checkSessionExitBeforeConnClose(ctx, sock, sessExited, 1); err != nil {
		return err
	}
	// 2. 建链前 OpenSession 失败：收到 MUX_S_FAILURE 瞬间（尚未关闭 conn）scopeFn 必须已退出。
	up.failOpen.Store(true)
	if err := checkSessionPreOpenFailBeforeConnClose(ctx, sock, sessExited, 2); err != nil {
		return err
	}
	// 3. 建链前 DialTCP 失败：收到 MUX_S_FAILURE 瞬间（尚未关闭 conn）scopeFn 必须已退出。
	up.failDial.Store(true)
	hp, _ := netaddr.ParseHostPort("10.0.0.5:80")
	return checkStdioPreOpenFailBeforeConnClose(ctx, sock, hp, stdioExited, 1)
}

func checkSessionExitBeforeConnClose(ctx context.Context, sock pathalg.LocalSourcePath, exited *atomic.Int32, want int32) error {
	inR, inW, outR, outW, errR, errW, err := openThreeNativePipes()
	if err != nil {
		return err
	}
	defer func() { _ = inW.Close(); _ = outR.Close(); _ = errR.Close() }()
	conn, err := dialNativeClientUnix(ctx, sock)
	if err != nil {
		_ = inR.Close()
		_ = outW.Close()
		_ = errW.Close()
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = muxstream.WritePacket(conn, nativemux.CNewSession, nativemux.EncodeNewSession(nativemux.NewSessionWire{ReqID: 21, Cmd: "echo causal"}))
	_ = nativemux.SendFDs(conn, inR, outW, errW)
	_ = inR.Close()
	_ = outW.Close()
	_ = errW.Close()
	_ = inW.Close()
	if rType, _, err := muxstream.ReadPacket(conn); err != nil || rType != nativemux.SSessionOpened {
		return errors.Join(errors.New("期望 MUX_S_SESSION_OPENED"), err)
	}
	_, _ = io.ReadAll(outR)
	_, _ = io.ReadAll(errR)
	if eType, _, err := muxstream.ReadPacket(conn); err != nil || eType != nativemux.SExitMessage {
		return errors.Join(errors.New("期望 MUX_S_EXIT_MESSAGE"), err)
	}
	if got := exited.Load(); got != want {
		return errors.New("收到 MUX_S_EXIT_MESSAGE 时作用域尚未退出")
	}
	return nil
}

func checkSessionPreOpenFailBeforeConnClose(ctx context.Context, sock pathalg.LocalSourcePath, exited *atomic.Int32, want int32) error {
	inR, inW, outR, outW, errR, errW, err := openThreeNativePipes()
	if err != nil {
		return err
	}
	defer func() { _ = inW.Close(); _ = outR.Close(); _ = errR.Close() }()
	conn, err := dialNativeClientUnix(ctx, sock)
	if err != nil {
		_ = inR.Close()
		_ = outW.Close()
		_ = errW.Close()
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = muxstream.WritePacket(conn, nativemux.CNewSession, nativemux.EncodeNewSession(nativemux.NewSessionWire{ReqID: 22, Cmd: "echo fail"}))
	_ = nativemux.SendFDs(conn, inR, outW, errW)
	_ = inR.Close()
	_ = outW.Close()
	_ = errW.Close()
	if rType, _, err := muxstream.ReadPacket(conn); err != nil || rType != muxstream.SFailure {
		return errors.Join(errors.New("期望会话建链前失败返 MUX_S_FAILURE"), err)
	}
	if got := exited.Load(); got != want {
		return errors.New("收到会话 MUX_S_FAILURE 时作用域尚未退出")
	}
	return nil
}

func checkStdioPreOpenFailBeforeConnClose(ctx context.Context, sock pathalg.LocalSourcePath, hp netaddr.HostPort, exited *atomic.Int32, want int32) error {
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
	defer func() { _ = inW.Close(); _ = outR.Close() }()
	conn, err := dialNativeClientUnix(ctx, sock)
	if err != nil {
		_ = inR.Close()
		_ = outW.Close()
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = muxstream.WritePacket(conn, nativemux.CNewStdioFwd, nativemux.EncodeStdioFwd(23, hp))
	_ = nativemux.SendFDs(conn, inR, outW)
	_ = inR.Close()
	_ = outW.Close()
	if rType, _, err := muxstream.ReadPacket(conn); err != nil || rType != muxstream.SFailure {
		return errors.Join(errors.New("期望 stdio 建链前失败返 MUX_S_FAILURE"), err)
	}
	if got := exited.Load(); got != want {
		return errors.New("收到 stdio MUX_S_FAILURE 时作用域尚未退出")
	}
	return nil
}

func openThreeNativePipes() (inR, inW, outR, outW, errR, errW *os.File, err error) {
	if inR, inW, err = os.Pipe(); err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	if outR, outW, err = os.Pipe(); err != nil {
		_ = inR.Close()
		_ = inW.Close()
		return nil, nil, nil, nil, nil, nil, err
	}
	if errR, errW, err = os.Pipe(); err != nil {
		_ = inR.Close()
		_ = inW.Close()
		_ = outR.Close()
		_ = outW.Close()
		return nil, nil, nil, nil, nil, nil, err
	}
	return inR, inW, outR, outW, errR, errW, nil
}
