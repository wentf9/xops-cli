package xfrsess_test

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrsess"
	"github.com/wentf9/xops-cli/core/ports"
)

type livenessRFS struct {
	*sim.SimRemoteFS
	alive atomic.Bool
}

func newLivenessRFS(clk *sim.SimClock) *livenessRFS {
	r := &livenessRFS{SimRemoteFS: sim.NewSimRemoteFS(clk)}
	r.alive.Store(true)
	return r
}

func (r *livenessRFS) IsAlive() bool { return r.alive.Load() }

func (r *livenessRFS) Close() error {
	r.alive.Store(false)
	return r.SimRemoteFS.Close()
}

func TestSessionLease_ZeroFailClosedAndMarkClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	var zeroLease xfrsess.SessionLease
	if zeroLease.IsValid() || !zeroLease.IsZero() || zeroLease.Handle().IsValid() || zeroLease.Observer().IsValid() {
		t.Fatal("零值 SessionLease 必须失败关闭")
	}
	select {
	case <-zeroLease.Disconnected():
	default:
		t.Fatal("零值 SessionLease.Disconnected() 必须立即返回已关闭通道")
	}
	if !errors.Is(zeroLease.DisconnectErr(), ports.ErrClosed) {
		t.Fatalf("零值 SessionLease.DisconnectErr() 期望 ErrClosed，实际=%v", zeroLease.DisconnectErr())
	}

	clk := sim.NewSimClock(sim.DefaultBaseTime())
	pl := mustTestPlan(t)
	conn := newStubPinnedConn(t, clk)
	revokeCtx, cancelRevoke := context.WithCancelCause(context.Background())
	defer cancelRevoke(nil)
	res, err := xfrsess.New(xfrsess.Config{
		PlanDigest: pl.PlanDigest(),
		PinnedConn: conn,
		RevokeCtx:  revokeCtx,
		Clock:      clk,
		RFS:        newLivenessRFS(clk),
	})
	if err != nil {
		t.Fatalf("xfrsess.New: %v", err)
	}
	defer func() { _ = res.Close() }()

	obs := res.Observer()
	ch := obs.Disconnected()
	res.MarkClosed()
	select {
	case <-ch:
	default:
		t.Fatal("MarkClosed 必须同步关闭 Observer.Disconnected() 通道")
	}
	if !errors.Is(obs.DisconnectErr(), pool.ErrHandleRevoked) {
		t.Fatalf("MarkClosed 期望记录 ErrHandleRevoked，实际=%v", obs.DisconnectErr())
	}
}

func TestSessionResource_LivenessBlindSpotAndShortWriteAutoRebuild(t *testing.T) {
	defer goleak.VerifyNone(t)
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	pl := mustTestPlan(t)
	conn := newStubPinnedConn(t, clk)
	var latest atomic.Pointer[livenessRFS]
	conn.openRFS = func(context.Context) (ports.RemoteFSPort, error) {
		r := newLivenessRFS(clk)
		latest.Store(r)
		return r, nil
	}
	revokeCtx, cancelRevoke := context.WithCancelCause(context.Background())
	defer cancelRevoke(nil)

	rfs1 := newLivenessRFS(clk)
	latest.Store(rfs1)
	res, err := xfrsess.New(xfrsess.Config{
		PlanDigest: pl.PlanDigest(),
		PinnedConn: conn,
		RevokeCtx:  revokeCtx,
		Clock:      clk,
		RFS:        rfs1,
	})
	if err != nil {
		t.Fatalf("xfrsess.New: %v", err)
	}
	defer func() { _ = res.Close() }()

	rfs1.alive.Store(false)
	rfs2 := mustAssertRebuild(t, res, conn, &latest, rfs1, 1, "空闲期子系统死亡")

	assertHealthyCancelNoRebuild(t, res, conn, rfs2, 1)

	mustExpectWithRFSErr(t, res, context.Canceled, func(context.Context, ports.RemoteFSPort) error {
		rfs2.alive.Store(false)
		return context.Canceled
	})
	rfs3 := mustAssertRebuild(t, res, conn, &latest, rfs2, 2, "写取消损坏子系统")

	mustExpectWithRFSErr(t, res, io.ErrShortWrite, func(context.Context, ports.RemoteFSPort) error {
		return io.ErrShortWrite
	})
	_ = mustAssertRebuild(t, res, conn, &latest, rfs3, 3, "ErrShortWrite")
}

func mustExpectWithRFSErr(
	t *testing.T,
	res *xfrsess.SessionResource,
	wantErr error,
	fn func(context.Context, ports.RemoteFSPort) error,
) {
	t.Helper()
	if err := res.WithRemoteFS(context.Background(), fn); !errors.Is(err, wantErr) {
		t.Fatalf("期望错误 %v，实际=%v", wantErr, err)
	}
}

func mustAssertRebuild(
	t *testing.T,
	res *xfrsess.SessionResource,
	conn *stubPinnedConn,
	latest *atomic.Pointer[livenessRFS],
	prev *livenessRFS,
	wantOpenCalls int64,
	label string,
) *livenessRFS {
	t.Helper()
	var gotRFS ports.RemoteFSPort
	if err := res.WithRemoteFS(context.Background(), func(_ context.Context, rfs ports.RemoteFSPort) error {
		gotRFS = rfs
		return nil
	}); err != nil {
		t.Fatalf("%s后下一次健康命令应透明重建成功，实际=%v", label, err)
	}
	cur := latest.Load()
	if gotRFS != cur || cur == prev || conn.openCalls.Load() != wantOpenCalls {
		t.Fatalf("%s重建断言失败: openCalls=%d(want %d) sameAsPrev=%v", label, conn.openCalls.Load(), wantOpenCalls, gotRFS == prev)
	}
	return cur
}

func assertHealthyCancelNoRebuild(
	t *testing.T,
	res *xfrsess.SessionResource,
	conn *stubPinnedConn,
	wantRFS *livenessRFS,
	wantOpenCalls int64,
) {
	t.Helper()
	mustExpectWithRFSErr(t, res, context.Canceled, func(context.Context, ports.RemoteFSPort) error {
		return context.Canceled
	})
	var gotRFS ports.RemoteFSPort
	if err := res.WithRemoteFS(context.Background(), func(_ context.Context, rfs ports.RemoteFSPort) error {
		gotRFS = rfs
		return nil
	}); err != nil {
		t.Fatalf("健康 rfs 取消不应影响后续命令: %v", err)
	}
	if gotRFS != wantRFS || conn.openCalls.Load() != wantOpenCalls {
		t.Fatalf("健康 rfs 取消不应触发重建: openCalls=%d same=%v", conn.openCalls.Load(), gotRFS == wantRFS)
	}
}

func TestSessionResource_InteractivePrivNonRebuildableMarksTerminalDisconnect(t *testing.T) {
	defer goleak.VerifyNone(t)
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	pl := mustTestPlan(t)
	conn := newStubPinnedConn(t, clk)
	privRFS := &stubPrivRFS{clk: clk}
	revokeCtx, cancelRevoke := context.WithCancelCause(context.Background())
	defer cancelRevoke(nil)

	sReq, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: ports.PrivilegeMethodSudo, Mode: ports.PrivilegeStreamModeSFTPServer, NonInteractive: false,
	})
	if err != nil {
		t.Fatalf("NewPrivilegeStreamRequest: %v", err)
	}
	var retired atomic.Bool
	rfs := newLivenessRFS(clk)
	res, err := xfrsess.New(xfrsess.Config{
		PlanDigest:   pl.PlanDigest(),
		PinnedConn:   conn,
		RevokeCtx:    revokeCtx,
		Clock:        clk,
		RFS:          rfs,
		Privilege:    xfrcore.ResolvedTransferPrivilege{Active: true, NonInteractive: false, StreamReq: sReq},
		PrivRemoteFS: privRFS,
		OnDisconnect: func() { retired.Store(true) },
	})
	if err != nil {
		t.Fatalf("xfrsess.New: %v", err)
	}
	defer func() { _ = res.Close() }()

	rfs.alive.Store(false)
	err = res.WithRemoteFS(context.Background(), func(context.Context, ports.RemoteFSPort) error { return nil })
	if !errors.Is(err, ports.ErrInteractionUnavailable) {
		t.Fatalf("期望 ErrInteractionUnavailable，实际=%v", err)
	}
	select {
	case <-res.Disconnected():
	default:
		t.Fatal("不可静默重建的交互提权会话必须立即关闭 Disconnected() 通道")
	}
	if !errors.Is(res.DisconnectErr(), ports.ErrInteractionUnavailable) {
		t.Fatalf("DisconnectErr 期望 ErrInteractionUnavailable，实际=%v", res.DisconnectErr())
	}
	if res.IsValid() {
		t.Fatal("不可重建终态会话 IsValid() 必须返回 false")
	}
	if retired.Load() {
		t.Fatal("底层 SSH 仍存活时不得因提权子系统不可静默重建而误拆共享跳板")
	}
	if privRFS.openCalls.Load() != 0 {
		t.Fatalf("不得触发后台提权子系统重建，openCalls=%d", privRFS.openCalls.Load())
	}
}

func TestSessionResource_RevokeCauseWinsOverSimultaneousWaitDone(t *testing.T) {
	defer goleak.VerifyNone(t)
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	pl := mustTestPlan(t)
	for i := range 50 {
		conn := newStubPinnedConn(t, clk)
		revokeCtx, cancelRevoke := context.WithCancelCause(context.Background())
		var retired atomic.Bool
		res, err := xfrsess.New(xfrsess.Config{
			PlanDigest:   pl.PlanDigest(),
			PinnedConn:   conn,
			RevokeCtx:    revokeCtx,
			Clock:        clk,
			RFS:          newLivenessRFS(clk),
			OnDisconnect: func() { retired.Store(true) },
		})
		if err != nil {
			cancelRevoke(nil)
			t.Fatalf("iter %d xfrsess.New: %v", i, err)
		}
		obs := res.Observer()
		cancelRevoke(pool.ErrGateHalted)
		conn.dropTransport()
		<-obs.Disconnected()
		if !errors.Is(obs.DisconnectErr(), pool.ErrGateHalted) {
			_ = res.Close()
			t.Fatalf("iter %d DisconnectErr 期望 ErrGateHalted，实际=%v", i, obs.DisconnectErr())
		}
		if retired.Load() {
			_ = res.Close()
			t.Fatalf("iter %d revokeCtx 先取消时不得误触发 OnDisconnect", i)
		}
		_ = res.Close()
	}
}
