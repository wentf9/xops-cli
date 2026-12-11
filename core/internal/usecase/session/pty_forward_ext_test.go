package session_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

type ptyPipeDialer struct {
	mu           sync.Mutex
	dialCount    atomic.Int32
	resizes      []ports.TerminalSize
	signals      []string
	lastSession  *ptyPipeSession
	noAutoEcho   bool
	writeEntered chan struct{}
}

func (d *ptyPipeDialer) DialHop(_ context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
	d.dialCount.Add(1)
	return &ptyPipeConn{owner: d, dig: dig, ep: hop.Endpoint()}, nil
}

type ptyPipeConn struct {
	owner  *ptyPipeDialer
	dig    plan.HopDigest
	ep     netaddr.Endpoint
	closed atomic.Bool
}

func (c *ptyPipeConn) HopDigest() plan.HopDigest           { return c.dig }
func (c *ptyPipeConn) Endpoint() netaddr.Endpoint          { return c.ep }
func (c *ptyPipeConn) IsAlive() bool                       { return !c.closed.Load() }
func (c *ptyPipeConn) SendKeepalive(context.Context) error { return nil }
func (c *ptyPipeConn) Close() error                        { c.closed.Store(true); return nil }
func (c *ptyPipeConn) OpenRemoteFS(context.Context) (ports.RemoteFSPort, error) {
	return nil, ports.ErrUnsupported
}
func (c *ptyPipeConn) DialTCP(context.Context, netaddr.HostPort) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *ptyPipeConn) ListenTCP(context.Context, string) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *ptyPipeConn) DialStreamLocal(context.Context, pathalg.RemotePath) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (c *ptyPipeConn) ListenStreamLocal(context.Context, pathalg.RemotePath) (net.Listener, error) {
	return nil, ports.ErrUnsupported
}
func (c *ptyPipeConn) OpenTUN(context.Context, ports.TUNSpec) (io.ReadWriteCloser, error) {
	return nil, ports.ErrUnsupported
}
func (c *ptyPipeConn) OpenSession(context.Context) (ports.RemoteSession, error) {
	if c.closed.Load() {
		return nil, ports.ErrClosed
	}
	s := &ptyPipeSession{owner: c.owner}
	c.owner.mu.Lock()
	c.owner.lastSession = s
	c.owner.mu.Unlock()
	return s, nil
}

type ptyPipeSession struct {
	owner     *ptyPipeDialer
	inR       *io.PipeReader
	inW       *io.PipeWriter
	outR      *io.PipeReader
	outW      *io.PipeWriter
	errR      *io.PipeReader
	errW      *io.PipeWriter
	nursery   *conc.Nursery
	closeOnce sync.Once
}

type notifyWriteCloser struct {
	w    io.WriteCloser
	once sync.Once
	ch   chan struct{}
}

func (n *notifyWriteCloser) Write(p []byte) (int, error) {
	n.once.Do(func() { close(n.ch) })
	return n.w.Write(p)
}
func (n *notifyWriteCloser) Close() error { return n.w.Close() }

func (s *ptyPipeSession) StdinPipe() (io.WriteCloser, error) {
	s.inR, s.inW = io.Pipe()
	if s.owner.writeEntered != nil {
		return &notifyWriteCloser{w: s.inW, ch: s.owner.writeEntered}, nil
	}
	return s.inW, nil
}
func (s *ptyPipeSession) StdoutPipe() (io.Reader, error) {
	s.outR, s.outW = io.Pipe()
	return s.outR, nil
}
func (s *ptyPipeSession) StderrPipe() (io.Reader, error) {
	s.errR, s.errW = io.Pipe()
	return s.errR, nil
}
func (s *ptyPipeSession) Start(_ context.Context, _ execution.CommandPlan, streams ports.ExecStreams) error {
	if streams.Stdout != nil {
		_, _ = io.WriteString(streams.Stdout, "reused-hop-ok")
	}
	return nil
}
func (s *ptyPipeSession) StartShell(ctx context.Context, _ ports.ExecStreams) error {
	n, err := conc.NewNursery(ctx)
	if err != nil {
		return err
	}
	s.nursery = n
	return n.Go(func(wCtx context.Context) error {
		defer func() { _ = s.outW.Close(); _ = s.errW.Close() }()
		if s.owner.noAutoEcho {
			<-wCtx.Done()
			return nil
		}
		_, _ = io.Copy(s.outW, s.inR)
		return nil
	})
}
func (s *ptyPipeSession) ResizePTY(_ context.Context, sz ports.TerminalSize) error {
	s.owner.mu.Lock()
	s.owner.resizes = append(s.owner.resizes, sz)
	s.owner.mu.Unlock()
	return nil
}
func (s *ptyPipeSession) Signal(_ context.Context, sig string) error {
	s.owner.mu.Lock()
	s.owner.signals = append(s.owner.signals, sig)
	s.owner.mu.Unlock()
	return nil
}
func (s *ptyPipeSession) Wait(context.Context) (execution.ExecutionOutcome, error) {
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}
func (s *ptyPipeSession) closeRemoteOutput() {
	_ = s.inR.Close()
	_ = s.outW.Close()
	_ = s.errW.Close()
}
func closePipeR(r *io.PipeReader) {
	if r != nil {
		_ = r.Close()
	}
}
func closePipeW(w *io.PipeWriter) {
	if w != nil {
		_ = w.Close()
	}
}
func (s *ptyPipeSession) Close() error {
	s.closeOnce.Do(func() {
		if s.nursery != nil {
			s.nursery.Cancel(ports.ErrClosed)
		}
		closePipeR(s.inR)
		closePipeW(s.inW)
		closePipeR(s.outR)
		closePipeW(s.outW)
		closePipeR(s.errR)
		closePipeW(s.errW)
		if s.nursery != nil {
			_ = s.nursery.Close()
		}
	})
	return nil
}

func TestSessionPTY_CrossRequestLifecycleAndBufferOverflow(t *testing.T) {
	defer goleak.VerifyNone(t)
	synctest.Test(t, runSessionPTYCrossRequestLifecycleAndBufferOverflow)
}

func runSessionPTYCrossRequestLifecycleAndBufferOverflow(t *testing.T) {
	pd := &ptyPipeDialer{}
	rig := newFullSessionRig(t, fullRigOptions{customDialer: pd})
	defer rig.close()
	pl := mustTestPlan(t, "LANG")
	initSz, _ := ports.NewTerminalSize(100, 30)

	h, err := rig.svc.OpenPTY(context.Background(), ucsess.OpenPTYRequest{
		Plan: pl, Term: "xterm-256color", Size: algebraic.Some(initSz), MaxBufferBytes: 16,
	})
	if err != nil || !h.IsValid() {
		t.Fatalf("OpenPTY 失败: h=%v err=%v", h, err)
	}
	if snap := rig.pool.Stats(); snap.ActiveLeases != 0 || snap.ActiveHandles != 1 || rig.pool.EvictIdle() != 0 {
		t.Fatalf("池钉选状态失配: snap=%+v", snap)
	}
	assertPTYReadWriteResizeSignal(t, rig, pd, h)
	assertPTYOverflowAndEOF(t, rig, pd, h)
	assertPTYCloseAndHopReuse(t, rig, pd, pl, h)
}

func assertPTYReadWriteResizeSignal(t *testing.T, rig *fullSessionRig, pd *ptyPipeDialer, h plan.ManagedHandle[plan.KindPTY]) {
	t.Helper()
	if n, err := rig.svc.WritePTY(context.Background(), h, []byte("ping-1")); err != nil || n != 6 {
		t.Fatalf("WritePTY: n=%d err=%v", n, err)
	}
	res, err := rig.svc.ReadPTY(context.Background(), ucsess.PTYReadRequest{Handle: h, MaxBytes: 64, Wait: true})
	if err != nil || !res.IsValid() || string(res.Data()) != "ping-1" {
		t.Fatalf("ReadPTY 失配: res=%q err=%v", string(res.Data()), err)
	}
	newSz, _ := ports.NewTerminalSize(132, 42)
	if err := rig.svc.ResizePTY(context.Background(), h, newSz); err != nil {
		t.Fatalf("ResizePTY: %v", err)
	}
	if err := rig.svc.SignalPTY(context.Background(), h, "SIGINT"); err != nil {
		t.Fatalf("SignalPTY: %v", err)
	}
	st, err := rig.svc.InspectPTY(context.Background(), h)
	if err != nil || !st.Active() || !st.Size().Equal(newSz) || st.Term() != "xterm-256color" {
		t.Fatalf("InspectPTY 失配: st=%#v err=%v", st, err)
	}
	if !slices.Equal(pd.signals, []string{"SIGINT"}) || len(pd.resizes) != 1 || !pd.resizes[0].Equal(newSz) {
		t.Fatalf("远端未收到 Resize/Signal: resizes=%v signals=%v", pd.resizes, pd.signals)
	}
}

func assertPTYOverflowAndEOF(t *testing.T, rig *fullSessionRig, pd *ptyPipeDialer, h plan.ManagedHandle[plan.KindPTY]) {
	t.Helper()
	payload := []byte("0123456789abcdefghijklmnopqrstuvwxyzABCD")
	if _, err := rig.svc.WritePTY(context.Background(), h, payload); err != nil {
		t.Fatalf("WritePTY(overflow): %v", err)
	}
	synctest.Wait()
	st, iErr := rig.svc.InspectPTY(context.Background(), h)
	if iErr != nil {
		t.Fatalf("InspectPTY(overflow): %v", iErr)
	}
	if st.DroppedBytes() < uint64(len(payload)-16) {
		t.Fatalf("缓冲溢出丢弃字节不足: got=%d want>=%d", st.DroppedBytes(), len(payload)-16)
	}
	pd.lastSession.closeRemoteOutput()
	var collected []byte
	var dropped uint64
	for {
		r, rErr := rig.svc.ReadPTY(context.Background(), ucsess.PTYReadRequest{Handle: h, MaxBytes: 64, Wait: true})
		if rErr != nil {
			t.Fatalf("ReadPTY(drain): %v", rErr)
		}
		collected = append(collected, r.Data()...)
		dropped = r.DroppedBytes()
		if r.EOF() {
			break
		}
	}
	if dropped == 0 || !bytes.HasSuffix(collected, []byte("ABCD")) {
		t.Fatalf("溢出/EOF 统计失配: dropped=%d collected=%q", dropped, string(collected))
	}
}

func assertPTYCloseAndHopReuse(t *testing.T, rig *fullSessionRig, pd *ptyPipeDialer, pl plan.SealedConnectionPlan, h plan.ManagedHandle[plan.KindPTY]) {
	t.Helper()
	if err := rig.svc.ClosePTY(context.Background(), h); err != nil {
		t.Fatalf("ClosePTY: %v", err)
	}
	if _, err := rig.svc.WritePTY(context.Background(), h, []byte("stale")); !errors.Is(err, pool.ErrHandleNotFound) {
		t.Fatalf("释放后复用旧世代句柄期望 ErrHandleNotFound，实际=%v", err)
	}
	var zeroHandle plan.ManagedHandle[plan.KindPTY]
	if _, err := rig.svc.InspectPTY(context.Background(), zeroHandle); !errors.Is(err, pool.ErrInvalidHandle) {
		t.Fatalf("零值句柄期望 ErrInvalidHandle，实际=%v", err)
	}
	if rig.pool.Stats().ActiveHandles != 0 {
		t.Fatalf("ClosePTY 后 ActiveHandles 必须归零: %+v", rig.pool.Stats())
	}
	out, err := rig.svc.Exec(context.Background(), ucsess.ExecRequest{Plan: pl, Command: mustCommandPlan(t, "echo ok")})
	if err != nil {
		t.Fatalf("释放 PTY 后复用共享跳板 Exec 失败: %v", err)
	}
	assertSucceededOutcome(t, out)
	if pd.dialCount.Load() != 1 {
		t.Fatalf("ClosePTY 不得拆除健康共享跳板: dials=%d", pd.dialCount.Load())
	}
}

func TestSessionPTY_RevocationPathsUnblockAndZeroLeak(t *testing.T) {
	defer goleak.VerifyNone(t)
	for _, mode := range []string{"ReleaseHandle", "RetireHop", "GateHalted", "PoolClose"} {
		t.Run(mode, func(t *testing.T) { assertPTYRevocationMode(t, mode) })
	}
}

func assertPTYRevocationMode(t *testing.T, mode string) {
	t.Helper()
	pd := &ptyPipeDialer{noAutoEcho: true}
	opt := fullRigOptions{customDialer: pd}
	var faultArmed atomic.Bool
	if mode == "GateHalted" {
		opt.profile = gate.PolicyProfileStrictAgent
		opt.approvalThreshold = security.RiskDangerous
		opt.customAuditSink = func(inner ports.AuditSink) ports.AuditSink {
			return &armedPostWriteFaultSink{inner: inner, armed: &faultArmed}
		}
	}
	rig := newFullSessionRig(t, opt)
	defer rig.close()
	pl := mustTestPlan(t, "")
	h, err := rig.svc.OpenPTY(context.Background(), ucsess.OpenPTYRequest{Plan: pl, Risk: algebraic.Some(security.RiskSafe)})
	if err != nil {
		t.Fatalf("OpenPTY: %v", err)
	}
	var readErr error
	if err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		readStarted := make(chan struct{})
		if gErr := n.Go(func(ctx context.Context) error {
			close(readStarted)
			_, readErr = rig.svc.ReadPTY(ctx, ucsess.PTYReadRequest{Handle: h, Wait: true})
			return nil
		}); gErr != nil {
			return gErr
		}
		<-readStarted
		triggerPTYRevocation(t, rig, pl, h, mode, &faultArmed)
		return nil
	}); err != nil {
		t.Fatalf("RunWait: %v", err)
	}
	if readErr == nil {
		t.Fatalf("%s 吊销后阻塞 ReadPTY 必须返回错误", mode)
	}
	if _, err := rig.svc.WritePTY(context.Background(), h, []byte("after-revoke")); err == nil {
		t.Fatalf("%s 吊销后 WritePTY 必须拒绝", mode)
	}
	if rig.pool.Stats().ActiveHandles != 0 {
		t.Fatalf("%s 后 ActiveHandles 必须为 0: %+v", mode, rig.pool.Stats())
	}
	assertTeardownClean(t, rig, "PTYRevocation/"+mode)
}

func triggerPTYRevocation(t *testing.T, rig *fullSessionRig, pl plan.SealedConnectionPlan, h plan.ManagedHandle[plan.KindPTY], mode string, faultArmed *atomic.Bool) {
	switch mode {
	case "ReleaseHandle":
		_ = rig.svc.ClosePTY(context.Background(), h)
	case "RetireHop":
		leaf, _ := pl.HopDigestAt(pl.Len() - 1)
		_ = rig.pool.RetireHop(leaf)
	case "GateHalted":
		faultArmed.Store(true)
		_, _ = rig.svc.Exec(context.Background(), ucsess.ExecRequest{Plan: pl, Command: mustCommandPlan(t, "id"), Risk: algebraic.Some(security.RiskSafe)})
	case "PoolClose":
		_ = rig.pool.Close()
	}
}

type armedPostWriteFaultSink struct {
	inner ports.AuditSink
	armed *atomic.Bool
}

func (s *armedPostWriteFaultSink) ProcessInstanceID() ports.ProcessInstanceID {
	return s.inner.ProcessInstanceID()
}
func (s *armedPostWriteFaultSink) StageOperation(ctx context.Context, opID security.OperationID) error {
	return s.inner.StageOperation(ctx, opID)
}
func (s *armedPostWriteFaultSink) UnstageOperation(ctx context.Context, opID security.OperationID) error {
	return s.inner.UnstageOperation(ctx, opID)
}
func (s *armedPostWriteFaultSink) Close() error { return s.inner.Close() }
func (s *armedPostWriteFaultSink) Record(ctx context.Context, entry ports.AuditEntry) error {
	if s.armed.Load() && entry.Phase() == ports.AuditPhaseFinalized {
		postErr, _ := ports.NewAuditPostWriteError(entry.OperationID(), errors.New("injected audit post write fault"))
		return postErr
	}
	return s.inner.Record(ctx, entry)
}

func TestSessionForward_AllModesStreamLocalAndPostLeaseChannelOpen(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newFullSessionRig(t, fullRigOptions{profile: gate.PolicyProfileDirectOperator})
	defer rig.close()
	pl := mustTestPlan(t, "")

	assertDelegatedForwardMatrix(t, rig, pl)
	assertDirectAndFallbackTUNForwards(t, rig, pl)
	assertForwardDefaultRiskGate(t, pl)
}

func assertDelegatedForwardMatrix(t *testing.T, rig *fullSessionRig, pl plan.SealedConnectionPlan) {
	t.Helper()
	lTCP, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:18080", "10.0.0.2:80")
	lTCPUnix, _ := ports.NewTypedForwardSpec(ports.ForwardLocal, ports.ForwardEndpointTCP, "127.0.0.1:18081", ports.ForwardEndpointUnix, "/var/run/docker.sock")
	lUnixTCP, _ := ports.NewTypedForwardSpec(ports.ForwardLocal, ports.ForwardEndpointUnix, "/tmp/local.sock", ports.ForwardEndpointTCP, "10.0.0.2:5432")
	lUnixUnix, _ := ports.NewTypedForwardSpec(ports.ForwardLocal, ports.ForwardEndpointUnix, "/tmp/a.sock", ports.ForwardEndpointUnix, "/run/b.sock")
	rTCP, _ := ports.NewForwardSpec(ports.ForwardRemote, "0.0.0.0:19090", "127.0.0.1:3000")
	rUnixTCP, _ := ports.NewTypedForwardSpec(ports.ForwardRemote, ports.ForwardEndpointUnix, "/run/rev.sock", ports.ForwardEndpointTCP, "127.0.0.1:3001")
	rTCPUnix, _ := ports.NewTypedForwardSpec(ports.ForwardRemote, ports.ForwardEndpointTCP, "0.0.0.0:19091", ports.ForwardEndpointUnix, "/tmp/local-target.sock")
	dyn, _ := ports.NewForwardSpec(ports.ForwardDynamic, "127.0.0.1:1080", "")
	for _, spec := range []ports.ForwardSpec{lTCP, lTCPUnix, lUnixTCP, lUnixUnix, rTCP, rUnixTCP, rTCPUnix, dyn} {
		assertSingleDelegatedForward(t, rig, pl, spec)
	}
}

func assertSingleDelegatedForward(t *testing.T, rig *fullSessionRig, pl plan.SealedConnectionPlan, spec ports.ForwardSpec) {
	t.Helper()
	info, err := rig.svc.StartForward(context.Background(), ucsess.StartForwardRequest{Plan: pl, Spec: spec})
	if err != nil || !info.IsValid() {
		t.Fatalf("StartForward(%v) 失败: info=%#v err=%v", spec.Direction(), info, err)
	}
	if snap := rig.pool.Stats(); snap.ActiveLeases != 0 || snap.ActiveHandles != 1 {
		t.Fatalf("WithLease 返回后应保持 0 租约 + 1 句柄: %+v", snap)
	}
	st, err := rig.svc.InspectForward(context.Background(), info.Handle())
	if err != nil || !st.Active() || st.BoundAddr() != info.BoundAddr() {
		t.Fatalf("InspectForward 失配: st=%#v err=%v", st, err)
	}
	if err := rig.svc.WithForwardHandle(context.Background(), info.Handle(), func(hCtx context.Context, fh ports.ForwardHandle) error {
		sfh, ok := fh.(*sim.SimForwardHandle)
		if !ok {
			t.Fatalf("期望 *sim.SimForwardHandle，实际=%T", fh)
		}
		return sfh.OpenChannel(hCtx)
	}); err != nil {
		t.Fatalf("WithLease 退出后 OpenChannel(%v) 失败: %v", spec.Direction(), err)
	}
	if err := rig.svc.StopForward(context.Background(), info.Handle()); err != nil {
		t.Fatalf("StopForward: %v", err)
	}
}

func assertDirectAndFallbackTUNForwards(t *testing.T, rig *fullSessionRig, pl plan.SealedConnectionPlan) {
	t.Helper()
	ethSpec, _ := ports.NewTUNSpec(ports.TUNModeEthernet, ports.TUNUnitAny, 1)
	fEth, _ := ports.NewForwardTUNSpec(ethSpec)
	if _, err := rig.svc.StartForward(context.Background(), ucsess.StartForwardRequest{Plan: pl, Spec: fEth}); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("L2 TUNModeEthernet 必须失败关闭返回 ErrUnsupported，实际=%v", err)
	}
	p2pSpec, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 0, 0)
	fP2P, _ := ports.NewForwardTUNSpec(p2pSpec)
	rig.tunDevice.SetAvailable(false)
	info, err := rig.svc.StartForward(context.Background(), ucsess.StartForwardRequest{Plan: pl, Spec: fP2P})
	if err != nil || !info.IsValid() {
		t.Fatalf("ForwarderPort 委派 L3 ForwardTUN 失败: info=%#v err=%v", info, err)
	}
	if err := rig.svc.WithForwardHandle(context.Background(), info.Handle(), func(_ context.Context, fh ports.ForwardHandle) error {
		if !fh.IsValid() || fh.BoundAddr() != info.BoundAddr() {
			return errors.New("unexpected delegated TUN ForwardHandle")
		}
		return nil
	}); err != nil {
		t.Fatalf("WithForwardHandle(TUN): %v", err)
	}
	if err := rig.svc.StopForward(context.Background(), info.Handle()); err != nil {
		t.Fatalf("StopForward(TUN): %v", err)
	}
	noFwdRig := newFullSessionRig(t, fullRigOptions{disableForwarder: true})
	defer noFwdRig.close()
	if _, err := noFwdRig.svc.StartForward(context.Background(), ucsess.StartForwardRequest{Plan: pl, Spec: fP2P}); !errors.Is(err, ucsess.ErrPortUnavailable) {
		t.Fatalf("无 ForwarderPort 时 ForwardTUN 期望 ErrPortUnavailable，实际=%v", err)
	}
	if noFwdRig.pool.Stats().ActiveHandles != 0 {
		t.Fatalf("TUN 启动失败必须 0 句柄残留: %+v", noFwdRig.pool.Stats())
	}
}

func assertForwardDefaultRiskGate(t *testing.T, pl plan.SealedConnectionPlan) {
	t.Helper()
	lTCP, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:18080", "10.0.0.2:80")
	rTCP, _ := ports.NewForwardSpec(ports.ForwardRemote, "0.0.0.0:19090", "127.0.0.1:3000")
	strictRig := newFullSessionRig(t, fullRigOptions{profile: gate.PolicyProfileStrictAgent, approvalThreshold: security.RiskDangerous})
	defer strictRig.close()
	if _, err := strictRig.svc.StartForward(context.Background(), ucsess.StartForwardRequest{Plan: pl, Spec: rTCP}); err == nil || strictRig.dialer.DialCount() != 0 {
		t.Fatalf("-R 默认 RiskDangerous 在未审批时禁止拨号: err=%v dials=%d", err, strictRig.dialer.DialCount())
	}
	if lInfo, err := strictRig.svc.StartForward(context.Background(), ucsess.StartForwardRequest{Plan: pl, Spec: lTCP}); err != nil {
		t.Fatalf("-L 默认 RiskModerate 应放行: %v", err)
	} else {
		_ = strictRig.svc.StopForward(context.Background(), lInfo.Handle())
	}
}

func TestSessionForward_RevocationPathsZeroLeak(t *testing.T) {
	defer goleak.VerifyNone(t)
	lTCP, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:28080", "10.0.0.2:80")
	ts, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 2, 2)
	tunSpec, _ := ports.NewForwardTUNSpec(ts)

	for _, spec := range []ports.ForwardSpec{lTCP, tunSpec} {
		for _, mode := range []string{"StopForward", "RetireHop", "GateHalted", "PoolClose"} {
			t.Run(spec.Direction().String()+"_"+mode, func(t *testing.T) {
				assertForwardRevocationMode(t, spec, mode)
			})
		}
	}
}

func assertForwardRevocationMode(t *testing.T, spec ports.ForwardSpec, mode string) {
	t.Helper()
	var faultArmed atomic.Bool
	opt := fullRigOptions{profile: gate.PolicyProfileDirectOperator}
	if mode == "GateHalted" {
		opt.profile = gate.PolicyProfileStrictAgent
		opt.approvalThreshold = security.RiskDangerous
		opt.customAuditSink = func(inner ports.AuditSink) ports.AuditSink {
			return &armedPostWriteFaultSink{inner: inner, armed: &faultArmed}
		}
	}
	rig := newFullSessionRig(t, opt)
	defer rig.close()
	pl := mustTestPlan(t, "")
	req := ucsess.StartForwardRequest{Plan: pl, Spec: spec}
	if mode == "GateHalted" {
		req.Approver = newSessApprover(ports.ApprovalDecisionApproved)
	}
	info, err := rig.svc.StartForward(context.Background(), req)
	if err != nil {
		t.Fatalf("StartForward: %v", err)
	}
	switch mode {
	case "StopForward":
		_ = rig.svc.StopForward(context.Background(), info.Handle())
	case "RetireHop":
		leaf, _ := pl.HopDigestAt(pl.Len() - 1)
		_ = rig.pool.RetireHop(leaf)
	case "GateHalted":
		faultArmed.Store(true)
		_, _ = rig.svc.Exec(context.Background(), ucsess.ExecRequest{Plan: pl, Command: mustCommandPlan(t, "id"), Risk: algebraic.Some(security.RiskSafe)})
	case "PoolClose":
		_ = rig.pool.Close()
	}
	if _, err := rig.svc.InspectForward(context.Background(), info.Handle()); err == nil {
		t.Fatalf("%s 吊销后 InspectForward 必须失败", mode)
	}
	if rig.pool.Stats().ActiveHandles != 0 {
		t.Fatalf("%s 吊销后 ActiveHandles 必须归零: %+v", mode, rig.pool.Stats())
	}
	assertTeardownClean(t, rig, "ForwardRevocation/"+mode)
}

func TestSessionForward_DelegatedTUNHandleCloseUpdatesStatus(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newFullSessionRig(t, fullRigOptions{profile: gate.PolicyProfileDirectOperator})
	defer rig.close()
	ts, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 9, 9)
	spec, _ := ports.NewForwardTUNSpec(ts)
	info, err := rig.svc.StartForward(context.Background(), ucsess.StartForwardRequest{Plan: mustTestPlan(t, ""), Spec: spec})
	if err != nil {
		t.Fatalf("StartForward(TUN): %v", err)
	}
	var doneCh <-chan struct{}
	if err := rig.svc.WithForwardHandle(context.Background(), info.Handle(), func(_ context.Context, fh ports.ForwardHandle) error {
		doneCh = fh.Done()
		return fh.Close()
	}); err != nil {
		t.Fatalf("WithForwardHandle: %v", err)
	}
	<-doneCh
	<-info.Done()
	st, err := rig.svc.InspectForward(context.Background(), info.Handle())
	if err != nil || st.Active() {
		t.Fatalf("底层 TUN 句柄关闭后 InspectForward 必须报告 Active()==false: st=%#v err=%v", st, err)
	}
	if err := rig.svc.StopForward(context.Background(), info.Handle()); err != nil {
		t.Fatalf("StopForward: %v", err)
	}
	assertTeardownClean(t, rig, "DelegatedTUNClose")
}

func TestSessionPTYAndTUN_CtxMutexAndHandshakeCancel(t *testing.T) {
	defer goleak.VerifyNone(t)
	writeEntered := make(chan struct{})
	pd := &ptyPipeDialer{noAutoEcho: true, writeEntered: writeEntered}
	rig := newFullSessionRig(t, fullRigOptions{customDialer: pd})
	defer rig.close()
	h, err := rig.svc.OpenPTY(context.Background(), ucsess.OpenPTYRequest{Plan: mustTestPlan(t, "")})
	if err != nil {
		t.Fatalf("OpenPTY: %v", err)
	}
	var secondErr error
	if err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(ctx context.Context) error {
			_, _ = rig.svc.WritePTY(ctx, h, []byte("block-on-unbuffered-pipe"))
			return nil
		}); gErr != nil {
			return gErr
		}
		<-writeEntered
		cCtx, cancel := context.WithCancel(context.Background())
		if gErr := n.Go(func(context.Context) error {
			cancel()
			return nil
		}); gErr != nil {
			return gErr
		}
		_, secondErr = rig.svc.WritePTY(cCtx, h, []byte("canceled-waiter"))
		_ = rig.svc.ClosePTY(context.Background(), h)
		return nil
	}); err != nil {
		t.Fatalf("RunWait(WritePTY CtxMutex): %v", err)
	}
	if !errors.Is(secondErr, context.Canceled) {
		t.Fatalf("次 WritePTY 取消期望 context.Canceled，实际=%v", secondErr)
	}
	assertTeardownClean(t, rig, "WritePTYCtxMutex")

	cFwd := &cancelingForwarder{inner: sim.NewSimForwarder()}
	fwdRig := newFullSessionRig(t, fullRigOptions{profile: gate.PolicyProfileDirectOperator, customForwarder: cFwd})
	defer fwdRig.close()
	ts, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 3, 3)
	tunSpec, _ := ports.NewForwardTUNSpec(ts)
	tCtx, tCancel := context.WithCancel(context.Background())
	cFwd.onStart = tCancel
	if _, err := fwdRig.svc.StartForward(tCtx, ucsess.StartForwardRequest{Plan: mustTestPlan(t, ""), Spec: tunSpec}); !errors.Is(err, context.Canceled) {
		t.Fatalf("委托 ForwardTUN 建链期取消期望 context.Canceled，实际=%v", err)
	}
	if cFwd.lastHandle == nil || cFwd.lastHandle.IsValid() || fwdRig.pool.Stats().ActiveHandles != 0 {
		t.Fatalf("TUN 建链期取消后底层 ForwardHandle 必须已关闭且 0 句柄残留: active=%d", fwdRig.pool.Stats().ActiveHandles)
	}
	lSpec, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:18888", "10.0.0.2:80")
	fCtx, fCancel := context.WithCancel(context.Background())
	cFwd.onStart = fCancel
	if _, err := fwdRig.svc.StartForward(fCtx, ucsess.StartForwardRequest{Plan: mustTestPlan(t, ""), Spec: lSpec}); !errors.Is(err, context.Canceled) {
		t.Fatalf("委托 StartForward 建链期取消期望 context.Canceled，实际=%v", err)
	}
	if cFwd.lastHandle == nil || cFwd.lastHandle.IsValid() || fwdRig.pool.Stats().ActiveHandles != 0 {
		t.Fatalf("建链期取消后底层 ForwardHandle 必须已关闭且 0 句柄残留: active=%d", fwdRig.pool.Stats().ActiveHandles)
	}
	assertTeardownClean(t, fwdRig, "DelegatedForwardHandshakeCancel")
}

type cancelingForwarder struct {
	inner      *sim.SimForwarder
	onStart    func()
	lastHandle ports.ForwardHandle
}

func (f *cancelingForwarder) StartForward(ctx context.Context, transport ports.TunnelTransport, spec ports.ForwardSpec, opts ports.ForwardBindOptions) (ports.ForwardHandle, error) {
	h, err := f.inner.StartForward(ctx, transport, spec, opts)
	f.lastHandle = h
	if f.onStart != nil {
		f.onStart()
	}
	return h, err
}

type failingForwardHandle struct {
	spec      ports.ForwardSpec
	boundAddr string
	doneCh    chan struct{}
	closeOnce sync.Once
	err       atomic.Value
}

func (h *failingForwardHandle) IsValid() bool {
	select {
	case <-h.doneCh:
		return false
	default:
		return true
	}
}
func (h *failingForwardHandle) Spec() ports.ForwardSpec { return h.spec }
func (h *failingForwardHandle) BoundAddr() string       { return h.boundAddr }
func (h *failingForwardHandle) Done() <-chan struct{}   { return h.doneCh }
func (h *failingForwardHandle) Err() error {
	if v := h.err.Load(); v != nil {
		if err, ok := v.(error); ok {
			return err
		}
	}
	return nil
}
func (h *failingForwardHandle) Close() error {
	h.closeOnce.Do(func() { close(h.doneCh) })
	return nil
}
func (h *failingForwardHandle) fail(err error) {
	if err != nil {
		h.err.Store(err)
	}
	h.closeOnce.Do(func() { close(h.doneCh) })
}

type failingForwarder struct {
	last *failingForwardHandle
}

func (f *failingForwarder) StartForward(_ context.Context, _ ports.TunnelTransport, spec ports.ForwardSpec, _ ports.ForwardBindOptions) (ports.ForwardHandle, error) {
	h := &failingForwardHandle{spec: spec, boundAddr: spec.BindAddr(), doneCh: make(chan struct{})}
	f.last = h
	return h, nil
}

func TestForwardInfo_DoneAndWaitAllTerminationPaths(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	var zeroInfo ucsess.ForwardInfo
	if zeroInfo.Done() != nil {
		t.Fatal("零值 ForwardInfo.Done() 必须返回 nil")
	}
	if err := zeroInfo.Wait(ctx); !errors.Is(err, ucsess.ErrInvalidRequest) || !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 ForwardInfo.Wait 期望 ErrInvalidRequest/ErrInvalidArgument，实际=%v", err)
	}
	var nilCtx context.Context
	if err := zeroInfo.Wait(nilCtx); !errors.Is(err, ucsess.ErrNilContext) || !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx Wait 期望 ErrNilContext，实际=%v", err)
	}

	rig := newFullSessionRig(t, fullRigOptions{profile: gate.PolicyProfileDirectOperator})
	defer rig.close()
	spec, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:18901", "10.0.0.5:80")
	info, err := rig.svc.StartForward(ctx, ucsess.StartForwardRequest{Plan: mustTestPlan(t, ""), Spec: spec})
	if err != nil {
		t.Fatalf("StartForward: %v", err)
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := info.Wait(cancelCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("取消 ctx Wait 期望 context.Canceled，实际=%v", err)
	}
	if err := rig.svc.StopForward(ctx, info.Handle()); err != nil {
		t.Fatalf("StopForward: %v", err)
	}
	<-info.Done()
	if err := info.Wait(ctx); err != nil {
		t.Fatalf("正常 StopForward 后 Wait(ctx) 期望 nil，实际=%v", err)
	}
	assertTeardownClean(t, rig, "ForwardWaitStop")

	dropErr := errors.New("forward upstream broken")
	ff := &failingForwarder{}
	dRig := newFullSessionRig(t, fullRigOptions{profile: gate.PolicyProfileDirectOperator, customForwarder: ff})
	defer dRig.close()
	dInfo, err := dRig.svc.StartForward(ctx, ucsess.StartForwardRequest{Plan: mustTestPlan(t, ""), Spec: spec})
	if err != nil {
		t.Fatalf("StartForward(fail): %v", err)
	}
	ff.last.fail(dropErr)
	<-dInfo.Done()
	if err := dInfo.Wait(ctx); !errors.Is(err, dropErr) {
		t.Fatalf("转发故障终止后 Wait(ctx) 期望 %v，实际=%v", dropErr, err)
	}
	_ = dRig.svc.StopForward(ctx, dInfo.Handle())
	assertTeardownClean(t, dRig, "ForwardWaitDrop")
}

func TestStartForward_DynamicScopeSummaryOmitsDanglingArrow(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newFullSessionRig(t, fullRigOptions{
		profile:           gate.PolicyProfileStrictAgent,
		approvalThreshold: security.RiskModerate,
	})
	defer rig.close()
	pl := mustTestPlan(t, "")

	dynSpec, err := ports.NewForwardSpec(ports.ForwardDynamic, "127.0.0.1:1080", "")
	if err != nil {
		t.Fatalf("NewForwardSpec(dynamic): %v", err)
	}
	revDynSpec, err := ports.NewForwardSpec(ports.ForwardRemote, "127.0.0.1:1081", "")
	if err != nil {
		t.Fatalf("NewForwardSpec(remote dynamic): %v", err)
	}
	localSpec, err := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:8080", "10.0.0.2:80")
	if err != nil {
		t.Fatalf("NewForwardSpec(local): %v", err)
	}

	cases := []struct {
		name        string
		spec        ports.ForwardSpec
		wantSummary string
		forbidArrow bool
	}{
		{"dynamic", dynSpec, "forward dynamic 127.0.0.1:1080 on edge-node", true},
		{"remote_dynamic", revDynSpec, "forward remote 127.0.0.1:1081 on edge-node", true},
		{"local", localSpec, "forward local 127.0.0.1:8080 -> 10.0.0.2:80 on edge-node", false},
	}
	denyAppr := newSessApprover(ports.ApprovalDecisionDenied)
	for _, tc := range cases {
		_, sErr := rig.svc.StartForward(ctx, ucsess.StartForwardRequest{
			Plan: pl, NodeID: "edge-node", Spec: tc.spec, Approver: denyAppr,
		})
		pr := assertSessPromptRequest(t, sErr, denyAppr, tc.name)
		got := pr.Envelope().ScopeSummary()
		if got != tc.wantSummary {
			t.Fatalf("%s ScopeSummary 失配: got=%q want=%q", tc.name, got, tc.wantSummary)
		}
		if tc.forbidArrow && strings.Contains(got, " -> ") {
			t.Fatalf("%s ScopeSummary 不得含悬空箭头: got=%q", tc.name, got)
		}
	}
	assertTeardownClean(t, rig, "ForwardDynamicScopeSummary")
}
