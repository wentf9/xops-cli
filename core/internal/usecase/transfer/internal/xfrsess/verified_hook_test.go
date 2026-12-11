package xfrsess_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrsess"
	"github.com/wentf9/xops-cli/core/ports"
)

type passwordCheckingPrivRFS struct {
	clk      *sim.SimClock
	wantPass string
}

func (p *passwordCheckingPrivRFS) WithPrivilegedRemoteFS(
	context.Context,
	ports.SessionOpener,
	ports.PrivilegeStreamRequest,
	*secret.SecretBox,
	func(context.Context, ports.RemoteFSPort) error,
) error {
	return ports.ErrUnsupported
}

func (p *passwordCheckingPrivRFS) WithPrivilegedRemoteFSOnReady(
	context.Context,
	ports.SessionOpener,
	ports.PrivilegeStreamRequest,
	*secret.SecretBox,
	func(bool),
	func(context.Context, ports.RemoteFSPort) error,
) error {
	return ports.ErrUnsupported
}

func (p *passwordCheckingPrivRFS) OpenPrivilegedRemoteFS(
	ctx context.Context,
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
) (ports.RemoteFSPort, error) {
	return p.OpenPrivilegedRemoteFSOnReady(ctx, opener, req, password, nil)
}

func (p *passwordCheckingPrivRFS) OpenPrivilegedRemoteFSOnReady(
	_ context.Context,
	_ ports.SessionOpener,
	_ ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	onReady func(secretSubmitted bool),
) (ports.RemoteFSPort, error) {
	if password == nil {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired)
	}
	var matched bool
	if err := secret.WithBytes([]byte(p.wantPass), func(wantBox *secret.SecretBox) error {
		matched = password.Equal(wantBox)
		return nil
	}); err != nil || !matched {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected)
	}
	if onReady != nil {
		onReady(true)
	}
	return sim.NewSimRemoteFS(p.clk), nil
}

type singleConnDialer struct{ conn ports.TransportConn }

func (d singleConnDialer) DialHop(_ context.Context, _ plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
	if c, ok := d.conn.(*stubPinnedConn); ok {
		c.dig = dig
	}
	return d.conn, nil
}

func TestXfrsessOpen_OnVerifiedSecretHook(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(4242)
	conn := newStubPinnedConn(t, clk)
	p, err := pool.NewPool(ctx, pool.PoolConfig{Dialer: singleConnDialer{conn: conn}, Clock: clk, Entropy: rng})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer func() { _ = p.Close() }()

	pl := mustTestPlan(t)
	hop, _ := pl.Target()
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	ui := sim.NewSimInteractionPort(true)
	pp := xfrcore.PrivilegePorts{
		PrivRemoteFS: &passwordCheckingPrivRFS{clk: clk, wantPass: "sftp-sudo-pw"},
		Interaction:  ui,
	}
	resolvedPriv, err := xfrcore.ResolveTransferPrivilege(pp, xfrcore.PrivilegeOptions{Policy: algebraic.Some(sudoPol)})
	if err != nil {
		t.Fatalf("ResolveTransferPrivilege: %v", err)
	}
	boundSpec, err := plan.BindPlanTarget(pl, "node-sess-1", security.OperationBindingSpec{
		Capability: security.CapabilityFileRead, Tool: "sftp", Action: "open_session",
	})
	if err != nil {
		t.Fatalf("BindPlanTarget: %v", err)
	}
	binding, err := security.NewOperationBinding(boundSpec)
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}

	var calls atomic.Int32
	var matched atomic.Bool
	var gotMethod ports.PrivilegeMethod
	onVerified := func(_ context.Context, method ports.PrivilegeMethod, box *secret.SecretBox) error {
		calls.Add(1)
		gotMethod = method
		_ = secret.WithBytes([]byte("sftp-sudo-pw"), func(wantBox *secret.SecretBox) error {
			matched.Store(box.Equal(wantBox))
			return nil
		})
		return errors.New("non-fatal callback error")
	}

	ui.SetReplies("", []byte("wrong-sftp-pw"))
	if _, err := xfrsess.Open(ctx, p, pp, clk, binding, xfrsess.OpenParams{
		Plan: pl, TargetHop: hop, NodeID: "node-sess-1", Privilege: resolvedPriv, OnVerifiedSecret: onVerified,
	}); !errors.Is(err, ports.ErrAuthFailed) {
		t.Fatalf("错误口令期望 ErrAuthFailed，实际=%v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("提权握手失败绝不应触发 OnVerifiedSecret，实际调用=%d", calls.Load())
	}

	ui.SetReplies("", []byte("sftp-sudo-pw"))
	lease, err := xfrsess.Open(ctx, p, pp, clk, binding, xfrsess.OpenParams{
		Plan: pl, TargetHop: hop, NodeID: "node-sess-1", Privilege: resolvedPriv, OnVerifiedSecret: onVerified,
	})
	if err != nil || !lease.IsValid() {
		t.Fatalf("正确口令打开提权 SFTP 失败: valid=%v err=%v", lease.IsValid(), err)
	}
	defer func() { _ = pool.ReleaseHandle[plan.KindSession](p, lease.Handle()) }()
	if calls.Load() != 1 || gotMethod != ports.PrivilegeMethodSudo || !matched.Load() {
		t.Fatalf("期望回调触发 1 次且匹配 sudo 口令: calls=%d method=%v matched=%v", calls.Load(), gotMethod, matched.Load())
	}
}

type probeOutputSession struct {
	stdout string
}

func (*probeOutputSession) StdinPipe() (io.WriteCloser, error) { return nil, ports.ErrUnsupported }
func (*probeOutputSession) StdoutPipe() (io.Reader, error)     { return nil, ports.ErrUnsupported }
func (*probeOutputSession) StderrPipe() (io.Reader, error)     { return nil, ports.ErrUnsupported }
func (*probeOutputSession) StartShell(context.Context, ports.ExecStreams) error {
	return ports.ErrUnsupported
}
func (*probeOutputSession) ResizePTY(context.Context, ports.TerminalSize) error { return nil }
func (*probeOutputSession) Signal(context.Context, string) error                { return nil }
func (*probeOutputSession) Close() error                                        { return nil }
func (s *probeOutputSession) Start(_ context.Context, _ execution.CommandPlan, streams ports.ExecStreams) error {
	if streams.Stdout != nil {
		_, _ = io.WriteString(streams.Stdout, s.stdout)
	}
	return nil
}
func (*probeOutputSession) Wait(context.Context) (execution.ExecutionOutcome, error) {
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

type probingPinnedConn struct {
	*stubPinnedConn
	probeStdout string
}

func (c *probingPinnedConn) OpenSession(context.Context) (ports.RemoteSession, error) {
	return &probeOutputSession{stdout: c.probeStdout}, nil
}

type probeConnDialer struct{ conn *probingPinnedConn }

func (d probeConnDialer) DialHop(_ context.Context, _ plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
	d.conn.dig = dig
	return d.conn, nil
}

type fixedDialectProber struct{ dialect execution.LaunchDialect }

func (p fixedDialectProber) ProbeShell(context.Context, ports.SessionOpener) (ports.ShellProbeResult, error) {
	return ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect:     p.dialect,
		Interpreter: execution.InterpreterServer,
		OSFamily:    "linux",
		ProbeStage:  1,
	})
}

type recordingPrivRFS struct {
	clk       *sim.SimClock
	mu        sync.Mutex
	openReqs  []ports.PrivilegeStreamRequest
	withReqs  []ports.PrivilegeStreamRequest
	sawSecret atomic.Bool
}

func (r *recordingPrivRFS) WithPrivilegedRemoteFS(
	ctx context.Context,
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	fn func(context.Context, ports.RemoteFSPort) error,
) error {
	return r.WithPrivilegedRemoteFSOnReady(ctx, opener, req, password, nil, fn)
}

func (r *recordingPrivRFS) WithPrivilegedRemoteFSOnReady(
	ctx context.Context,
	_ ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	onReady func(secretSubmitted bool),
	fn func(context.Context, ports.RemoteFSPort) error,
) error {
	if password != nil {
		r.sawSecret.Store(true)
	}
	r.mu.Lock()
	r.withReqs = append(r.withReqs, req)
	r.mu.Unlock()
	if onReady != nil {
		onReady(password != nil && !req.NonInteractive())
	}
	rfs := sim.NewSimRemoteFS(r.clk)
	defer func() { _ = rfs.Close() }()
	return fn(ctx, rfs)
}

func (r *recordingPrivRFS) OpenPrivilegedRemoteFS(
	ctx context.Context,
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
) (ports.RemoteFSPort, error) {
	return r.OpenPrivilegedRemoteFSOnReady(ctx, opener, req, password, nil)
}

func (r *recordingPrivRFS) OpenPrivilegedRemoteFSOnReady(
	_ context.Context,
	_ ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	onReady func(secretSubmitted bool),
) (ports.RemoteFSPort, error) {
	if password != nil {
		r.sawSecret.Store(true)
	}
	r.mu.Lock()
	r.openReqs = append(r.openReqs, req)
	r.mu.Unlock()
	if onReady != nil {
		onReady(password != nil && !req.NonInteractive())
	}
	return sim.NewSimRemoteFS(r.clk), nil
}

type spyVerifiedPrivHook struct {
	calls atomic.Int32
}

func (h *spyVerifiedPrivHook) OnVerifiedPrivilegeSecret(
	context.Context,
	string,
	ports.PrivilegeMethod,
	algebraic.Option[option.Username],
	//xops:borrowed
	*secret.SecretBox,
) error {
	h.calls.Add(1)
	return nil
}

func TestXfrsess_AutoDoasNoPassRebuildAndVerifiedHookGuard(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(5757)
	conn := &probingPinnedConn{
		stubPinnedConn: newStubPinnedConn(t, clk),
		probeStdout:    "XOPS_PRIV=doas_nopass\n",
	}
	p, err := pool.NewPool(ctx, pool.PoolConfig{Dialer: probeConnDialer{conn: conn}, Clock: clk, Entropy: rng})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer func() { _ = p.Close() }()

	pl := mustTestPlan(t)
	hop, _ := pl.Target()
	recRFS := &recordingPrivRFS{clk: clk}
	ui := sim.NewSimInteractionPort(true)
	hook := &spyVerifiedPrivHook{}
	pp := xfrcore.PrivilegePorts{
		PrivRemoteFS:          recRFS,
		ShellProbe:            fixedDialectProber{dialect: execution.DialectFish},
		Interaction:           ui,
		VerifiedPrivilegeHook: hook,
	}
	resolvedPriv, err := xfrcore.ResolveTransferPrivilege(pp, xfrcore.PrivilegeOptions{
		UseNodeDefault: true,
		PromptMode:     ports.PrivilegePromptForce,
	})
	if err != nil {
		t.Fatalf("ResolveTransferPrivilege: %v", err)
	}
	boundSpec, err := plan.BindPlanTarget(pl, "node-sess-1", security.OperationBindingSpec{
		Capability: security.CapabilityFileRead, Tool: "sftp", Action: "open_session",
	})
	if err != nil {
		t.Fatalf("BindPlanTarget: %v", err)
	}
	binding, err := security.NewOperationBinding(boundSpec)
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}

	var openHookCalls atomic.Int32
	ui.SetReplies("", []byte("unverified-wrong-pass"))
	lease, err := xfrsess.Open(ctx, p, pp, clk, binding, xfrsess.OpenParams{
		Plan:      pl,
		TargetHop: hop,
		NodeID:    "node-sess-1",
		Privilege: resolvedPriv,
		OnVerifiedSecret: func(context.Context, ports.PrivilegeMethod, *secret.SecretBox) error {
			openHookCalls.Add(1)
			return nil
		},
	})
	if err != nil || !lease.IsValid() {
		t.Fatalf("xfrsess.Open(doas_nopass) 失败: valid=%v err=%v", lease.IsValid(), err)
	}
	defer func() { _ = pool.ReleaseHandle[plan.KindSession](p, lease.Handle()) }()
	if openHookCalls.Load() != 0 {
		t.Fatalf("doas_nopass 未校验口令绝不可触发 OnVerifiedSecret，实际=%d", openHookCalls.Load())
	}

	assertDoasNoPassRebuildAndReqs(t, ctx, p, lease, pl, resolvedPriv, recRFS)

	ui.SetReplies("", []byte("unverified-wrong-pass-2"))
	execRes := xfrcore.WithResolvedRemoteFSPolicy(ctx, p, pp, pl, resolvedPriv, "node-sess-1", false, func(context.Context, ports.RemoteFSPort) error {
		return nil
	})
	if execRes.Err != nil {
		t.Fatalf("WithResolvedRemoteFSPolicy(doas_nopass) 失败: %v", execRes.Err)
	}
	if hook.calls.Load() != 0 {
		t.Fatalf("WithResolvedRemoteFSPolicy 命中 doas_nopass 绝不可触发 VerifiedPrivilegeHook，实际=%d", hook.calls.Load())
	}
	if recRFS.sawSecret.Load() {
		t.Fatal("doas_nopass 非交互物化路径不应向下层传递未验 SecretBox")
	}
}

func assertDoasNoPassRebuildAndReqs(
	t *testing.T,
	ctx context.Context,
	p *pool.Pool,
	lease xfrsess.SessionLease,
	pl plan.SealedConnectionPlan,
	resolvedPriv xfrcore.ResolvedTransferPrivilege,
	recRFS *recordingPrivRFS,
) {
	t.Helper()
	err := pool.WithManagedHandle[plan.KindSession, *xfrsess.SessionResource](ctx, p, lease.Handle(), func(hCtx context.Context, res *xfrsess.SessionResource) error {
		if !res.MatchesPlanAndPrivilege(pl.PlanDigest(), resolvedPriv) {
			t.Fatal("MatchesPlanAndPrivilege 必须继续匹配未物化 resolvedPriv")
		}
		_ = res.WithRemoteFS(hCtx, func(context.Context, ports.RemoteFSPort) error { return ports.ErrClosed })
		return res.WithRemoteFS(hCtx, func(context.Context, ports.RemoteFSPort) error { return nil })
	})
	if err != nil {
		t.Fatalf("doas_nopass 子系统自动重建失败: %v", err)
	}
	recRFS.mu.Lock()
	openReqs := append([]ports.PrivilegeStreamRequest(nil), recRFS.openReqs...)
	recRFS.mu.Unlock()
	if len(openReqs) != 2 {
		t.Fatalf("期望初始打开 + 自动重建共 2 次 OpenPrivilegedRemoteFS，实际=%d", len(openReqs))
	}
	for i, req := range openReqs {
		if req.Method() != ports.PrivilegeMethodDoas || !req.NonInteractive() || req.OuterDialect() != execution.DialectFish {
			t.Fatalf("第 %d 次 OpenPrivilegedRemoteFS 丢失物化属性: method=%v ni=%v dialect=%v",
				i+1, req.Method(), req.NonInteractive(), req.OuterDialect())
		}
	}
}

type failPasswordReqPrivRFS struct{}

func (*failPasswordReqPrivRFS) WithPrivilegedRemoteFS(
	context.Context, ports.SessionOpener, ports.PrivilegeStreamRequest, *secret.SecretBox,
	func(context.Context, ports.RemoteFSPort) error,
) error {
	return ports.ErrUnsupported
}
func (*failPasswordReqPrivRFS) WithPrivilegedRemoteFSOnReady(
	context.Context, ports.SessionOpener, ports.PrivilegeStreamRequest, *secret.SecretBox,
	func(bool), func(context.Context, ports.RemoteFSPort) error,
) error {
	return ports.ErrUnsupported
}
func (f *failPasswordReqPrivRFS) OpenPrivilegedRemoteFS(
	ctx context.Context, opener ports.SessionOpener, req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
) (ports.RemoteFSPort, error) {
	return f.OpenPrivilegedRemoteFSOnReady(ctx, opener, req, password, nil)
}
func (*failPasswordReqPrivRFS) OpenPrivilegedRemoteFSOnReady(
	context.Context, ports.SessionOpener, ports.PrivilegeStreamRequest, *secret.SecretBox, func(bool),
) (ports.RemoteFSPort, error) {
	return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired)
}

type capturePromptInteraction struct {
	mu          sync.Mutex
	lastPrompt  string
	promptCalls int
}

func (*capturePromptInteraction) CanInteract() bool { return true }
func (*capturePromptInteraction) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictAllow, nil
}
func (*capturePromptInteraction) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "", nil
}

//xops:syncclosure
func (c *capturePromptInteraction) PromptSecret(_ context.Context, req ports.SecretPromptRequest, _ func(box *secret.SecretBox) error) error {
	c.mu.Lock()
	c.promptCalls++
	c.lastPrompt = req.Prompt()
	c.mu.Unlock()
	return ports.ErrInteractionCanceled
}

func TestXfrsessOpen_PreservesProbedDoasMethodOnOpenFailure(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(7878)
	conn := &probingPinnedConn{
		stubPinnedConn: newStubPinnedConn(t, clk),
		probeStdout:    "XOPS_PRIV=doas_nopass\n",
	}
	p, err := pool.NewPool(ctx, pool.PoolConfig{Dialer: probeConnDialer{conn: conn}, Clock: clk, Entropy: rng})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer func() { _ = p.Close() }()

	pl := mustTestPlan(t)
	hop, _ := pl.Target()
	ui := &capturePromptInteraction{}
	pp := xfrcore.PrivilegePorts{
		PrivRemoteFS: &failPasswordReqPrivRFS{},
		ShellProbe:   fixedDialectProber{dialect: execution.DialectPOSIX},
		Interaction:  ui,
	}
	resolvedPriv, err := xfrcore.ResolveTransferPrivilege(pp, xfrcore.PrivilegeOptions{UseNodeDefault: true})
	if err != nil {
		t.Fatalf("ResolveTransferPrivilege: %v", err)
	}
	boundSpec, err := plan.BindPlanTarget(pl, "node-sess-1", security.OperationBindingSpec{
		Capability: security.CapabilityFileRead, Tool: "sftp", Action: "open_session",
	})
	if err != nil {
		t.Fatalf("BindPlanTarget: %v", err)
	}
	binding, err := security.NewOperationBinding(boundSpec)
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}

	if _, err := xfrsess.Open(ctx, p, pp, clk, binding, xfrsess.OpenParams{
		Plan: pl, TargetHop: hop, NodeID: "node-sess-1", Privilege: resolvedPriv,
	}); !errors.Is(err, ports.ErrInteractionCanceled) {
		t.Fatalf("期望触发交互提示并取消，实际=%v", err)
	}
	if ui.promptCalls != 1 || !strings.Contains(ui.lastPrompt, "doas") || strings.Contains(ui.lastPrompt, "sudo") {
		t.Fatalf("open 失败后 ProbedMethod 丢失（应为 doas 而非 sudo）: calls=%d prompt=%q", ui.promptCalls, ui.lastPrompt)
	}
}
