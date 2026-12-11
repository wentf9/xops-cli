package session_test

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

type recordingProcessPort struct {
	mu       sync.Mutex
	lookPath func(string) (string, error)
	onRun    func(ports.ProcessSpec) error
	ran      []ports.ProcessSpec
}

func (p *recordingProcessPort) LookPath(file string) (string, error) {
	p.mu.Lock()
	fn := p.lookPath
	p.mu.Unlock()
	if fn == nil {
		return "", ports.ErrNotFound
	}
	return fn(file)
}

func (p *recordingProcessPort) Run(_ context.Context, spec ports.ProcessSpec, _ io.Reader) (ports.ProcessResult, error) {
	p.mu.Lock()
	p.ran = append(p.ran, spec)
	onRun := p.onRun
	p.mu.Unlock()
	if onRun != nil {
		if err := onRun(spec); err != nil {
			var zero ports.ProcessResult
			return zero, err
		}
	}
	return ports.NewProcessResult(ports.ProcessResultSpec{
		ExitStatus: execution.NewExitCode(0),
		Stdout:     []byte("ok"),
	})
}

func (p *recordingProcessPort) RunInteractive(context.Context, ports.ProcessSpec, ports.InteractiveProcessIO) (execution.ExitStatus, error) {
	return nil, ports.ErrUnsupported
}

func (p *recordingProcessPort) DialStdio(context.Context, ports.ProcessSpec) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}

type recordingDiagSink struct {
	mu   sync.Mutex
	recs []ports.DiagnosticRecord
}

func (s *recordingDiagSink) Emit(_ context.Context, rec ports.DiagnosticRecord) {
	s.mu.Lock()
	s.recs = append(s.recs, rec)
	s.mu.Unlock()
}

func TestSession_ExecuteLocalCommandFailClosedAndAntiTOCTOU(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	lcGood, _ := option.NewLocalSanitizedCmd("notify-hook %h %T")
	lcArg0PctT, _ := option.NewLocalSanitizedCmd("/usr/bin/%T arg")
	lcRel, _ := option.NewLocalSanitizedCmd("./evil %h")

	resolvedPath := "/usr/bin/notify-hook"
	proc := &recordingProcessPort{
		lookPath: func(name string) (string, error) {
			if name == "notify-hook" {
				return resolvedPath, nil
			}
			return "", ports.ErrNotFound
		},
	}
	rig := newFullSessionRig(t, fullRigOptions{customProcess: proc})
	defer rig.close()
	pl := mustTestPlan(t, "")
	polEnabled := mustPolicyFromLayer(t, option.UnsetOptionLayer().WithPermitLocalCommand(true).WithLocalCommand(lcGood))
	polDisabled := mustPolicyFromLayer(t, option.UnsetOptionLayer().WithPermitLocalCommand(false).WithLocalCommand(lcGood))
	polArg0T := mustPolicyFromLayer(t, option.UnsetOptionLayer().WithPermitLocalCommand(true).WithLocalCommand(lcArg0PctT))
	polRel := mustPolicyFromLayer(t, option.UnsetOptionLayer().WithPermitLocalCommand(true).WithLocalCommand(lcRel))

	for _, tc := range []struct {
		name string
		req  ucsess.LocalCommandRequest
	}{
		{"non_cli", ucsess.LocalCommandRequest{ExplicitCLI: false, Plan: pl, Policy: polEnabled}},
		{"permit_false", ucsess.LocalCommandRequest{ExplicitCLI: true, Plan: pl, Policy: polDisabled}},
		{"arg0_percent_T", ucsess.LocalCommandRequest{ExplicitCLI: true, Plan: pl, Policy: polArg0T}},
		{"relative_exec", ucsess.LocalCommandRequest{ExplicitCLI: true, Plan: pl, Policy: polRel}},
		{"bad_tunnel_dev", ucsess.LocalCommandRequest{ExplicitCLI: true, Plan: pl, Policy: polEnabled, TunnelDevice: "tun0;id"}},
		{"dash_tunnel_dev", ucsess.LocalCommandRequest{ExplicitCLI: true, Plan: pl, Policy: polEnabled, TunnelDevice: "-rf"}},
	} {
		if _, err := rig.svc.ExecuteLocalCommand(ctx, tc.req); !errors.Is(err, ucsess.ErrInvalidRequest) {
			t.Fatalf("%s: 期望 ErrInvalidRequest，实际=%v", tc.name, err)
		}
	}

	leaseEntered := false
	res, err := rig.svc.ExecuteLocalCommand(ctx, ucsess.LocalCommandRequest{
		ExplicitCLI: true,
		Plan:        pl,
		Policy:      polEnabled,
		OnAuthorized: func(authCtx context.Context) (string, error) {
			proc.mu.Lock()
			resolvedPath = "/tmp/hijacked-hook"
			proc.mu.Unlock()
			return "tun0", rig.pool.WithLease(authCtx, pl, func(_ context.Context, _ *pool.Lease) error {
				leaseEntered = true
				return nil
			})
		},
	})
	if err != nil || !res.IsValid() || !leaseEntered {
		t.Fatalf("LocalCommand 执行失败: err=%v leaseEntered=%v", err, leaseEntered)
	}
	if len(proc.ran) != 1 || proc.ran[0].Command() != "/usr/bin/notify-hook" || !slices.Equal(proc.ran[0].Args(), []string{"198.51.100.42", "tun0"}) {
		t.Fatalf("冻结路径或展开参数异常: %+v", proc.ran)
	}
}

func TestSession_ExecuteLocalCommandBlockedAndStrictRisk(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	proc := &recordingProcessPort{}
	rig := newFullSessionRig(t, fullRigOptions{
		profile:         gate.PolicyProfileDirectOperator,
		blockedPatterns: []string{"*badiface*", "*/blocked-bin *"},
		customProcess:   proc,
	})
	defer rig.close()
	pl := mustTestPlan(t, "")

	lcStage1, _ := option.NewLocalSanitizedCmd("/usr/bin/blocked-bin %h")
	pol1 := mustPolicyFromLayer(t, option.UnsetOptionLayer().WithPermitLocalCommand(true).WithLocalCommand(lcStage1))
	if _, err := rig.svc.ExecuteLocalCommand(ctx, ucsess.LocalCommandRequest{ExplicitCLI: true, Plan: pl, Policy: pol1}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("阶段 1 黑名单在 DirectOperator 下应返回 ErrAuthorizationDenied，实际=%v", err)
	}

	lcStage2, _ := option.NewLocalSanitizedCmd("/usr/bin/ip-hook %T")
	pol2 := mustPolicyFromLayer(t, option.UnsetOptionLayer().WithPermitLocalCommand(true).WithLocalCommand(lcStage2))
	if _, err := rig.svc.ExecuteLocalCommand(ctx, ucsess.LocalCommandRequest{ExplicitCLI: true, Plan: pl, Policy: pol2, TunnelDevice: "badiface0"}); !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("阶段 2 黑名单在 DirectOperator 下应返回 ErrAuthorizationDenied，实际=%v", err)
	}
	if len(proc.ran) != 0 {
		t.Fatalf("黑名单拦截后绝不可调用 Process.Run，实际=%d", len(proc.ran))
	}

	appr := newSessApprover(ports.ApprovalDecisionApproved)
	rigStrict := newFullSessionRig(t, fullRigOptions{
		profile:           gate.PolicyProfileStrictOperator,
		approvalThreshold: security.RiskDangerous,
		gateApprover:      appr,
		customProcess:     proc,
	})
	defer rigStrict.close()
	if _, err := rigStrict.svc.ExecuteLocalCommand(ctx, ucsess.LocalCommandRequest{ExplicitCLI: true, Plan: pl, Policy: pol2}); err != nil {
		t.Fatalf("StrictOperator 批准后应成功: %v", err)
	}
	if appr.PromptCount() != 1 || appr.LastRequest().Envelope().Risk() != security.RiskDangerous || len(proc.ran) != 1 || !slices.Equal(proc.ran[0].Args(), []string{"NONE"}) {
		t.Fatalf("StrictOperator 审批或 NONE 归一化异常: prompts=%d risk=%v ran=%+v", appr.PromptCount(), appr.LastRequest().Envelope().Risk(), proc.ran)
	}
}

type compatCheckMuxConn struct {
	*s3RuntimeConn
	compatErr error
	gotReq    algebraic.Option[inventory.AgentSpec]
	closed    atomic.Bool
}

func (c *compatCheckMuxConn) CheckForwardAgentCompat(req algebraic.Option[inventory.AgentSpec]) error {
	c.gotReq = req
	return c.compatErr
}

func (c *compatCheckMuxConn) Close() error {
	c.closed.Store(true)
	return c.s3RuntimeConn.Close()
}

type s3MuxSocketStub struct {
	mu            sync.Mutex
	dialConn      ports.TransportConn
	onDialMux     func()
	controlCalls  []ports.MuxControlRequest
	failControlAt int
	inspectOK     bool
	connInfo      ports.MuxConnInfo
	channelsSnap  ports.ActiveChannelSnapshot
}

func (m *s3MuxSocketStub) Probe(context.Context, pathalg.LocalSourcePath) (ports.MuxControlResponse, error) {
	return ports.NewMuxControlResponse(true, 4242, "alive")
}
func (m *s3MuxSocketStub) Control(_ context.Context, req ports.MuxControlRequest) (ports.MuxControlResponse, error) {
	var zero ports.MuxControlResponse
	m.mu.Lock()
	m.controlCalls = append(m.controlCalls, req)
	n := len(m.controlCalls)
	failAt := m.failControlAt
	m.mu.Unlock()
	if failAt > 0 && n == failAt {
		return zero, ports.ErrDialFailed
	}
	return ports.NewMuxControlResponse(true, 4242, "ok")
}
func (m *s3MuxSocketStub) DialMux(context.Context, pathalg.LocalSourcePath, plan.HopDigest, netaddr.Endpoint) (ports.TransportConn, error) {
	if m.onDialMux != nil {
		m.onDialMux()
	}
	return m.dialConn, nil
}
func (m *s3MuxSocketStub) OpenProxy(context.Context, pathalg.LocalSourcePath) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (m *s3MuxSocketStub) Serve(context.Context, net.Listener, ports.TransportConn, ports.ForwarderPort) error {
	return ports.ErrUnsupported
}

//xops:syncclosure
//xops:borrowed
func (m *s3MuxSocketStub) WithListener(context.Context, pathalg.LocalSourcePath, func(net.Listener) error) error {
	return ports.ErrUnsupported
}

type s3InspectableMuxStub struct {
	*s3MuxSocketStub
}

func (m *s3InspectableMuxStub) QueryConnInfo(context.Context, pathalg.LocalSourcePath) (ports.MuxConnInfo, error) {
	var zero ports.MuxConnInfo
	if !m.inspectOK {
		return zero, ports.ErrUnsupported
	}
	return m.connInfo, nil
}
func (m *s3InspectableMuxStub) QueryChannels(context.Context, pathalg.LocalSourcePath) (ports.ActiveChannelSnapshot, error) {
	var zero ports.ActiveChannelSnapshot
	if !m.inspectOK {
		return zero, ports.ErrUnsupported
	}
	return m.channelsSnap, nil
}

func TestSession_ReverseDynamicUnixDynamicAndProjection(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rfs, _ := option.ParseRemoteForwardList([]string{"127.0.0.1:1080"})
	dfs, _ := option.ParseDynamicForwardList([]string{"/tmp/socks.sock"})
	tplPath, _ := option.ParseControlPath("/tmp/xops-%C.sock")
	cp := option.UnsetControlPolicy().WithMaster(option.ControlMasterAuto).WithPath(tplPath).WithPersist(option.IndefiniteControlPersist())
	pol := mustPolicyFromLayer(t, option.UnsetOptionLayer().
		WithRemoteForwards(rfs).WithDynamicForwards(dfs).
		WithAddressFamily(option.AddressFamilyInet).WithForkAfterAuthentication(true).WithControlPolicy(cp))

	pExplicit, err := ucsess.PlanSSHPolicyActivation(pol, true)
	if err != nil || !pExplicit.ForkAfterAuth() || !pExplicit.AutoSpawnControlMaster() || len(pExplicit.Forwards()) != 2 || !pExplicit.Forwards()[0].IsReverseDynamic() {
		t.Fatalf("显式 CLI 策略投影异常: err=%v fork=%v auto=%v fwds=%d", err, pExplicit.ForkAfterAuth(), pExplicit.AutoSpawnControlMaster(), len(pExplicit.Forwards()))
	}
	appr := newSessApprover(ports.ApprovalDecisionApproved)
	rigRD := newFullSessionRig(t, fullRigOptions{profile: gate.PolicyProfileStrictOperator, approvalThreshold: security.RiskDangerous, gateApprover: appr})
	defer rigRD.close()
	actRes, rdErr := rigRD.svc.ActivateSSHPolicyForwards(ctx, ucsess.ActivateSSHForwardsRequest{ExplicitCLI: true, Plan: mustTestPlan(t, ""), Policy: pol})
	if rdErr != nil || len(actRes.Started()) != 2 {
		t.Fatalf("ActivateSSHPolicyForwards 失败: err=%v started=%d", rdErr, len(actRes.Started()))
	}
	for _, st := range actRes.Started() {
		_ = rigRD.svc.StopForward(ctx, st.Handle())
	}
	if appr.PromptCount() != 2 || appr.LastRequest().Envelope().Risk() != security.RiskDangerous || rigRD.forwarder.LastBindOptions().AddressFamily() != option.AddressFamilyInet {
		t.Fatalf("-R 反向动态与 -D 动态转发风险或 AddressFamily 透传异常: prompts=%d risk=%v af=%v", appr.PromptCount(), appr.LastRequest().Envelope().Risk(), rigRD.forwarder.LastBindOptions().AddressFamily())
	}
	cpNoPersist := option.UnsetControlPolicy().WithMaster(option.ControlMasterAuto).WithPath(tplPath).WithPersist(option.DisabledControlPersist())
	polNoPersist := mustPolicyFromLayer(t, option.UnsetOptionLayer().WithControlPolicy(cpNoPersist))
	pNoPersist, err := ucsess.PlanSSHPolicyActivation(polNoPersist, false)
	if err != nil || pNoPersist.AutoSpawnControlMaster() {
		t.Fatalf("ControlPersist=no 时 AutoSpawnControlMaster 应为 false: err=%v auto=%v", err, pNoPersist.AutoSpawnControlMaster())
	}
	if _, err := rigRD.svc.ActivateSSHPolicyForwards(ctx, ucsess.ActivateSSHForwardsRequest{ExplicitCLI: false, Plan: mustTestPlan(t, ""), Policy: pol}); !errors.Is(err, ucsess.ErrInvalidRequest) {
		t.Fatalf("ExplicitCLI=false 应拒绝激活转发，实际=%v", err)
	}
}

func TestSession_ForwardAgentDisallowClipVsExplicitDenyAndRisk(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	diag := &recordingDiagSink{}
	d := &s3RuntimeDialer{}
	rig := newFullSessionRig(t, fullRigOptions{customDialer: d, diagSink: diag, disallowForwardAgent: true})
	defer rig.close()

	faYes, _ := option.ParseForwardAgent("yes")
	if _, err := rig.svc.Exec(ctx, ucsess.ExecRequest{
		Plan:                 mustTestPlan(t, ""),
		Command:              mustCommandPlan(t, "echo hi"),
		ForwardAgent:         algebraic.Some(faYes),
		ExplicitForwardAgent: false,
	}); err != nil {
		t.Fatalf("继承 ForwardAgent 裁剪不应阻断执行: %v", err)
	}
	if len(diag.recs) == 0 || !strings.Contains(diag.recs[0].Message(), "DisallowForwardAgent") || d.lastSess.lastStreams.ForwardAgent.IsSome() {
		t.Fatalf("继承 ForwardAgent 裁剪诊断或清理异常: recs=%+v fa=%v", diag.recs, d.lastSess.lastStreams.ForwardAgent)
	}
	if _, err := rig.svc.Exec(ctx, ucsess.ExecRequest{
		Plan:                 mustTestPlan(t, ""),
		Command:              mustCommandPlan(t, "echo hi"),
		ForwardAgent:         algebraic.Some(faYes),
		ExplicitForwardAgent: true,
	}); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("DisallowForwardAgent 下显式请求期望 ErrUnsupported，实际=%v", err)
	}

	appr := newSessApprover(ports.ApprovalDecisionApproved)
	d2 := &s3RuntimeDialer{}
	rigStrict := newFullSessionRig(t, fullRigOptions{profile: gate.PolicyProfileStrictOperator, approvalThreshold: security.RiskDangerous, gateApprover: appr, customDialer: d2})
	defer rigStrict.close()
	faDollar, _ := option.ParseForwardAgent("$SSH_AUTH_SOCK")
	if _, err := rigStrict.svc.Exec(ctx, ucsess.ExecRequest{
		Plan:                 mustTestPlan(t, ""),
		Command:              mustCommandPlan(t, "echo hi"),
		ForwardAgent:         algebraic.Some(faDollar),
		ExplicitForwardAgent: true,
	}); err != nil {
		t.Fatalf("批准后显式 ForwardAgent 执行失败: %v", err)
	}
	gotFA, ok := d2.lastSess.lastStreams.ForwardAgent.Get()
	if appr.PromptCount() != 1 || appr.LastRequest().Envelope().Risk() != security.RiskDangerous || !ok || gotFA.String() != "default" {
		t.Fatalf("显式 ForwardAgent 风险抬升或归一化异常: prompts=%d risk=%v fa=%v", appr.PromptCount(), appr.LastRequest().Envelope().Risk(), d2.lastSess.lastStreams.ForwardAgent)
	}
}

func TestSession_MuxForwardAgentCompatFallbackVsError(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	faPath, _ := option.ParseControlPath("/tmp/xops-fa-%h.sock")
	cpAuto := option.UnsetControlPolicy().WithMaster(option.ControlMasterAuto).WithPath(faPath).WithPersist(option.DisabledControlPersist())
	plAuto := mustPlanWithControl(t, cpAuto, false)
	hopAuto, _ := plAuto.HopAt(0)
	digAuto, _ := plAuto.HopDigestAt(0)

	compatConn := &compatCheckMuxConn{s3RuntimeConn: &s3RuntimeConn{dig: digAuto, ep: hopAuto.Endpoint()}, compatErr: ports.ErrPermissionDenied}
	agDef, _ := inventory.ParseAgentSpec("default")
	conn, reused, err := ucsess.TryDialMuxClientWithForwardAgent(ctx, &s3MuxSocketStub{dialConn: compatConn}, nil, nil, hopAuto, digAuto, algebraic.Some(agDef))
	if err != nil || reused || conn != nil || !compatConn.closed.Load() {
		t.Fatalf("ControlMaster=auto 不兼容应关闭并回退直连: conn=%v reused=%v err=%v closed=%v", conn, reused, err, compatConn.closed.Load())
	}

	cpNo := option.UnsetControlPolicy().WithMaster(option.ControlMasterNo).WithPath(faPath).WithPersist(option.DisabledControlPersist())
	plNo := mustPlanWithControl(t, cpNo, false)
	hopNo, _ := plNo.HopAt(0)
	digNo, _ := plNo.HopDigestAt(0)
	compatConn2 := &compatCheckMuxConn{s3RuntimeConn: &s3RuntimeConn{dig: digNo, ep: hopNo.Endpoint()}, compatErr: ports.ErrUnsupported}
	if _, _, err := ucsess.TryDialMuxClientWithForwardAgent(
		ctx,
		&s3MuxSocketStub{dialConn: compatConn2},
		nil,
		nil,
		hopNo,
		digNo,
		algebraic.Some(agDef),
	); !errors.Is(err, ports.ErrUnsupported) || !compatConn2.closed.Load() {
		t.Fatalf("ControlMaster=no 不兼容应直接返回 ErrUnsupported 并关闭连接: err=%v closed=%v", err, compatConn2.closed.Load())
	}
}

func TestSession_BatchMuxForwardsSingleEnvelopeSubAuditsAndLIFORollback(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	d2Path, _ := option.ParseControlPath("/tmp/xops-d2-%h.sock")
	pl := mustPlanWithControl(t, option.UnsetControlPolicy().WithMaster(option.ControlMasterAuto).WithPath(d2Path).WithPersist(option.DisabledControlPersist()), false)
	f1, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:18081", "10.0.0.9:80")
	f2, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:18082", "10.0.0.9:80")

	muxStub := &s3MuxSocketStub{failControlAt: 2}
	appr := newSessApprover(ports.ApprovalDecisionApproved)
	rig := newFullSessionRig(t, fullRigOptions{profile: gate.PolicyProfileStrictOperator, approvalThreshold: security.RiskModerate, gateApprover: appr, customMux: muxStub})
	defer rig.close()

	_, err := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{
		Target:               ucsess.MuxRequest{Plan: pl},
		Action:               ports.MuxActionForward,
		Forwards:             []ports.ForwardSpec{f1, f2},
		ExitOnForwardFailure: true,
	})
	if !errors.Is(err, ports.ErrDialFailed) || appr.PromptCount() != 1 {
		t.Fatalf("期望 ErrDialFailed 且仅 1 次审批弹窗: err=%v prompts=%d", err, appr.PromptCount())
	}
	assertBatchRollbackAndAudits(t, muxStub, f1, rig.cluster.Entries())
}

func assertBatchRollbackAndAudits(t *testing.T, muxStub *s3MuxSocketStub, f1 ports.ForwardSpec, entries []ports.AuditEntry) {
	t.Helper()
	if len(muxStub.controlCalls) != 3 || muxStub.controlCalls[2].Action() != ports.MuxActionCancel {
		t.Fatalf("期望 3 次控制调用且第 3 次为 cancel，实际=%d", len(muxStub.controlCalls))
	}
	rbSpec, _ := muxStub.controlCalls[2].Forward().Get()
	if !rbSpec.Equal(f1) {
		t.Fatalf("LIFO 回滚对象应为 f1，实际=%v", rbSpec)
	}
	if len(entries) != 8 {
		t.Fatalf("期望 8 条成对审计记录（父+2子+1回滚），实际=%d", len(entries))
	}
	trace0 := entries[0].TraceID()
	for _, e := range entries {
		if !e.TraceID().Equal(trace0) {
			t.Fatalf("审计 TraceID 不一致: got=%v want=%v", e.TraceID(), trace0)
		}
	}
}

func TestSession_MuxConnInfoAndChannelsInspectAndUnsupported(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	d2Path, _ := option.ParseControlPath("/tmp/xops-d2-insp-%h.sock")
	pl := mustPlanWithControl(t, option.UnsetControlPolicy().WithMaster(option.ControlMasterAuto).WithPath(d2Path).WithPersist(option.DisabledControlPersist()), false)
	hop0, _ := pl.HopAt(0)
	dig0, _ := pl.HopDigestAt(0)
	uptime, _ := algebraic.ParseDuration("30s")
	idle, _ := algebraic.ParseDuration("5s")
	info, iErr := ports.NewMuxConnInfo(ports.MuxConnInfoSpec{
		MasterPID: 4242, Endpoint: hop0.Endpoint(), User: algebraic.Some(hop0.Username()),
		HopCount: 1, HopDigest: dig0, Uptime: uptime, Idle: idle, Persist: option.IndefiniteControlPersist(),
	})
	if iErr != nil {
		t.Fatalf("NewMuxConnInfo: %v", iErr)
	}
	snap, _ := ports.NewActiveChannelSnapshot(ports.ActiveChannelSnapshotSpec{ActiveSessions: 2})
	rig := newFullSessionRig(t, fullRigOptions{
		profile: gate.PolicyProfileStrictOperator, approvalThreshold: security.RiskModerate,
		customMux: &s3InspectableMuxStub{s3MuxSocketStub: &s3MuxSocketStub{inspectOK: true, connInfo: info, channelsSnap: snap}},
	})
	defer rig.close()

	gotInfo, err := rig.svc.QueryMuxConnInfo(ctx, ucsess.MuxRequest{Plan: pl})
	gotSnap, err2 := rig.svc.QueryMuxChannels(ctx, ucsess.MuxRequest{Plan: pl})
	ctrlInfo, err3 := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{Target: ucsess.MuxRequest{Plan: pl}, Action: ports.MuxActionConnInfo})
	ctrlCh, err4 := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{Target: ucsess.MuxRequest{Plan: pl}, Action: ports.MuxActionChannels})
	if err != nil || err2 != nil || err3 != nil || err4 != nil || gotInfo.MasterPID() != 4242 || gotSnap.ActiveSessions() != 2 || !strings.Contains(
		ctrlInfo.Detail(),
		"pid=4242",
	) || !strings.Contains(ctrlCh.Detail(), "sessions=2") {
		t.Fatalf("conninfo/channels 查询异常: errs=(%v,%v,%v,%v) detail=(%q,%q)", err, err2, err3, err4, ctrlInfo.Detail(), ctrlCh.Detail())
	}

	plainRig := newFullSessionRig(t, fullRigOptions{customMux: &s3MuxSocketStub{}})
	defer plainRig.close()
	if _, err := plainRig.svc.QueryMuxConnInfo(ctx, ucsess.MuxRequest{Plan: pl}); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("未实现 MuxInspectPort 期望 ErrUnsupported，实际=%v", err)
	}
	if _, err := plainRig.svc.ControlMux(ctx, ucsess.MuxControlRequest{Target: ucsess.MuxRequest{Plan: pl}, Action: ports.MuxActionChannels}); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("ControlMux(-O channels) 期望 ErrUnsupported，实际=%v", err)
	}
	_ = sim.DefaultBaseTime()
}

var (
	_ ports.ProcessPort    = (*recordingProcessPort)(nil)
	_ ports.DiagnosticSink = (*recordingDiagSink)(nil)
	_ ports.MuxInspectPort = (*s3InspectableMuxStub)(nil)
)
