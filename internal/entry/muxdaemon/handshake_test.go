package muxdaemon_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/muxdaemon"
)

func TestHandshakeCodec_RoundTripAndLimits(t *testing.T) {
	defer goleak.VerifyNone(t)

	spec := muxdaemon.HandshakeSpec{
		Version:              muxdaemon.HandshakeVersion,
		TargetSpec:           "user@example.com:22",
		PolicyProfile:        "strict_agent",
		Locale:               "zh",
		CommandArgs:          []string{"uname", "-a"},
		NoCommand:            false,
		ExplicitForwardAgent: true,
		ExplicitForwardX11:   true,
		InteractiveDetach:    true,
		VerboseLevel:         2,
	}

	payload, err := muxdaemon.MarshalHandshakeSpec(spec)
	if err != nil {
		t.Fatalf("MarshalHandshakeSpec 失败: %v", err)
	}

	decoded, err := muxdaemon.UnmarshalHandshakeSpec(payload)
	if err != nil {
		t.Fatalf("UnmarshalHandshakeSpec 失败: %v", err)
	}
	if decoded.Version != spec.Version || decoded.TargetSpec != spec.TargetSpec ||
		!slices.Equal(decoded.CommandArgs, spec.CommandArgs) || decoded.VerboseLevel != 2 ||
		!decoded.ExplicitForwardAgent || !decoded.ExplicitForwardX11 {
		t.Fatalf("HandshakeSpec 往返失真: %+v", decoded)
	}

	oversized := make([]byte, muxdaemon.MaxHandshakePayloadBytes+1)
	if _, err := muxdaemon.UnmarshalHandshakeSpec(oversized); err == nil {
		t.Fatalf("超限 HandshakeSpec 必须报错")
	}

	receipt := muxdaemon.HandshakeReceipt{
		Version:    muxdaemon.HandshakeVersion,
		Ready:      true,
		PID:        12345,
		SocketPath: "/tmp/mux.sock",
		Forwards: []muxdaemon.HandshakeForwardReceipt{
			{Direction: engine.ForwardLocal, BindAddr: "127.0.0.1:8080", TargetAddr: "10.0.0.1:80"},
		},
	}

	receiptPayload, err := muxdaemon.MarshalHandshakeReceipt(receipt)
	if err != nil {
		t.Fatalf("MarshalHandshakeReceipt 失败: %v", err)
	}
	decodedReceipt, err := muxdaemon.UnmarshalHandshakeReceipt(receiptPayload)
	if err != nil {
		t.Fatalf("UnmarshalHandshakeReceipt 失败: %v", err)
	}
	if !decodedReceipt.Ready || decodedReceipt.PID != 12345 || len(decodedReceipt.Forwards) != 1 {
		t.Fatalf("HandshakeReceipt 往返失真: %+v", decodedReceipt)
	}

	if _, err := muxdaemon.UnmarshalHandshakeReceipt(oversized); err == nil {
		t.Fatalf("超限 HandshakeReceipt 必须报错")
	}
}

type fakeDetachController struct {
	mu     sync.Mutex
	called bool
}

func (d *fakeDetachController) PrepareInteractiveDetach() error {
	return nil
}

func (d *fakeDetachController) CompleteDetach() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.called = true
	return nil
}

type mockPayloadConn struct {
	specPayload []byte
	receiptSent []byte
	closed      bool
}

func (c *mockPayloadConn) ReadPayload(ctx context.Context) ([]byte, error) {
	return c.specPayload, nil
}

func (c *mockPayloadConn) WriteReceipt(ctx context.Context, payload []byte) error {
	c.receiptSent = append([]byte(nil), payload...)
	return nil
}

func (c *mockPayloadConn) Close() error {
	c.closed = true
	return nil
}

func TestDetachedHandshake_StartupFailureEmitsErrorReceipt(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctx := context.Background()

	spec := muxdaemon.HandshakeSpec{
		Version:      muxdaemon.HandshakeVersion,
		TargetSpec:   "test-host",
		NoCommand:    true,
		VerboseLevel: 1,
	}
	specPayload, err := muxdaemon.MarshalHandshakeSpec(spec)
	if err != nil {
		t.Fatalf("MarshalHandshakeSpec 失败: %v", err)
	}

	mockConn := &mockPayloadConn{specPayload: specPayload}
	transport := muxdaemon.NewPayloadHandshakeTransport(mockConn)

	detachCtrl := &fakeDetachController{}
	fakeCli := &mockEngineClient{
		startMasterErr: errors.New("cannot create unix socket"),
	}

	cfg := muxdaemon.DetachedConfig{
		Config: muxdaemon.Config{
			Client:     fakeCli,
			TargetSpec: "test-host",
			NoCommand:  true,
		},
		Spec:       spec,
		Transport:  transport,
		Detach:     detachCtrl,
		ProcessPID: 8888,
	}

	runErr := muxdaemon.RunDetached(ctx, cfg)
	if runErr == nil {
		t.Fatalf("RunDetached 预期返回错误")
	}

	if len(mockConn.receiptSent) == 0 {
		t.Fatalf("必须向父进程回传失败回执")
	}

	receipt, err := muxdaemon.UnmarshalHandshakeReceipt(mockConn.receiptSent)
	if err != nil {
		t.Fatalf("UnmarshalHandshakeReceipt 失败: %v", err)
	}
	if receipt.Ready {
		t.Fatalf("失败回执 Ready 必须为 false")
	}
	if !strings.Contains(receipt.Error, "cannot create unix socket") {
		t.Fatalf("失败回执未包含根本原因: %+v", receipt)
	}
	if !mockConn.closed {
		t.Fatalf("握手传输层未在完成后关闭")
	}
}

type mockEngineClient struct {
	startMasterErr error
	startFwdErr    error
}

func (m *mockEngineClient) StartControlMaster(ctx context.Context, req engine.ControlMasterRequest) (info engine.ControlMasterInfo, err error) {
	if m.startMasterErr != nil {
		return info, m.startMasterErr
	}
	return info, errors.New("unexpected success")
}

func (m *mockEngineClient) StopControlMaster(ctx context.Context, handle plan.ManagedHandle[plan.KindMux]) error {
	return nil
}

func (m *mockEngineClient) StartForward(ctx context.Context, req engine.StartForwardRequest) (info engine.ForwardInfo, err error) {
	if m.startFwdErr != nil {
		return info, m.startFwdErr
	}
	return info, errors.New("unexpected")
}

func (m *mockEngineClient) StopForward(ctx context.Context, handle plan.ManagedHandle[plan.KindTunnel]) error {
	return nil
}

type memPayloadConn struct {
	payload []byte
	receipt []byte
	closed  bool
}

func (c *memPayloadConn) ReadPayload(context.Context) ([]byte, error) { return c.payload, nil }
func (c *memPayloadConn) WriteReceipt(_ context.Context, raw []byte) error {
	c.receipt = append([]byte(nil), raw...)
	return nil
}
func (c *memPayloadConn) Close() error { c.closed = true; return nil }

func TestPayloadHandshakeTransport_IO(t *testing.T) {
	defer goleak.VerifyNone(t)

	spec := muxdaemon.HandshakeSpec{
		Version:    muxdaemon.HandshakeVersion,
		TargetSpec: "stream-host",
	}
	payload, err := muxdaemon.MarshalHandshakeSpec(spec)
	if err != nil {
		t.Fatalf("MarshalHandshakeSpec: %v", err)
	}

	conn := &memPayloadConn{payload: payload}
	transport := muxdaemon.NewPayloadHandshakeTransport(conn)

	ctx := context.Background()
	readSpec, err := transport.ReadSpec(ctx)
	if err != nil {
		t.Fatalf("ReadSpec 失败: %v", err)
	}
	if readSpec.TargetSpec != "stream-host" {
		t.Fatalf("TargetSpec 不匹配: %q", readSpec.TargetSpec)
	}

	receipt := muxdaemon.HandshakeReceipt{
		Version: muxdaemon.HandshakeVersion,
		Ready:   true,
		PID:     9999,
	}
	if err := transport.WriteReceipt(ctx, receipt); err != nil {
		t.Fatalf("WriteReceipt 失败: %v", err)
	}
	if !strings.Contains(string(conn.receipt), `"pid":9999`) {
		t.Fatalf("receipt 缺少回执内容: %q", string(conn.receipt))
	}
	if err := transport.Close(); err != nil || !conn.closed {
		t.Fatalf("Close 异常: err=%v closed=%v", err, conn.closed)
	}
	if _, err := muxdaemon.UnmarshalHandshakeSpec([]byte(`{"version":2,"target_spec":"host-a","config_path":"/tmp/x.yaml"}`)); !errors.Is(err, muxdaemon.ErrHandshakeFailed) {
		t.Fatalf("废弃字段 config_path 应被 RejectUnknownMembers 拒绝，实际 err=%v", err)
	}
}

func mustHandshakePolicy(t *testing.T, cliLayer option.OptionLayer) option.EffectivePolicy {
	t.Helper()
	ep, err := netaddr.ParseEndpoint("127.0.0.1:22")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicy(option.OriginAdHoc, ep, cliLayer, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	return pol
}

type mockSessionClient struct {
	mockEngineClient
	runSessionErr         error
	activateFwdErr        error
	callOnStarted         bool
	beforeOnStarted       func()
	afterOnStarted        func()
	lastRunReq            engine.ExplicitSSHSessionRequest
	executeLocalCmdCalled bool
	localCmdBodyRan       bool
	resolvePol            option.EffectivePolicy
}

func (m *mockSessionClient) ResolveTarget(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, error) {
	return algebraic.Zero[engine.ResolvedTarget](), nil
}

func (m *mockSessionClient) ResolveTargetPolicy(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, option.EffectivePolicy, error) {
	return algebraic.Zero[engine.ResolvedTarget](), m.resolvePol, nil
}

func (m *mockSessionClient) ActivateSSHPolicyForwards(ctx context.Context, req engine.ActivateSSHForwardsRequest) (res engine.SSHForwardsActivationResult, err error) {
	if m.activateFwdErr != nil {
		return res, m.activateFwdErr
	}
	return res, nil
}

func (m *mockSessionClient) ExecuteLocalCommand(ctx context.Context, req engine.LocalCommandRequest) (res engine.ProcessResult, err error) {
	m.executeLocalCmdCalled = true
	if req.OnAuthorized != nil {
		if _, err := req.OnAuthorized(ctx); err != nil {
			return res, err
		}
	}
	m.localCmdBodyRan = true
	return res, nil
}

func (m *mockSessionClient) RunExplicitSSHSession(ctx context.Context, req engine.ExplicitSSHSessionRequest) (execution.ExecutionOutcome, error) {
	m.lastRunReq = req
	if m.runSessionErr != nil {
		return nil, m.runSessionErr
	}
	if m.callOnStarted && req.OnStarted != nil {
		if m.beforeOnStarted != nil {
			m.beforeOnStarted()
		}
		if err := req.OnStarted(); err != nil {
			return nil, err
		}
		if m.afterOnStarted != nil {
			m.afterOnStarted()
		}
	}
	return nil, nil
}

func TestDetachedHandshake_ExplicitSessionSuccessOrdering(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctx := context.Background()
	spec := muxdaemon.HandshakeSpec{
		Version:     muxdaemon.HandshakeVersion,
		TargetSpec:  "test-host",
		CommandArgs: []string{"echo", "ok"},
	}
	specPayload, err := muxdaemon.MarshalHandshakeSpec(spec)
	if err != nil {
		t.Fatalf("MarshalHandshakeSpec 失败: %v", err)
	}

	mockConn := &mockPayloadConn{specPayload: specPayload}
	transport := muxdaemon.NewPayloadHandshakeTransport(mockConn)
	detachCtrl := &fakeDetachController{}
	var detachedBefore, detachedAfter bool
	fakeCli := &mockSessionClient{
		mockEngineClient: mockEngineClient{startMasterErr: engine.ErrControlMasterDisabled},
		callOnStarted:    true,
		beforeOnStarted: func() {
			detachCtrl.mu.Lock()
			detachedBefore = detachCtrl.called
			detachCtrl.mu.Unlock()
		},
		afterOnStarted: func() {
			detachCtrl.mu.Lock()
			detachedAfter = detachCtrl.called
			detachCtrl.mu.Unlock()
		},
	}

	cfg := muxdaemon.DetachedConfig{
		Config: muxdaemon.Config{
			Client:      fakeCli,
			TargetSpec:  "test-host",
			CommandArgs: []string{"echo", "ok"},
		},
		Spec:       spec,
		Transport:  transport,
		Detach:     detachCtrl,
		ProcessPID: 8888,
	}

	runErr := muxdaemon.RunDetached(ctx, cfg)
	if runErr != nil {
		t.Fatalf("RunDetached 预期成功，实际=%v", runErr)
	}

	if detachedBefore {
		t.Fatalf("OnStarted 调用前严禁提前执行 CompleteDetach")
	}
	if !detachedAfter {
		t.Fatalf("OnStarted 调用后必须立即已完成 CompleteDetach")
	}
	if fakeCli.lastRunReq.RequestTTY != engine.RequestTTYNo || fakeCli.lastRunReq.Stdin != nil {
		t.Fatalf("脱离后台命令必须强制 RequestTTYNo 且 Stdin==nil，实际 RequestTTY=%v Stdin=%v", fakeCli.lastRunReq.RequestTTY, fakeCli.lastRunReq.Stdin)
	}

	if len(mockConn.receiptSent) == 0 {
		t.Fatalf("必须向父进程回传就绪回执")
	}
	receipt, err := muxdaemon.UnmarshalHandshakeReceipt(mockConn.receiptSent)
	if err != nil {
		t.Fatalf("UnmarshalHandshakeReceipt 失败: %v", err)
	}
	if !receipt.Ready || receipt.PID != 8888 {
		t.Fatalf("回执就绪状态异常: %+v", receipt)
	}
}

func TestDetachedHandshake_PermitLocalCommandPostAuthOrdering(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctx := context.Background()
	lcCmd, err := option.NewLocalSanitizedCmd("/bin/echo hello")
	if err != nil {
		t.Fatalf("NewLocalSanitizedCmd: %v", err)
	}
	polLayer := option.UnsetOptionLayer().WithPermitLocalCommand(true).WithLocalCommand(lcCmd)

	spec := muxdaemon.HandshakeSpec{
		Version:     muxdaemon.HandshakeVersion,
		TargetSpec:  "test-host",
		CommandArgs: []string{"echo", "hi"},
		CLIOptions:  polLayer,
	}
	specPayload, err := muxdaemon.MarshalHandshakeSpec(spec)
	if err != nil {
		t.Fatalf("MarshalHandshakeSpec 失败: %v", err)
	}

	mockConnFail := &mockPayloadConn{specPayload: specPayload}
	fakeCliFail := &mockSessionClient{
		mockEngineClient: mockEngineClient{startMasterErr: engine.ErrControlMasterDisabled},
		runSessionErr:    errors.New("auth failed"),
		resolvePol:       mustHandshakePolicy(t, polLayer),
	}
	cfgFail := muxdaemon.DetachedConfig{
		Config: muxdaemon.Config{
			Client:      fakeCliFail,
			TargetSpec:  "test-host",
			CommandArgs: []string{"echo", "hi"},
			CLIOptions:  polLayer,
		},
		Spec:       spec,
		Transport:  muxdaemon.NewPayloadHandshakeTransport(mockConnFail),
		Detach:     &fakeDetachController{},
		ProcessPID: 7777,
	}
	if err := muxdaemon.RunDetached(ctx, cfgFail); err == nil {
		t.Fatalf("期望鉴权失败报错")
	}
	if fakeCliFail.executeLocalCmdCalled {
		t.Fatalf("纯命令脱离执行鉴权失败时，严禁在脱离前调用 ExecuteLocalCommand")
	}

	mockConnSucc := &mockPayloadConn{specPayload: specPayload}
	fakeCliSucc := &mockSessionClient{
		mockEngineClient: mockEngineClient{startMasterErr: engine.ErrControlMasterDisabled},
		callOnStarted:    true,
		resolvePol:       mustHandshakePolicy(t, polLayer),
	}
	cfgSucc := muxdaemon.DetachedConfig{
		Config: muxdaemon.Config{
			Client:      fakeCliSucc,
			TargetSpec:  "test-host",
			CommandArgs: []string{"echo", "hi"},
			CLIOptions:  polLayer,
		},
		Spec:       spec,
		Transport:  muxdaemon.NewPayloadHandshakeTransport(mockConnSucc),
		Detach:     &fakeDetachController{},
		ProcessPID: 7777,
	}
	if err := muxdaemon.RunDetached(ctx, cfgSucc); err != nil {
		t.Fatalf("RunDetached 预期成功，实际=%v", err)
	}
	if fakeCliSucc.executeLocalCmdCalled {
		t.Fatalf("startDetachedResources 阶段严禁提前调用 ExecuteLocalCommand")
	}
	if !fakeCliSucc.lastRunReq.ExecutePostAuthLocalCommand {
		t.Fatalf("必须将 ExecutePostAuthLocalCommand=true 透传至 RunExplicitSSHSession")
	}
}

func TestDetachedHandshake_BareFControlMasterAutoReturnsErrInvalidRequest(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctx := context.Background()
	polLayer := option.UnsetOptionLayer().WithControlPolicy(option.UnsetControlPolicy().WithMaster(option.ControlMasterAuto))
	spec := muxdaemon.HandshakeSpec{
		Version:    muxdaemon.HandshakeVersion,
		TargetSpec: "auto-host",
		CLIOptions: polLayer,
	}
	specPayload, err := muxdaemon.MarshalHandshakeSpec(spec)
	if err != nil {
		t.Fatalf("MarshalHandshakeSpec 失败: %v", err)
	}

	mockConn := &mockPayloadConn{specPayload: specPayload}
	transport := muxdaemon.NewPayloadHandshakeTransport(mockConn)
	detachCtrl := &fakeDetachController{}
	fakeCli := &mockSessionClient{
		resolvePol: mustHandshakePolicy(t, polLayer),
	}

	cfg := muxdaemon.DetachedConfig{
		Config: muxdaemon.Config{
			Client:     fakeCli,
			TargetSpec: "auto-host",
			CLIOptions: polLayer,
		},
		Spec:       spec,
		Transport:  transport,
		Detach:     detachCtrl,
		ProcessPID: 6666,
		ClassifyError: func(err error) string {
			if errors.Is(err, engine.ErrInvalidRequest) {
				return "invalid_request"
			}
			return ""
		},
	}

	err = muxdaemon.RunDetached(ctx, cfg)
	if !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("裸 -f 在 ControlMaster=auto 下期望 ErrInvalidRequest，实际=%v", err)
	}

	receipt, rErr := muxdaemon.UnmarshalHandshakeReceipt(mockConn.receiptSent)
	if rErr != nil {
		t.Fatalf("UnmarshalHandshakeReceipt 失败: %v", rErr)
	}
	if receipt.Ready {
		t.Fatalf("无工作裸 -f 回执 Ready 必须为 false")
	}
	if receipt.ErrorCode != "invalid_request" {
		t.Fatalf("错误回执 ErrorCode 期望 invalid_request，实际=%q", receipt.ErrorCode)
	}
}

func TestDetachedHandshake_ExplicitSessionFailureBeforeOnStarted(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctx := context.Background()
	spec := muxdaemon.HandshakeSpec{
		Version:     muxdaemon.HandshakeVersion,
		TargetSpec:  "test-host",
		CommandArgs: []string{"echo", "hi"},
	}
	specPayload, err := muxdaemon.MarshalHandshakeSpec(spec)
	if err != nil {
		t.Fatalf("MarshalHandshakeSpec 失败: %v", err)
	}

	mockConn := &mockPayloadConn{specPayload: specPayload}
	transport := muxdaemon.NewPayloadHandshakeTransport(mockConn)
	detachCtrl := &fakeDetachController{}
	fakeCli := &mockSessionClient{
		mockEngineClient: mockEngineClient{startMasterErr: engine.ErrControlMasterDisabled},
		runSessionErr:    errors.New("auth rejected by remote"),
		callOnStarted:    false,
	}

	cfg := muxdaemon.DetachedConfig{
		Config: muxdaemon.Config{
			Client:      fakeCli,
			TargetSpec:  "test-host",
			CommandArgs: []string{"echo", "hi"},
		},
		Spec:       spec,
		Transport:  transport,
		Detach:     detachCtrl,
		ProcessPID: 8888,
	}

	runErr := muxdaemon.RunDetached(ctx, cfg)
	if runErr == nil {
		t.Fatalf("RunDetached 预期返回错误")
	}

	detachCtrl.mu.Lock()
	detached := detachCtrl.called
	detachCtrl.mu.Unlock()
	if detached {
		t.Fatalf("OnStarted 前会话失败严禁调用 CompleteDetach 脱离控制终端")
	}

	if len(mockConn.receiptSent) == 0 {
		t.Fatalf("必须向父进程回传失败回执")
	}
	receipt, err := muxdaemon.UnmarshalHandshakeReceipt(mockConn.receiptSent)
	if err != nil {
		t.Fatalf("UnmarshalHandshakeReceipt 失败: %v", err)
	}
	if receipt.Ready {
		t.Fatalf("失败回执 Ready 必须为 false")
	}
	if !strings.Contains(receipt.Error, "auth rejected by remote") {
		t.Fatalf("失败回执未包含根本原因: %+v", receipt)
	}
}

func TestDetachedHandshake_PolicyForwardFailureBlocksLocalCommandAndReadyReceipt(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	lfs, err := option.ParseLocalForwardList([]string{"127.0.0.1:18082 127.0.0.1:80"})
	if err != nil {
		t.Fatalf("ParseLocalForwardList: %v", err)
	}
	lcCmd, err := option.NewLocalSanitizedCmd("/bin/echo should-not-run")
	if err != nil {
		t.Fatalf("NewLocalSanitizedCmd: %v", err)
	}
	polLayer := option.UnsetOptionLayer().
		WithLocalForwards(lfs).
		WithExitOnForwardFailure(false).
		WithPermitLocalCommand(true).
		WithLocalCommand(lcCmd)

	t.Run("with_remote_cmd", func(t *testing.T) {
		assertDetachedPolicyFwdFail(t, ctx, polLayer, []string{"echo", "hi"})
	})
	t.Run("config_only_no_cmd", func(t *testing.T) {
		assertDetachedPolicyFwdFail(t, ctx, polLayer, nil)
	})
}

func assertDetachedPolicyFwdFail(t *testing.T, ctx context.Context, polLayer option.OptionLayer, args []string) {
	t.Helper()
	spec := muxdaemon.HandshakeSpec{
		Version:     muxdaemon.HandshakeVersion,
		TargetSpec:  "bad-fwd",
		CommandArgs: args,
		CLIOptions:  polLayer,
	}
	specPayload, err := muxdaemon.MarshalHandshakeSpec(spec)
	if err != nil {
		t.Fatalf("MarshalHandshakeSpec: %v", err)
	}
	mockConn := &mockPayloadConn{specPayload: specPayload}
	detachCtrl := &fakeDetachController{}
	fakeCli := &mockSessionClient{
		mockEngineClient: mockEngineClient{startMasterErr: engine.ErrControlMasterDisabled},
		activateFwdErr:   errors.New("ssh dial auth failed"),
		resolvePol:       mustHandshakePolicy(t, polLayer),
	}
	runErr := muxdaemon.RunDetached(ctx, muxdaemon.DetachedConfig{
		Config: muxdaemon.Config{
			Client:      fakeCli,
			TargetSpec:  "bad-fwd",
			CommandArgs: args,
			CLIOptions:  polLayer,
		},
		Spec:       spec,
		Transport:  muxdaemon.NewPayloadHandshakeTransport(mockConn),
		Detach:     detachCtrl,
		ProcessPID: 5555,
	})
	if runErr == nil {
		t.Fatalf("策略转发失败时 RunDetached 必须返回错误，严禁 exit=0")
	}
	if fakeCli.localCmdBodyRan {
		t.Fatalf("策略转发失败时严禁执行 LocalCommand 主体")
	}
	detachCtrl.mu.Lock()
	detached := detachCtrl.called
	detachCtrl.mu.Unlock()
	if detached {
		t.Fatalf("策略转发失败时严禁调用 CompleteDetach")
	}
	receipt, rErr := muxdaemon.UnmarshalHandshakeReceipt(mockConn.receiptSent)
	if rErr != nil {
		t.Fatalf("UnmarshalHandshakeReceipt: %v", rErr)
	}
	if receipt.Ready {
		t.Fatalf("策略转发失败时回执 Ready 必须为 false，实际=%+v", receipt)
	}
}

func TestHandshakeSpec_ValidateDNSServersFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)

	validSpec := muxdaemon.HandshakeSpec{
		Version:    muxdaemon.HandshakeVersion,
		TargetSpec: "ops@10.0.0.1:22",
		DNSServers: []string{
			"1.1.1.1",
			"tcp://10.0.0.53:5353",
			"tls://1.1.1.1:853#cloudflare-dns.com",
			"https://dns.quad9.net/dns-query",
		},
	}
	if err := validSpec.Validate(); err != nil {
		t.Fatalf("合法 DNSServers 应通过 Validate: %v", err)
	}
	raw, err := muxdaemon.MarshalHandshakeSpec(validSpec)
	if err != nil {
		t.Fatalf("MarshalHandshakeSpec(valid DNSServers): %v", err)
	}
	decoded, err := muxdaemon.UnmarshalHandshakeSpec(raw)
	if err != nil || !slices.Equal(decoded.DNSServers, validSpec.DNSServers) {
		t.Fatalf("HandshakeSpec DNSServers 往返失配: got=%v err=%v", decoded.DNSServers, err)
	}

	for _, bad := range [][]string{
		{""},
		{"   "},
		{"1.1.1.1", ""},
		{"1.1.1.1,8.8.8.8"},
		{"http://1.1.1.1/dns-query"},
		{"10.0.0.1:99999"},
	} {
		spec := muxdaemon.HandshakeSpec{
			Version:    muxdaemon.HandshakeVersion,
			TargetSpec: "ops@10.0.0.1:22",
			DNSServers: bad,
		}
		if err := spec.Validate(); !errors.Is(err, muxdaemon.ErrInvalidConfig) {
			t.Fatalf("非法 DNSServers=%q 必须 fail-closed 返回 ErrInvalidConfig，实际=%v", bad, err)
		}
	}
}

func TestHandshakeVersion2_RejectsV1AndLegacySSHConfigPath(t *testing.T) {
	defer goleak.VerifyNone(t)

	if muxdaemon.HandshakeVersion != 2 {
		t.Fatalf("HandshakeVersion 必须升级为 2，实际=%d", muxdaemon.HandshakeVersion)
	}
	if _, err := muxdaemon.UnmarshalHandshakeSpec([]byte(`{"version":1,"target_spec":"web-1"}`)); !errors.Is(err, muxdaemon.ErrHandshakeFailed) {
		t.Fatalf("v1 HandshakeSpec 必须 fail-closed 返回 ErrHandshakeFailed，实际=%v", err)
	}
	if _, err := muxdaemon.UnmarshalHandshakeSpec([]byte(`{"version":2,"target_spec":"web-1","ssh_config_path":"/tmp/ssh.cfg"}`)); err == nil {
		t.Fatalf("携带已删除字段 ssh_config_path 的 HandshakeSpec 必须报错拒载")
	}
	if _, err := muxdaemon.UnmarshalHandshakeReceipt([]byte(`{"version":1,"ready":true,"pid":42}`)); !errors.Is(err, muxdaemon.ErrHandshakeFailed) {
		t.Fatalf("v1 HandshakeReceipt 必须 fail-closed 返回 ErrHandshakeFailed，实际=%v", err)
	}
}
