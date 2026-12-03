package muxdaemon_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/muxdaemon"
)

// TestHandshakeCodec_RoundTripAndLimits 验证 HandshakeSpec 与 HandshakeReceipt 规范 JSON 往返及 256 KiB 上限截断。
func TestHandshakeCodec_RoundTripAndLimits(t *testing.T) {
	defer goleak.VerifyNone(t)

	spec := muxdaemon.HandshakeSpec{
		Version:           muxdaemon.HandshakeVersion,
		TargetSpec:        "user@example.com:22",
		PolicyProfile:     "strict_agent",
		Locale:            "zh",
		CommandArgs:       []string{"uname", "-a"},
		NoCommand:         false,
		InteractiveDetach: true,
		VerboseLevel:      2,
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
		!slices.Equal(decoded.CommandArgs, spec.CommandArgs) || decoded.VerboseLevel != 2 {
		t.Fatalf("HandshakeSpec 往返失真: %+v", decoded)
	}

	// 验证超限载荷（> 256 KiB）必须失败关闭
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

// TestDetachedHandshake_StartupFailureEmitsErrorReceipt 验证脱离式 muxdaemon 在启动前置阶段故障时向父进程发送结构化失败回执。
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

// TestStreamHandshakeTransport_IO 验证双向流式 StreamHandshakeTransport 的读规格与写回执。
func TestStreamHandshakeTransport_IO(t *testing.T) {
	defer goleak.VerifyNone(t)

	spec := muxdaemon.HandshakeSpec{
		Version:    muxdaemon.HandshakeVersion,
		TargetSpec: "stream-host",
	}
	payload, err := muxdaemon.MarshalHandshakeSpec(spec)
	if err != nil {
		t.Fatalf("MarshalHandshakeSpec: %v", err)
	}

	var inBuf bytes.Buffer
	inBuf.Write(payload)
	inBuf.WriteByte('\n')

	var outBuf bytes.Buffer
	transport := muxdaemon.NewStreamHandshakeTransport(&inBuf, &outBuf, nil)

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
	if !strings.Contains(outBuf.String(), `"pid":9999`) {
		t.Fatalf("outBuf 缺少回执内容: %q", outBuf.String())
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
	return zeroVal[engine.ResolvedTarget](), nil
}

func (m *mockSessionClient) ResolveTargetPolicy(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, option.EffectivePolicy, error) {
	return zeroVal[engine.ResolvedTarget](), m.resolvePol, nil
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

// TestDetachedHandshake_ExplicitSessionSuccessOrdering 验证当远端命令会话成功启动并触发 OnStarted 时，
// 严格在 OnStarted 内调用 CompleteDetach 并向父进程写入 Ready: true 握手回执。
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

// TestDetachedHandshake_PermitLocalCommandPostAuthOrdering 验证纯命令脱离执行时，
// 严禁在 startDetachedResources 阶段预先执行 LocalCommand；
// 认证失败时绝不调用 LocalCommand；认证成功时经 RunExplicitSSHSession.ExecutePostAuthLocalCommand 在脱离前受控执行。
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

	// 1. 认证失败场景：必须注入有效 resolvePol 才真实覆盖 handshake.go:254，且 ExecuteLocalCommand 绝不执行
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

	// 2. 认证成功场景：ExecutePostAuthLocalCommand 传递给 RunExplicitSSHSession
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

// TestDetachedHandshake_BareFControlMasterAutoReturnsErrInvalidRequest 验证在 ControlMaster=auto 配置下裸跑 -f
// 无远端命令与转发时，必须判定为无工作并返回 ErrInvalidRequest 与 invalid_request 错误码。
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

// TestDetachedHandshake_ExplicitSessionFailureBeforeOnStarted 验证远端命令在 OnStarted 触发前失败时，
// 绝不执行终端脱离，并向握手通道回传失败回执。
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

// TestDetachedHandshake_PolicyForwardFailureBlocksLocalCommandAndReadyReceipt 验证配置 LocalForward 且 ExitOnForwardFailure=no
// 激活失败时：1. 带远端命令场景绝不预执行 LocalCommand；2. 纯配置转发（无命令）场景绝不误报 Ready: true 脱离。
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

// TestHandshakeSpec_ValidateDNSServersFailClosed 验证 HandshakeSpec.Validate 逐项经 domdns.ParseServerSpec 校验 DNSServers：
// 拒绝空串、空白、未拆分逗号列表及非法协议/地址，并放行合法的 UDP/TCP/DoT/DoH 服务器规格。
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

// TestHandshakeVersion2_RejectsV1AndLegacySSHConfigPath 验证 ADR-021 握手协议升版（1 -> 2）：
//   - HandshakeVersion 常量恒等于 2；
//   - 严格拒绝 version=1 的旧版 HandshakeSpec 与 HandshakeReceipt；
//   - 严格拒绝携带已删除字段 `ssh_config_path` 的未知字段载荷。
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
