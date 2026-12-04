package cmdssh

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

type prepStub struct {
	mu                sync.Mutex
	masterCalls       int
	fwdReqs           []engine.StartForwardRequest
	onStartForward    func()
	activateCalls     int
	activateErr       error
	explicitCalls     int
	lastExplicitReq   engine.ExplicitSSHSessionRequest
	runSSHCalls       int
	execLocalCmdCalls int
	localCmdBodyCalls int
}

var (
	_ clikit.SSHPolicyClient = (*prepStub)(nil)
	_ clikit.SSHCompatClient = (*prepStub)(nil)
)

func (s *prepStub) Close(context.Context) error { return nil }
func (s *prepStub) RunSSH(context.Context, engine.RunSSHRequest) (execution.ExecutionOutcome, error) {
	s.mu.Lock()
	s.runSSHCalls++
	s.mu.Unlock()
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}
func (s *prepStub) ResolveTarget(context.Context, engine.ResolveTargetRequest) (res engine.ResolvedTarget, err error) {
	return res, nil
}
func (s *prepStub) Exec(context.Context, engine.ExecRequest) (execution.ExecutionOutcome, error) {
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}
func (s *prepStub) ExecPrivileged(context.Context, engine.PrivilegeExecRequest) (execution.ExecutionOutcome, error) {
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}
func (s *prepStub) ProbeShell(context.Context, engine.ProbeShellRequest) (res engine.ShellProbeResult, err error) {
	return res, nil
}
func (s *prepStub) StartForward(_ context.Context, req engine.StartForwardRequest) (info engine.ForwardInfo, err error) {
	s.mu.Lock()
	s.fwdReqs = append(s.fwdReqs, req)
	hook := s.onStartForward
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
	return info, nil
}
func (s *prepStub) InspectForward(context.Context, plan.ManagedHandle[plan.KindTunnel]) (st engine.ForwardStatus, err error) {
	return st, nil
}
func (s *prepStub) StopForward(context.Context, plan.ManagedHandle[plan.KindTunnel]) error {
	return nil
}
func (s *prepStub) StartControlMaster(context.Context, engine.ControlMasterRequest) (info engine.ControlMasterInfo, err error) {
	s.mu.Lock()
	s.masterCalls++
	s.mu.Unlock()
	return info, nil
}
func (s *prepStub) InspectControlMaster(context.Context, plan.ManagedHandle[plan.KindMux]) (st engine.ControlMasterStatus, err error) {
	return st, nil
}
func (s *prepStub) StopControlMaster(context.Context, plan.ManagedHandle[plan.KindMux]) error {
	return nil
}
func (s *prepStub) ProbeMux(context.Context, engine.MuxControlRequest) (resp engine.MuxControlResponse, err error) {
	return resp, nil
}
func (s *prepStub) ControlMux(context.Context, engine.MuxControlRequest) (resp engine.MuxControlResponse, err error) {
	return resp, nil
}
func (s *prepStub) RunMuxProxy(context.Context, engine.MuxControlRequest, io.ReadCloser, io.Writer) error {
	return nil
}
func (s *prepStub) ActivateSSHPolicyForwards(context.Context, engine.ActivateSSHForwardsRequest) (res engine.SSHForwardsActivationResult, err error) {
	s.mu.Lock()
	s.activateCalls++
	actErr := s.activateErr
	s.mu.Unlock()
	return res, actErr
}
func (s *prepStub) RunExplicitSSHSession(_ context.Context, req engine.ExplicitSSHSessionRequest) (execution.ExecutionOutcome, error) {
	s.mu.Lock()
	s.explicitCalls++
	s.lastExplicitReq = req
	s.mu.Unlock()
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}
func (s *prepStub) RunStdioForward(context.Context, engine.StdioForwardRequest) (execution.ExecutionOutcome, error) {
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}
func (s *prepStub) RunSubsystem(context.Context, engine.SubsystemRequest) (execution.ExecutionOutcome, error) {
	out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	return out, nil
}
func (s *prepStub) ExecuteLocalCommand(ctx context.Context, req engine.LocalCommandRequest) (res engine.ProcessResult, err error) {
	s.mu.Lock()
	s.execLocalCmdCalls++
	s.mu.Unlock()
	if req.OnAuthorized != nil {
		if _, err := req.OnAuthorized(ctx); err != nil {
			return res, err
		}
	}
	s.mu.Lock()
	s.localCmdBodyCalls++
	s.mu.Unlock()
	return engine.NewProcessResult(engine.ProcessResultSpec{ExitStatus: execution.NewExitCode(0)})
}

func newPrepRuntime() (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	var stdout, stderr bytes.Buffer
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader(""),
		Stdout:          &stdout,
		Stderr:          &stderr,
		ShutdownTimeout: time.Second,
	}
	return rt, &stdout, &stderr
}

func mustTier2Policy(t *testing.T, kvs [][2]string) option.EffectivePolicy {
	t.Helper()
	layer := option.UnsetOptionLayer()
	for _, kv := range kvs {
		if err := clikit.ApplyOptionKV(&layer, kv[0], kv[1], "test"); err != nil {
			t.Fatalf("ApplyOptionKV(%s=%s): %v", kv[0], kv[1], err)
		}
	}
	ep, err := netaddr.ParseEndpoint("10.50.0.10:22")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, layer, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	return pol
}

func staticPolicyResolver(pol option.EffectivePolicy) targetPolicyResolver {
	return func(context.Context, engine.ResolveTargetRequest) (res engine.ResolvedTarget, _ option.EffectivePolicy, _ error) {
		return res, pol, nil
	}
}

func TestPrepareSSHLaunch_ForkAfterAuthAndBadSessionTypeZeroSideEffects(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertForkAfterAuthZeroSideEffects(t)
	assertBadSessionTypeZeroSideEffects(t)
	assertJSONInteractiveZeroSideEffects(t)
}

func assertForkAfterAuthZeroSideEffects(t *testing.T) {
	t.Helper()
	polFork := mustTier2Policy(t, [][2]string{{"ForkAfterAuthentication", "yes"}})
	for _, args := range [][]string{
		{"-M", "-L", "8080:127.0.0.1:80", "web", "id"},
		{"-N", "-M", "-L", "8080:127.0.0.1:80", "web"},
	} {
		parsed, err := ParseSSHArgs(args)
		if err != nil {
			t.Fatalf("ParseSSHArgs(%v): %v", args, err)
		}
		stub := &prepStub{}
		rt, _, _ := newPrepRuntime()
		if code := dispatchSSHRunnerWith(context.Background(), rt, stub, parsed, false, staticPolicyResolver(polFork)); code != clikit.ExitSSHError {
			t.Fatalf("ForkAfterAuthentication=yes (%v) 期望 ExitSSHError，实际=%d", args, code)
		}
		if stub.masterCalls != 0 || len(stub.fwdReqs) != 0 || stub.activateCalls != 0 || stub.explicitCalls != 0 || stub.runSSHCalls != 0 {
			t.Fatalf("ForkAfterAuthentication=yes 必须零拨号零主控零转发: %+v", stub)
		}
	}
}

func assertBadSessionTypeZeroSideEffects(t *testing.T) {
	t.Helper()
	// SessionType=none 带远端命令仍零副作用失败关闭。
	polNone := mustTier2Policy(t, [][2]string{{"SessionType", "none"}})
	parsedNone, err := ParseSSHArgs([]string{"-M", "-L", "8080:127.0.0.1:80", "web", "id"})
	if err != nil {
		t.Fatalf("ParseSSHArgs: %v", err)
	}
	stubNone := &prepStub{}
	rtNone, _, _ := newPrepRuntime()
	if code := dispatchSSHRunnerWith(context.Background(), rtNone, stubNone, parsedNone, false, staticPolicyResolver(polNone)); code != clikit.ExitSSHError {
		t.Fatalf("none_with_cmd 期望 ExitSSHError，实际=%d", code)
	}
	if stubNone.masterCalls != 0 || len(stubNone.fwdReqs) != 0 || stubNone.explicitCalls != 0 {
		t.Fatalf("none_with_cmd 必须零主控零转发: %+v", stubNone)
	}

	// ADR-019 C1：SessionType=subsystem 放行并透传至 RunExplicitSSHSession。
	polSub := mustTier2Policy(t, [][2]string{{"SessionType", "subsystem"}})
	parsedSub, err := ParseSSHArgs([]string{"web", "sftp"})
	if err != nil {
		t.Fatalf("ParseSSHArgs(subsystem): %v", err)
	}
	stubSub := &prepStub{}
	rtSub, _, errSub := newPrepRuntime()
	if code := dispatchSSHRunnerWith(context.Background(), rtSub, stubSub, parsedSub, false, staticPolicyResolver(polSub)); code != clikit.ExitOK {
		t.Fatalf("subsystem 期望 ExitOK，实际=%d stderr=%q", code, errSub.String())
	}
	if stubSub.explicitCalls != 1 {
		t.Fatalf("subsystem 应调用 RunExplicitSSHSession 1 次，实际=%d", stubSub.explicitCalls)
	}
}

func assertJSONInteractiveZeroSideEffects(t *testing.T) {
	t.Helper()
	polDefault := mustTier2Policy(t, nil)
	parsedJSON, err := ParseSSHArgs([]string{"--json", "-M", "-L", "8080:127.0.0.1:80", "web"})
	if err != nil {
		t.Fatalf("ParseSSHArgs(--json): %v", err)
	}
	stubJSON := &prepStub{}
	rtJSON, _, _ := newPrepRuntime()
	if code := dispatchSSHRunnerWith(context.Background(), rtJSON, stubJSON, parsedJSON, true, staticPolicyResolver(polDefault)); code != clikit.ExitUsage {
		t.Fatalf("--json 交互冲突期望 ExitUsage，实际=%d", code)
	}
	if stubJSON.masterCalls != 0 || len(stubJSON.fwdReqs) != 0 {
		t.Fatalf("--json 交互冲突必须零主控零转发: %+v", stubJSON)
	}
}

func TestPrepareSSHAndTunnel_ClearAllForwardingsAndTier2BindOptions(t *testing.T) {
	defer goleak.VerifyNone(t)

	polClear := mustTier2Policy(t, [][2]string{
		{"ClearAllForwardings", "yes"},
		{"GatewayPorts", "yes"},
		{"StreamLocalBindUnlink", "yes"},
		{"StreamLocalBindMask", "0077"},
	})

	// 1. ssh -N 带 -L/-R/-D/-w：ClearAllForwardings=yes 仅清空 -L/-R/-D，保留 -w TUN 并透传 Tier-2 BindOptions。
	parsedMixed, err := ParseSSHArgs([]string{"-N", "-L", "8080:127.0.0.1:80", "-R", "9090:127.0.0.1:90", "-D", "1080", "-w", "0:1", "web"})
	if err != nil {
		t.Fatalf("ParseSSHArgs(mixed): %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stubMixed := &prepStub{onStartForward: cancel}
	rtMixed, _, errMixed := newPrepRuntime()
	if code := dispatchSSHRunnerWith(ctx, rtMixed, stubMixed, parsedMixed, false, staticPolicyResolver(polClear)); code != clikit.ExitOK {
		t.Fatalf("ssh -N ClearAllForwardings+TUN 失败: code=%d stderr=%q", code, errMixed.String())
	}
	if len(stubMixed.fwdReqs) != 1 || stubMixed.fwdReqs[0].Spec.Direction() != engine.ForwardTUN {
		t.Fatalf("ClearAllForwardings=yes 应仅保留 TUN 转发: got=%+v", stubMixed.fwdReqs)
	}
	assertTier2BindOpts(t, stubMixed.fwdReqs[0].BindOptions)

	// 2. ssh -N 仅带 -L 且无 -M/无持久化转发：ClearAllForwardings=yes 清空后在拨号前立即返回 ExitUsage。
	parsedEmpty, err := ParseSSHArgs([]string{"-N", "-L", "8080:127.0.0.1:80", "web"})
	if err != nil {
		t.Fatalf("ParseSSHArgs(empty): %v", err)
	}
	stubEmpty := &prepStub{}
	rtEmpty, _, _ := newPrepRuntime()
	if code := dispatchSSHRunnerWith(context.Background(), rtEmpty, stubEmpty, parsedEmpty, false, staticPolicyResolver(polClear)); code != clikit.ExitUsage {
		t.Fatalf("ssh -N 清空转发后期望 ExitUsage，实际=%d", code)
	}
	if stubEmpty.masterCalls != 0 || len(stubEmpty.fwdReqs) != 0 {
		t.Fatalf("ssh -N 清空转发后禁止拨号或启动转发: %+v", stubEmpty)
	}

	assertTier2BindOptionsOnSSHAndTunnel(t, polClear)
}

func assertTier2BindOptionsOnSSHAndTunnel(t *testing.T, polClear option.EffectivePolicy) {
	t.Helper()
	polBind := mustTier2Policy(t, [][2]string{
		{"GatewayPorts", "yes"},
		{"StreamLocalBindUnlink", "yes"},
		{"StreamLocalBindMask", "0077"},
	})

	// 3. 显式 CLI ssh -L（无 -o 绑定参数）继承 Tier-2/3/4 GatewayPorts/StreamLocalBindUnlink/StreamLocalBindMask。
	parsedSSH, err := ParseSSHArgs([]string{"-L", "8080:127.0.0.1:80", "web", "id"})
	if err != nil {
		t.Fatalf("ParseSSHArgs(ssh -L): %v", err)
	}
	stubSSH := &prepStub{}
	rtSSH, _, errSSH := newPrepRuntime()
	if code := dispatchSSHRunnerWith(context.Background(), rtSSH, stubSSH, parsedSSH, false, staticPolicyResolver(polBind)); code != clikit.ExitOK {
		t.Fatalf("ssh -L Tier-2 BindOptions 失败: code=%d stderr=%q", code, errSSH.String())
	}
	if len(stubSSH.fwdReqs) != 1 || stubSSH.explicitCalls != 1 {
		t.Fatalf("ssh -L 调用计数失配: fwds=%d explicit=%d", len(stubSSH.fwdReqs), stubSSH.explicitCalls)
	}
	assertTier2BindOpts(t, stubSSH.fwdReqs[0].BindOptions)

	// 4. xops tunnel -L 继承 Tier-2 BindOptions；ClearAllForwardings=yes 清空至 0 条返 ExitUsage（0 次 StartForward）。
	parsedTun, err := parseTunnelArgs([]string{"-L", "8080:127.0.0.1:80", "web"})
	if err != nil {
		t.Fatalf("parseTunnelArgs: %v", err)
	}
	ctxTun, cancelTun := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelTun()
	stubTun := &prepStub{onStartForward: cancelTun}
	rtTun, _, errTun := newPrepRuntime()
	if code := runTunnelWithRunner(ctxTun, rtTun, stubTun, parsedTun, false, staticPolicyResolver(polBind)); code != clikit.ExitOK {
		t.Fatalf("tunnel -L Tier-2 BindOptions 失败: code=%d stderr=%q", code, errTun.String())
	}
	if len(stubTun.fwdReqs) != 1 {
		t.Fatalf("tunnel -L 期望 1 次 StartForward，实际=%d", len(stubTun.fwdReqs))
	}
	assertTier2BindOpts(t, stubTun.fwdReqs[0].BindOptions)

	stubTunClear := &prepStub{}
	rtTunClear, _, _ := newPrepRuntime()
	if code := runTunnelWithRunner(context.Background(), rtTunClear, stubTunClear, parsedTun, false, staticPolicyResolver(polClear)); code != clikit.ExitUsage {
		t.Fatalf("tunnel ClearAllForwardings=yes 清空至 0 条期望 ExitUsage，实际=%d", code)
	}
	if len(stubTunClear.fwdReqs) != 0 {
		t.Fatalf("tunnel ClearAllForwardings=yes 清空后不得调用 StartForward: %d", len(stubTunClear.fwdReqs))
	}
}

func assertTier2BindOpts(t *testing.T, opt algebraic.Option[engine.ForwardBindOptions]) {
	t.Helper()
	bo, ok := opt.Get()
	if !ok || bo.GatewayPorts() != option.GatewayPortsYes {
		t.Fatalf("BindOptions.GatewayPorts 失配: ok=%v bo=%+v", ok, bo)
	}
	if !bo.StreamLocalBindUnlink().OrElse(false) {
		t.Fatalf("BindOptions.StreamLocalBindUnlink 期望 true: %+v", bo)
	}
	if mask, hasMask := bo.StreamLocalBindMask().Get(); !hasMask || mask.Value() != 0o077 {
		t.Fatalf("BindOptions.StreamLocalBindMask 期望 0077: has=%v mask=%v", hasMask, mask)
	}
}

// TestSSHRun_LocalCommandClearAllForwardingsAutoSpawnAndPolicyFail 验证前台 ssh 路径 LocalCommand 边界修复：
//  1. ClearAllForwardings=yes + -L：绝不在 activateSSHResources 预执行 LocalCommand，改为透传 ExecutePostAuthLocalCommand=true；
//  2. AutoSpawnControlMaster（ControlMaster=auto + ControlPersist=yes）：无 -M 时仅经 ExecutePostAuthLocalCommand 执行 1 次；
//     带 -M 时在 activateSSHResources 执行 1 次且透传 ExecutePostAuthLocalCommand=false，绝不双次执行；
//  3. 策略 LocalForward + ExitOnForwardFailure=no 激活失败时绝不执行 LocalCommand 主体。
func TestSSHRun_LocalCommandClearAllForwardingsAutoSpawnAndPolicyFail(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("ClearAllForwardingsDefersLocalCommandPostAuth", func(t *testing.T) {
		assertSSHClearAllForwardingsDefersLC(t, ctx)
	})
	t.Run("AutoSpawnControlMasterNeverExecutesLocalCommandTwice", func(t *testing.T) {
		assertSSHAutoSpawnNeverDoubleRunsLC(t, ctx)
	})
	t.Run("PolicyForwardFailureNeverRunsLocalCommandBody", func(t *testing.T) {
		assertSSHPolicyForwardFailureBlocksLC(t, ctx)
	})
}

func assertSSHClearAllForwardingsDefersLC(t *testing.T, ctx context.Context) {
	t.Helper()
	pol := mustTier2Policy(t, [][2]string{
		{"ClearAllForwardings", "yes"},
		{"PermitLocalCommand", "yes"},
		{"LocalCommand", "/bin/echo hi"},
	})
	parsed, err := ParseSSHArgs([]string{"-L", "18080:127.0.0.1:80", "web", "echo", "ok"})
	if err != nil {
		t.Fatalf("ParseSSHArgs: %v", err)
	}
	stub := &prepStub{}
	rt, _, stderr := newPrepRuntime()
	if code := dispatchSSHRunnerWith(ctx, rt, stub, parsed, false, staticPolicyResolver(pol)); code != clikit.ExitOK {
		t.Fatalf("ClearAllForwardings+LocalCommand 失败: code=%d stderr=%q", code, stderr.String())
	}
	if stub.execLocalCmdCalls != 0 || stub.localCmdBodyCalls != 0 {
		t.Fatalf("ClearAllForwardings=yes 清空 -L 后严禁在 activateSSHResources 预执行 LocalCommand: calls=%d body=%d",
			stub.execLocalCmdCalls, stub.localCmdBodyCalls)
	}
	if stub.explicitCalls != 1 || !stub.lastExplicitReq.ExecutePostAuthLocalCommand {
		t.Fatalf("应延迟至 RunExplicitSSHSession.ExecutePostAuthLocalCommand=true 执行 1 次: explicit=%d flag=%v",
			stub.explicitCalls, stub.lastExplicitReq.ExecutePostAuthLocalCommand)
	}
}

func assertSSHAutoSpawnNeverDoubleRunsLC(t *testing.T, ctx context.Context) {
	t.Helper()
	pol := mustTier2Policy(t, [][2]string{
		{"ControlMaster", "auto"},
		{"ControlPersist", "yes"},
		{"ControlPath", "/tmp/xops-s4-autospawn-%r@%h:%p.sock"},
		{"PermitLocalCommand", "yes"},
		{"LocalCommand", "/bin/echo hi"},
	})

	parsedNoM, err := ParseSSHArgs([]string{"web", "echo", "ok"})
	if err != nil {
		t.Fatalf("ParseSSHArgs(no -M): %v", err)
	}
	var spawnNoM int
	stubNoM := &prepStub{}
	rtNoM, _, errNoM := newPrepRuntime()
	rtNoM.Hooks.SpawnDetachedMux = func(context.Context, clikit.DetachedMuxSpawnRequest) (clikit.DetachedMuxSpawnResult, error) {
		spawnNoM++
		return clikit.DetachedMuxSpawnResult{PID: 1234}, nil
	}
	if code := dispatchSSHRunnerWith(ctx, rtNoM, stubNoM, parsedNoM, false, staticPolicyResolver(pol)); code != clikit.ExitOK {
		t.Fatalf("AutoSpawn(no -M) 失败: code=%d stderr=%q", code, errNoM.String())
	}
	if spawnNoM != 1 || stubNoM.execLocalCmdCalls != 0 || stubNoM.explicitCalls != 1 || !stubNoM.lastExplicitReq.ExecutePostAuthLocalCommand {
		t.Fatalf("AutoSpawn(no -M) 期望拉起主控 1 次且仅在 PostAuth 执行 1 次: spawn=%d activateLC=%d explicit=%d postAuth=%v",
			spawnNoM, stubNoM.execLocalCmdCalls, stubNoM.explicitCalls, stubNoM.lastExplicitReq.ExecutePostAuthLocalCommand)
	}

	parsedWithM, err := ParseSSHArgs([]string{"-M", "web", "echo", "ok"})
	if err != nil {
		t.Fatalf("ParseSSHArgs(-M): %v", err)
	}
	var spawnWithM int
	stubWithM := &prepStub{}
	rtWithM, _, errWithM := newPrepRuntime()
	rtWithM.Hooks.SpawnDetachedMux = func(context.Context, clikit.DetachedMuxSpawnRequest) (clikit.DetachedMuxSpawnResult, error) {
		spawnWithM++
		return clikit.DetachedMuxSpawnResult{PID: 1234}, nil
	}
	if code := dispatchSSHRunnerWith(ctx, rtWithM, stubWithM, parsedWithM, false, staticPolicyResolver(pol)); code != clikit.ExitOK {
		t.Fatalf("AutoSpawn(-M) 失败: code=%d stderr=%q", code, errWithM.String())
	}
	if spawnWithM != 1 || stubWithM.localCmdBodyCalls != 1 || stubWithM.explicitCalls != 1 || stubWithM.lastExplicitReq.ExecutePostAuthLocalCommand {
		t.Fatalf("AutoSpawn(-M) 严禁双次执行 LocalCommand: spawn=%d body=%d explicit=%d postAuth=%v",
			spawnWithM, stubWithM.localCmdBodyCalls, stubWithM.explicitCalls, stubWithM.lastExplicitReq.ExecutePostAuthLocalCommand)
	}
}

func assertSSHPolicyForwardFailureBlocksLC(t *testing.T, ctx context.Context) {
	t.Helper()
	pol := mustTier2Policy(t, [][2]string{
		{"LocalForward", "18082 127.0.0.1:80"},
		{"ExitOnForwardFailure", "no"},
		{"PermitLocalCommand", "yes"},
		{"LocalCommand", "/bin/echo should-not-run"},
	})
	parsed, err := ParseSSHArgs([]string{"web", "echo", "ok"})
	if err != nil {
		t.Fatalf("ParseSSHArgs: %v", err)
	}
	stub := &prepStub{activateErr: errors.New("ssh auth failed")}
	rt, _, _ := newPrepRuntime()
	if code := dispatchSSHRunnerWith(ctx, rt, stub, parsed, false, staticPolicyResolver(pol)); code != clikit.ExitSSHError {
		t.Fatalf("策略转发失败期望 ExitSSHError，实际=%d", code)
	}
	if stub.localCmdBodyCalls != 0 {
		t.Fatalf("策略转发失败时严禁执行 LocalCommand 主体，实际=%d", stub.localCmdBodyCalls)
	}
}
